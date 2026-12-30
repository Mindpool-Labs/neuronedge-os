//! Offline evidence bundles. Only the receipt chain is signed. The checksums
//! detect corruption but cannot authenticate an independently replaced SBOM.
mod json;
use crate::{input, verify, EXIT_EVIDENCE_REJECTED, EXIT_FAILURE, EXIT_UNCONFIRMED_SUFFIX};
use clap::{Args, Subcommand};
use neuronedge_os_crypto_fips::FipsHasher;
use neuronedge_os_crypto_traits::Hasher;
use neuronedge_osd::ipc::{ReceiptExportPayload, SerializedSubject};
use rustix::fs::{self, AtFlags, Mode, OFlags, RenameFlags};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};

const RECEIPT: &str = "receipt-bundle.json";
const LOG: &str = "intervention-log.json";
const SBOM: &str = "sbom.cdx.json";
const RELEASE: &str = "release-manifest.json";
const MANIFEST: &str = "compliance-manifest.json";
const SUMS: &str = "SHA256SUMS.txt";
const MAX_SBOM_BYTES: u64 = 16 * 1024 * 1024;
const MAX_RELEASE_MANIFEST_BYTES: u64 = 1024 * 1024;
const MAX_MANIFEST_BYTES: u64 = 1024 * 1024;
const MAX_SUMS_BYTES: u64 = 64 * 1024;
const MEMBERS: [(&str, u64); 6] = [
    (RECEIPT, verify::MAX_BUNDLE_BYTES),
    (LOG, 2 * verify::MAX_BUNDLE_BYTES),
    (SBOM, MAX_SBOM_BYTES),
    (RELEASE, MAX_RELEASE_MANIFEST_BYTES),
    (MANIFEST, MAX_MANIFEST_BYTES),
    (SUMS, MAX_SUMS_BYTES),
];
type Files = BTreeMap<&'static str, Vec<u8>>;

#[derive(Args)]
pub(super) struct ComplianceArgs {
    #[command(subcommand)]
    command: Operation,
    /// Print a compact JSON report.
    #[arg(long, global = true)]
    pub(super) json: bool,
}

#[derive(Subcommand)]
enum Operation {
    /// Verify receipts and write a flat evidence directory.
    Export {
        #[command(flatten)]
        checks: Checks,
        #[arg(long)]
        bundle: PathBuf,
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        sbom: Option<PathBuf>,
        #[arg(long)]
        release_manifest: Option<PathBuf>,
        /// Record the retention policy in years.
        #[arg(long, default_value_t=5, value_parser=clap::value_parser!(u16).range(1..=50))]
        retention_years: u16,
    },
    /// Check all files and independently verify the receipt chain.
    Verify {
        #[command(flatten)]
        checks: Checks,
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        require_sbom: bool,
        /// Require this independently obtained lowercase SHA-256 digest.
        #[arg(long, value_name = "HEX")]
        expected_sbom_sha256: Option<String>,
        /// Require at least this many declared retention years.
        #[arg(long, value_name="N", value_parser=clap::value_parser!(u16).range(1..=50))]
        min_retention_years: Option<u16>,
    },
}

#[derive(Args)]
struct Checks {
    /// Independently obtained trust anchor.
    #[arg(
        long,
        required_unless_present = "unpinned_consistency_check",
        conflicts_with = "unpinned_consistency_check"
    )]
    trust_anchor: Option<PathBuf>,
    /// Check consistency only. Success exits 4.
    #[arg(long)]
    unpinned_consistency_check: bool,
    #[arg(long)]
    allow_unconfirmed: bool,
    #[arg(long, value_name = "HEX")]
    expected_nonce: Option<String>,
    /// Permit a missing nonce check for legacy or offline exports.
    #[arg(long)]
    allow_unverified_nonce: bool,
    /// Accept pinned trust without a freshness bound.
    #[arg(long)]
    allow_stale: bool,
}

#[derive(Debug, thiserror::Error)]
enum Error {
    #[error("{0}")]
    Input(#[from] input::InputError),
    #[error("file operation failed: {0}")]
    Io(#[from] std::io::Error),
    #[error("file operation failed: {0}")]
    Fs(#[from] rustix::io::Errno),
    #[error("{0}")]
    Invalid(&'static str),
    #[error("{0}")]
    Operation(&'static str),
    #[error("receipt verification failed: {0}")]
    Receipt(String),
    #[error("unconfirmed receipts require --allow-unconfirmed")]
    Suffix,
}
type Result<T> = std::result::Result<T, Error>;

fn digest(bytes: &[u8]) -> String {
    hex::encode(FipsHasher.sha256(bytes))
}

fn encode(value: &impl Serialize) -> Result<Vec<u8>> {
    serde_json::to_value(value)
        .and_then(|mut v| {
            v.sort_all_objects();
            serde_json::to_vec(&v)
        })
        .map_err(|_| Error::Operation("cannot encode evidence"))
}

fn authenticate(
    bytes: &[u8],
    checks: &Checks,
) -> Result<(ReceiptExportPayload, verify::VerifyReport)> {
    json::validate(RECEIPT, bytes)?;
    let payload = input::decode(bytes)?;
    let anchor = checks
        .trust_anchor
        .as_deref()
        .map(|path| {
            verify::read_trust_anchor(path).map_err(|err| match err {
                input::InputError::Io(ref e)
                    if e.raw_os_error() == Some(rustix::io::Errno::LOOP.raw_os_error()) =>
                {
                    input::InputError::Symlink
                }
                other => other,
            })
        })
        .transpose()?;
    let trust = match &anchor {
        Some(anchor) => verify::Trust::Pinned(anchor),
        None if checks.unpinned_consistency_check => verify::Trust::UnpinnedConsistencyCheck,
        None => return Err(Error::Invalid("missing trust source")),
    };
    let report = verify::verify_and_retain(
        crate::self_test().map_err(|_| Error::Operation("crypto self-test failed"))?,
        &payload,
        trust,
        checks.expected_nonce.as_deref(),
        checks.allow_unverified_nonce,
        &mut None,
    );
    match report.status {
        verify::Outcome::Verified
        | verify::Outcome::VerifiedWithUnconfirmedSuffix
        | verify::Outcome::UnpinnedSelfConsistent => {
            if anchor.is_some() && !report.freshness_checked && !checks.allow_stale {
                return Err(Error::Invalid("pinned trust anchor has no freshness bound; pass --allow-stale to allow unverified freshness"));
            }
            if report.unconfirmed_suffix_count != 0 && !checks.allow_unconfirmed {
                return Err(Error::Suffix);
            }
        }
        _ => {
            return Err(Error::Receipt(
                report.reason.unwrap_or_else(|| "invalid receipts".into()),
            ))
        }
    }
    Ok((payload, report))
}

// Rebuild both derived JSON documents from authenticated fields. No path
// supplied by either document or by a checksum line is ever opened.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    schema: String,
    profile: String,
    verdict: String,
    trust_source: String,
    freshness_checked: bool,
    nonce_verified: bool,
    provenance_authenticated: bool,
    regulatory_scope: Scope,
    honest_scope_disclaimers: Value,
    ledger_summary: Value,
    files: Vec<Member>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Scope {
    eu_machinery_2023_1230_annex_iii_1_1_9: Machinery,
    eu_cra_2024_2847: Value,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Machinery {
    retention_years: u16,
    tamper_evident_chain: bool,
    receipt_count: u64,
    intervention_count: u64,
    unconfirmed_count: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Member {
    name: String,
    sha256: String,
    size_bytes: u64,
}

fn category(kind: &str) -> Result<&'static str> {
    Ok(match kind {
        "approval_consumed" => "approval",
        "grant_issued" => "grant",
        "revoked" => "revocation",
        "defense_event" => "defense_event",
        "reconciled" => "reconciliation",
        "budget_reserved" => "budget",
        "intent_recorded"
        | "dispatch_started"
        | "dispatch_outcome_known"
        | "dispatch_outcome_unknown" => "dispatch_lifecycle",
        _ => return Err(Error::Invalid("unsupported receipt kind")),
    })
}

fn intervention_log(p: &ReceiptExportPayload, confirmed: u64, years: u16) -> Result<Vec<u8>> {
    // Receipt verification requires contiguous sequence numbers in wire order.
    let mut entries = Vec::with_capacity(p.entries.len());
    for e in &p.entries {
        let (subject_type, subject_id) = match &e.subject {
            None => ("action", e.action_id.as_str()),
            Some(SerializedSubject::Action { action_id }) => ("action", action_id.as_str()),
            Some(SerializedSubject::Session { session_id, .. }) => ("session", session_id.as_str()),
            Some(SerializedSubject::Tenant { tenant_id }) => ("tenant", tenant_id.as_str()),
        };
        let category = category(&e.kind)?;
        entries.push(json!({
            "seq":e.seq,"entry_hash":e.entry_hash,"timestamp_ms":e.timestamp_ms,
            "kind":e.kind,"subject_type":subject_type,"subject_id":subject_id,
            "action_id":(subject_type=="action").then_some(subject_id),
            "confirmed":e.seq<=confirmed,"intervention_category":category,
        }));
    }
    encode(&json!({
        "schema":"neuronedge-os-intervention-log/v1","ledger_id":p.ledger_id,
        "database_epoch":p.database_epoch,"chain_head_seq":p.total_entries,
        "chain_head_hash":p.entries.last().map(|e| &e.entry_hash),
        "retention_years":years,"entries":entries,
    }))
}

fn manifest(
    files: &Files,
    p: &ReceiptExportPayload,
    r: &verify::VerifyReport,
    years: u16,
) -> Manifest {
    let present = files.contains_key(SBOM);
    Manifest {
        schema: "neuronedge-os-compliance-bundle/v1".into(),
        profile: "eu-machinery-cra".into(),
        verdict: r.status.as_str().into(),
        trust_source: r.trust_anchor_source.into(),
        freshness_checked: r.freshness_checked,
        nonce_verified: r.nonce_checked,
        provenance_authenticated: false,
        regulatory_scope: Scope {
            eu_machinery_2023_1230_annex_iii_1_1_9: Machinery {
                retention_years: years,
                tamper_evident_chain: true,
                receipt_count: p.total_entries,
                intervention_count: p
                    .entries
                    .iter()
                    .filter(|e| {
                        matches!(
                            category(&e.kind),
                            Ok("approval" | "revocation" | "defense_event" | "reconciliation")
                        )
                    })
                    .count() as u64,
                unconfirmed_count: r.unconfirmed_suffix_count,
            },
            eu_cra_2024_2847: json!({
                "sbom_present":present,"sbom_format":present.then_some("CycloneDX"),
                "sbom_spec_version":present.then_some("1.5"),"release_manifest_present":files.contains_key(RELEASE),
            }),
        },
        honest_scope_disclaimers: json!({
            "unsigned_metadata_limit":"The Ed25519 trust anchor authenticates only the receipt chain and the intervention records derived from it. The SBOM, release manifest and retention metadata require out-of-band digest pinning or a signed release attestation. --expected-sbom-sha256 pins only the SBOM.",
            "evidence_only":"Cryptographic evidence artifact only; does not constitute Notified Body certification, conformity assessment, or an operational ATO.",
            "safety_boundary":"Complements—and never replaces—certified hardware safety functions (e.g., IEC 61508 / ISO 13849 safety PLCs and hardwired E-stops).",
            "fips_status":"FIPS-capable via mindpool-fips (not CMVP-validated).",
        }),
        ledger_summary: json!({
            "ledger_id":p.ledger_id,"database_epoch":p.database_epoch,"entry_count":p.total_entries,
            "confirmed_seq":r.confirmed_checkpoint_seq.unwrap_or(0),"head_seq":r.verified_head_seq,
            "head_hash":p.entries.last().map(|e| &e.entry_hash),
            "defense_event_count":p.entries.iter().filter(|e|e.kind=="defense_event").count(),
        }),
        files: files
            .iter()
            .map(|(&name, bytes)| Member {
                name: name.into(),
                sha256: digest(bytes),
                size_bytes: bytes.len() as u64,
            })
            .collect(),
    }
}

fn sums(files: &Files) -> Vec<u8> {
    files
        .iter()
        .map(|(name, data)| format!("{}  {name}\n", digest(data)))
        .collect::<String>()
        .into_bytes()
}

#[derive(Deserialize)]
struct CycloneDx {
    #[serde(rename = "bomFormat")]
    format: String,
    #[serde(rename = "specVersion")]
    version: String,
    #[serde(rename = "components")]
    _components: Vec<serde::de::IgnoredAny>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Release {
    version: String,
    commit_sha: String,
    sbom: ReleaseSbom,
    artifacts: Vec<Artifact>,
    #[serde(default)]
    target: BTreeMap<String, String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReleaseSbom {
    sha256: String,
    name: Option<String>,
    bom_format: Option<String>,
    spec_version: Option<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Artifact {
    name: String,
    sha256: String,
    #[serde(rename = "size")]
    _size: u64,
}
fn lower_hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

fn validate_provenance(files: &Files) -> Result<()> {
    if let Some(bytes) = files.get(SBOM) {
        json::validate(SBOM, bytes)?;
        let bom: CycloneDx = serde_json::from_slice(bytes)
            .map_err(|_| Error::Invalid("invalid CycloneDX 1.5 SBOM"))?;
        if bom.format != "CycloneDX" || bom.version != "1.5" {
            return Err(Error::Invalid("invalid CycloneDX 1.5 SBOM"));
        }
    }
    if let Some(bytes) = files.get(RELEASE) {
        json::validate(RELEASE, bytes)?;
        let release: Release = input::decode(bytes)?;
        let sbom = release.sbom;
        let mut names = BTreeSet::new();
        if release.version.trim().is_empty()
            || !lower_hex(&release.commit_sha, 40)
            || !lower_hex(&sbom.sha256, 64)
            || sbom.name.is_some_and(|name| name.is_empty())
            || sbom.bom_format.is_some_and(|s| s != "CycloneDX")
            || sbom.spec_version.is_some_and(|s| s != "1.5")
            || release
                .artifacts
                .iter()
                .any(|a| a.name.is_empty() || !names.insert(&a.name) || !lower_hex(&a.sha256, 64))
            || release.target.keys().any(|name| !names.contains(name))
        {
            return Err(Error::Invalid("invalid release manifest"));
        }
        if files
            .get(SBOM)
            .is_some_and(|data| digest(data) != sbom.sha256)
        {
            return Err(Error::Invalid("release manifest SBOM digest mismatch"));
        }
    }
    Ok(())
}

fn directory(path: &Path) -> Result<File> {
    // Strip trailing separators and dots before applying NOFOLLOW.
    let path: PathBuf = path.components().collect();
    open_directory(fs::CWD, &path)
}

fn open_directory(parent: impl std::os::fd::AsFd, path: &Path) -> Result<File> {
    Ok(fs::openat(
        parent,
        path,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::NONBLOCK,
        Mode::empty(),
    )
    .map_err(|e| match e {
        rustix::io::Errno::LOOP | rustix::io::Errno::NOTDIR => {
            Error::Invalid("expected a directory without a symbolic link")
        }
        _ => Error::Fs(e),
    })?
    .into())
}

fn members(dir: &File) -> Result<BTreeMap<&'static str, u64>> {
    let mut names = BTreeMap::new();
    for entry in fs::Dir::read_from(dir)? {
        let entry = entry?;
        let raw = entry.file_name().to_bytes();
        if matches!(raw, b"." | b"..") {
            continue;
        }
        let &(name, limit) = MEMBERS
            .iter()
            .find(|(name, _)| name.as_bytes() == raw)
            .ok_or(Error::Invalid("unexpected directory entry"))?;
        if names.insert(name, limit).is_some() {
            return Err(Error::Invalid("duplicate directory entry"));
        }
    }
    Ok(names)
}

// Explicitly unlock even if a concurrently spawned process temporarily
// holds a duplicate descriptor before exec.
struct DirectoryLock<'a>(&'a File);
impl Drop for DirectoryLock<'_> {
    fn drop(&mut self) {
        let _ = fs::flock(self.0, fs::FlockOperation::Unlock);
    }
}

fn lock(dir: &File, mode: fs::FlockOperation) -> Result<DirectoryLock<'_>> {
    fs::flock(dir, mode).map_err(|e| {
        if e == rustix::io::Errno::AGAIN {
            Error::Operation("directory is locked")
        } else {
            Error::Fs(e)
        }
    })?;
    Ok(DirectoryLock(dir))
}

fn read_directory(path: &Path) -> Result<Files> {
    let dir = directory(path)?;
    let _lock = lock(&dir, fs::FlockOperation::NonBlockingLockShared)?;
    let mut files = Files::new();
    for (name, limit) in members(&dir)? {
        let file = fs::openat(
            &dir,
            name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| {
            if e == rustix::io::Errno::LOOP {
                Error::Input(input::InputError::Symlink)
            } else {
                Error::Fs(e)
            }
        })?;
        files.insert(name, input::read_file(file.into(), limit)?);
    }
    for name in [RECEIPT, LOG, MANIFEST, SUMS] {
        if !files.contains_key(name) {
            return Err(Error::Invalid("missing required file"));
        }
    }
    // Comparing the entire canonical byte stream also rejects aliases,
    // duplicate names, malformed lines and incomplete coverage.
    if files.remove(SUMS).as_deref() != Some(&sums(&files)) {
        return Err(Error::Invalid("SHA256SUMS.txt mismatch"));
    }
    Ok(files)
}

// Hold each descriptor through publication so that an inode cannot be
// recycled while we check whether a name still belongs to this export.
fn still_owned(dir: &File, name: impl AsRef<Path>, file: &File) -> bool {
    match (
        fs::fstat(file),
        fs::statat(dir, name.as_ref(), AtFlags::SYMLINK_NOFOLLOW),
    ) {
        (Ok(original), Ok(current)) => {
            original.st_dev == current.st_dev && original.st_ino == current.st_ino
        }
        _ => false,
    }
}

fn publish(path: &Path, files: &Files) -> Result<()> {
    publish_with_sync(path, files, File::sync_all)
}

fn publish_with_sync(
    path: &Path,
    files: &Files,
    sync_parent: impl FnOnce(&File) -> std::io::Result<()>,
) -> Result<()> {
    let path: PathBuf = path.components().collect();
    let parent = File::from(fs::open(
        path.parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new(".")),
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
    )?);
    let name = Path::new(
        path.file_name()
            .ok_or(Error::Operation("expected an output directory name"))?,
    );
    // Keep an existing empty directory (and its lock). For a new output,
    // rename the complete, synced directory into place without replacement.
    let staged;
    let (dir, mut current) = match open_directory(&parent, name) {
        Ok(dir) => (dir, name),
        Err(Error::Fs(rustix::io::Errno::NOENT)) => {
            let mut random = [0u8; 16];
            aws_lc_rs::rand::fill(&mut random)
                .map_err(|_| Error::Operation("cannot generate staging directory name"))?;
            staged = PathBuf::from(format!(".compliance-{}", hex::encode(random)));
            fs::mkdirat(&parent, &staged, Mode::RWXU)?;
            // Never remove a path if open failed and we have no descriptor
            // with which to identify the directory.
            (open_directory(&parent, &staged)?, staged.as_path())
        }
        Err(error) => return Err(error),
    };
    let new_dir = current != name;
    let _guard = match lock(&dir, fs::FlockOperation::NonBlockingLockExclusive) {
        Ok(guard) => guard,
        Err(error) => {
            if new_dir && still_owned(&parent, current, &dir) {
                let _ = fs::unlinkat(&parent, current, AtFlags::REMOVEDIR);
            }
            return Err(error);
        }
    };
    let result = write_members(&dir, files, || {
        if !still_owned(&parent, current, &dir) {
            return Err(Error::Operation("output directory changed"));
        }
        if new_dir {
            fs::renameat_with(&parent, current, &parent, name, RenameFlags::NOREPLACE)?;
            current = name;
        }
        sync_parent(&parent)?;
        if !still_owned(&parent, current, &dir) {
            return Err(Error::Operation("output directory changed"));
        }
        Ok(())
    });
    if result.is_err() && new_dir && still_owned(&parent, current, &dir) {
        let _ = fs::unlinkat(&parent, current, AtFlags::REMOVEDIR);
    }
    result
}

fn write_members(dir: &File, files: &Files, finish: impl FnOnce() -> Result<()>) -> Result<()> {
    use std::os::unix::fs::MetadataExt;

    let metadata = dir.metadata()?;
    if metadata.uid() != rustix::process::geteuid().as_raw() || metadata.mode() & 0o022 != 0 {
        return Err(Error::Operation(
            "output must be owned by the caller and not writable by others",
        ));
    }
    for entry in fs::Dir::read_from(dir)? {
        if !matches!(entry?.file_name().to_bytes(), b"." | b"..") {
            return Err(Error::Operation("output directory is not empty"));
        }
    }
    let mut created = Vec::new();
    let result = (|| -> Result<()> {
        // Publish the checksum file last. Never replace an existing name.
        for name in files.keys().copied().filter(|&n| n != SUMS).chain([SUMS]) {
            let temp = ".compliance.tmp";
            let file = File::from(fs::openat(
                dir,
                temp,
                OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::RUSR | Mode::WUSR,
            )?);
            let index = created.len();
            created.push((temp, file));
            let (current, file) = &mut created[index];
            file.write_all(&files[name])?;
            file.sync_all()?;
            if !still_owned(dir, temp, file) {
                return Err(Error::Operation("temporary file changed"));
            }
            fs::renameat_with(dir, temp, dir, name, RenameFlags::NOREPLACE)?;
            *current = name;
        }
        if !members(dir)?.keys().eq(files.keys())
            || created
                .iter()
                .any(|(name, file)| !still_owned(dir, name, file))
        {
            return Err(Error::Operation("output directory changed"));
        }
        dir.sync_all()?;
        finish()
    })();
    if result.is_err() {
        for (name, file) in created.into_iter().rev() {
            if still_owned(dir, name, &file) {
                let _ = fs::unlinkat(dir, name, AtFlags::empty());
            }
        }
    }
    result
}

fn process(operation: Operation) -> Result<(verify::VerifyReport, bool, u16)> {
    match operation {
        Operation::Export {
            checks,
            bundle,
            out,
            sbom,
            release_manifest,
            retention_years,
        } => {
            let receipt = input::read_bounded(&bundle, verify::MAX_BUNDLE_BYTES)?;
            let (p, r) = authenticate(&receipt, &checks)?;
            let mut files = Files::from([(RECEIPT, receipt)]);
            if let Some(path) = sbom {
                files.insert(SBOM, input::read_bounded(&path, MAX_SBOM_BYTES)?);
            }
            if let Some(path) = release_manifest {
                files.insert(
                    RELEASE,
                    input::read_bounded(&path, MAX_RELEASE_MANIFEST_BYTES)?,
                );
            }
            validate_provenance(&files)?;
            files.insert(
                LOG,
                intervention_log(&p, r.confirmed_checkpoint_seq.unwrap_or(0), retention_years)?,
            );
            files.insert(
                MANIFEST,
                encode(&manifest(&files, &p, &r, retention_years))?,
            );
            files.insert(SUMS, sums(&files));
            publish(&out, &files)?;
            Ok((r, files.contains_key(SBOM), retention_years))
        }
        Operation::Verify {
            checks,
            dir,
            require_sbom,
            expected_sbom_sha256,
            min_retention_years,
        } => {
            let mut files = read_directory(&dir)?;
            let raw = files
                .remove(MANIFEST)
                .ok_or(Error::Invalid("missing manifest"))?;
            json::validate(MANIFEST, &raw)?;
            json::validate(LOG, &files[LOG])?;
            let stored: Manifest = input::decode(&raw)?;
            let years = stored
                .regulatory_scope
                .eu_machinery_2023_1230_annex_iii_1_1_9
                .retention_years;
            if !(1..=50).contains(&years) {
                return Err(Error::Invalid("invalid retention policy"));
            }
            if min_retention_years.is_some_and(|minimum| years < minimum) {
                return Err(Error::Invalid("retention years below required minimum"));
            }
            if let Some(pin) = expected_sbom_sha256 {
                if !lower_hex(&pin, 64) {
                    return Err(Error::Invalid(
                        "expected SBOM SHA-256 must be 64 lowercase hex characters",
                    ));
                }
                let data = files.get(SBOM).ok_or(Error::Invalid("SBOM required"))?;
                if digest(data) != pin {
                    return Err(Error::Invalid("SBOM SHA-256 mismatch"));
                }
            }
            if require_sbom && !files.contains_key(SBOM) {
                return Err(Error::Invalid("SBOM required"));
            }
            validate_provenance(&files)?;
            let (p, r) = authenticate(&files[RECEIPT], &checks)?;
            if files[LOG] != intervention_log(&p, r.confirmed_checkpoint_seq.unwrap_or(0), years)? {
                return Err(Error::Invalid("intervention log differs from receipts"));
            }
            let mut expected = manifest(&files, &p, &r, years);
            // Export-time checks are declarations. Only the current report
            // can establish which independent checks this verifier performed.
            expected.nonce_verified = stored.nonce_verified && p.export_head.is_some();
            expected.freshness_checked =
                stored.freshness_checked && stored.trust_source == "pinned_trust_anchor";
            if stored.trust_source == "bundle_supplied" {
                expected.trust_source = stored.trust_source;
                expected.verdict = verify::Outcome::UnpinnedSelfConsistent.as_str().into();
            } else if checks.unpinned_consistency_check {
                expected.trust_source = "pinned_trust_anchor".into();
                expected.verdict = if r.unconfirmed_suffix_count == 0 {
                    "verified"
                } else {
                    "verified_with_unconfirmed_suffix"
                }
                .into();
            }
            if raw != encode(&expected)? {
                return Err(Error::Invalid("compliance manifest mismatch"));
            }
            Ok((r, files.contains_key(SBOM), years))
        }
    }
}

pub(super) fn run(args: ComplianceArgs) -> (String, u8) {
    let (body, human, exit) = match process(args.command) {
        Ok((report, present, years)) => {
            let verdict = report.status.as_str();
            let sbom = if present { "provided" } else { "not_provided" };
            (
                json!({"verdict":verdict,"trust_source":report.trust_anchor_source,
                "eu_cra_sbom_present":present,"sbom_status":sbom,"nonce_checked":report.nonce_checked,
                "retention_years":years,"provenance_authenticated":false,"nonce_verified":report.nonce_checked,
                "freshness_checked":report.freshness_checked,"head_seq":report.verified_head_seq,
                "confirmed_seq":report.confirmed_checkpoint_seq.unwrap_or(0),"unconfirmed_count":report.unconfirmed_suffix_count}),
                format!(
                    "{verdict} ({} receipts, {} unconfirmed, SBOM {sbom}, freshness_checked={}, nonce_verified={}, provenance_authenticated=false, retention_years={years})",
                    report.verified_head_seq, report.unconfirmed_suffix_count,report.freshness_checked,report.nonce_checked
                ),
                report.exit_code(false),
            )
        }
        Err(error) => {
            let (exit, code) = match &error {
                Error::Suffix => (EXIT_UNCONFIRMED_SUFFIX, "unconfirmed_suffix"),
                Error::Operation(_)
                | Error::Io(_)
                | Error::Fs(_)
                | Error::Input(input::InputError::Io(_)) => (EXIT_FAILURE, "operation_failed"),
                _ => (EXIT_EVIDENCE_REJECTED, "evidence_rejected"),
            };
            (
                json!({"verdict":"rejected","code":code,"reason":error.to_string()}),
                format!("Rejected: {error}"),
                exit,
            )
        }
    };
    (
        if args.json {
            format!("{body}\n")
        } else {
            format!("{human}\n")
        },
        exit,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rollback_preserves_a_replacement_directory() -> std::io::Result<()> {
        let root = tempfile::tempdir()?;
        let out = root.path().join("out");
        let moved = root.path().join("moved");
        let files = Files::from([(RECEIPT, vec![1]), (SUMS, vec![2])]);
        let result = publish_with_sync(&out, &files, |_| {
            std::fs::rename(&out, &moved)?;
            std::fs::create_dir(&out)
        });
        assert!(matches!(
            result,
            Err(Error::Operation("output directory changed"))
        ));
        assert_eq!(std::fs::read_dir(&out)?.count(), 0);
        assert_eq!(std::fs::read_dir(&moved)?.count(), 0);
        Ok(())
    }

    #[test]
    fn parent_sync_failure_rolls_back_published_files(
    ) -> std::result::Result<(), Box<dyn std::error::Error>> {
        let root = tempfile::tempdir()?;
        let out = root.path().join("out");
        let files = Files::from([(RECEIPT, vec![1]), (LOG, vec![2]), (SUMS, vec![3])]);
        for existing in [false, true] {
            if existing {
                std::fs::create_dir(&out)?;
            }
            let result = publish_with_sync(&out, &files, |_| {
                assert_eq!(std::fs::read_dir(&out)?.count(), files.len());
                Err(std::io::Error::other("parent sync failed"))
            });
            assert!(
                matches!(result, Err(Error::Io(ref error)) if error.to_string()=="parent sync failed")
            );
            assert_eq!(out.exists(), existing);
            if existing {
                assert_eq!(std::fs::read_dir(&out)?.count(), 0);
            }
            assert_eq!(
                std::fs::read_dir(root.path())?.count(),
                usize::from(existing)
            );
        }
        Ok(())
    }
}
