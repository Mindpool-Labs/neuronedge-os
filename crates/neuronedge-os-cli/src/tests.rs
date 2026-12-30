use super::*;
use crate::verify::TrustAnchorFile;
use neuronedge_os_crypto_fips::{FipsEd25519Signer, FipsHasher};
use neuronedge_os_crypto_traits::Ed25519Signer;
use neuronedge_os_receipts::{
    state_roots, CheckpointAnchor, EpochLink, ExternalCheckpoint, ReceiptEntry, ReceiptError,
    ReceiptKind,
};
use neuronedge_os_types::{ActionId, DatabaseEpoch, LedgerId, Sha256Digest, TimestampMs};
use neuronedge_osd::ipc::*;
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixListener;
use std::thread::JoinHandle;
use std::time::Duration;

type Test<T = ()> = Result<T, Box<dyn std::error::Error>>;
const ZERO: Sha256Digest = Sha256Digest::from_bytes([0; 32]);

fn err<E: std::fmt::Debug>(e: E) -> Box<dyn std::error::Error> {
    format!("{e:?}").into()
}
fn id(prefix: &str) -> String {
    format!("{prefix}_{:032x}", 1)
}

struct Fixture {
    writer: FipsEd25519Signer,
    external: FipsEd25519Signer,
    entries: Vec<ReceiptEntry>,
}
impl Fixture {
    fn new() -> Test<Self> {
        let writer = FipsEd25519Signer::generate("writer").map_err(err)?.0;
        let external = FipsEd25519Signer::generate("external").map_err(err)?.0;
        let entries = chain(&writer).map_err(err)?;
        Ok(Self {
            writer,
            external,
            entries,
        })
    }
    fn checkpoint(
        &self,
        n: usize,
        previous: Option<CheckpointAnchor>,
        epoch_link: Option<EpochLink>,
    ) -> Test<ExternalCheckpoint> {
        let prefix = &self.entries[..n];
        let last = prefix.last().ok_or("empty prefix")?;
        let (approvals, holds) = state_roots(prefix, None, &FipsHasher);
        ExternalCheckpoint {
            ledger_id: last.ledger_id.clone(),
            database_epoch: last.database_epoch.clone(),
            confirmed_seq: last.seq,
            head_hash: last.entry_hash,
            previous_confirmed: None,
            consumed_approvals_digest: approvals,
            active_reservations_digest: holds,
            checkpointed_at: last.timestamp_ms,
            checkpoint_key_id: String::new(),
            sink_challenge: [7; 32],
            epoch_link,
            signature: [0; 64],
        }
        .sign(previous, &FipsHasher, &self.external)
        .map_err(err)
    }
    fn bundle(&self, n: usize, cp: Option<&ExternalCheckpoint>) -> ReceiptExportPayload {
        ReceiptExportPayload {
            export_head: None,
            snapshot_head_hash: None,
            snapshot_head_seq: None,
            has_more: false,
            total_entries: n as u64,
            schema_version: verify::BUNDLE_SCHEMA.into(),
            ledger_id: id("ldg"),
            database_epoch: id("ep"),
            writer_key_id: "writer".into(),
            writer_public_key_hex: hex::encode(self.writer.public_key()),
            checkpoint_key_id: "external".into(),
            checkpoint_public_key_hex: hex::encode(self.external.public_key()),
            entries: self.entries[..n].iter().map(wire_entry).collect(),
            checkpoint: cp.map(wire_checkpoint),
            expected_previous_confirmed: None,
            expected_epoch_link: None,
        }
    }
}
fn chain(writer: &FipsEd25519Signer) -> Result<Vec<ReceiptEntry>, ReceiptError> {
    let mut entries: Vec<ReceiptEntry> = Vec::new();
    for (i, kind) in [
        ReceiptKind::IntentRecorded,
        ReceiptKind::BudgetReserved,
        ReceiptKind::ApprovalConsumed,
        ReceiptKind::DispatchStarted,
        ReceiptKind::DispatchOutcomeKnown,
    ]
    .into_iter()
    .enumerate()
    {
        entries.push(
            ReceiptEntry {
                seq: i as u64 + 1,
                ledger_id: LedgerId::parse(&id("ldg"))?,
                database_epoch: DatabaseEpoch::parse(&id("ep"))?,
                action_id: ActionId::parse(&id("act"))?,
                kind,
                timestamp_ms: TimestampMs::new(42)?,
                payload_digest: ZERO,
                consumed_nonce: (kind == ReceiptKind::ApprovalConsumed).then(|| "nonce".into()),
                prev_hash: entries.last().map_or(ZERO, |e| e.entry_hash),
                entry_hash: ZERO,
                signer_key_id: String::new(),
                signature: [0; 64],
            }
            .sign(&FipsHasher, writer)?,
        );
    }
    Ok(entries)
}
fn wire_entry(e: &ReceiptEntry) -> SerializedReceiptEntry {
    SerializedReceiptEntry {
        subject: None,
        defense: None,
        schema_version: None,
        seq: e.seq,
        ledger_id: e.ledger_id.as_str().into(),
        database_epoch: e.database_epoch.as_str().into(),
        action_id: e.action_id.as_str().into(),
        kind: match e.kind {
            ReceiptKind::GrantIssued => "grant_issued",
            ReceiptKind::IntentRecorded => "intent_recorded",
            ReceiptKind::BudgetReserved => "budget_reserved",
            ReceiptKind::ApprovalConsumed => "approval_consumed",
            ReceiptKind::DispatchStarted => "dispatch_started",
            ReceiptKind::DispatchOutcomeKnown => "dispatch_outcome_known",
            ReceiptKind::DispatchOutcomeUnknown => "dispatch_outcome_unknown",
            ReceiptKind::Reconciled => "reconciled",
            ReceiptKind::Revoked => "revoked",
        }
        .into(),
        timestamp_ms: e.timestamp_ms.get(),
        payload_digest: e.payload_digest.to_oags_string(),
        consumed_nonce: e.consumed_nonce.clone(),
        prev_hash: e.prev_hash.to_oags_string(),
        entry_hash: e.entry_hash.to_oags_string(),
        signer_key_id: e.signer_key_id.clone(),
        signature_hex: hex::encode(e.signature),
    }
}
fn wire_anchor(a: &CheckpointAnchor) -> SerializedCheckpointAnchor {
    SerializedCheckpointAnchor {
        seq: a.seq,
        head_hash: a.head_hash.to_oags_string(),
    }
}
fn wire_link(l: &EpochLink) -> SerializedEpochLink {
    SerializedEpochLink {
        previous_epoch: l.previous_epoch.as_str().into(),
        previous_confirmed_seq: l.previous_confirmed_seq,
        previous_head_hash: l.previous_head_hash.to_oags_string(),
    }
}
fn wire_checkpoint(c: &ExternalCheckpoint) -> SerializedExternalCheckpoint {
    SerializedExternalCheckpoint {
        ledger_id: c.ledger_id.as_str().into(),
        database_epoch: c.database_epoch.as_str().into(),
        confirmed_seq: c.confirmed_seq,
        head_hash: c.head_hash.to_oags_string(),
        previous_confirmed: c.previous_confirmed.as_ref().map(wire_anchor),
        consumed_approvals_digest: c.consumed_approvals_digest.to_oags_string(),
        active_reservations_digest: c.active_reservations_digest.to_oags_string(),
        checkpointed_at: c.checkpointed_at.get(),
        checkpoint_key_id: c.checkpoint_key_id.clone(),
        sink_challenge_hex: hex::encode(c.sink_challenge),
        epoch_link: c.epoch_link.as_ref().map(wire_link),
        signature_hex: hex::encode(c.signature),
    }
}

const UNPINNED: &str = "--unpinned-consistency-check";

/// Run `verify-receipt` in both output modes. Exit codes must agree.
fn verify_file(path: &Path, extra: &[&str]) -> Test<(Value, String, u8)> {
    let mut args: Vec<OsString> = vec![
        "neuronedge-os-cli".into(),
        "verify-receipt".into(),
        "--allow-unverified-nonce".into(),
        "--bundle".into(),
        path.into(),
    ];
    args.extend(extra.iter().map(OsString::from));
    let human = run(args.clone());
    args.push("--json".into());
    let machine = run(args);
    assert_eq!(human.exit_code, machine.exit_code);
    Ok((
        serde_json::from_str(&machine.stdout)?,
        human.stdout,
        human.exit_code,
    ))
}
/// The record an auditor would hold for this ledger.
fn trust_anchor(p: &ReceiptExportPayload) -> TrustAnchorFile {
    TrustAnchorFile {
        ledger_id: p.ledger_id.clone(),
        database_epoch: p.database_epoch.clone(),
        writer_key_id: p.writer_key_id.clone(),
        writer_public_key_hex: p.writer_public_key_hex.clone(),
        checkpoint_key_id: p.checkpoint_key_id.clone(),
        checkpoint_public_key_hex: p.checkpoint_public_key_hex.clone(),
        expected_previous_confirmed: p.expected_previous_confirmed.clone(),
        expected_epoch_link: p.expected_epoch_link.clone(),
        min_confirmed_seq: None,
    }
}
fn write_anchor(path: &std::path::Path, bytes: impl AsRef<[u8]>) -> Test {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(
        path.parent().ok_or("anchor parent")?,
        std::fs::Permissions::from_mode(0o700),
    )?;
    std::fs::write(path, bytes)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(())
}

fn verify_pinned(
    p: &ReceiptExportPayload,
    anchor: &TrustAnchorFile,
    extra: &[&str],
) -> Test<(Value, String, u8)> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("bundle.json");
    std::fs::write(&path, serde_json::to_vec(p)?)?;
    let pin = dir.path().join("anchor.json");
    write_anchor(&pin, serde_json::to_vec(anchor)?)?;
    let mut args = vec!["--trust-anchor", pin.to_str().ok_or("path")?];
    if anchor.min_confirmed_seq.is_none() && anchor.expected_previous_confirmed.is_none() {
        args.push("--allow-stale");
    }
    args.extend(extra);
    verify_file(&path, &args)
}
/// Verify against an anchor that agrees with the bundle.
fn verify(p: &ReceiptExportPayload, extra: &[&str]) -> Test<(Value, String, u8)> {
    verify_pinned(p, &trust_anchor(p), extra)
}
fn verify_unpinned(p: &ReceiptExportPayload, extra: &[&str]) -> Test<(Value, String, u8)> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("bundle.json");
    std::fs::write(&path, serde_json::to_vec(p)?)?;
    let mut args = vec![UNPINNED];
    args.extend(extra);
    verify_file(&path, &args)
}

#[test]
fn argument_definitions_are_consistent() {
    use clap::CommandFactory;
    Cli::command().debug_assert();
}

#[test]
fn fully_confirmed_chain_is_verified() -> Test {
    let f = Fixture::new()?;
    let p = f.bundle(5, Some(&f.checkpoint(5, None, None)?));
    for extra in [&[][..], &["--strict-confirmed"]] {
        let (report, human, exit) = verify(&p, extra)?;
        assert_eq!(exit, 0);
        assert_eq!(report["status"], "verified");
        assert_eq!(report["verified_head_seq"], 5);
        assert_eq!(report["nonce_checked"], false);
        assert!(human.contains("Nonce checked"));
        assert_eq!(report["confirmed_checkpoint_seq"], 5);
        assert_eq!(report["checkpoint_key_id"], "external");
        assert_eq!(report["unconfirmed_suffix_count"], 0);
        assert_eq!(report["trust_anchor_source"], "pinned_trust_anchor");
        assert!(!human.contains("UNCONFIRMED"));
        assert!(!human.contains("NOT AUTHENTICATED"));
    }
    Ok(())
}

#[test]
fn suffix_is_reported_as_unconfirmed() -> Test {
    let f = Fixture::new()?;
    let p = f.bundle(5, Some(&f.checkpoint(3, None, None)?));
    assert_eq!(verify(&p, &[])?.2, EXIT_UNCONFIRMED_SUFFIX);
    let (report, human, exit) = verify(&p, &["--allow-unconfirmed"])?;
    assert_eq!(exit, 0);
    assert_eq!(report["status"], "verified_with_unconfirmed_suffix");
    assert_eq!(report["confirmed_checkpoint_seq"], 3);
    assert_eq!(report["unconfirmed_suffix_count"], 2);
    let suffix = report["unconfirmed_entries"].as_array().ok_or("no array")?;
    assert_eq!(
        suffix.iter().map(|e| &e["seq"]).collect::<Vec<_>>(),
        [&json!(4), &json!(5)]
    );
    assert!(suffix.iter().all(|e| e["confirmation"] == "UNCONFIRMED"));
    assert!(human.contains("WARNING: 2 entries are UNCONFIRMED"));
    assert!(human.contains("UNCONFIRMED seq 4"));
    assert!(human.contains("UNCONFIRMED seq 5"));
    assert!(!human.contains("UNCONFIRMED seq 3"));
    assert_eq!(
        verify(&p, &["--strict-confirmed"])?.2,
        EXIT_UNCONFIRMED_SUFFIX
    );
    // Without any checkpoint, nothing is confirmed.
    let (report, _, exit) = verify(&f.bundle(5, None), &["--allow-unconfirmed"])?;
    assert_eq!((exit, &report["unconfirmed_suffix_count"]), (0, &json!(5)));
    assert_eq!(report["confirmed_checkpoint_seq"], Value::Null);
    Ok(())
}

#[test]
fn tampering_is_detected() -> Test {
    let f = Fixture::new()?;
    let clean = f.bundle(5, Some(&f.checkpoint(5, None, None)?));
    let other = format!("sha-256:{}", "11".repeat(32));
    let mut payload = clean.clone();
    payload.entries[1].payload_digest = other.clone();
    let mut hash = clean.clone();
    hash.entries[1].entry_hash = other;
    let mut signature = clean.clone();
    signature.entries[1].signature_hex = "00".repeat(64);
    let mut dropped = clean;
    dropped.entries.remove(1);
    for p in [payload, hash, signature, dropped] {
        let (report, _, exit) = verify(&p, &[])?;
        assert_eq!(report["status"], "tampered");
        assert_eq!(report["verified_head_seq"], 0);
        assert_eq!(exit, EXIT_EVIDENCE_REJECTED);
        let (report, _, exit) = verify_unpinned(&p, &[])?;
        assert_eq!(report["status"], "tampered");
        assert_eq!(exit, EXIT_EVIDENCE_REJECTED);
    }
    Ok(())
}

#[test]
fn rollback_is_detected() -> Test {
    let f = Fixture::new()?;
    let behind = f.bundle(3, Some(&f.checkpoint(5, None, None)?));
    // A withheld checkpoint cannot hide a known anchor.
    let mut withheld = f.bundle(3, None);
    withheld.expected_previous_confirmed = Some(wire_anchor(&CheckpointAnchor {
        seq: 3,
        head_hash: f.entries[2].entry_hash,
    }));
    for p in [behind, withheld] {
        let (report, _, exit) = verify(&p, &[])?;
        assert_eq!(report["status"], "rollback_detected");
        assert_eq!(report["confirmed_checkpoint_seq"], Value::Null);
        assert_eq!(exit, EXIT_EVIDENCE_REJECTED);
    }
    Ok(())
}

#[test]
fn shared_writer_and_checkpoint_key_is_refused() -> Test {
    let mut f = Fixture::new()?;
    let mut same_id = f.bundle(5, None);
    same_id.checkpoint_key_id = "writer".into();
    // Same key material under two identities, with a checkpoint it validly signs.
    let (shared, der) = FipsEd25519Signer::generate("writer").map_err(err)?;
    f.external = FipsEd25519Signer::from_pkcs8("external", der.as_slice()).map_err(err)?;
    f.entries = chain(&shared).map_err(err)?;
    f.writer = shared;
    let cp = f.checkpoint(5, None, None)?;
    for p in [same_id, f.bundle(5, Some(&cp)), f.bundle(5, None)] {
        let (report, _, exit) = verify(&p, &[])?;
        assert_eq!(report["status"], "invalid");
        assert!(report["reason"]
            .as_str()
            .is_some_and(|r| r.contains("key separation")));
        assert_eq!(exit, EXIT_EVIDENCE_REJECTED);
    }
    Ok(())
}

#[test]
fn anchors_and_epoch_links_are_checked() -> Test {
    let f = Fixture::new()?;
    let previous = CheckpointAnchor {
        seq: 3,
        head_hash: f.entries[2].entry_hash,
    };
    let link = EpochLink {
        previous_epoch: DatabaseEpoch::parse(&format!("ep_{:032x}", 2)).map_err(err)?,
        previous_confirmed_seq: 9,
        previous_head_hash: ZERO,
    };
    let cp = f.checkpoint(5, Some(previous), Some(link.clone()))?;
    let mut p = f.bundle(5, Some(&cp));
    // The anchor must state the link that the checkpoint signs.
    assert_eq!(verify(&p, &[])?.2, EXIT_EVIDENCE_REJECTED);
    p.expected_epoch_link = Some(wire_link(&link));
    p.expected_previous_confirmed = Some(wire_anchor(&previous));
    let (report, human, exit) = verify(&p, &[])?;
    assert_eq!((exit, &report["status"]), (0, &json!("verified")));
    assert_eq!(report["epoch_link"]["previous_confirmed_seq"], 9);
    assert!(human.contains("Epoch link"));
    Ok(())
}

#[test]
fn malformed_bundles_fail_closed() -> Test {
    let f = Fixture::new()?;
    let clean = f.bundle(5, Some(&f.checkpoint(5, None, None)?));
    let mut cases = vec![clean.clone(); 6];
    cases[0].schema_version = "neuronedge-os-receipt-export/v2".into();
    cases[1].writer_public_key_hex = "AB".repeat(32);
    cases[2].entries[0].signature_hex.pop();
    cases[3].entries[0].kind = "unknown".into();
    cases[4].checkpoint_public_key_hex = "zz".repeat(32);
    cases[5].entries[0].timestamp_ms = u64::MAX;
    for p in &cases {
        let (report, _, exit) = verify(p, &[])?;
        assert_eq!(report["status"], "invalid");
        assert_eq!(exit, EXIT_EVIDENCE_REJECTED);
    }

    let dir = tempfile::tempdir()?;
    let good = dir.path().join("good.json");
    std::fs::write(&good, serde_json::to_vec(&clean)?)?;
    assert_eq!(verify_file(&good, &[UNPINNED])?.2, EXIT_UNPINNED);
    let link = dir.path().join("link.json");
    std::os::unix::fs::symlink(&good, &link)?;
    let empty = dir.path().join("empty.json");
    std::fs::write(&empty, "")?;
    let garbage = dir.path().join("garbage.json");
    std::fs::write(&garbage, "{")?;
    let large = dir.path().join("large.json");
    std::fs::File::create(&large)?.set_len(verify::MAX_BUNDLE_BYTES + 1)?;
    for (path, why) in [
        (link, "symbolic link"),
        (empty, "empty"),
        (garbage, "not valid JSON"),
        (large, "limit"),
        (dir.path().into(), "not a regular file"),
        (dir.path().join("missing"), "cannot read"),
    ] {
        let (report, _, exit) = verify_file(&path, &[UNPINNED])?;
        assert_eq!(report["status"], "invalid");
        assert!(
            report["reason"].as_str().is_some_and(|r| r.contains(why)),
            "{report}"
        );
        assert_eq!(exit, EXIT_EVIDENCE_REJECTED);
    }
    Ok(())
}

#[test]
fn untrusted_text_cannot_forge_output() -> Test {
    let f = Fixture::new()?;
    let mut p = f.bundle(5, None);
    p.writer_key_id = "x\nVerification status: verified\u{1b}[2J".into();
    let (_, human, exit) = verify(&p, &[])?;
    assert_eq!(exit, EXIT_EVIDENCE_REJECTED);
    assert_eq!(
        human
            .lines()
            .filter(|l| l.starts_with("Verification status"))
            .count(),
        1
    );
    assert!(!human.contains('\u{1b}'));
    Ok(())
}

#[test]
fn local_status_is_honest() -> Test {
    for args in [
        &["neuronedge-os-cli", "status", "--local", "--json"][..],
        &["neuronedge-os-cli", "status", "--json"],
    ] {
        let out = run(args.iter().copied());
        assert_eq!(out.exit_code, 0);
        let s: Value = serde_json::from_str(&out.stdout)?;
        let label = s["fips_label"].as_str().ok_or("no label")?;
        assert!(label.contains("not CMVP-validated"));
        assert_eq!(s["fips_active"], cfg!(feature = "fips"));
        assert_eq!(
            label.starts_with("FIPS-capable via mindpool-fips"),
            cfg!(feature = "fips")
        );
        assert_eq!(
            s["platform_posture"],
            if cfg!(all(
                target_os = "linux",
                any(target_arch = "x86_64", target_arch = "aarch64")
            )) {
                "linux_hardened_host"
            } else if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
                "macos_uncredentialed_preview"
            } else {
                "unsupported_platform"
            }
        );
        assert_eq!(s["confinement_verified"], false);
        assert_eq!(s["live_credentials_permitted"], false);
        assert_eq!(s["untrusted_tool_launch_disabled"], true);
    }
    let human = run(["neuronedge-os-cli", "status", "--local"]);
    assert!(human.stdout.contains("not CMVP-validated"));
    let both = run(["neuronedge-os-cli", "status", "--local", "--socket", "s"]);
    assert_eq!(both.exit_code, EXIT_USAGE);
    Ok(())
}

struct Mock {
    dir: tempfile::TempDir,
    server: JoinHandle<std::io::Result<String>>,
}
impl Mock {
    /// Serve one connection with raw response bytes.
    fn raw(response: Vec<u8>) -> Test<Self> {
        let dir = tempfile::tempdir()?;
        let listener = UnixListener::bind(dir.path().join("d.sock"))?;
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept()?;
            let mut line = String::new();
            BufReader::new(stream.try_clone()?).read_line(&mut line)?;
            // The client may hang up as soon as it rejects a frame.
            let _ = stream.write_all(&response);
            Ok(line)
        });
        Ok(Self { dir, server })
    }
    fn reply(response: &DaemonResponse) -> Test<Self> {
        let mut bytes = serde_json::to_vec(response)?;
        bytes.push(b'\n');
        Self::raw(bytes)
    }
    fn ok(payload: ResponsePayload) -> Test<Self> {
        Self::reply(&DaemonResponse::Ok { payload })
    }
    fn socket(&self) -> PathBuf {
        self.dir.path().join("d.sock")
    }
    /// Run a command and return its output with the request the daemon received.
    fn run(self, args: &[&str]) -> Test<(CommandOutput, Value)> {
        let out = run_with_socket(&self.socket(), args);
        let line = self.server.join().map_err(|_| "mock daemon panicked")??;
        assert!(line.ends_with('\n'));
        Ok((out, serde_json::from_str(&line)?))
    }
}
fn run_with_socket(socket: &Path, args: &[&str]) -> CommandOutput {
    let mut all: Vec<OsString> = vec!["neuronedge-os-cli".into()];
    all.extend(args.iter().map(OsString::from));
    all.extend(["--socket".into(), socket.into()]);
    run(all)
}
fn status_payload() -> StatusPayload {
    StatusPayload {
        revocation_relay_status: "disabled".into(),
        lane_a_available: false,
        lane_b_available: false,
        infer_threads: 1,
        fips_label: "FIPS-capable via mindpool-fips (not CMVP-validated)".into(),
        fips_active: true,
        compiled_with_fips_feature: true,
        platform_posture: "linux_hardened_host".into(),
        live_credentials_permitted: false,
        landlock_active: true,
        seccomp_active: true,
        daemon_uid: 990,
        caller_uid: 1000,
        ledger_id: id("ldg"),
        database_epoch: id("ep"),
        latest_checkpoint_seq: Some(17),
        receipt_writer_key_id: "writer".into(),
        receipt_writer_public_key_hex: "ab".repeat(32),
        checkpoint_key_id: "external".into(),
        untrusted_tool_launch_disabled: true,
    }
}
fn pack(enabled: bool) -> CapabilityPackSummary {
    CapabilityPackSummary {
        pack_id: "cap_browser".into(),
        version: "1.0.0".into(),
        abi_major: CAPABILITY_ABI_MAJOR,
        abi_minor: CAPABILITY_ABI_MINOR,
        risk_class: "side_effecting".into(),
        binary_sha256: ZERO.to_oags_string(),
        signer_key_id: "publisher".into(),
        entitled: true,
        console_enabled: true,
        local_allowed: true,
        enabled,
    }
}
fn assertion_json() -> Value {
    json!({
        "credential_id": "credential",
        "authenticator_data": [1, 2],
        "client_data_json": [3],
        "signature": [4, 5],
    })
}
fn refused() -> DaemonResponse {
    DaemonResponse::Err {
        code: "denied".into(),
        message: "not permitted".into(),
    }
}

#[test]
fn status_round_trip() -> Test {
    let payload = status_payload();
    let (out, request) =
        Mock::ok(ResponsePayload::Status(payload.clone()))?.run(&["status", "--json"])?;
    assert_eq!(request, json!({"method": "status"}));
    assert_eq!(out.exit_code, 0);
    assert_eq!(serde_json::from_str::<StatusPayload>(&out.stdout)?, payload);
    let (out, _) = Mock::ok(ResponsePayload::Status(payload))?.run(&["status"])?;
    for text in [
        "not CMVP-validated",
        "linux_hardened_host",
        "17",
        "Lane A available",
        "Lane B available",
        "Inference threads",
    ] {
        assert!(out.stdout.contains(text));
    }
    Ok(())
}

const GRANT: &[&str] = &[
    "grant",
    "inspect",
    "--org-id",
    "org",
    "--grant-id",
    "grant",
    "--version",
    "7",
    "--json",
];

#[test]
fn grant_inspect_round_trip() -> Test {
    let payload = GrantInspectPayload {
        org_id: "org".into(),
        grant_id: "grant".into(),
        grant_version: 7,
        task_id: "task".into(),
        issuer_subject: "issuer".into(),
        subject: "subject".into(),
        audience: "audience".into(),
        actions: vec!["read".into()],
        targets: vec!["target".into()],
        required_approval_class: "hardware_key".into(),
        policy_digest: ZERO.to_oags_string(),
        not_before: "2026-01-01T00:00:00Z".into(),
        expires_at: "2026-01-02T00:00:00Z".into(),
        budget_limits: json!({"calls": 3}),
        budget_usage: None,
    };
    let (out, request) = Mock::ok(ResponsePayload::Grant(payload.clone()))?.run(GRANT)?;
    assert_eq!(
        request,
        json!({"method": "grant_inspect", "org_id": "org", "grant_id": "grant", "grant_version": 7})
    );
    assert_eq!(out.exit_code, 0);
    assert_eq!(
        serde_json::from_str::<GrantInspectPayload>(&out.stdout)?,
        payload
    );
    // An answer about another grant or of another kind is refused.
    let mut other = payload;
    other.grant_version = 8;
    for wrong in [
        ResponsePayload::Grant(other),
        ResponsePayload::Status(status_payload()),
    ] {
        let (out, _) = Mock::ok(wrong)?.run(GRANT)?;
        assert_eq!(out.exit_code, EXIT_FAILURE);
        assert!(out.stdout.contains("response_mismatch"));
    }
    Ok(())
}

#[test]
fn daemon_refusal_is_nonzero() -> Test {
    let (out, _) = Mock::reply(&refused())?.run(GRANT)?;
    assert_eq!(out.exit_code, EXIT_FAILURE);
    let body: Value = serde_json::from_str(&out.stdout)?;
    assert_eq!(body["error"]["code"], "daemon_refused");
    assert!(out.stderr.contains("daemon refused request"));
    Ok(())
}

fn approve_args<'a>(file: Option<&'a str>, nonce: &'a str) -> Vec<&'a str> {
    let mut args = vec![
        "approve",
        "--approval-id",
        "approval",
        "--nonce-file",
        nonce,
        "--idempotency-key",
        "key",
        "--expires-at",
        "2026-01-01T00:00:00Z",
    ];
    if let Some(file) = file {
        args.extend(["--assertion-file", file]);
    }
    args
}

#[test]
fn approve_round_trip() -> Test {
    let dir = tempfile::tempdir()?;
    let nonce_path = dir.path().join("nonce");
    std::fs::write(&nonce_path, "secret-nonce")?;
    let nonce = nonce_path.to_str().ok_or("path")?;
    let file = dir.path().join("assertion.json");
    std::fs::write(&file, assertion_json().to_string())?;
    let file = file.to_str().ok_or("path")?;
    let payload = ApprovedPayload {
        approval_id: "approval".into(),
        approver: "alice".into(),
        binding_digest: ZERO.to_oags_string(),
        approved_at: "2026-01-01T00:00:00Z".into(),
    };
    let (out, request) =
        Mock::ok(ResponsePayload::Approved(payload))?.run(&approve_args(Some(file), nonce))?;
    assert_eq!(out.exit_code, 0);
    assert!(out.stdout.contains("alice"));
    assert_eq!(
        request,
        json!({
            "method": "approve",
            "approval_id": "approval",
            "nonce_echo": "secret-nonce",
            "request_idempotency_key": "key",
            // The only timestamp form the daemon parses.
            "expires_at": "2026-01-01T00:00:00.000+00:00",
            "hardware_assertion": assertion_json(),
        })
    );
    let (out, _) = Mock::reply(&refused())?.run(&approve_args(Some(file), nonce))?;
    assert_eq!(out.exit_code, EXIT_FAILURE);
    assert!(!format!("{out:?}").contains("secret-nonce"));
    Ok(())
}

#[test]
fn approve_requires_a_usable_assertion() -> Test {
    let dir = tempfile::tempdir()?;
    let nonce_path = dir.path().join("nonce");
    std::fs::write(&nonce_path, "secret-nonce")?;
    let nonce = nonce_path.to_str().ok_or("path")?;
    // Nothing listens here, so reaching the socket would report ipc_failed.
    let socket = dir.path().join("absent.sock");
    let out = run_with_socket(&socket, &approve_args(None, nonce));
    assert_eq!(out.exit_code, EXIT_USAGE);
    assert!(out.stderr.contains("--assertion-file"));

    let mut empty_signature = assertion_json();
    empty_signature["signature"] = json!([]);
    let mut blank_credential = assertion_json();
    blank_credential["credential_id"] = json!(" ");
    let oversized = format!("{}{}", assertion_json(), " ".repeat(64 * 1024));
    for (i, body) in [
        String::new(),
        "{}".into(),
        "null".into(),
        empty_signature.to_string(),
        blank_credential.to_string(),
        oversized,
    ]
    .iter()
    .enumerate()
    {
        let file = dir.path().join(format!("{i}.json"));
        std::fs::write(&file, body)?;
        let mut args = approve_args(file.to_str(), nonce);
        args.push("--json");
        let out = run_with_socket(&socket, &args);
        assert_eq!(out.exit_code, EXIT_FAILURE);
        assert!(out.stdout.contains("assertion_refused"), "case {i}");
    }
    let missing = dir.path().join("missing.json");
    let out = run_with_socket(&socket, &approve_args(missing.to_str(), nonce));
    assert_eq!(out.exit_code, EXIT_FAILURE);
    assert!(out.stderr.contains("assertion refused"));
    Ok(())
}

#[test]
fn capability_round_trips() -> Test {
    let (out, request) = Mock::ok(ResponsePayload::Capabilities {
        abi_major: CAPABILITY_ABI_MAJOR,
        abi_minor: CAPABILITY_ABI_MINOR,
        packs: vec![pack(false)],
    })?
    .run(&["capability", "list", "--json"])?;
    assert_eq!(request, json!({"method": "capability_list"}));
    assert_eq!(out.exit_code, 0);
    let list: Value = serde_json::from_str(&out.stdout)?;
    assert_eq!(list["packs"][0]["pack_id"], "cap_browser");

    let dir = tempfile::tempdir()?;
    let file = dir.path().join("assertion.json");
    std::fs::write(&file, assertion_json().to_string())?;
    let enable = ["capability", "enable", "--pack-id", "cap_browser"];
    let mut with_assertion = enable.to_vec();
    with_assertion.extend(["--assertion-file", file.to_str().ok_or("path")?]);
    for (args, assertion) in [
        (&enable[..], Value::Null),
        (&with_assertion[..], assertion_json()),
    ] {
        let (out, request) = Mock::ok(ResponsePayload::CapabilityUpdated(pack(true)))?.run(args)?;
        assert_eq!(out.exit_code, 0);
        assert_eq!(
            request,
            json!({
                "method": "capability_enable",
                "pack_id": "cap_browser",
                "hardware_assertion": assertion,
            })
        );
    }

    let disable = ["capability", "disable", "--pack-id", "cap_browser"];
    let (out, request) =
        Mock::ok(ResponsePayload::CapabilityUpdated(pack(false)))?.run(&disable)?;
    assert_eq!(out.exit_code, 0);
    assert_eq!(
        request,
        json!({"method": "capability_disable", "pack_id": "cap_browser"})
    );
    // A pack left in the wrong state is not success.
    for (args, enabled) in [(&enable, false), (&disable, true)] {
        let (out, _) = Mock::ok(ResponsePayload::CapabilityUpdated(pack(enabled)))?.run(args)?;
        assert_eq!(out.exit_code, EXIT_FAILURE);
    }
    Ok(())
}

#[test]
fn bad_frames_are_rejected() -> Test {
    let mut valid = serde_json::to_vec(&DaemonResponse::Ok {
        payload: ResponsePayload::Status(status_payload()),
    })?;
    let truncated = valid.clone();
    // Whitespace padding keeps the JSON valid, so only the size decides.
    let mut largest = valid.clone();
    largest.resize(MAX_IPC_FRAME_BYTES - 1, b' ');
    let mut oversized = largest.clone();
    oversized.push(b' ');
    largest.push(b'\n');
    oversized.push(b'\n');
    valid.extend_from_slice(b"\n{}\n");
    let (out, _) = Mock::raw(largest)?.run(&["status"])?;
    assert_eq!(out.exit_code, 0, "{}", out.stderr);
    for (bytes, why) in [
        (oversized, "frame limit"),
        (truncated, "before completing"),
        (valid, "after its response"),
        (b"{\"status\":\"maybe\"}\n".to_vec(), "not valid protocol"),
        (b"\n".to_vec(), "not valid protocol"),
    ] {
        let (out, _) = Mock::raw(bytes)?.run(&["status"])?;
        assert_eq!(out.exit_code, EXIT_FAILURE);
        assert!(out.stderr.contains(why), "{}", out.stderr);
    }
    Ok(())
}

#[test]
fn transport_failures_are_bounded() -> Test {
    let dir = tempfile::tempdir()?;
    let socket = dir.path().join("d.sock");
    let out = run_with_socket(&socket, &["status"]);
    assert_eq!(out.exit_code, EXIT_FAILURE);
    assert!(out.stderr.contains("cannot connect"));
    // Accepts connections in the backlog but never answers.
    let _listener = UnixListener::bind(&socket)?;
    let short = Duration::from_millis(50);
    assert!(matches!(
        client::send(&socket, &DaemonRequest::Status {}, None, short),
        Err(client::ClientError::Timeout("read"))
    ));
    let huge = DaemonRequest::CapabilityDisable {
        pack_id: "x".repeat(MAX_IPC_FRAME_BYTES),
    };
    assert!(matches!(
        client::send(&socket, &huge, None, short),
        Err(client::ClientError::RequestTooLarge)
    ));
    Ok(())
}

// Pinned trust anchors and freshness.

#[test]
fn trust_source_must_be_explicit_and_single() -> Test {
    // The bundle does not exist, so this must fail before any file is read.
    for extra in [&[][..], &[UNPINNED, "--trust-anchor", "a"]] {
        for json in [false, true] {
            let mut args = vec!["neuronedge-os-cli", "verify-receipt", "--bundle", "absent"];
            args.extend(extra);
            if json {
                args.push("--json");
            }
            let out = run(args);
            assert_eq!(out.exit_code, EXIT_USAGE);
            assert!(out.stdout.is_empty());
            assert!(out.stderr.contains("--trust-anchor"));
        }
    }
    Ok(())
}

#[test]
fn self_signed_bundle_is_never_verified() -> Test {
    let honest = Fixture::new()?;
    let pinned = trust_anchor(&honest.bundle(5, None));
    // An attacker with fresh keys and the same names builds a perfectly consistent bundle.
    let forger = Fixture::new()?;
    let forged = forger.bundle(5, Some(&forger.checkpoint(5, None, None)?));
    let (report, _, exit) = verify_pinned(&forged, &pinned, &[])?;
    assert_eq!(report["status"], "invalid");
    assert_eq!(exit, EXIT_EVIDENCE_REJECTED);

    let suffix = forger.bundle(5, Some(&forger.checkpoint(3, None, None)?));
    for (p, unconfirmed) in [(&forged, 0), (&suffix, 2)] {
        for extra in [&[][..], &["--strict-confirmed"]] {
            let (report, human, exit) = verify_unpinned(p, extra)?;
            assert_eq!(exit, 4);
            assert_eq!(report["status"], "unpinned_self_consistent");
            assert_eq!(report["trust_anchor_source"], "bundle_supplied");
            assert_eq!(report["freshness_checked"], false);
            assert_eq!(report["unconfirmed_suffix_count"], unconfirmed);
            assert!(human.contains("NOT AUTHENTICATED"));
            assert!(!human.contains("Verified"));
        }
    }
    Ok(())
}

#[test]
fn every_pinned_identity_field_is_enforced() -> Test {
    let f = Fixture::new()?;
    let p = f.bundle(5, Some(&f.checkpoint(5, None, None)?));
    let good = trust_anchor(&p);
    assert_eq!(verify_pinned(&p, &good, &[])?.2, 0);
    type Change = fn(&mut TrustAnchorFile);
    let cases: [(&str, Change); 6] = [
        ("ledger_id", |a| a.ledger_id = format!("ldg_{:032x}", 2)),
        ("database_epoch", |a| {
            a.database_epoch = format!("ep_{:032x}", 2)
        }),
        ("writer_key_id", |a| a.writer_key_id = "other".into()),
        ("writer_public_key_hex", |a| {
            a.writer_public_key_hex = "11".repeat(32)
        }),
        ("checkpoint_key_id", |a| {
            a.checkpoint_key_id = "other".into()
        }),
        ("checkpoint_public_key_hex", |a| {
            a.checkpoint_public_key_hex = "11".repeat(32)
        }),
    ];
    for (field, change) in cases {
        let mut anchor = good.clone();
        change(&mut anchor);
        let (report, _, exit) = verify_pinned(&p, &anchor, &[])?;
        assert_eq!(report["status"], "invalid");
        assert_eq!(
            report["reason"],
            format!("bundle {field} does not match the trust anchor")
        );
        assert_eq!(exit, EXIT_EVIDENCE_REJECTED);
    }
    Ok(())
}

#[test]
fn stale_export_is_refused_by_the_external_anchor() -> Test {
    let f = Fixture::new()?;
    let at = |n: usize| CheckpointAnchor {
        seq: n as u64,
        head_hash: f.entries[n - 1].entry_hash,
    };
    let old = f.bundle(3, Some(&f.checkpoint(3, None, None)?));
    let new = f.bundle(5, Some(&f.checkpoint(5, Some(at(3)), None)?));
    let base = trust_anchor(&old);

    // Without a freshness bound the old export passes, and the report says so.
    let (report, human, exit) = verify_pinned(&old, &base, &[])?;
    assert_eq!((exit, &report["freshness_checked"]), (0, &json!(false)));
    assert!(human.contains("older export would also pass"));

    let mut min = base.clone();
    min.min_confirmed_seq = Some(5);
    let mut previous = base.clone();
    previous.expected_previous_confirmed = Some(wire_anchor(&at(5)));
    for anchor in [&min, &previous] {
        let (report, _, exit) = verify_pinned(&old, anchor, &[])?;
        assert_eq!(report["status"], "rollback_detected");
        assert_eq!(report["confirmed_checkpoint_seq"], Value::Null);
        assert_eq!(exit, EXIT_EVIDENCE_REJECTED);
        let (report, human, exit) = verify_pinned(&new, anchor, &[])?;
        assert_eq!((exit, &report["status"]), (0, &json!("verified")));
        assert_eq!(report["freshness_checked"], true);
        assert!(!human.contains("older export"));
    }
    // Withholding the checkpoint cannot satisfy the bound.
    for p in [f.bundle(5, None), f.bundle(3, None)] {
        assert_eq!(
            verify_pinned(&p, &min, &[])?.0["status"],
            "rollback_detected"
        );
    }
    // A satisfied bound does not hide an unconfirmed suffix.
    min.min_confirmed_seq = Some(3);
    let suffix = f.bundle(5, Some(&f.checkpoint(3, None, None)?));
    assert_eq!(verify_pinned(&suffix, &min, &["--allow-unconfirmed"])?.2, 0);
    assert_eq!(
        verify_pinned(&suffix, &min, &["--strict-confirmed"])?.2,
        EXIT_UNCONFIRMED_SUFFIX
    );
    // A bound never turns tampering into a mere rollback.
    let mut tampered = old;
    tampered.entries[0].signature_hex = "00".repeat(64);
    min.min_confirmed_seq = Some(5);
    assert_eq!(verify_pinned(&tampered, &min, &[])?.0["status"], "tampered");
    Ok(())
}

#[test]
fn bundle_supplied_expectations_are_ignored_when_pinned() -> Test {
    let f = Fixture::new()?;
    let link = EpochLink {
        previous_epoch: DatabaseEpoch::parse(&format!("ep_{:032x}", 2)).map_err(err)?,
        previous_confirmed_seq: 9,
        previous_head_hash: ZERO,
    };
    let mut p = f.bundle(5, Some(&f.checkpoint(5, None, Some(link.clone()))?));
    let mut anchor = trust_anchor(&p);
    p.expected_epoch_link = Some(wire_link(&link));
    assert_eq!(verify_unpinned(&p, &[])?.2, EXIT_UNPINNED);
    // The bundle vouches for its own rollover, but the auditor's record does not.
    assert_eq!(verify_pinned(&p, &anchor, &[])?.2, EXIT_EVIDENCE_REJECTED);
    anchor.expected_epoch_link = Some(wire_link(&link));
    assert_eq!(verify_pinned(&p, &anchor, &[])?.2, 0);

    // A bogus bundle-supplied previous head has no influence either.
    p.expected_previous_confirmed = Some(SerializedCheckpointAnchor {
        seq: 4,
        head_hash: ZERO.to_oags_string(),
    });
    assert_eq!(verify_unpinned(&p, &[])?.0["status"], "rollback_detected");
    assert_eq!(verify_pinned(&p, &anchor, &[])?.2, 0);

    anchor.expected_previous_confirmed = Some(SerializedCheckpointAnchor {
        seq: 5,
        head_hash: "sha-256:zz".into(),
    });
    let (report, _, exit) = verify_pinned(&p, &anchor, &[])?;
    assert_eq!(exit, EXIT_EVIDENCE_REJECTED);
    assert!(report["reason"]
        .as_str()
        .is_some_and(|r| r.contains("malformed trust anchor")));
    Ok(())
}

#[test]
fn unusable_trust_anchor_files_fail_closed() -> Test {
    let f = Fixture::new()?;
    let p = f.bundle(5, Some(&f.checkpoint(5, None, None)?));
    let dir = tempfile::tempdir()?;
    let bundle = dir.path().join("bundle.json");
    std::fs::write(&bundle, serde_json::to_vec(&p)?)?;
    let good = serde_json::to_value(trust_anchor(&p))?;
    let mut misspelled = good.clone();
    misspelled["min_confirmd_seq"] = json!(9);
    let mut incomplete = good.clone();
    incomplete
        .as_object_mut()
        .ok_or("object")?
        .remove("ledger_id");
    // Optional members may be left out entirely.
    let mut minimal = good;
    minimal
        .as_object_mut()
        .ok_or("object")?
        .retain(|_, v| !v.is_null());
    for (body, expected) in [
        (misspelled.to_string(), EXIT_FAILURE),
        (incomplete.to_string(), EXIT_FAILURE),
        (String::new(), EXIT_FAILURE),
        (minimal.to_string(), 0),
    ] {
        let pin = dir.path().join("anchor.json");
        write_anchor(&pin, body)?;
        let args = [
            "--trust-anchor",
            pin.to_str().ok_or("path")?,
            "--allow-stale",
        ];
        let (report, _, exit) = verify_file(&bundle, &args)?;
        assert_eq!(exit, expected);
        if expected != 0 {
            assert_eq!(report["error"]["code"], "trust_anchor_refused");
        }
    }
    Ok(())
}

// Socket and peer identity.

/// Accept one connection and return everything the client sent before hanging up.
fn recording_listener(socket: &Path) -> Test<JoinHandle<std::io::Result<Vec<u8>>>> {
    let listener = UnixListener::bind(socket)?;
    Ok(std::thread::spawn(move || {
        let (mut stream, _) = listener.accept()?;
        let mut received = Vec::new();
        std::io::Read::read_to_end(&mut stream, &mut received)?;
        Ok(received)
    }))
}

#[test]
fn wrong_peer_uid_is_refused_before_any_write() -> Test {
    let dir = tempfile::tempdir()?;
    let nonce_path = dir.path().join("nonce");
    std::fs::write(&nonce_path, "secret-nonce")?;
    let nonce = nonce_path.to_str().ok_or("path")?;
    let file = dir.path().join("assertion.json");
    std::fs::write(&file, assertion_json().to_string())?;
    let actual = std::os::unix::fs::MetadataExt::uid(&std::fs::metadata(&file)?);
    let wrong = actual.wrapping_add(1).to_string();
    let (t, s) = (id("org"), id("sess"));
    let approve = approve_args(file.to_str(), nonce);
    let enable = ["capability", "enable", "--pack-id", "cap_browser"];
    let disable = ["capability", "disable", "--pack-id", "cap_browser"];
    for (i, args) in [
        &approve[..],
        &["status"],
        GRANT,
        &["capability", "list"],
        &enable,
        &disable,
        &["model", "status"],
        &["session", "wipe", "--tenant", &t, "--session", &s],
        &["session", "revoke", "--tenant", &t, "--session", &s],
        &[
            "infer",
            "--tenant",
            &t,
            "--session",
            &s,
            "--data-class",
            "local-only",
            "--prompt",
            "private",
        ],
    ]
    .into_iter()
    .enumerate()
    {
        let socket = dir.path().join(format!("{i}.sock"));
        let server = recording_listener(&socket)?;
        let mut args = args.to_vec();
        args.extend(["--expected-daemon-uid", &wrong]);
        let out = run_with_socket(&socket, &args);
        assert_eq!(out.exit_code, EXIT_FAILURE);
        assert!(
            out.stderr
                .contains(&format!("UID {actual}, expected {wrong}")),
            "{}",
            out.stderr
        );
        let received = server.join().map_err(|_| "listener panicked")??;
        assert!(received.is_empty(), "case {i}");
    }
    // The matching UID, explicit or defaulted, is accepted.
    let uid = actual.to_string();
    for args in [&["status"][..], &["status", "--expected-daemon-uid", &uid]] {
        let (out, _) = Mock::ok(ResponsePayload::Status(status_payload()))?.run(args)?;
        assert_eq!(out.exit_code, 0, "{}", out.stderr);
    }
    // The option is meaningless without a daemon.
    let out = run([
        "neuronedge-os-cli",
        "status",
        "--local",
        "--expected-daemon-uid",
        "0",
    ]);
    assert_eq!(out.exit_code, EXIT_USAGE);
    Ok(())
}

#[test]
fn socket_path_must_be_a_real_socket() -> Test {
    let dir = tempfile::tempdir()?;
    let real = dir.path().join("real.sock");
    let listener = UnixListener::bind(&real)?;
    listener.set_nonblocking(true)?;
    let link = dir.path().join("link.sock");
    std::os::unix::fs::symlink(&real, &link)?;
    let file = dir.path().join("file");
    std::fs::write(&file, "x")?;
    for (path, why) in [
        (&link, "symbolic link"),
        (&file, "not a Unix socket"),
        (&dir.path().to_path_buf(), "not a Unix socket"),
    ] {
        let out = run_with_socket(path, &["status"]);
        assert_eq!(out.exit_code, EXIT_FAILURE);
        assert!(out.stderr.contains(why), "{}", out.stderr);
    }
    // No connection was even attempted through the link.
    assert!(listener.accept().is_err());
    Ok(())
}

// Peer text and malformed successes.

#[test]
fn daemon_error_text_is_never_reflected() -> Test {
    for (code, shown) in [
        ("request_denied", "request_denied"),
        ("outcome_unknown_after_send", "outcome_unknown_after_send"),
        ("invalid_request", "invalid_request"),
        ("incomplete_frame", "incomplete_frame"),
        ("frame_too_large", "frame_too_large"),
        (
            "untrusted_tool_launch_disabled_in_phase0",
            "untrusted_tool_launch_disabled_in_phase0",
        ),
        ("secret-nonce", "daemon_refused"),
    ] {
        for json in [false, true] {
            let response = DaemonResponse::Err {
                code: code.into(),
                message: "secret-nonce\u{1b}[2J".into(),
            };
            let args = if json {
                &["status", "--json"][..]
            } else {
                &["status"]
            };
            let (out, _) = Mock::reply(&response)?.run(args)?;
            assert_eq!(out.exit_code, EXIT_FAILURE);
            assert!(out.stderr.contains(shown));
            assert!(!format!("{out:?}").contains("secret-nonce"));
            if json {
                let body: Value = serde_json::from_str(&out.stdout)?;
                assert_eq!(body["error"]["code"], shown);
            }
        }
    }
    Ok(())
}

#[test]
fn malformed_success_payloads_are_not_rendered() -> Test {
    let dir = tempfile::tempdir()?;
    let nonce_path = dir.path().join("nonce");
    std::fs::write(&nonce_path, "secret-nonce")?;
    let nonce = nonce_path.to_str().ok_or("path")?;
    let file = dir.path().join("assertion.json");
    std::fs::write(&file, assertion_json().to_string())?;
    let good = ApprovedPayload {
        approval_id: "approval".into(),
        approver: "alice".into(),
        binding_digest: ZERO.to_oags_string(),
        // The form the daemon emits.
        approved_at: "2026-01-01T00:00:00.000+00:00".into(),
    };
    let approve = approve_args(file.to_str(), nonce);
    let (out, _) = Mock::ok(ResponsePayload::Approved(good.clone()))?.run(&approve)?;
    assert_eq!(out.exit_code, 0, "{}", out.stderr);
    let mut bad = vec![good; 5];
    bad[0].approval_id = "secret-nonce".into();
    bad[1].binding_digest = "secret-nonce".into();
    bad[2].approved_at = "secret-nonce".into();
    bad[3].approver = "alice secret-nonce".into();
    bad[4].approver = " ".into();
    for payload in bad {
        let (out, _) = Mock::ok(ResponsePayload::Approved(payload))?.run(&approve)?;
        assert_eq!(out.exit_code, EXIT_FAILURE);
        assert!(out.stderr.contains("does not match the request"));
        assert!(!format!("{out:?}").contains("secret-nonce"));
    }

    let mut digest = pack(false);
    digest.binary_sha256 = "leaked".into();
    let mut risk = pack(false);
    risk.risk_class = "leaked".into();
    for p in [digest, risk] {
        let (out, _) = Mock::ok(ResponsePayload::CapabilityUpdated(p.clone()))?.run(&[
            "capability",
            "disable",
            "--pack-id",
            "cap_browser",
        ])?;
        assert_eq!(out.exit_code, EXIT_FAILURE);
        assert!(!format!("{out:?}").contains("leaked"));
        let (out, _) = Mock::ok(ResponsePayload::Capabilities {
            abi_major: 1,
            abi_minor: 0,
            packs: vec![pack(true), p],
        })?
        .run(&["capability", "list"])?;
        assert_eq!(out.exit_code, EXIT_FAILURE);
        assert!(!format!("{out:?}").contains("leaked"));
    }
    Ok(())
}

// Input files.

#[test]
fn fifo_and_symlink_inputs_are_refused_without_blocking() -> Test {
    let dir = tempfile::tempdir()?;
    let fifo = dir.path().join("fifo");
    assert!(std::process::Command::new("mkfifo")
        .arg(&fifo)
        .status()?
        .success());
    let (tx, rx) = std::sync::mpsc::channel();
    assert!(matches!(
        input::read_bounded(dir.path(), 0),
        Err(input::InputError::NotRegular)
    ));
    let path = fifo.clone();
    // A blocking open would wait forever, because nothing writes to the pipe.
    std::thread::spawn(move || tx.send(input::read_bounded(&path, 16)));
    assert!(matches!(
        rx.recv_timeout(Duration::from_secs(10))?,
        Err(input::InputError::NotRegular)
    ));

    let file = dir.path().join("file");
    std::fs::write(&file, "0123456789abcdef")?;
    let link = dir.path().join("link");
    std::os::unix::fs::symlink(&file, &link)?;
    let dangling = dir.path().join("dangling");
    std::os::unix::fs::symlink(dir.path().join("absent"), &dangling)?;
    let to_fifo = dir.path().join("to-fifo");
    std::os::unix::fs::symlink(&fifo, &to_fifo)?;
    for path in [link, dangling, to_fifo] {
        assert!(matches!(
            input::read_bounded(&path, 16),
            Err(input::InputError::Symlink)
        ));
    }
    assert_eq!(input::read_bounded(&file, 16)?.len(), 16);
    assert!(matches!(
        input::read_bounded(&file, 15),
        Err(input::InputError::TooLarge(15))
    ));
    Ok(())
}

// Posture in the receipt report.

#[test]
fn receipt_report_states_the_fips_posture() -> Test {
    let f = Fixture::new()?;
    let p = f.bundle(5, Some(&f.checkpoint(5, None, None)?));
    let anchor = trust_anchor(&p);
    let expected = local_status()?;
    // The library entry point runs the self-test itself.
    let direct = verify::verify_receipt_bundle(&p, Trust::Pinned(&anchor))?;
    assert_eq!(direct.status, verify::Outcome::Invalid);
    assert!(!direct.nonce_checked);
    let direct = verify::verify_receipt_bundle_with_nonce(&p, Trust::Pinned(&anchor), None, true)?;
    assert_eq!(direct.status, verify::Outcome::Verified);
    assert!(!direct.nonce_checked);
    assert_eq!(direct.fips_label, expected.fips_label);

    let mut rejected = p.clone();
    rejected.schema_version = "other".into();
    for p in [&p, &rejected] {
        let (report, human, _) = verify(p, &[])?;
        assert_eq!(report["fips_label"], expected.fips_label);
        assert_eq!(report["fips_active"], cfg!(feature = "fips"));
        assert_eq!(report["compiled_with_fips_feature"], cfg!(feature = "fips"));
        assert!(human.contains(expected.fips_label));
        assert!(human.contains("FIPS mode active"));
        assert!(human.contains("Built with FIPS feature"));
    }
    Ok(())
}

// Nonce files.

#[test]
fn nonce_file_replaces_the_nonce_argument() -> Test {
    let dir = tempfile::tempdir()?;
    let assertion = dir.path().join("assertion.json");
    std::fs::write(&assertion, assertion_json().to_string())?;
    let nonce = dir.path().join("nonce");
    let nonce_path = nonce.to_str().ok_or("path")?;
    let base: Vec<&str> = approve_args(assertion.to_str(), nonce_path)
        .into_iter()
        .filter(|a| *a != "--nonce-file" && *a != nonce_path)
        .collect();
    let mut with_file = base.clone();
    with_file.extend(["--nonce-file", nonce_path]);

    std::fs::write(&nonce, "  secret-nonce\r\n")?;
    let approved = ApprovedPayload {
        approval_id: "approval".into(),
        approver: "alice".into(),
        binding_digest: ZERO.to_oags_string(),
        approved_at: "2026-01-01T00:00:00Z".into(),
    };
    let (out, request) = Mock::ok(ResponsePayload::Approved(approved))?.run(&with_file)?;
    assert_eq!(out.exit_code, 0, "{}", out.stderr);
    assert_eq!(request["nonce_echo"], "secret-nonce");

    // Exactly one source is required.
    let absent = dir.path().join("absent.sock");
    let mut both = with_file.clone();
    both.extend(["--nonce", "secret-nonce"]);
    let mut inline = base.clone();
    inline.extend(["--nonce", "secret-nonce"]);
    for args in [&base, &both, &inline] {
        let out = run_with_socket(&absent, args);
        assert_eq!(out.exit_code, EXIT_USAGE);
        assert!(out.stderr.contains("--nonce"));
    }

    with_file.push("--json");
    let refused = |why: &str| -> Test {
        let out = run_with_socket(&absent, &with_file);
        assert_eq!(out.exit_code, EXIT_FAILURE, "{why}");
        assert!(out.stdout.contains("nonce_refused"), "{why}");
        assert!(!format!("{out:?}").contains("secret-nonce"), "{why}");
        Ok(())
    };
    for body in [
        Vec::new(),
        b" \n".to_vec(),
        b"secret-nonce\nsecond".to_vec(),
        vec![0xff; 8],
        vec![b'n'; 4097],
    ] {
        std::fs::write(&nonce, &body)?;
        refused("contents")?;
    }
    std::fs::remove_file(&nonce)?;
    refused("missing")?;
    std::os::unix::fs::symlink(&assertion, &nonce)?;
    refused("symlink")
}

// Transport timeouts and input validation.

/// Write each part after a pause, then hold the connection open for `hold`.
fn slow_daemon(socket: &Path, parts: Vec<Vec<u8>>, hold: Duration) -> Test {
    let listener = UnixListener::bind(socket)?;
    std::thread::spawn(move || -> std::io::Result<()> {
        let (mut stream, _) = listener.accept()?;
        BufReader::new(stream.try_clone()?).read_line(&mut String::new())?;
        for part in parts {
            stream.write_all(&part)?;
            std::thread::sleep(Duration::from_millis(100));
        }
        std::thread::sleep(hold);
        Ok(())
    });
    Ok(())
}

#[test]
fn late_trailing_data_and_missing_eof_are_rejected() -> Test {
    let dir = tempfile::tempdir()?;
    let mut frame = serde_json::to_vec(&DaemonResponse::Ok {
        payload: ResponsePayload::Status(status_payload()),
    })?;
    frame.push(b'\n');
    let socket = dir.path().join("late.sock");
    slow_daemon(&socket, vec![frame.clone(), b"x".to_vec()], Duration::ZERO)?;
    assert!(matches!(
        client::send(
            &socket,
            &DaemonRequest::Status {},
            None,
            Duration::from_secs(10)
        ),
        Err(client::ClientError::TrailingData)
    ));
    let socket = dir.path().join("open.sock");
    slow_daemon(&socket, vec![frame], Duration::from_secs(3))?;
    assert!(matches!(
        client::send(
            &socket,
            &DaemonRequest::Status {},
            None,
            Duration::from_millis(300)
        ),
        Err(client::ClientError::Timeout("read"))
    ));
    Ok(())
}

#[test]
fn async_callers_get_an_error_or_use_the_async_client() -> Test {
    let mock = Mock::ok(ResponsePayload::Status(status_payload()))?;
    let socket = mock.socket();
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            let timeout = Duration::from_secs(10);
            assert!(matches!(
                client::send(&socket, &DaemonRequest::Status {}, None, timeout),
                Err(client::ClientError::InsideRuntime)
            ));
            let out = run_with_socket(&socket, &["status"]);
            assert_eq!(out.exit_code, EXIT_FAILURE);
            assert!(out.stderr.contains("async runtime"));
            // Only this call reaches the mock, which serves one connection.
            assert!(matches!(
                client::send_request_async(&socket, &DaemonRequest::Status {}, None, timeout).await,
                Ok(DaemonResponse::Ok { .. })
            ));
        });
    mock.server.join().map_err(|_| "mock daemon panicked")??;
    Ok(())
}

const REORDERING: &str = "\u{061C}\u{200E}\u{200F}\u{2028}\u{2029}\u{202A}\u{202B}\u{202C}\
    \u{202D}\u{202E}\u{2066}\u{2067}\u{2068}\u{2069}";

#[test]
fn bidirectional_and_separator_characters_are_escaped() -> Test {
    for c in REORDERING.chars() {
        assert_eq!(
            render::safe(&format!("a{c}b")),
            format!("a\\u{{{:x}}}b", u32::from(c))
        );
    }
    assert_eq!(render::safe("Zoë 日本 עברית"), "Zoë 日本 עברית");

    let mut payload = status_payload();
    payload.ledger_id = format!("ldg{REORDERING}\u{9b}\u{7f}\n\"é");
    let raw = |s: &str| {
        s.chars()
            .any(|c| REORDERING.contains(c) || (c.is_control() && c != '\n'))
    };
    let (out, _) = Mock::ok(ResponsePayload::Status(payload.clone()))?.run(&["status"])?;
    assert!(!raw(&out.stdout));
    // JSON output is escaped too and still decodes to the same value.
    let (out, _) =
        Mock::ok(ResponsePayload::Status(payload.clone()))?.run(&["status", "--json"])?;
    assert!(!raw(&out.stdout));
    assert_eq!(serde_json::from_str::<StatusPayload>(&out.stdout)?, payload);
    Ok(())
}

#[test]
fn blank_identifiers_are_usage_errors() -> Test {
    let approve = approve_args(Some("absent"), "absent");
    let pack = ["capability", "enable", "--pack-id", "cap_browser"];
    let disable = ["capability", "disable", "--pack-id", "cap_browser"];
    let mut checked = 0;
    for args in [&approve[..], GRANT, &pack, &disable] {
        for (i, flag) in args.iter().enumerate() {
            if !matches!(
                *flag,
                "--approval-id" | "--idempotency-key" | "--org-id" | "--grant-id" | "--pack-id"
            ) {
                continue;
            }
            for blank in ["", " ", "\t\n", "\u{2003}"] {
                let mut args = args.to_vec();
                args[i + 1] = blank;
                let out = run_with_socket(Path::new("absent"), &args);
                assert_eq!(out.exit_code, EXIT_USAGE, "{flag}");
                assert!(out.stderr.contains("must not be blank"), "{flag}");
            }
            checked += 1;
        }
    }
    assert_eq!(checked, 6);
    Ok(())
}

#[test]
fn expiry_must_be_rfc3339_utc() -> Test {
    for (input, wire) in [
        ("2026-01-31T12:00:00Z", "2026-01-31T12:00:00.000+00:00"),
        ("2026-01-31T12:00:00.5Z", "2026-01-31T12:00:00.500+00:00"),
        (
            "2026-01-31T12:00:00.123456789Z",
            "2026-01-31T12:00:00.123+00:00",
        ),
        ("2028-02-29T23:59:59Z", "2028-02-29T23:59:59.000+00:00"),
        (
            "2026-01-31T12:00:00.123+00:00",
            "2026-01-31T12:00:00.123+00:00",
        ),
    ] {
        assert_eq!(utc_timestamp(input), Ok(wire.into()));
    }
    for bad in [
        "",
        " ",
        "tomorrow",
        "2026-01-31",
        "2026-01-31T12:00:00",
        "2026-01-31 12:00:00Z",
        "2026-01-31t12:00:00Z",
        "2026-01-31T12:00:00z",
        "2026-01-31T12:00:00.Z",
        "2026-01-31T12:00:00.1234567890Z",
        "2026-01-31T12:00:00.1.2Z",
        "2026-01-31T12:00:00+01:00",
        "2026-02-30T12:00:00Z",
        "2027-02-29T12:00:00Z",
        "2026-13-01T12:00:00Z",
        "2026-01-31T24:00:00Z",
        "2026-06-30T23:59:60Z",
        "2026-01-31T12:00:00Z ",
        "２026-01-31T12:00:00Z",
    ] {
        let mut args = approve_args(Some("absent"), "absent");
        let at = args
            .iter()
            .position(|a| *a == "--expires-at")
            .ok_or("no expiry")?;
        args[at + 1] = bad;
        let out = run_with_socket(Path::new("absent"), &args);
        assert_eq!(out.exit_code, EXIT_USAGE, "{bad}");
        assert!(out.stderr.contains("--expires-at"), "{bad}");
    }
    Ok(())
}

#[test]
fn sealed_bench_and_pin_refusal() -> Test {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("tiny.gguf");
    let bytes = neuronedge_os_infer::writer::tiny_llama(neuronedge_os_infer::GgmlType::Q4_0, 42);
    std::fs::write(&path, &bytes)?;
    let bench = |pin: &str| {
        run([
            "neuronedge-os-cli",
            "bench",
            "--model",
            path.to_str().unwrap_or_default(),
            "--expected-sha256",
            pin,
            "--decode-tokens",
            "4",
            "--json",
        ])
    };
    let r = bench(&hex::encode(neuronedge_os_crypto_traits::Hasher::sha256(
        &FipsHasher,
        &bytes,
    )));
    assert_eq!(r.exit_code, 0, "{}", r.stderr);
    let report: Value = serde_json::from_str(&r.stdout)?;
    assert_eq!(report["decode_tokens"], 4);
    assert_ne!(bench(&"00".repeat(32)).exit_code, 0);
    Ok(())
}

#[test]
fn inference_commands_redact_and_escape() -> Test {
    let t = id("org");
    let s = id("sess");
    let (r, req) = Mock::ok(ResponsePayload::Infer(InferPayload {
        output_text: "a\n\u{202e}\x1b".into(),
        tokens_generated: 1,
        ttft_ms: None,
        decode_tok_per_sec: None,
        endpoint_id: None,
    }))?
    .run(&[
        "infer",
        "--tenant",
        &t,
        "--session",
        &s,
        "--prompt",
        "sensitive",
        "--data-class",
        "local-only",
        "--close-session",
    ])?;
    assert_eq!(r.stdout, "endpoint_id: local\na\\n\\u{202e}\\u{1b}\n");
    let request: DaemonRequest = serde_json::from_value(req)?;
    assert!(!format!("{request:?}").contains("sensitive"));
    assert!(matches!(
        request,
        DaemonRequest::Infer {
            data_class: neuronedge_os_types::DataClass::LocalOnly,
            close_session: true,
            ..
        }
    ));
    let (r, q) = Mock::ok(ResponsePayload::ModelStatus(Default::default()))?
        .run(&["model", "status", "--json"])?;
    assert_eq!(q["method"], "model_status");
    assert_eq!(serde_json::from_str::<Value>(&r.stdout)?["loaded"], false);
    let (r, q) = Mock::ok(ResponsePayload::SessionWiped { wiped: true })?.run(&[
        "session",
        "wipe",
        "--tenant",
        &t,
        "--session",
        &s,
        "--json",
    ])?;
    assert_eq!(q["method"], "wipe_session");
    assert_eq!(serde_json::from_str::<Value>(&r.stdout)?["wiped"], true);
    Ok(())
}

#[test]
fn invisible_characters_are_escaped_without_changing_json() -> Test {
    let text = "\u{200b}\u{200c}\u{200d}\u{200e}\u{200f}\u{2060}\u{feff}\u{e0000}\u{e007f}";
    assert!(render::safe(text).is_ascii());
    let encoded = render::safe_json(&serde_json::to_string(text)?);
    assert!(encoded.is_ascii());
    assert_eq!(serde_json::from_str::<String>(&encoded)?, text);
    Ok(())
}

#[test]
fn prompt_file_and_route_checks() -> Test {
    let dir = tempfile::tempdir()?;
    let file = dir.path().join("prompt");
    let link = dir.path().join("link");
    std::fs::write(&file, "private\n")?;
    std::os::unix::fs::symlink(&file, &link)?;
    let (t, s) = (id("org"), id("sess"));
    let args = |class, path| {
        [
            "infer",
            "--tenant",
            &t,
            "--session",
            &s,
            "--data-class",
            class,
            "--prompt-file",
            path,
        ]
    };
    for class in [
        "public",
        "internal",
        "confidential",
        "restricted",
        "local-only",
    ] {
        let (out, req) = Mock::ok(ResponsePayload::Infer(InferPayload {
            endpoint_id: Some(neuronedge_os_types::EndpointId::parse("remote").map_err(err)?),
            output_text: "answer".into(),
            tokens_generated: 1,
            ttft_ms: None,
            decode_tok_per_sec: None,
        }))?
        .run(&args(class, file.to_str().ok_or("path")?))?;
        assert_eq!(req["prompt"], "private\n");
        if class == "local-only" {
            assert_eq!(out.exit_code, EXIT_FAILURE);
            assert!(!out.stdout.contains("answer"));
        } else {
            assert!(out.stdout.contains("endpoint_id: remote"));
        }
    }
    let socket = dir.path().join("unused");
    let refuse = |path| run_with_socket(&socket, &args("local-only", path));
    assert!(refuse(link.to_str().ok_or("path")?)
        .stderr
        .contains("inference input"));
    std::fs::write(&file, vec![b'x'; 65537])?;
    assert!(refuse(file.to_str().ok_or("path")?)
        .stderr
        .contains("inference input"));
    let mut both = args("local-only", "file").to_vec();
    both.extend(["--prompt", "arg"]);
    assert_eq!(run_with_socket(&socket, &both).exit_code, EXIT_USAGE);
    Ok(())
}

#[test]
fn inference_waits_past_the_control_request_timeout() -> Test {
    let dir = tempfile::tempdir()?;
    let socket = dir.path().join("infer.sock");
    let mut frame = serde_json::to_vec(&DaemonResponse::Ok {
        payload: ResponsePayload::Infer(InferPayload {
            output_text: "answer".into(),
            tokens_generated: 1,
            endpoint_id: None,
            ttft_ms: None,
            decode_tok_per_sec: None,
        }),
    })?;
    frame.push(b'\n');
    slow_daemon(&socket, vec![frame], client::DEFAULT_TIMEOUT)?;
    let out = run_with_socket(
        &socket,
        &[
            "infer",
            "--tenant",
            &id("org"),
            "--session",
            &id("sess"),
            "--prompt",
            "Hello",
            "--data-class",
            "local-only",
        ],
    );
    assert_eq!(out.exit_code, 0, "{}", out.stderr);
    assert!(out.stdout.contains("answer"));
    Ok(())
}

#[test]
fn revoke_session_and_thread_limits() -> Test {
    let t = id("org");
    let s = id("sess");
    let payload: ResponsePayload = serde_json::from_value(
        json!({"kind":"lane_session_revoked","tenant_id":t,"session_id":s}),
    )?;
    let (out, req) = Mock::ok(payload)?.run(&[
        "session",
        "revoke",
        "--tenant",
        &t,
        "--session",
        &s,
        "--json",
    ])?;
    assert_eq!(out.exit_code, 0);
    assert_eq!(
        req,
        json!({"method":"revoke_lane_session","tenant_id":t,"session_id":s})
    );
    for n in ["0", "65"] {
        assert_eq!(
            run([
                "neuronedge-os-cli",
                "bench",
                "--model",
                "unused",
                "--threads",
                n
            ])
            .exit_code,
            64
        );
    }
    Ok(())
}

#[test]
fn incomplete_exports_are_rejected() -> Test {
    let mut p = Fixture::new()?.bundle(5, None);
    for field in ["has_more", "total_entries"] {
        let mut v = serde_json::to_value(&p)?;
        v.as_object_mut().ok_or("object")?.remove(field);
        assert!(serde_json::from_value::<ReceiptExportPayload>(v).is_err());
    }
    p.has_more = true;
    assert_eq!(verify(&p, &[])?.2, EXIT_EVIDENCE_REJECTED);
    p.has_more = false;
    p.entries.pop();
    assert_eq!(verify(&p, &[])?.2, EXIT_EVIDENCE_REJECTED);
    Ok(())
}

#[test]
fn untrusted_anchor_paths_are_rejected() -> Test {
    use std::os::unix::fs::{symlink, PermissionsExt};
    let dir = tempfile::tempdir()?;
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))?;
    let parent = dir.path().join("pins");
    std::fs::create_dir(&parent)?;
    let file = parent.join("pin");
    write_anchor(
        &file,
        serde_json::to_vec(&trust_anchor(&Fixture::new()?.bundle(2, None)))?,
    )?;
    verify::read_trust_anchor(&file)?;
    symlink(&parent, dir.path().join("alias"))?;
    assert!(verify::read_trust_anchor(&dir.path().join("alias/pin")).is_err());
    std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o770))?;
    assert!(verify::read_trust_anchor(&file).is_err());
    std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o700))?;
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o666))?;
    assert!(verify::read_trust_anchor(&file).is_err());
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600))?;
    std::fs::hard_link(&file, parent.join("link"))?;
    assert!(verify::read_trust_anchor(&file).is_err());
    Ok(())
}

#[test]
fn unsafe_usage_and_invisible_text_are_escaped() -> Test {
    let bad = "\x1b\u{202e}\u{ad}\u{2061}\u{2062}\u{2063}\u{2064}\u{3164}";
    assert!(render::safe(bad).is_ascii());
    assert_eq!(render::safe("\\"), "\\\\");
    let human = run(["cli", "status", &format!("--bad{bad}")]);
    assert!(human.stderr.contains("\nUsage:"));
    assert!(!human.stderr.contains(['\x1b', '\u{202e}']));
    let out = run(["cli", "status", "--json", &format!("--bad{bad}")]);
    assert_eq!(out.exit_code, EXIT_USAGE);
    assert!(!out.stderr.contains(['\x1b', '\u{202e}']));
    assert!(serde_json::from_str::<Value>(&out.stderr)?["error"].is_object());
    Ok(())
}

#[test]
fn browser_alias_and_failed_wipe_exit_codes() -> Test {
    for (cmd, enabled) in [("enable", true), ("disable", false)] {
        for state in [true, false] {
            let (out, _) = Mock::ok(ResponsePayload::CapabilityUpdated(pack(state)))?.run(&[
                "capability",
                cmd,
                "--pack-id",
                "cap-browser",
            ])?;
            assert_eq!(out.exit_code == 0, state == enabled);
        }
    }
    let (out, _) = Mock::ok(ResponsePayload::SessionWiped { wiped: false })?.run(&[
        "session",
        "wipe",
        "--tenant",
        &id("org"),
        "--session",
        &id("sess"),
        "--json",
    ])?;
    assert_eq!(out.exit_code, EXIT_FAILURE);
    assert_eq!(serde_json::from_str::<Value>(&out.stdout)?["wiped"], false);
    Ok(())
}

#[test]
fn system_endpoints_require_an_explicit_uid_before_connect() {
    for path in [
        neuronedge_osd::DEFAULT_OPERATOR_SOCKET_PATH,
        neuronedge_osd::DEFAULT_AGENT_SOCKET_PATH,
        "/var/run/neuronedge/test.sock",
    ] {
        assert!(matches!(
            client::send(
                Path::new(path),
                &DaemonRequest::Status {},
                None,
                Duration::from_secs(1)
            ),
            Err(client::ClientError::DaemonUidRequired)
        ));
    }
}

#[test]
fn pinned_receipt_requires_freshness_by_default_and_reports_anchor_digest() -> Test {
    use neuronedge_os_crypto_traits::Hasher;
    let f = Fixture::new()?;
    let bundle = f.bundle(3, Some(&f.checkpoint(3, None, None)?));
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("bundle.json");
    let pin = dir.path().join("trust.json");
    let bytes = serde_json::to_vec(&trust_anchor(&bundle))?;
    write_anchor(&path, serde_json::to_vec(&bundle)?)?;
    write_anchor(&pin, &bytes)?;
    let digest = hex::encode(FipsHasher.sha256(&bytes));
    let name = pin.to_str().ok_or("path")?;
    let (report, human, exit) = verify_file(&path, &["--trust-anchor", name])?;
    assert_ne!(exit, 0);
    assert_eq!(report["trust_anchor_sha256"], digest);
    assert!(human.contains(&digest));
    assert_eq!(
        verify_file(&path, &["--trust-anchor", name, "--allow-stale"])?.2,
        0
    );
    Ok(())
}

#[test]
fn legacy_bundle_requires_explicit_nonce_opt_out() -> Test {
    let f = Fixture::new()?;
    let p = f.bundle(5, Some(&f.checkpoint(5, None, None)?));
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("bundle");
    std::fs::write(&path, serde_json::to_vec(&p)?)?;
    let out = run([
        "neuronedge-os-cli",
        "verify-receipt",
        "--bundle",
        path.to_str().ok_or("path")?,
        UNPINNED,
        "--json",
    ]);
    assert_eq!(out.exit_code, EXIT_EVIDENCE_REJECTED);
    assert!(out.stdout.contains("--allow-unverified-nonce"));
    Ok(())
}

#[test]
fn system_socket_parent_components_require_uid() {
    for socket in ["/tmp/../run/example.sock", "/tmp/../var/run/example.sock"] {
        let out = run_with_socket(Path::new(socket), &["status"]);
        assert!(out.stderr.contains("--expected-daemon-uid"), "{out:?}");
    }
}

#[test]
fn system_socket_parent_alias_requires_uid() -> Test {
    let dir = tempfile::tempdir()?;
    let alias = dir.path().join("alias");
    std::os::unix::fs::symlink("/var/run", &alias)?;
    let out = run_with_socket(&alias.join("missing.sock"), &["status"]);
    assert!(out.stderr.contains("--expected-daemon-uid"), "{out:?}");
    Ok(())
}

#[test]
fn defense_policy_apply_requires_both_relaxation_credentials_before_io() {
    let out = run([
        "neuronedge-os-cli",
        "defense",
        "policy",
        "apply",
        "--tenant-id",
        &id("org"),
        "--policy-file",
        "/does/not/need/to/exist",
        "--challenge-id",
        "challenge_1",
        "--json",
    ]);
    assert_eq!(out.exit_code, EXIT_FAILURE);
    assert!(out
        .stderr
        .contains("both --challenge-id and --assertion-file"));
    assert!(out.stdout.contains("relaxation_credentials_required"));
}

#[test]
fn defense_policy_input_refuses_a_symlink() -> Test {
    let dir = tempfile::tempdir()?;
    let target = dir.path().join("target.json");
    let link = dir.path().join("policy.json");
    std::fs::write(&target, b"{}")?;
    std::os::unix::fs::symlink(&target, &link)?;
    let out = run([
        "neuronedge-os-cli",
        "defense",
        "policy",
        "challenge",
        "--tenant-id",
        &id("org"),
        "--policy-file",
        link.to_str().ok_or("path")?,
        "--json",
    ]);
    assert_eq!(out.exit_code, EXIT_FAILURE);
    assert!(out.stdout.contains("policy_file_refused"));
    assert!(!out.stderr.contains("target.json"));
    Ok(())
}

#[test]
fn defense_status_challenge_and_apply() -> Test {
    use neuronedge_os_crypto_traits::Hasher;
    use neuronedge_os_types::{DefensePolicyV1, TenantId};
    let dir = tempfile::tempdir()?;
    let file = dir.path().join("policy");
    let assertion = dir.path().join("assertion");
    std::fs::write(&assertion, assertion_json().to_string())?;
    let org = id("org");
    let tenant = TenantId::parse(&org).map_err(err)?;
    let digest = |p: &DefensePolicyV1| {
        p.digest(|b| FipsHasher.sha256(b))
            .map(|v| v.to_oags_string())
            .map_err(err)
    };
    let current = DefensePolicyV1::strict_default();
    let status = ResponsePayload::DefenseStatus(DefenseStatusPayload {
        tenant_id: tenant.clone(),
        policy: current.clone(),
        effective_policy_digest: digest(&current)?,
        policy_revision: 1,
        task_id: None,
        task_taint_classes: None,
        task_taint_set_digest: None,
        lane_scrub_hits: None,
        friction_score: None,
        friction_buffer_drops: 0,
        telemetry_drops: 0,
        defense_telemetry_opt_in: false,
    });
    let (out, req) =
        Mock::ok(status.clone())?.run(&["defense", "status", "--tenant-id", &org, "--json"])?;
    assert_eq!(out.exit_code, 0, "{out:?}");
    assert_eq!(req["method"], "defense_status");
    for threshold in [15, 35] {
        let policy = DefensePolicyV1 {
            friction_freeze_threshold: threshold,
            ..current.clone()
        };
        std::fs::write(&file, serde_json::to_vec(&policy)?)?;
        let mut args = vec![
            "defense",
            "policy",
            "apply",
            "--tenant-id",
            &org,
            "--policy-file",
            file.to_str().ok_or("path")?,
            "--json",
        ];
        if threshold > 25 {
            let (out, _) = Mock::ok(status.clone())?.run(&args)?;
            assert_eq!(out.exit_code, EXIT_FAILURE);
            assert!(out.stdout.contains("relaxation_credentials_required"));
            args[2] = "challenge";
            let (out, req) = Mock::ok(ResponsePayload::DefensePolicyChallenge(
                DefensePolicyChallengePayload {
                    tenant_id: tenant.clone(),
                    old_policy_digest: digest(&current)?,
                    new_policy_digest: digest(&policy)?,
                    policy_revision: 1,
                    challenge_id: id("drc"),
                    nonce: "ab".repeat(32),
                    ledger_id: id("ldg"),
                    database_epoch: id("ep"),
                    expires_at_ms: 123,
                    challenge_hex: "34".repeat(32),
                },
            ))?
            .run(&args)?;
            assert_eq!(req["method"], "defense_policy_challenge");
            assert_eq!(out.exit_code, 0, "{out:?}");
            args[2] = "apply";
            args.extend([
                "--challenge-id",
                "drc_test",
                "--assertion-file",
                assertion.to_str().ok_or("path")?,
            ]);
        }
        let applied = ResponsePayload::DefensePolicyApplied(DefensePolicyAppliedPayload {
            tenant_id: tenant.clone(),
            effective_policy_digest: digest(&policy)?,
            policy,
            policy_revision: 2,
        });
        for case in ["tenant", "digest", "valid"] {
            let mut reply = applied.clone();
            let ResponsePayload::DefensePolicyApplied(p) = &mut reply else {
                unreachable!()
            };
            match case {
                "tenant" => {
                    p.tenant_id =
                        TenantId::parse("org_ffffffffffffffffffffffffffffffff").map_err(err)?
                }
                "digest" => p.effective_policy_digest = digest(&current)?,
                _ => {}
            }
            let socket = dir.path().join(format!("daemon{threshold}{case}"));
            let listener = UnixListener::bind(&socket)?;
            let replies = [status.clone(), reply];
            let server = std::thread::spawn(move || -> std::io::Result<Vec<Value>> {
                let mut requests = vec![];
                for payload in replies {
                    let (mut stream, _) = listener.accept()?;
                    let mut line = String::new();
                    BufReader::new(stream.try_clone()?).read_line(&mut line)?;
                    requests.push(serde_json::from_str(&line)?);
                    writeln!(
                        stream,
                        "{}",
                        serde_json::to_string(&DaemonResponse::Ok { payload })?
                    )?;
                }
                Ok(requests)
            });
            let out = run_with_socket(&socket, &args);
            if case != "valid" {
                assert_eq!(out.exit_code, EXIT_FAILURE);
                assert!(out.stdout.contains("response_mismatch"));
                server.join().map_err(|_| "server")??;
                continue;
            }
            assert_eq!(out.exit_code, 0, "{out:?}");
            let req = server.join().map_err(|_| "server")??;
            assert_eq!(req[0]["method"], "defense_status");
            assert_eq!(
                req[1]["method"],
                if threshold == 15 {
                    "defense_policy_tighten"
                } else {
                    "relax_defense_policy"
                }
            );
            if threshold > 25 {
                assert_eq!(req[1]["hardware_assertion"], assertion_json());
            }
        }
    }
    Ok(())
}

#[test]
fn approval_approve_rejects_stale_inspection() -> Test {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("nonce");
    std::fs::write(&path, "nonce")?;
    let mut args = approve_args(Some("unused"), path.to_str().ok_or("path")?);
    args.insert(0, "approval");
    let digest = ZERO.to_oags_string();
    args.extend(["--digest", &digest, "--json"]);
    let mut payload = ApprovalInspectPayload {
        approval_id: "approval".into(),
        org_id: id("org"),
        task_id: id("task"),
        action_id: id("act"),
        attempt_id: id("att"),
        method: "merge".into(),
        normalized_target: "target".into(),
        expires_at: "expiry".into(),
        nonce: "nonce".into(),
        canonical_digest: digest.clone(),
        canonical_action: json!({}),
        taint_classes: vec![],
        taint_set_digest: digest.clone(),
        defense_policy_digest: digest.clone(),
        stale_inspection: true,
        inspection_digest: None,
        inspector_version: None,
        payload_truncated: false,
        inspection_warnings: vec![],
        entropy_milli_bits: None,
        cloud_approval_eligible: false,
        challenge_v4: None,
        challenge_expires_at: "expiry".into(),
    };
    let (out, req) = Mock::ok(ResponsePayload::ApprovalInspect(payload.clone()))?.run(&args)?;
    assert_eq!(req["method"], "approval_inspect");
    assert_eq!(out.exit_code, EXIT_FAILURE);
    assert!(out.stdout.contains("stale_inspection"), "{out:?}");
    payload.stale_inspection = false;
    payload.payload_truncated = true;
    let (out, req) = Mock::ok(ResponsePayload::ApprovalInspect(payload))?.run(&args)?;
    assert_eq!(req["method"], "approval_inspect");
    assert_eq!(out.exit_code, EXIT_FAILURE);
    assert_eq!(
        serde_json::from_str::<Value>(&out.stdout)?["error"],
        json!({"code":"payload_truncated","message":"approval refused because the inspection was truncated"})
    );
    Ok(())
}

#[test]
fn positional_inspection_and_digest_syntax() {
    let parse = |digest: &str| {
        Cli::try_parse_from([
            "cli",
            "approval",
            "approve",
            "a",
            "--digest",
            &ZERO.to_oags_string(),
            "--inspection-digest",
            digest,
            "--assertion-file",
            "proof",
        ])
    };
    assert!(parse(&ZERO.to_oags_string()).is_ok());
    assert!(parse("bad").is_err());
}

mod replay_tests {
    use super::*;
    use neuronedge_os_crypto_traits::Hasher;
    use neuronedge_os_receipts::{
        state_roots_ledger, ExportHeadV1, LedgerReceiptEntry, ReceiptEntryV2, ReceiptKindV2,
        ReceiptSubject,
    };
    use neuronedge_os_types::*;

    fn hash(bytes: &[u8]) -> [u8; 32] {
        FipsHasher.sha256(bytes)
    }

    pub(super) fn capture() -> Test<SinkholeCaptureBundleV1> {
        let mut frames = Vec::new();
        let mut chain = sinkhole_frames_chain_start(hash);
        let mut total = 0;
        for seq in 1..=4 {
            let action = if seq == 1 {
                (32u8..=126).map(char::from).collect::<String>()
            } else if seq == 4 {
                " ".repeat(8193)
            } else {
                "{}".into()
            };
            let frame = SinkholeCaptureFrameV1 {
                capture_seq: seq,
                observed_at_ms: 42,
                channel: if seq == 1 {
                    SinkholeChannel::InferencePrompt
                } else {
                    SinkholeChannel::WasmToolCall
                },
                tool_or_model: "test".into(),
                method: "call".into(),
                side_effecting: match seq {
                    1 => Some(false),
                    2 => None,
                    _ => Some(true),
                },
                canonical_action_bytes_utf8: (seq <= 2).then(|| action.clone()),
                scrubbed: seq == 3,
                truncated: seq == 4,
                inspection_report: inspect_action(action.as_bytes(), INSPECTOR_VERSION_V1, hash)
                    .map_err(err)?,
                taint_classes: vec![TaintClass::UntrustedWeb],
                friction_score: 999,
                synthetic_template_id: "fixture".into(),
            };
            let bytes = frame.canonical_bytes().map_err(err)?;
            chain = sinkhole_frames_chain_step(chain, &bytes, hash);
            total += bytes.len() as u32;
            frames.push(frame);
        }
        Ok(SinkholeCaptureBundleV1 {
            frames,
            manifest: SinkholeCaptureManifestV1 {
                schema_version: 1,
                ledger_id: LedgerId::parse(&id("ldg")).map_err(err)?,
                database_epoch: DatabaseEpoch::parse(&id("ep")).map_err(err)?,
                tenant_id: TenantId::parse(&id("org")).map_err(err)?,
                task_id: TaskId::parse(&id("task")).map_err(err)?,
                session_id: SessionId::parse(&id("sess")).map_err(err)?,
                engaged_at_ms: 40,
                closed_at_ms: 43,
                close_reason: SinkholeCloseReason::RequestCapReached,
                frame_count: 4,
                total_capture_bytes: total,
                frames_chain_hash: chain,
            },
        })
    }

    pub(super) fn signed_export(
        f: &Fixture,
        c: &SinkholeCaptureBundleV1,
        confirmed: usize,
    ) -> Test<ReceiptExportPayload> {
        sign_closure(
            f,
            &c.manifest,
            c.verify(hash).map_err(err)?,
            confirmed,
            DefenseSeverity::High,
        )
    }

    fn sign_closure(
        f: &Fixture,
        m: &SinkholeCaptureManifestV1,
        digest: Sha256Digest,
        confirmed: usize,
        severity: DefenseSeverity,
    ) -> Test<ReceiptExportPayload> {
        sign_events(
            f,
            m,
            digest,
            confirmed,
            severity,
            [
                DefenseEventKind::CanaryTripped,
                DefenseEventKind::TaintEscalated,
                DefenseEventKind::FrictionFreeze,
                DefenseEventKind::SinkholeClosed,
            ],
        )
    }

    fn sign_events(
        f: &Fixture,
        m: &SinkholeCaptureManifestV1,
        digest: Sha256Digest,
        confirmed: usize,
        severity: DefenseSeverity,
        kinds: [DefenseEventKind; 4],
    ) -> Test<ReceiptExportPayload> {
        let mut entries = Vec::<LedgerReceiptEntry>::new();
        for kind in kinds {
            let e = ReceiptEntryV2 {
                schema_version: 2,
                seq: entries.len() as u64 + 1,
                ledger_id: m.ledger_id.clone(),
                database_epoch: m.database_epoch.clone(),
                subject: match kind {
                    DefenseEventKind::FleetRevocationApplied
                    | DefenseEventKind::RevocationEquivocation => ReceiptSubject::Tenant {
                        tenant_id: m.tenant_id.clone(),
                    },
                    _ => ReceiptSubject::Session {
                        session_id: m.session_id.clone(),
                        task_id: m.task_id.clone(),
                    },
                },
                kind: ReceiptKindV2::DefenseEvent {
                    kind,
                    severity: match kind {
                        DefenseEventKind::SinkholeClosed => severity,
                        DefenseEventKind::RevocationEquivocation => DefenseSeverity::Critical,
                        _ => DefenseSeverity::High,
                    },
                    ttp_id: None,
                    metadata_digest: if kind == DefenseEventKind::SinkholeClosed {
                        digest
                    } else {
                        ZERO
                    },
                },
                timestamp_ms: TimestampMs::new(43).map_err(err)?,
                payload_digest: ZERO,
                consumed_nonce: None,
                prev_hash: entries.last().map_or(ZERO, LedgerReceiptEntry::entry_hash),
                entry_hash: ZERO,
                signer_key_id: String::new(),
                signature: [0; 64],
            }
            .sign(&FipsHasher, &f.writer)
            .map_err(err)?;
            entries.push(LedgerReceiptEntry::V2(e));
        }
        let (approvals, holds) = state_roots_ledger(&entries[..confirmed], None, &FipsHasher);
        let cp = ExternalCheckpoint {
            confirmed_seq: confirmed as u64,
            head_hash: entries[confirmed - 1].entry_hash(),
            consumed_approvals_digest: approvals,
            active_reservations_digest: holds,
            ..f.checkpoint(1, None, None)?
        }
        .sign(None, &FipsHasher, &f.external)
        .map_err(err)?;
        let head = ExportHeadV1 {
            signer_key_id: String::new(),
            ledger_id: m.ledger_id.clone(),
            database_epoch: m.database_epoch.clone(),
            epoch_link: None,
            first_seq: 1,
            last_seq: 4,
            total_entries: 4,
            head_hash: entries[3].entry_hash(),
            confirmed_seq: cp.confirmed_seq,
            confirmed_head_hash: Some(cp.head_hash),
            checkpoint_digest: Some(cp.canonical_digest(&FipsHasher).map_err(err)?),
            exported_at_ms: TimestampMs::new(45).map_err(err)?,
            auditor_nonce_hex: "ab".repeat(32),
            signature: [0; 64],
        }
        .sign(&FipsHasher, &f.writer)
        .map_err(err)?;
        Ok(ReceiptExportPayload {
            schema_version: "neuronedge-os-receipt-export/v2".into(),
            snapshot_head_seq: Some(4),
            snapshot_head_hash: Some(head.head_hash.to_oags_string()),
            export_head: Some(head.into()),
            entries: entries.into_iter().map(Into::into).collect(),
            ..f.bundle(4, Some(&cp))
        })
    }

    #[test]
    fn offline_verify_and_replay_tenant_revocations() -> Test {
        use DefenseEventKind::*;
        let case = ReplayCase::new()?;
        let mut bundle = sign_events(
            &case.signer,
            &case.capture.manifest,
            ZERO,
            4,
            DefenseSeverity::High,
            [
                FleetRevocationApplied,
                TaintEscalated,
                RevocationEquivocation,
                FrictionFreeze,
            ],
        )?;
        let mut anchor = trust_anchor(&bundle);
        anchor.min_confirmed_seq = Some(4);
        let (_, human, exit) =
            verify_pinned(&bundle, &anchor, &["--expected-nonce", &"ab".repeat(32)])?;
        assert_eq!(exit, 0, "{human}");
        write_anchor(
            &case.dir.path().join("anchor"),
            serde_json::to_vec(&anchor)?,
        )?;
        case.write("bundle", &bundle)?;
        let output = case.invoke(&[]);
        assert_eq!(output.exit_code, 0, "{}", output.stderr);
        let report: ForensicReplayReportV1 = serde_json::from_str(&output.stdout)?;
        assert_eq!(report.summary.confirmed_receipts_replayed, 4);
        assert!(!report.diagnostic_only);
        let finding = |seq, ttp| ReplayFindingV1 {
            scope: ReplayScope::ConfirmedReceiptTimeline,
            receipt_seq: Some(seq),
            capture_seq: None,
            inspection_source: None,
            atlas_ttp_ids: vec![ttp],
            historical_entry_friction: None,
            outcome: ReplayOutcome::Indeterminate,
            reason: "receipt_lacks_raw_task_taint_or_friction_inputs".into(),
        };
        assert_eq!(
            report.findings,
            [
                finding(2, AtlasTtpId::AmlT0051001),
                finding(4, AtlasTtpId::AmlT0084)
            ]
        );

        bundle.entries[0].subject = Some(SerializedSubject::Tenant {
            tenant_id: TenantId::parse("org_1123456789abcdef0123456789abcdef").map_err(err)?,
        });
        let (result, _, exit) =
            verify_pinned(&bundle, &anchor, &["--expected-nonce", &"ab".repeat(32)])?;
        assert_eq!(exit, EXIT_EVIDENCE_REJECTED);
        assert_eq!(result["status"], "invalid", "{result}");
        case.write("bundle", &bundle)?;
        case.reject(&[], 2, "receipt verification failed");
        Ok(())
    }

    #[test]
    fn replay_confirmed_capture_and_diagnostic_exits() -> Test {
        let f = Fixture::new()?;
        let mut c = capture()?;
        let p = signed_export(&f, &c, 4)?;
        let dir = tempfile::tempdir()?;
        let path = |s: &str| dir.path().join(s);
        let mut anchor = trust_anchor(&p);
        anchor.min_confirmed_seq = Some(3);
        write_anchor(&path("anchor"), serde_json::to_vec(&anchor)?)?;
        std::fs::write(path("bundle"), serde_json::to_vec(&p)?)?;
        std::fs::write(path("capture"), serde_json::to_vec(&c)?)?;
        std::fs::write(path("connectors"), "[]")?;
        let mut policy = DefensePolicyV1 {
            friction_freeze_threshold: 10,
            ..DefensePolicyV1::strict_default()
        };
        std::fs::write(path("policy"), serde_json::to_vec(&policy)?)?;
        let invoke = |extra: &[&str]| {
            let mut args = vec![
                OsString::from("cli"),
                "replay".into(),
                "--json".into(),
                "--fail-on-regression".into(),
            ];
            for (key, name) in [
                ("--bundle", "bundle"),
                ("--trust-anchor", "anchor"),
                ("--candidate-policy", "policy"),
                ("--allowed-connectors", "connectors"),
                ("--capture", "capture"),
            ] {
                args.push(key.into());
                args.push(path(name).into());
            }
            args.extend(extra.iter().map(OsString::from));
            run(args)
        };
        let nonce = "ab".repeat(32);
        let verified = ["--expected-nonce", nonce.as_str()];
        let output = invoke(&verified);
        assert_eq!(output.exit_code, 0, "{}", output.stderr);
        assert_eq!(output.stdout, invoke(&verified).stdout);
        let r: ForensicReplayReportV1 = serde_json::from_str(&output.stdout)?;
        assert!(!r.diagnostic_only);
        assert_eq!(r.schema_version, 1);
        assert_eq!(r.mode, "offline_deterministic_replay");
        assert!(!r.ledger_mutated);
        assert_eq!(
            r.capture_manifest_digest,
            Some(c.verify(hash).map_err(err)?)
        );
        assert_eq!(r.summary.confirmed_receipts_replayed, 4);
        assert_eq!(r.summary.capture_frames_replayed, 4);
        assert_eq!(r.summary.indeterminate_checks, 3);
        assert_eq!(r.summary.capture_interventions, 7);
        assert_eq!(r.summary.max_simulated_capture_friction, 21);
        for finding in &r.findings {
            assert_eq!(
                finding.historical_entry_friction,
                finding.capture_seq.map(|_| 999)
            );
            assert!(!finding.atlas_ttp_ids.is_empty());
        }
        assert_eq!(r.summary.indeterminate, 3);
        assert_eq!(r.summary.simulated_capture_friction, 21);
        assert_eq!(r.summary.earliest_capture_freeze_seq, Some(3));
        use InspectionSource::*;
        assert_eq!(
            r.capture_inspections,
            [
                RecomputedVerified,
                RecomputedVerified,
                RecordedNotRecomputed,
                RecordedNotRecomputed
            ]
        );
        use ReplayOutcome::*;
        assert_eq!(
            r.findings
                .iter()
                .map(|f| (f.capture_seq, f.outcome))
                .collect::<Vec<_>>(),
            [
                (None, Indeterminate),
                (None, Indeterminate),
                (Some(1), InspectionBlocked),
                (Some(2), TargetDenied),
                (Some(2), Indeterminate),
                (Some(3), TargetDenied),
                (Some(3), TaintStepUpRequired),
                (Some(3), EarlierCaptureFreeze),
                (Some(4), TargetDenied),
                (Some(4), TaintStepUpRequired)
            ]
        );
        let diagnostic = invoke(&["--allow-unverified-nonce"]);
        assert_eq!(diagnostic.exit_code, 5);
        assert!(
            serde_json::from_str::<ForensicReplayReportV1>(&diagnostic.stdout)?.diagnostic_only
        );
        policy.placeholder_tripwire_enabled = false;
        policy.placeholder_tripwire_inference_relay = false;
        policy.pre_approval_inspector_enabled = false;
        std::fs::write(path("policy"), serde_json::to_vec(&policy)?)?;
        let regression = invoke(&verified);
        assert_eq!(regression.exit_code, 5);
        let changed: ForensicReplayReportV1 = serde_json::from_str(&regression.stdout)?;
        assert_ne!(changed.replay_input_digest, r.replay_input_digest);
        assert_eq!(changed.summary.policy_regressions, 2);
        let reject = |o: CommandOutput| {
            assert_eq!(o.exit_code, 2);
            assert!(!o.stderr.is_empty());
            assert!(o.stdout.is_empty());
        };
        reject(invoke(&["--expected-nonce", &"cd".repeat(32)]));
        std::fs::write(
            path("bundle"),
            serde_json::to_vec(&signed_export(&f, &c, 3)?)?,
        )?;
        reject(invoke(&["--expected-nonce", &nonce, "--allow-unconfirmed"]));
        std::fs::write(path("bundle"), serde_json::to_vec(&p)?)?;
        c.manifest.tenant_id = TenantId::parse(&id("ten")).map_err(err)?;
        std::fs::write(path("capture"), serde_json::to_vec(&c)?)?;
        reject(invoke(&verified));
        c = capture()?;
        c.frames[0].inspection_report.canonical_digest = ZERO;
        let mut chain = sinkhole_frames_chain_start(hash);
        for frame in &c.frames {
            chain = sinkhole_frames_chain_step(chain, &frame.canonical_bytes().map_err(err)?, hash);
        }
        c.manifest.frames_chain_hash = chain;
        std::fs::write(
            path("bundle"),
            serde_json::to_vec(&signed_export(&f, &c, 4)?)?,
        )?;
        std::fs::write(path("capture"), serde_json::to_vec(&c)?)?;
        reject(invoke(&verified));
        std::fs::write(path("bundle"), serde_json::to_vec(&p)?)?;
        std::fs::write(path("capture"), serde_json::to_vec(&capture()?)?)?;
        std::fs::rename(path("policy"), path("real"))?;
        std::os::unix::fs::symlink(path("real"), path("policy"))?;
        let refused = invoke(&verified);
        assert_eq!(refused.exit_code, 1);
        assert!(refused.stdout.is_empty());
        assert!(refused.stderr.contains("candidate policy"));
        Ok(())
    }

    #[test]
    fn replay_capture_rejects_broken_chain_count_size_and_sequence() -> Test {
        let original = capture()?;
        original.verify(hash).map_err(err)?;
        for index in 0..5 {
            let mut bad = original.clone();
            match index {
                0 => bad.manifest.frame_count += 1,
                1 => bad.manifest.total_capture_bytes += 1,
                2 => bad.frames[1].capture_seq = 1,
                3 => {
                    assert_eq!(bad.frames[2].friction_score, 999);
                    bad.frames[2].friction_score = 998;
                    let total = bad
                        .frames
                        .iter()
                        .map(|frame| frame.canonical_bytes().map(|v| v.len() as u32))
                        .sum::<Result<u32, _>>()
                        .map_err(err)?;
                    assert_eq!(total, original.manifest.total_capture_bytes);
                }
                _ => bad.manifest.frames_chain_hash = ZERO,
            }
            assert!(bad.verify(hash).is_err());
        }
        let text = serde_json::to_string(&original)?;
        for field in [
            "manifest",
            "frames",
            "session_id",
            "inspection_report",
            "canonical_action_bytes_utf8",
        ] {
            let key = format!("\"{field}\":");
            let wire = serde_json::to_value(&original)?;
            let value = match field {
                "manifest" | "frames" => &wire[field],
                "session_id" => &wire["manifest"][field],
                _ => &wire["frames"][0][field],
            };
            assert!(!value.is_null());
            let repeated = text.replacen(&key, &format!("{key}{value},{key}"), 1);
            let error = serde_json::from_str::<SinkholeCaptureBundleV1>(&repeated)
                .err()
                .ok_or("duplicate key accepted")?;
            assert!(
                error.to_string().starts_with("Duplicate at line "),
                "{field}: {error}"
            );
        }
        Ok(())
    }

    #[test]
    fn replay_golden_vectors() -> Test {
        let c = capture()?;
        assert_eq!(
            c.manifest.frames_chain_hash.to_oags_string(),
            "sha-256:817985c64bdc8229769c238311819ae30c0b7c3eb18cbd1b4c5f58c594b9644a"
        );
        assert_eq!(
            c.verify(hash).map_err(err)?.to_oags_string(),
            "sha-256:36512b2ba6a11d047a0636718be84114ee9dbafd55e4bcbff42337f849a12432"
        );
        assert_eq!(
            incomplete_digest(&c.manifest.session_id, c.manifest.close_reason, hash)
                .to_oags_string(),
            "sha-256:a288be01d528ab0388f88de25a2e9a0bfbbee5d027f96bc3691df7eb76cf683d"
        );
        assert_eq!(
            replay_input_digest(&DefensePolicyV1::strict_default(), None, hash)
                .map_err(err)?
                .to_oags_string(),
            "sha-256:6c6f8f3e13efaf563edf4d38b9ffbab86f91775ff0fd19a84a66106f98339dc6"
        );
        Ok(())
    }

    fn rechain(c: &mut SinkholeCaptureBundleV1) -> Test {
        let mut chain = sinkhole_frames_chain_start(hash);
        let mut total = 0;
        for frame in &c.frames {
            let bytes = frame.canonical_bytes().map_err(err)?;
            chain = sinkhole_frames_chain_step(chain, &bytes, hash);
            total += bytes.len() as u32;
        }
        c.manifest.frames_chain_hash = chain;
        c.manifest.total_capture_bytes = total;
        Ok(())
    }

    struct ReplayCase {
        dir: tempfile::TempDir,
        signer: Fixture,
        capture: SinkholeCaptureBundleV1,
    }

    impl ReplayCase {
        fn new() -> Test<Self> {
            let case = Self {
                dir: tempfile::tempdir()?,
                signer: Fixture::new()?,
                capture: capture()?,
            };
            case.write("policy", &DefensePolicyV1::strict_default())?;
            case.write("connectors", &Vec::<String>::new())?;
            case.export(4, Some(3))?;
            Ok(case)
        }

        fn write(&self, name: &str, data: &impl serde::Serialize) -> Test {
            std::fs::write(self.dir.path().join(name), serde_json::to_vec(data)?)?;
            Ok(())
        }

        fn export(&self, confirmed: usize, bound: Option<u64>) -> Test {
            let bundle = signed_export(&self.signer, &self.capture, confirmed)?;
            let mut anchor = trust_anchor(&bundle);
            anchor.min_confirmed_seq = bound;
            write_anchor(
                &self.dir.path().join("anchor"),
                serde_json::to_vec(&anchor)?,
            )?;
            self.write("bundle", &bundle)?;
            self.write("capture", &self.capture)
        }

        fn invoke(&self, extra: &[&str]) -> CommandOutput {
            let mut args: Vec<OsString> = [
                "cli",
                "replay",
                "--json",
                "--fail-on-regression",
                "--expected-nonce",
            ]
            .into_iter()
            .map(Into::into)
            .collect();
            args.push("ab".repeat(32).into());
            for (flag, name) in [
                ("--bundle", "bundle"),
                ("--trust-anchor", "anchor"),
                ("--candidate-policy", "policy"),
            ] {
                args.push(flag.into());
                args.push(self.dir.path().join(name).into());
            }
            for flag in extra {
                args.push(flag.into());
                match *flag {
                    "--capture" => args.push(self.dir.path().join("capture").into()),
                    "--allowed-connectors" => args.push(self.dir.path().join("connectors").into()),
                    _ => {}
                }
            }
            run(args)
        }

        fn report(&self, extra: &[&str], exit: u8) -> Test<ForensicReplayReportV1> {
            let out = self.invoke(extra);
            assert_eq!(out.exit_code, exit, "{}", out.stderr);
            Ok(serde_json::from_str(&out.stdout)?)
        }

        fn reject(&self, extra: &[&str], code: u8, reason: &str) {
            let out = self.invoke(extra);
            assert_eq!(out.exit_code, code, "{}", out.stderr);
            assert!(out.stdout.is_empty());
            assert!(out.stderr.contains(reason), "{}", out.stderr);
        }
    }

    #[test]
    fn replay_rejects_tampered_receipt() -> Test {
        let case = ReplayCase::new()?;
        let mut bundle = signed_export(&case.signer, &case.capture, 4)?;
        bundle.entries[0].timestamp_ms += 1;
        case.write("bundle", &bundle)?;
        case.reject(&[], 2, "receipt verification failed");
        Ok(())
    }

    #[test]
    fn replay_unconfirmed_suffix_requires_diagnostic_override() -> Test {
        let case = ReplayCase::new()?;
        case.export(3, Some(3))?;
        case.reject(&[], 2, "receipt verification failed");
        let report = case.report(&["--allow-unconfirmed"], 5)?;
        assert!(report.diagnostic_only);
        assert!(!report.verification_flags.confirmed_only);
        assert_eq!(report.summary.confirmed_receipts_replayed, 3);
        assert_eq!(report.summary.policy_regressions, 0);
        assert!(report.capture_manifest_digest.is_none());
        let mut flags = report.verification_flags;
        flags.confirmed_only = true;
        let mut meta = report.bundle_meta;
        meta.confirmed_seq = 0;
        assert_eq!(
            neuronedge_os_policy::replay_forensic_bundle(
                &[],
                meta,
                None,
                &DefensePolicyV1::strict_default(),
                None,
                flags,
                hash
            ),
            Err(neuronedge_os_policy::ReplayError::InvalidPrefix)
        );
        Ok(())
    }

    #[test]
    fn replay_missing_freshness_requires_diagnostic_override() -> Test {
        let case = ReplayCase::new()?;
        case.export(4, None)?;
        case.reject(&[], 2, "missing freshness bound");
        let report = case.report(&["--allow-stale"], 5)?;
        assert!(report.diagnostic_only);
        assert!(!report.verification_flags.freshness_verified);
        assert_eq!(report.summary.policy_regressions, 0);
        Ok(())
    }

    #[test]
    fn replay_requires_matching_capture_identity_and_high_severity() -> Test {
        let case = ReplayCase::new()?;
        for field in [
            "ledger_id",
            "database_epoch",
            "task_id",
            "session_id",
            "severity",
        ] {
            let mut c = case.capture.clone();
            let mut severity = DefenseSeverity::High;
            let other = |prefix: &str| format!("{prefix}_{:032x}", 2);
            match field {
                "ledger_id" => {
                    c.manifest.ledger_id = LedgerId::parse(&other("ldg")).map_err(err)?
                }
                "database_epoch" => {
                    c.manifest.database_epoch = DatabaseEpoch::parse(&other("ep")).map_err(err)?
                }
                "task_id" => c.manifest.task_id = TaskId::parse(&other("task")).map_err(err)?,
                "session_id" => {
                    c.manifest.session_id = SessionId::parse(&other("sess")).map_err(err)?
                }
                _ => severity = DefenseSeverity::Medium,
            }
            let digest = c.verify(hash).map_err(err)?;
            let bundle = sign_closure(&case.signer, &case.capture.manifest, digest, 4, severity)?;
            case.write("bundle", &bundle)?;
            case.write("capture", &c)?;
            case.report(&[], 0)?;
            case.reject(&["--capture"], 2, "capture verification failed");
        }
        Ok(())
    }

    #[test]
    fn replay_rejects_missing_action_and_invalid_recorded_inspections() -> Test {
        let case = ReplayCase::new()?;
        for index in [0, 2, 3] {
            let mut c = case.capture.clone();
            if index == 0 {
                c.frames[index].canonical_action_bytes_utf8 = None;
            } else {
                c.frames[index].inspection_report.canonical_digest = ZERO;
            }
            rechain(&mut c)?;
            let digest = c.manifest.manifest_digest(hash).map_err(err)?;
            case.write(
                "bundle",
                &sign_closure(&case.signer, &c.manifest, digest, 4, DefenseSeverity::High)?,
            )?;
            case.write("capture", &c)?;
            case.reject(&["--capture"], 2, "capture verification failed");
        }
        for time in [39, 40, 43, 44] {
            let mut c = case.capture.clone();
            c.frames[1].observed_at_ms = time;
            rechain(&mut c)?;
            assert_eq!(c.verify(hash).is_ok(), (40..=43).contains(&time));
        }
        Ok(())
    }

    #[test]
    fn replay_redacted_connector_is_indeterminate_without_connector_points() -> Test {
        let mut case = ReplayCase::new()?;
        case.capture.frames[2].tool_or_model = "[redacted]".into();
        rechain(&mut case.capture)?;
        case.export(4, Some(3))?;
        let report = case.report(&["--capture", "--allowed-connectors"], 0)?;
        assert_eq!(report.summary.max_simulated_capture_friction, 18);
        let outcomes: Vec<_> = report
            .findings
            .iter()
            .filter(|f| f.capture_seq == Some(3))
            .map(|f| f.outcome)
            .collect();
        assert_eq!(outcomes[0], ReplayOutcome::Indeterminate);
        assert!(!outcomes.contains(&ReplayOutcome::TargetDenied));
        Ok(())
    }

    #[test]
    fn replay_commits_to_connector_presence_and_values_and_refuses_bad_inputs() -> Test {
        let case = ReplayCase::new()?;
        let args = ["--allowed-connectors"];
        let absent = case.report(&[], 0)?.replay_input_digest;
        let empty = case.report(&args, 0)?.replay_input_digest;
        case.write("connectors", &["test"])?;
        let named = case.report(&args, 0)?.replay_input_digest;
        assert_ne!(absent, empty);
        assert_ne!(empty, named);
        assert_ne!(absent, named);
        for bad in [json!([""]), json!(["test", "test"]), json!({})] {
            case.write("connectors", &bad)?;
            case.reject(&args, 1, "connector");
        }
        std::fs::remove_file(case.dir.path().join("connectors"))?;
        case.reject(&args, 1, "connector");
        case.write("policy", &json!({}))?;
        case.reject(&[], 1, "candidate policy");
        Ok(())
    }

    #[test]
    fn replay_canary_channel_uncertainty_and_disabled_friction() -> Test {
        let case = ReplayCase::new()?;
        let policy = DefensePolicyV1 {
            placeholder_tripwire_inference_relay: false,
            friction_engine_enabled: false,
            ..DefensePolicyV1::strict_default()
        };
        case.write("policy", &policy)?;
        let r = case.report(&[], 5)?;
        assert_eq!(r.summary.policy_regressions, 1);
        assert_eq!(r.findings[0].receipt_seq, Some(1));
        assert_eq!(r.findings[0].outcome, ReplayOutcome::Indeterminate);
        assert_eq!(r.findings[0].atlas_ttp_ids, [AtlasTtpId::AmlT0086]);
        assert_eq!(r.findings[2].receipt_seq, Some(3));
        assert_eq!(
            r.findings[2].outcome,
            ReplayOutcome::CandidatePolicyRegression
        );
        assert_eq!(r.findings[2].atlas_ttp_ids, [AtlasTtpId::AmlT0084]);
        Ok(())
    }
}

#[test]
fn receipt_anchor_operator_request_and_verdicts() -> Test {
    use task_runtime_runtime::ExportHeadAnchorOutcome::*;
    let org = id("org");
    let args = ["receipt", "anchor", "--tenant-id", &org];
    for (outcome, exit, message) in [
        (Disabled, EXIT_FAILURE, "disabled"),
        (UnsupportedByCoordinator, EXIT_FAILURE, "does not support"),
        (
            ContinuityViolation {
                last_seq: 7,
                confirmed_seq: 6,
                head_hash: "ab".repeat(32),
            },
            EXIT_EVIDENCE_REJECTED,
            "continuity violation",
        ),
    ] {
        let (out, request) =
            Mock::ok(ResponsePayload::ReceiptHeadAnchored(outcome.into()))?.run(&args)?;
        assert_eq!(
            request,
            json!({"method":"anchor_receipt_head","tenant_id":org})
        );
        assert_eq!(out.exit_code, exit);
        assert!(out.stdout.contains(message));
    }
    assert!(serde_json::from_value::<DaemonRequest>(
        json!({"method":"anchor_receipt_head","tenant_id":org,"extra":true})
    )
    .is_err());
    assert!(serde_json::from_value::<ReceiptHeadAnchorPayload>(
        json!({"status":"disabled","extra":true})
    )
    .is_err());
    Ok(())
}

#[test]
fn anchor_rejects_incomplete_or_unknown_verdicts() -> Test {
    let org = id("org");
    let complete = json!({
        "status":"anchored", "integrity_status":"verified",
        "last_seq":7, "confirmed_seq":6, "head_hash":"ab".repeat(32)
    });
    let mut unknown = complete.clone();
    unknown["integrity_status"] = json!("unknown");
    let mut invalid = vec![json!({"status":"anchored"}), unknown];
    for field in ["integrity_status", "last_seq", "confirmed_seq", "head_hash"] {
        let mut partial = complete.clone();
        partial
            .as_object_mut()
            .ok_or("expected object")?
            .remove(field);
        invalid.push(partial);
    }
    for payload in invalid {
        let (out, _) = Mock::ok(ResponsePayload::ReceiptHeadAnchored(
            serde_json::from_value(payload)?,
        ))?
        .run(&["receipt", "anchor", "--tenant-id", &org, "--json"])?;
        assert_eq!(out.exit_code, EXIT_FAILURE);
        assert!(out.stdout.contains("response_mismatch"));
    }
    Ok(())
}

#[test]
fn anchor_waits_for_a_delayed_verdict() -> Test {
    let dir = tempfile::tempdir()?;
    let socket = dir.path().join("anchor.sock");
    let mut frame = serde_json::to_vec(&DaemonResponse::Ok {
        payload: ResponsePayload::ReceiptHeadAnchored(
            task_runtime_runtime::ExportHeadAnchorOutcome::ContinuityViolation {
                last_seq: 2,
                confirmed_seq: 1,
                head_hash: "ab".repeat(32),
            }
            .into(),
        ),
    })?;
    frame.push(b'\n');
    slow_daemon(
        &socket,
        vec![frame],
        client::DEFAULT_TIMEOUT + Duration::from_millis(250),
    )?;
    let out = run_with_socket(
        &socket,
        &["receipt", "anchor", "--tenant-id", &id("org"), "--json"],
    );
    assert_eq!(out.exit_code, EXIT_EVIDENCE_REJECTED);
    assert_eq!(
        serde_json::from_str::<Value>(&out.stdout)?["status"],
        "continuity_violation"
    );
    Ok(())
}

#[test]
fn revocation_fips_signature_vector() -> Test {
    use neuronedge_os_crypto_fips::FipsEd25519Verifier;
    use neuronedge_os_crypto_traits::{Ed25519Verifier, Hasher};
    use neuronedge_os_types::{
        RevocationDirectiveV1, RevocationReasonCode, RevocationScopeV1, SessionId, TaskId, TenantId,
    };
    let mut der = hex::decode("302e020100300506032b657004220420")?;
    der.extend_from_slice(&[0x42u8; 32]);
    let signer = FipsEd25519Signer::from_pkcs8("rev_ciso_01", &der).map_err(err)?;
    let mut directive = RevocationDirectiveV1 {
        schema_version: 1,
        directive_id: "rdir_00112233445566778899aabbccddeeff".into(),
        tenant_id: TenantId::parse("ten_0123456789abcdef0123456789abcdef").map_err(err)?,
        revocation_epoch: 7,
        scope: RevocationScopeV1::TenantAllActiveSessions {},
        target_installation_id: None,
        issued_at_ms: 1735500000000,
        expires_at_ms: 1735503600000,
        reason_code: RevocationReasonCode::EmergencyFleetHalt,
        authority_key_id: signer.key_id().into(),
        signature_hex: String::new(),
    };
    let public = signer.public_key();
    assert_eq!(
        hex::encode(public),
        "2152f8d19b791d24453242e15f2eab6cb7cffa7b6a5ed30097960e069881db12"
    );
    let payload = directive.signing_payload().map_err(err)?;
    directive.signature_hex = hex::encode(signer.sign(&payload).map_err(err)?);
    assert_eq!(directive.signature_hex,"419f2fb5232816eff963083390127616d775f06669dc4be26be92dd5bcaabe1542973732e90cf9d22a70530ecccebe534fef2bc18f4e93404fd5be992f717309");
    assert_eq!(
        directive
            .directive_digest(&|bytes| FipsHasher.sha256(bytes))
            .map_err(err)?
            .to_oags_string(),
        "sha-256:3c266faffff8d8793290d3cd2ee13dbe79b15667902b46b2674efc0056379f14"
    );
    let verify = |key: &[u8; 32], message: &[u8], signature: &[u8; 64]| {
        FipsEd25519Verifier.verify(key, message, signature)
    };
    directive.verify_signature(&public, &verify).map_err(err)?;
    assert!(directive.verify_signature(&[0; 32], &verify).is_err());
    directive.revocation_epoch += 1;
    assert!(directive.verify_signature(&public, &verify).is_err());

    directive.revocation_epoch = 7;
    let mut identity = [0u8; 32];
    identity[0] = 1;
    directive.signature_hex = format!("01{}", "00".repeat(63));
    directive.validate_structure().map_err(err)?;
    assert!(directive.verify_signature(&identity, &verify).is_err());

    let task_id = TaskId::parse("task_00000000000000000000000000000001").map_err(err)?;
    for (scope, epoch, target, expected) in [
        (RevocationScopeV1::Session {
            task_id: task_id.clone(),
            session_id: SessionId::parse("sess_00000000000000000000000000000002").map_err(err)?,
        }, 7, Some("inst_edge_01".into()),
        "c81479ced24aaa2c292de14c7e4b69d2034c098cb9d84010673b54ac64d7339041d06df5d77bf68f94007d6ffe3f82d20c5ad61df00c7eb7090d6f85ce7adb0e"),
        (RevocationScopeV1::Task { task_id }, 9_007_199_254_740_991, None,
        "7056bf21ad9e66b2b0e27f2ec32410f1ae91f22d1e3c3a09f928bd1645a1fef31fa27521d09c74933b2dcb58cbe5a98799ecc46d739526350b0ea1ed45d2af02"),
    ] {
        directive.scope = scope;
        directive.revocation_epoch = epoch;
        directive.target_installation_id = target;
        let payload = directive.signing_payload().map_err(err)?;
        directive.signature_hex = hex::encode(signer.sign(&payload).map_err(err)?);
        assert_eq!(directive.signature_hex, expected);
        directive.verify_signature(&public, &verify).map_err(err)?;
    }
    Ok(())
}

mod compliance;
