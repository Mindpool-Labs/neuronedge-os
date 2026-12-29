use crate::{emit, input, self_test, verify, CliError, EXIT_POLICY_REGRESSION};
use neuronedge_os_crypto_fips::FipsHasher;
use neuronedge_os_crypto_traits::Hasher;
use neuronedge_os_policy::{replay_forensic_bundle, ReplayError};
use neuronedge_os_types::{
    ForensicReplayReportV1, ReplayBundleMeta, ReplayVerificationFlags, Sha256Digest,
};
use std::{collections::BTreeSet, path::PathBuf};

#[derive(clap::Args)]
pub(super) struct ReplayArgs {
    /// Complete receipt export.
    #[arg(long)]
    bundle: PathBuf,
    /// Independently pinned ledger identity and keys.
    #[arg(long)]
    trust_anchor: PathBuf,
    /// Expected challenge in lowercase hexadecimal.
    #[arg(long, conflicts_with = "allow_unverified_nonce")]
    expected_nonce: Option<String>,
    /// Permit a diagnostic report without a verified challenge.
    #[arg(long)]
    allow_unverified_nonce: bool,
    /// Ignore the unconfirmed suffix after verifying the full chain.
    #[arg(long)]
    allow_unconfirmed: bool,
    /// Permit an anchor without a freshness bound.
    #[arg(long)]
    allow_stale: bool,
    /// Candidate defense policy JSON.
    #[arg(long)]
    candidate_policy: PathBuf,
    /// JSON array of connector names.
    #[arg(long)]
    allowed_connectors: Option<PathBuf>,
    /// Capture bundle authenticated by a confirmed closure.
    #[arg(long)]
    capture: Option<PathBuf>,
    /// Exit with code 5 for a regression or a diagnostic report.
    #[arg(long)]
    fail_on_regression: bool,
    /// Print JSON.
    #[arg(long)]
    pub(super) json: bool,
}

fn replay(args: &ReplayArgs) -> Result<ForensicReplayReportV1, CliError> {
    use CliError::{ReplayEvidence as Evidence, ReplayInput as Input};
    let status = self_test().map_err(|_| Input("cryptographic startup check failed"))?;
    let anchor = input::read_anchor_json(&args.trust_anchor, verify::MAX_TRUST_ANCHOR_BYTES)
        .map_err(|_| Evidence("trust anchor unreadable or invalid"))?;
    let payload = input::read_json(&args.bundle, verify::MAX_BUNDLE_BYTES)
        .map_err(|_| Evidence("receipt bundle unreadable or invalid"))?;
    let mut verified = None;
    let checks = verify::verify_and_retain(
        status,
        &payload,
        verify::Trust::Pinned(&anchor),
        args.expected_nonce.as_deref(),
        args.allow_unverified_nonce,
        &mut verified,
    );
    if checks.exit_code(!args.allow_unconfirmed) != 0 {
        return Err(Evidence("receipt verification failed"));
    }
    if !checks.freshness_checked && !args.allow_stale {
        return Err(Evidence("missing freshness bound"));
    }
    let bundle = verified.ok_or(Evidence("missing verified bundle"))?;
    let confirmed_seq = checks.confirmed_checkpoint_seq.unwrap_or(0);
    let meta = ReplayBundleMeta {
        ledger_id: bundle.ledger,
        database_epoch: bundle.epoch,
        total_entries: payload.total_entries,
        confirmed_seq,
        head_hash: bundle
            .entries
            .last()
            .map_or(Sha256Digest::from_bytes([0; 32]), |e| e.entry_hash()),
    };
    let flags = ReplayVerificationFlags {
        nonce_verified: checks.nonce_checked,
        confirmed_only: checks.unconfirmed_suffix_count == 0,
        freshness_verified: checks.freshness_checked,
    };
    let policy = input::read_json(&args.candidate_policy, 64 * 1024)
        .map_err(|_| Input("candidate policy unreadable or invalid"))?;
    let connectors = args
        .allowed_connectors
        .as_deref()
        .map(|path| {
            let names: Vec<String> = input::read_json(path, 64 * 1024)
                .map_err(|_| Input("connector list unreadable or invalid"))?;
            let mut set = BTreeSet::new();
            for name in names {
                if name.trim().is_empty() || !set.insert(name) {
                    return Err(Input("empty or duplicate connector name"));
                }
            }
            Ok(set)
        })
        .transpose()?;
    let capture = args
        .capture
        .as_deref()
        .map(|path| input::read_capture_json(path, 2 * 1024 * 1024))
        .transpose()
        .map_err(|_| Evidence("capture unreadable or invalid"))?;
    let prefix = bundle
        .entries
        .get(..usize::try_from(confirmed_seq).map_err(|_| Evidence("invalid prefix length"))?)
        .ok_or(Evidence("missing confirmed prefix"))?;
    replay_forensic_bundle(
        prefix,
        meta,
        capture.as_ref(),
        &policy,
        connectors.as_ref(),
        flags,
        |bytes| FipsHasher.sha256(bytes),
    )
    .map_err(|error| match error {
        ReplayError::InvalidCandidate => Input("invalid candidate policy"),
        ReplayError::InvalidPrefix => Evidence("invalid confirmed prefix"),
        ReplayError::CaptureTampered => Evidence("capture verification failed"),
    })
}

pub(super) fn run(args: ReplayArgs) -> Result<(String, u8), CliError> {
    let report = replay(&args)?;
    let exit = if args.fail_on_regression
        && (report.summary.policy_regressions > 0 || report.diagnostic_only)
    {
        EXIT_POLICY_REGRESSION
    } else {
        0
    };
    Ok((emit(args.json, &report, human)?, exit))
}

fn human(r: &ForensicReplayReportV1) -> String {
    use std::fmt::Write;
    let s = &r.summary;
    let mut text = format!(
        "Confirmed through receipt {} of {}\nDiagnostic only: {}\nPolicy regressions: {}\nIndeterminate: {}\nSimulated capture friction: {}\n",
        s.confirmed_receipts_replayed, r.bundle_meta.total_entries, r.diagnostic_only,
        s.policy_regressions, s.indeterminate_checks, s.max_simulated_capture_friction
    );
    for f in &r.findings {
        let position = f.receipt_seq.or(f.capture_seq.map(u64::from)).unwrap_or(0);
        let _ = writeln!(
            text,
            "{} #{} {} ({})",
            f.scope.wire(),
            position,
            f.outcome.wire(),
            f.reason
        );
    }
    text
}
