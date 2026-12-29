//! Run the isolated daemon fixture with real storage, hardware challenges and CLI.
#![forbid(unsafe_code)]
use std::{path::Path, process::Command};
#[test]
fn sinkhole_and_replay_gates() -> std::io::Result<()> {
    let output = Command::new("python3")
        .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("../neuronedge-osd/src/test_permit_tls.py"))
        .arg("--sinkhole")
        .output()?;
    let log = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "{log}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    for name in [
        "authority_and_fallback",
        "receipt_anchor_consent_and_scope",
        "receipt_anchor_verdicts",
        "sinkhole_telemetry_negotiation",
        "capture_and_replay",
        "terminal_limits",
        "concurrent_close_and_quota",
        "restart",
        "deadline_and_race",
        "defense_races",
        "escaped_capture_and_duplicate_engagement",
        "shared_quota_and_disable",
        "reserved_escalation",
        "settlement_and_projections",
        "fallback_and_retry",
        "published_bundle_retry",
        #[cfg(target_os = "macos")]
        "production_refusal",
    ] {
        assert!(
            log.contains(&format!(
                "test defense_control_plane::sinkhole::{name} ... ok"
            )),
            "{log}"
        )
    }
    Ok(())
}
