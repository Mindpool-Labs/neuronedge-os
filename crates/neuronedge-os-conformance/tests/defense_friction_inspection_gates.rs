//! Run the real broker and daemon in the existing isolated loopback test build.
//! The broker's test transport is unavailable to production dependencies.
#![forbid(unsafe_code)]
use std::{path::Path, process::Command, sync::OnceLock};

fn gate(name: &str) {
    static RUN: OnceLock<(bool, String)> = OnceLock::new();
    let (success, log) = RUN.get_or_init(|| {
        let script =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../neuronedge-osd/src/test_permit_tls.py");
        match Command::new("python3")
            .arg(script)
            .arg("--friction")
            .output()
        {
            Ok(o) => (
                o.status.success(),
                format!(
                    "{}\n{}",
                    String::from_utf8_lossy(&o.stdout),
                    String::from_utf8_lossy(&o.stderr)
                ),
            ),
            Err(e) => (false, e.to_string()),
        }
    });
    assert!(
        log.contains(&format!(
            "test defense_control_plane::taint::friction::{name} ... ok"
        )),
        "{log}"
    );
    assert!(*success, "{log}");
}
#[test]
fn durable_and_burst() {
    gate("durable_and_burst")
}
#[test]
fn capacity_and_checkpoint() {
    gate("capacity_and_checkpoint")
}
#[test]
fn entropy_and_echo() {
    gate("entropy_and_echo")
}
#[test]
fn inspection_signatures() {
    gate("inspection_signatures")
}
#[test]
fn telemetry_consent() {
    gate("telemetry_consent")
}
#[test]
fn agent_opacity() {
    gate("agent_opacity")
}
#[test]
fn slow_probes_survive_restart() {
    gate("slow_probes_survive_restart")
}
#[test]
fn recovery_and_tightening() {
    gate("recovery_and_tightening")
}
#[test]
fn mutation_and_write_retry() {
    gate("mutation_and_write_retry")
}
#[test]
fn tightening_with_offline_checkpoint() {
    gate("tightening_with_offline_checkpoint")
}
#[test]
fn sibling_taint_commits_while_send_drains() {
    gate("sibling_taint_commits_while_send_drains")
}
