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
            .arg("--defense-taint")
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
        log.contains(&format!("test defense_control_plane::taint::{name} ... ok")),
        "{log}"
    );
    assert!(*success, "{log}");
}
#[test]
fn tripwire_and_denial() {
    gate("tripwire_and_denial")
}
#[test]
fn taint_and_approval() {
    gate("taint_and_approval")
}
#[test]
fn tenant_policy() {
    gate("tenant_policy")
}

#[test]
fn linked_owners_and_sessionless_quarantine() {
    gate("linked_owners_and_sessionless_quarantine")
}
#[test]
fn pins_and_workspace_lifecycle() {
    gate("pins_and_workspace_lifecycle")
}
