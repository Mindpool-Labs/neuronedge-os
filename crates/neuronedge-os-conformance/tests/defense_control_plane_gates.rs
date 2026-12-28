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
            .arg("--defense-control-plane")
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
        log.contains(&format!("test defense_control_plane::{name} ... ok")),
        "{log}"
    );
    assert!(*success, "{log}");
}
#[test]
fn dual_socket_authorization() {
    gate("dual_socket_authorization")
}
#[test]
fn emergency_drain() {
    gate("emergency_drain")
}
#[test]
fn atomic_dispatch() {
    gate("atomic_dispatch")
}
#[test]
fn crash_and_restore() {
    gate("crash_and_restore")
}
#[test]
fn signed_operator_evidence() {
    gate("signed_operator_evidence")
}

#[test]
fn clean_close_preserves_capacity() {
    gate("clean_close_preserves_capacity")
}

#[test]
fn lane_cleanup_failure_reports_draining() {
    gate("lane_cleanup_failure_reports_draining")
}

#[test]
fn sqlite_busy_still_stops_and_drains() {
    gate("sqlite_busy_still_stops_and_drains")
}

#[test]
fn motion_ownership_survives_clean_close() {
    gate("motion_ownership_survives_clean_close")
}

#[test]
fn unreadable_session_store_still_drains() {
    gate("unreadable_session_store_still_drains")
}
