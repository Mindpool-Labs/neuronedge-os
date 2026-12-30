//! Confined sensor quality classifier.
#![forbid(unsafe_code)]
#![deny(missing_docs)]
use neuronedge_os_sensor_ingest::serve;
use std::io;
pub(crate) fn main() {
    use neuronedge_os_sandbox::*;
    let mut args = std::env::args();
    args.next();
    let mut groups = std::collections::BTreeSet::new();
    let (mut uid, mut primary) = (None, None);
    while let Some(flag) = args.next() {
        let Some(gid) = args.next().and_then(|v| v.parse::<u32>().ok()) else {
            std::process::exit(1)
        };
        if gid == u32::MAX {
            std::process::exit(1);
        }
        match flag.as_str() {
            "--allow-gid" => {
                groups.insert(gid);
            }
            "--expected-uid" if uid.is_none() => uid = Some(gid),
            "--expected-gid" if primary.is_none() => primary = Some(gid),
            _ => std::process::exit(1),
        }
    }
    let policy = ConfinementPolicy {
        allowed_supplementary_gids: groups,
        expected_uid: uid.unwrap_or_else(|| rustix::process::getuid().as_raw()),
        expected_gid: primary.unwrap_or_else(|| rustix::process::getgid().as_raw()),
        ..Default::default()
    };
    if std::env::vars_os().next().is_some() || apply_minimal_pipe_confinement(&policy).is_err() {
        std::process::exit(1)
    }
    let status = i32::from(serve(io::stdin().lock(), io::stdout().lock()).is_err());
    #[cfg(target_os = "linux")]
    exit_confined(status);
    #[cfg(not(target_os = "linux"))]
    std::process::exit(status);
}
