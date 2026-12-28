//! Relay opaque commands between two supervisor-provisioned Unix sockets.
#![forbid(unsafe_code)]
#![deny(missing_docs)]
use neuronedge_os_actuation_ros::{ActuationRosBridge, RouterPeerHandle};
use std::{os::unix::net::UnixStream, process::ExitCode};

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args_os().skip(1);
    let host = UnixStream::connect(args.next().ok_or("missing host socket")?)?;
    let router = UnixStream::connect(args.next().ok_or("missing router socket")?)?;
    #[cfg(target_os = "linux")]
    {
        use neuronedge_os_sandbox::{apply_daemon_confinement, ConfinementPolicy};
        use std::os::fd::AsRawFd;
        apply_daemon_confinement(&ConfinementPolicy {
            expected_uid: rustix::process::geteuid().as_raw(),
            expected_gid: rustix::process::getegid().as_raw(),
            // The production unit declares no supplementary groups.
            allowed_supplementary_gids: args
                .map(|arg| {
                    arg.to_str()
                        .and_then(|s| s.strip_prefix("--allow-gid="))
                        .and_then(|s| s.parse::<u32>().ok())
                        .ok_or("invalid group")
                })
                .collect::<Result<_, _>>()?,
            allowed_fds: [0, 1, 2, host.as_raw_fd() as u32, router.as_raw_fd() as u32].into(),
            ..Default::default()
        })
        .map_err(|_| "relay confinement failed")?;
    }
    let bridge = ActuationRosBridge::new(RouterPeerHandle::receive(router)?);
    bridge.serve(host)?;
    Ok(())
}
fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => ExitCode::FAILURE,
    }
}
