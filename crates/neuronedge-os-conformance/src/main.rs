//! Offline vector runner and single-process daemon fixture for the integration suite.
#![forbid(unsafe_code)]
#![deny(missing_docs)]

use neuronedge_osd::{NeuronEdgeOsDaemon, NeuronEdgeOsDaemonConfig, UnixSocketServer};
use std::{
    io::{self, Read, Write},
    path::Path,
    sync::Arc,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let command = std::env::args_os().nth(1);
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    if command.as_deref() == Some("--probe-fd".as_ref()) {
        use neuronedge_os_sandbox::{apply_daemon_confinement, SandboxError};
        use std::os::fd::AsRawFd;
        let config = NeuronEdgeOsDaemonConfig::load(Path::new("config"))?;
        let extra = std::fs::File::open("config")?;
        let fd = u32::try_from(extra.as_raw_fd())?;
        return match apply_daemon_confinement(&config.confinement_policy) {
            Err(SandboxError::UndeclaredOpenFds(fds)) if fds.contains(&fd) => Ok(()),
            _ => Err("descriptor audit did not identify the open file".into()),
        };
    }
    if command.as_deref() == Some("--fixture-daemon".as_ref()) {
        // Linux audits the descriptor set and thread count before Tokio starts.
        let config = NeuronEdgeOsDaemonConfig::load(Path::new("config"))?;
        let daemon = Arc::new(NeuronEdgeOsDaemon::start(config)?);
        let executor = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        executor.block_on(async {
            let server = UnixSocketServer::bind(&std::env::current_dir()?.join("ipc"), false)?;
            let mut stdout = io::stdout().lock();
            stdout.write_all(b"ready\n")?;
            stdout.flush()?;
            server
                .serve(daemon, async {
                    // The parent closes the pipe after its last response, even on failure.
                    let _ = tokio::task::spawn_blocking(|| io::stdin().read(&mut [0])).await;
                })
                .await
        })?;
        return Ok(());
    }
    let status = neuronedge_os_crypto_fips::startup_self_test(neuronedge_os_conformance::policy())?;
    neuronedge_os_conformance::verify_oags()?;
    neuronedge_os_conformance::verify_oips()?;
    println!("OAGS and OIPS vectors passed. {}", status.label());
    Ok(())
}
