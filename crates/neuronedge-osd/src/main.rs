//! Run the hardened local authority.
#![forbid(unsafe_code)]
#![deny(missing_docs)]
use clap::Parser;
use neuronedge_osd::{DaemonError, DualSocketServer, NeuronEdgeOsDaemon, NeuronEdgeOsDaemonConfig};
use std::{path::PathBuf, sync::Arc};
use tokio::signal::unix::{signal, SignalKind};
#[derive(Parser)]
struct Args {
    /// Trusted daemon JSON settings.
    #[arg(long)]
    config: PathBuf,
    #[arg(long,alias="socket",default_value=neuronedge_osd::DEFAULT_OPERATOR_SOCKET_PATH)]
    operator_socket: PathBuf,
    #[arg(long,default_value=neuronedge_osd::DEFAULT_AGENT_SOCKET_PATH)]
    agent_socket: PathBuf,
}
struct Wipe;
impl Drop for Wipe {
    fn drop(&mut self) {
        neuronedge_os_egress::SecretRegistry::global().wipe_all()
    }
}
fn main() -> Result<(), DaemonError> {
    use rustix::process::{self, Resource, Rlimit};
    process::setrlimit(
        Resource::Core,
        Rlimit {
            current: Some(0),
            maximum: Some(0),
        },
    )
    .map_err(std::io::Error::from)?;
    #[cfg(target_os = "linux")]
    process::set_dumpable_behavior(process::DumpableBehavior::NotDumpable)
        .map_err(std::io::Error::from)?;
    #[cfg(target_os = "linux")]
    if let Some(mode @ ("--template-launcher" | "--sensor-launcher")) =
        std::env::args().nth(1).as_deref()
    {
        use neuronedge_os_crypto_traits::Hasher;
        let path = PathBuf::from(std::env::args_os().nth(2).ok_or(DaemonError::Denied)?);
        let pin = neuronedge_os_types::Sha256Digest::parse_oags(
            &std::env::args().nth(3).ok_or(DaemonError::Denied)?,
        )
        .map_err(|_| DaemonError::Denied)?;
        if mode == "--sensor-launcher" {
            return Ok(neuronedge_os_sandbox::launcher::serve_sensor(
                &path,
                |bytes| neuronedge_os_crypto_fips::FipsHasher.sha256(bytes) == *pin.as_bytes(),
            )?);
        }
        return Ok(neuronedge_os_sandbox::launcher::serve(&path, |bytes| {
            neuronedge_os_crypto_fips::FipsHasher.sha256(bytes) == *pin.as_bytes()
        })?);
    }
    let args = Args::parse();
    let _wipe = Wipe;
    let daemon = Arc::new(NeuronEdgeOsDaemon::start(NeuronEdgeOsDaemonConfig::load(
        &args.config,
    )?)?);
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .init();
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?
        .block_on(async move {
            let mut interrupt = signal(SignalKind::interrupt())?;
            let mut terminate = signal(SignalKind::terminate())?;
            let mut hangup = signal(SignalKind::hangup())?;
            let mut quit = signal(SignalKind::quit())?;
            let server = DualSocketServer::bind(&args.operator_socket, &args.agent_socket)?;
            let ticker = tokio::spawn(tick(daemon.runtime().clone()));
            let coordinator = tokio::spawn(coordinate(daemon.runtime().clone()));
            server
                .serve(daemon.clone(), async move {
                    tokio::select! {
                        _ = interrupt.recv() => {},
                        _ = terminate.recv() => {},
                        _ = hangup.recv() => {},
                        _ = quit.recv() => {},
                    }
                })
                .await?;
            ticker.abort();
            coordinator.abort();
            daemon.drain_tripwire_events().await?;
            Ok(())
        })
}

async fn tick(runtime: task_runtime_runtime::runtime::Runtime) {
    let mut interval = tokio::time::interval(std::time::Duration::from_secs(1));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        interval.tick().await;
        if let Err(e) = runtime.lease_tick() {
            tracing::warn!(reason=%e.reason_code,"lease tick failed");
        }
        if let Err(e) = runtime.authority_tick().await {
            tracing::warn!(reason=%e.reason_code,"authority tick failed");
        }
        if let Err(e) = runtime.lifecycle_poll().await {
            tracing::warn!(reason=%e.reason_code,"lifecycle poll failed");
        }
    }
}

// Remote timeouts must never delay local lease expiry.
async fn coordinate(runtime: task_runtime_runtime::runtime::Runtime) {
    let Ok(service) = runtime.coordinator() else {
        return;
    };
    let p = task_runtime_runtime::runtime::Principal {
        uid: rustix::process::geteuid().as_raw(),
    };
    loop {
        if let Err(e) = service.poll_once(&p).await {
            tracing::warn!(reason=%e.reason_code,"coordinator poll failed");
        }
        if let Err(e) = service.flush_projections(&p).await {
            tracing::warn!(reason=%e.reason_code,"projection flush failed");
        }
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    }
}
