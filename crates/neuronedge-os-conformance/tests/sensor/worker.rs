//! Linux pack entry point and single-threaded daemon confinement fixture.
#![forbid(unsafe_code)]
#![deny(missing_docs)]
#[cfg(target_os = "linux")]
#[path = "../../../neuronedge-os-sensor-ingest/src/main.rs"]
mod worker;
#[cfg(target_os = "linux")]
mod fixture {
    use neuronedge_osd::{NeuronEdgeOsDaemon, NeuronEdgeOsDaemonConfig};
    use std::path::Path;

    use neuronedge_os_crypto_fips::FipsHasher;
    use neuronedge_os_crypto_traits::Hasher;
    use neuronedge_os_sandbox::launcher;
    use neuronedge_os_sensor_ingest::*;
    use neuronedge_os_types::Sha256Digest;
    pub(super) fn run() -> Result<(), Box<dyn std::error::Error>> {
        let args: Vec<_> = std::env::args().collect();
        match args.get(1).map(String::as_str) {
            Some("--sensor-launcher") => {
                let pin = Sha256Digest::parse_oags(&args[3]).map_err(|_| "invalid pin")?;
                launcher::serve_sensor(Path::new(&args[2]), |b| {
                    FipsHasher.sha256(b) == *pin.as_bytes()
                })?;
            }
            Some("--confined") => {
                let root = Path::new(&args[2]);
                let config = NeuronEdgeOsDaemonConfig::load(&root.join("config"))?;
                let daemon = NeuronEdgeOsDaemon::start(config)?;
                assert!(daemon.confinement_report().landlock_active());
                assert!(daemon.confinement_report().seccomp_active());
                let host = daemon.capability_host();
                let pack = "cap-sensor-ingest";
                host.enable(pack, None)?;
                let mut s = daemon.sensor_ingest(std::io::sink())?;
                let frame = LocalSensorFrame::new(SensorModality::VisionFrame, 1, 1, 1, vec![1])?;
                assert_eq!(s.ingest(&frame, 1)?.alert_class, SensorAlertClass::Nominal);
                let pid =
                    rustix::process::Pid::from_raw(s.worker_id().ok_or("missing worker")? as i32)
                        .ok_or("invalid PID")?;
                rustix::process::test_kill_process(pid)?;
                host.disable(pack)?;
                assert_eq!(
                    rustix::process::test_kill_process(pid),
                    Err(rustix::io::Errno::SRCH)
                );
                assert!(s.ingest(&frame, 2).is_err());
            }
            _ => super::worker::main(),
        }
        Ok(())
    }
}
fn main() -> Result<(), Box<dyn std::error::Error>> {
    #[cfg(target_os = "linux")]
    return fixture::run();
    #[cfg(not(target_os = "linux"))]
    std::process::exit(1);
}
