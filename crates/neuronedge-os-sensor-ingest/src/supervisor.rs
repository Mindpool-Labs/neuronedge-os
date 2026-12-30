use crate::storage;
use neuronedge_os_types::Sha256Digest;
use std::{
    fs::File,
    io::{self, Read},
    os::unix::net::UnixStream,
    path::{Path, PathBuf},
    sync::{Mutex, Weak},
};

/// Atomic subscription to an enabled, signed installation.
pub trait CapabilityGate {
    /// Check all admission flags and register cancellation under the same lock.
    fn subscribe(&self, worker: Weak<WorkerControl>) -> Option<(PathBuf, Sha256Digest)>;
}

#[derive(Debug, Default)]
struct Process {
    revoked: bool,
    child: Option<PendingWorker>,
}
#[derive(Debug)]
struct PendingWorker {
    status: UnixStream,
    pid: [u8; 4],
    received: usize,
    reaped: bool,
}
impl PendingWorker {
    #[cfg(target_os = "linux")]
    fn new(status: UnixStream) -> Self {
        Self {
            status,
            pid: [0; 4],
            received: 0,
            reaped: false,
        }
    }
    // Retain partial acknowledgements across timeouts and cancellation retries.
    fn read_pid(&mut self) -> io::Result<u32> {
        while self.received < self.pid.len() {
            let n = self.status.read(&mut self.pid[self.received..])?;
            if n == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            self.received += n;
        }
        Ok(u32::from_be_bytes(self.pid))
    }
    fn cancel(&mut self) -> io::Result<()> {
        self.status.shutdown(std::net::Shutdown::Write)?;
        let mut byte = [0];
        if self.read_pid()? != 0 && !self.reaped {
            self.status.read_exact(&mut byte)?;
            if byte[0] != b'R' {
                return Err(io::ErrorKind::InvalidData.into());
            }
            self.reaped = true;
        }
        if self.status.read(&mut byte)? != 0 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(())
    }
}
/// Revocable handle, independent of the blocking pipe exchange.
#[derive(Debug, Default)]
pub struct WorkerControl {
    process: Mutex<Process>,
    publication: Mutex<()>,
}
impl WorkerControl {
    /// Wait for an already admitted publication after revocation, outside the registry lock.
    pub fn drain(&self) {
        drop(self.publication.lock().unwrap_or_else(|e| e.into_inner()));
    }
    /// Prevent future launch and kill and reap any existing child.
    pub fn revoke(&self) -> io::Result<()> {
        let mut state = self.process.lock().unwrap_or_else(|e| e.into_inner());
        state.revoked = true;
        if let Some(worker) = &mut state.child {
            worker.cancel()?;
            state.child = None;
        }
        Ok(())
    }
}
#[cfg(all(test, target_os = "linux"))]
#[test]
fn cancellation_keeps_pending_pid_until_wait_and_eof() -> io::Result<()> {
    use std::io::Write;
    for received in [0, 2, 4] {
        let (status, mut broker) = UnixStream::pair()?;
        status.set_read_timeout(Some(std::time::Duration::from_millis(10)))?;
        let control = WorkerControl::default();
        let pid = 123u32.to_be_bytes();
        broker.write_all(&pid[..received])?;
        let state = || control.process.lock().unwrap_or_else(|e| e.into_inner());
        state().child = Some(PendingWorker::new(status));
        assert!(
            matches!(control.revoke(),Err(e) if matches!(e.kind(),io::ErrorKind::WouldBlock|io::ErrorKind::TimedOut))
        );
        assert_eq!(state().child.as_ref().map(|w| w.received), Some(received));
        broker.write_all(&pid[received..])?;
        broker.write_all(b"R")?;
        drop(broker);
        control.revoke()?;
        assert!(state().child.is_none());
    }
    Ok(())
}
/// Open the installed executable with stricter owner-only sensor policy.
pub fn open_sensor_pack(path: &Path) -> io::Result<File> {
    let f = neuronedge_os_sandbox::open_pack(path)?;
    storage::private(&f)?;
    Ok(f)
}

#[cfg(target_os = "linux")]
pub use linux::*;
#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use crate::{
        protocol::Reply, AuditStorageGuard, ExecutionHaltHook, LocalSensorFrame,
        SensorObservationEventV1,
    };
    use neuronedge_os_sandbox::launcher::Launcher;
    use std::{
        collections::{BTreeSet, VecDeque},
        io::{
            ErrorKind::{InvalidData, PermissionDenied},
            PipeReader, PipeWriter, Write,
        },
        sync::Arc,
        time::{Duration, Instant},
    };
    use task_runtime_core::reason::ReasonCode;

    /// Launcher bound to exactly one boot-time installation and digest.
    #[derive(Debug, Clone)]
    pub struct SensorLauncher(Arc<Launcher>, PathBuf, Sha256Digest);
    impl SensorLauncher {
        /// Start before applying daemon confinement.
        pub fn start(
            daemon: &Path,
            path: &Path,
            pin: Sha256Digest,
            groups: &BTreeSet<u32>,
        ) -> io::Result<Self> {
            Ok(Self(
                Arc::new(Launcher::start_sensor(
                    daemon,
                    path,
                    &pin.to_oags_string(),
                    groups,
                )?),
                path.into(),
                pin,
            ))
        }
        /// Control socket to include in the startup descriptor audit.
        pub fn fd(&self) -> u32 {
            self.0.fd()
        }
        fn launch(
            &self,
            path: &Path,
            pin: Sha256Digest,
            control: &WorkerControl,
        ) -> io::Result<(PipeWriter, PipeReader)> {
            let mut state = control.process.lock().map_err(|_| PermissionDenied)?;
            if state.revoked || path != self.1 || pin != self.2 {
                return Err(PermissionDenied.into());
            }
            let (input, output, status) = self.0.spawn()?;
            let pending = state.child.insert(PendingWorker::new(status));
            pending
                .status
                .set_read_timeout(Some(Duration::from_secs(3)))?;
            if pending.read_pid()? == 0 {
                return Err(io::Error::new(PermissionDenied, "sensor SHA-256 mismatch"));
            }
            use rustix::fs::{fcntl_getfl, fcntl_setfl, OFlags};
            fcntl_setfl(&input, fcntl_getfl(&input)? | OFlags::NONBLOCK)?;
            fcntl_setfl(&output, fcntl_getfl(&output)? | OFlags::NONBLOCK)?;
            Ok((input, output))
        }
    }
    /// Unbuffered transport. Each attempt must return immediately, using WouldBlock for backpressure.
    pub trait ObservationWire {
        /// Write all or part of the remaining record without blocking.
        fn try_write(&mut self, bytes: &[u8]) -> io::Result<usize>;
    }
    impl ObservationWire for std::net::TcpStream {
        fn try_write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            rustix::net::send(
                &*self,
                bytes,
                rustix::net::SendFlags::DONTWAIT | rustix::net::SendFlags::NOSIGNAL,
            )
            .map_err(Into::into)
        }
    }
    impl ObservationWire for io::Sink {
        fn try_write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.write(bytes)
        }
    }
    impl ObservationWire for &mut Vec<u8> {
        fn try_write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.write(bytes)
        }
    }
    fn publish(wire: &mut impl ObservationWire, mut bytes: &[u8]) -> io::Result<()> {
        let deadline = Instant::now() + Duration::from_secs(1);
        while !bytes.is_empty() {
            if Instant::now() >= deadline {
                return Err(io::ErrorKind::TimedOut.into());
            }
            match wire.try_write(bytes) {
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(n) => bytes = bytes.get(n..).ok_or(InvalidData)?,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(1))
                }
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }
    fn exchange(
        (input, output): &mut (PipeWriter, PipeReader),
        frame: &LocalSensorFrame,
        nonce: u64,
    ) -> io::Result<Reply> {
        let deadline = Instant::now() + Duration::from_secs(3);
        let retry = |op: &mut dyn FnMut() -> io::Result<usize>| loop {
            if Instant::now() >= deadline {
                return Err(io::ErrorKind::TimedOut.into());
            }
            match op() {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(1))
                }
                Ok(0) => return Err(InvalidData.into()),
                result => return result,
            }
        };
        let mut request = vec![];
        frame.send(&mut request, nonce)?;
        let mut rest = request.as_slice();
        while !rest.is_empty() {
            let n = retry(&mut || input.write(rest))?;
            rest = &rest[n..];
        }
        let mut line = [0; 257];
        let mut used = 0;
        while used < 256 {
            used += retry(&mut || output.read(&mut line[used..]))?;
            if let Some(end) = line[..used].iter().position(|&b| b == b'\n') {
                if end + 1 != used || used > 256 || line[0] != b'{' {
                    return Err(InvalidData.into());
                }
                return Reply::parse(&line[..end], nonce);
            }
        }
        Err(InvalidData.into())
    }

    /// One revocable worker and one host-owned observation transport.
    pub struct SensorIngestSupervisor<G, W, H> {
        gate: G,
        wire: W,
        guard: AuditStorageGuard,
        hook: H,
        launcher: SensorLauncher,
        nonce: u64,
        events: VecDeque<Instant>,
        control: Arc<WorkerControl>,
        pipes: Option<(PipeWriter, PipeReader)>,
    }
    impl<G, W, H> std::fmt::Debug for SensorIngestSupervisor<G, W, H> {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("SensorIngestSupervisor")
                .field("worker", &self.control)
                .finish_non_exhaustive()
        }
    }
    impl<G, W, H> Drop for SensorIngestSupervisor<G, W, H> {
        fn drop(&mut self) {
            let _ = self.control.revoke();
        }
    }
    impl<G: CapabilityGate, W: ObservationWire, H: ExecutionHaltHook> SensorIngestSupervisor<G, W, H> {
        /// Create a dormant supervisor from a pre-confinement broker.
        /// Use a bounded writer that does not call back into the registry.
        pub fn new(
            gate: G,
            wire: W,
            guard: AuditStorageGuard,
            hook: H,
            launcher: SensorLauncher,
        ) -> Self {
            Self {
                gate,
                wire,
                guard,
                hook,
                launcher,
                nonce: 0,
                events: VecDeque::new(),
                control: Arc::default(),
                pipes: None,
            }
        }
        /// Return the operating system process ID while the worker is live.
        pub fn worker_id(&self) -> Option<u32> {
            let state = self.control.process.lock().ok()?;
            let pending = state.child.as_ref()?;
            let pid = u32::from_be_bytes(pending.pid);
            if pending.received != 4 || pid == 0 {
                return None;
            }
            let status = &pending.status;
            matches!(
                rustix::net::recv(
                    status,
                    &mut [0u8][..],
                    rustix::net::RecvFlags::PEEK | rustix::net::RecvFlags::DONTWAIT
                ),
                Err(rustix::io::Errno::AGAIN)
            )
            .then_some(pid)
        }
        /// Permanently stop this supervisor.
        pub fn shutdown(&mut self) {
            let _ = self.control.revoke();
            self.pipes = None;
        }
        /// Gate an intent and its dispatch. No callback runs on exhaustion.
        pub fn dispatch_side_effect<T>(&self, action: impl FnOnce() -> T) -> Result<T, ReasonCode> {
            self.check_execution()?;
            Ok(action())
        }
        /// Poll active execution independently of the database and sensor pipes.
        pub fn check_execution(&self) -> Result<(), ReasonCode> {
            storage::admit(&self.guard, &self.hook)
        }
        /// Local Class 0 observation writes no intent and needs no audit reserve.
        /// Receipted runtime dispatches, including stationary observation, require
        /// headroom on both stores. Class 1–3 actions must use runtime admission.
        pub fn ingest(
            &mut self,
            frame: &LocalSensorFrame,
            recorded_at_ms: u64,
        ) -> io::Result<SensorObservationEventV1> {
            if self.pipes.is_none() {
                if self
                    .control
                    .process
                    .lock()
                    .map_err(|_| PermissionDenied)?
                    .revoked
                {
                    return Err(PermissionDenied.into());
                }
                let (path, pin) = self
                    .gate
                    .subscribe(Arc::downgrade(&self.control))
                    .ok_or(PermissionDenied)?;
                match self.launcher.launch(&path, pin, &self.control) {
                    Ok(pipes) => self.pipes = Some(pipes),
                    Err(e) => {
                        self.shutdown();
                        return Err(e);
                    }
                }
            }
            // At most 64 observations in any rolling second, independent of sensor timestamps.
            while self
                .events
                .front()
                .is_some_and(|t| t.elapsed() >= Duration::from_secs(1))
            {
                self.events.pop_front();
            }
            if self.events.len() >= 64 {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            self.nonce = self.nonce.checked_add(1).ok_or(InvalidData)?;
            let reply = match exchange(self.pipes.as_mut().ok_or(InvalidData)?, frame, self.nonce) {
                Ok(r) => r,
                Err(e) => {
                    self.shutdown();
                    return Err(e);
                }
            };
            let event = SensorObservationEventV1 {
                schema_version: 1,
                modality: frame.modality,
                zone_id: frame.zone_id,
                frame_seq: frame.frame_seq,
                recorded_at_ms,
                alert_class: reply.alert_class,
                severity: reply.severity,
                confidence_bps: reply.confidence_bps,
            };
            let mut bytes = event.canonical_bytes()?;
            bytes.push(b'\n');
            let _publication = self
                .control
                .publication
                .lock()
                .map_err(|_| PermissionDenied)?;
            if self
                .control
                .process
                .lock()
                .map_err(|_| PermissionDenied)?
                .revoked
            {
                return Err(PermissionDenied.into());
            }
            if let Err(e) = publish(&mut self.wire, &bytes) {
                let _ = self.control.revoke();
                self.pipes = None;
                return Err(e);
            }
            self.events.push_back(Instant::now());
            Ok(event)
        }
    }
}
