use crate::SensorObservationEventV1;
use rustix::fs::{open, Mode, OFlags};
use std::{
    collections::VecDeque,
    fs::File,
    io::{self, Write},
    os::unix::fs::{FileExt, MetadataExt},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering::SeqCst},
        Arc,
    },
    time::{Duration, Instant},
};
use task_runtime_core::motion::StopReason;
#[cfg(target_os = "linux")]
use task_runtime_core::reason::ReasonCode;

/// Disposable local summaries. This type has no ledger handle.
#[derive(Debug)]
pub struct DisposableTelemetryRing {
    cap: usize,
    entries: VecDeque<SensorObservationEventV1>,
}
impl DisposableTelemetryRing {
    /// Allocate a ring of one to 1024 summaries.
    pub fn new(cap: usize) -> io::Result<Self> {
        if !(1..=1024).contains(&cap) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        Ok(Self {
            cap,
            entries: VecDeque::with_capacity(cap),
        })
    }
    /// Discard only the oldest summary when full.
    pub fn push(&mut self, event: SensorObservationEventV1) {
        if self.entries.len() == self.cap {
            self.entries.pop_front();
        }
        self.entries.push_back(event);
    }
    /// Read from oldest to newest.
    pub fn entries(&self) -> &VecDeque<SensorObservationEventV1> {
        &self.entries
    }
}

pub(crate) fn private(file: &File) -> io::Result<()> {
    let m = file.metadata()?;
    if !m.is_file()
        || m.nlink() != 1
        || m.mode() & 0o077 != 0
        || m.uid() != rustix::process::geteuid().as_raw()
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(())
}
/// Durable append-only JSON lines. There is no truncate or eviction API.
#[derive(Debug)]
pub struct AuditLedgerSink(File);
impl AuditLedgerSink {
    /// Reject linked, shared or foreign files.
    pub fn open(path: &Path) -> io::Result<Self> {
        let flags =
            OFlags::RDWR | OFlags::APPEND | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK;
        let (fd, created) = match open(
            path,
            flags | OFlags::CREATE | OFlags::EXCL,
            Mode::from_raw_mode(0o600),
        ) {
            Ok(fd) => (fd, true),
            Err(rustix::io::Errno::EXIST) => (open(path, flags, Mode::empty())?, false),
            Err(e) => return Err(e.into()),
        };
        let mut sink = Self(File::from(fd));
        sink.locked(|_, _| {
            if created {
                let parent = path
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or(Path::new("."));
                File::open(parent)?.sync_all()?;
            }
            Ok(())
        })?;
        Ok(sink)
    }
    fn locked(&mut self, op: impl FnOnce(&mut File, u64) -> io::Result<()>) -> io::Result<()> {
        use rustix::fs::{flock, FlockOperation};
        let file = &mut self.0;
        flock(&*file, FlockOperation::LockExclusive)?;
        let result = (|| {
            private(file)?;
            let meta = file.metadata()?;
            if meta.mode() & 0o7777 != 0o600 {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            let len = meta.len();
            if len > 0 {
                let mut last = [0];
                file.read_exact_at(&mut last, len - 1)?;
                if last[0] != b'\n' {
                    return Err(io::ErrorKind::InvalidData.into());
                }
            }
            op(file, len)
        })();
        let unlock = flock(file, FlockOperation::Unlock);
        result?;
        Ok(unlock?)
    }
    /// Serialize a complete receipt before appending and syncing it.
    pub fn append(&mut self, receipt: &serde_json::Value) -> io::Result<()> {
        let mut bytes = serde_json::to_vec(receipt)?;
        bytes.push(b'\n');
        self.transaction(|file| file.write_all(&bytes))
    }
    fn transaction(&mut self, write: impl FnOnce(&mut File) -> io::Result<()>) -> io::Result<()> {
        self.locked(|file, len| {
            if let Err(error) = write(file).and_then(|()| file.sync_all()) {
                file.set_len(len)?;
                file.sync_all()?;
                return Err(error);
            }
            Ok(())
        })
    }
}
/// Available space, measured without writing a probe record.
pub trait HeadroomProbe: std::fmt::Debug + Send + Sync {
    /// Bytes available to this user.
    fn available_bytes(&self, dir: &Path) -> io::Result<u64>;
}
fn statvfs_available_bytes(
    f_files: u64,
    f_favail: u64,
    f_bavail: u64,
    f_frsize: u64,
    read_only: bool,
) -> io::Result<u64> {
    if (f_files != 0 && f_favail == 0) || read_only {
        return Ok(0);
    }
    f_bavail
        .checked_mul(f_frsize)
        .ok_or(io::ErrorKind::InvalidData.into())
}
/// Filesystem capacity probe.
#[derive(Debug)]
pub struct StatvfsHeadroomProbe;
impl HeadroomProbe for StatvfsHeadroomProbe {
    fn available_bytes(&self, dir: &Path) -> io::Result<u64> {
        let s = rustix::fs::statvfs(dir)?;
        statvfs_available_bytes(
            s.f_files,
            s.f_favail,
            s.f_bavail,
            s.f_frsize,
            s.f_flag.contains(rustix::fs::StatVfsMountFlags::RDONLY),
        )
    }
}
/// Capacity of both authoritative stores in bytes.
#[derive(Debug, Clone, Copy)]
pub struct HeadroomSnapshot {
    /// Ledger directory.
    pub primary: u64,
    /// External checkpoint directory if configured.
    pub external: Option<u64>,
}
/// Storage admission failures.
#[derive(Debug, thiserror::Error)]
pub enum AuditStorageError {
    /// A zero threshold would disable the check.
    #[error("invalid storage threshold")]
    InvalidThreshold,
    /// Capacity is inadequate or unknown.
    #[error("audit storage exhausted")]
    AuditStorageExhausted,
}
/// Shared admission probe for the supervisor and Task Runtime.
#[derive(Debug, Clone)]
pub struct AuditStorageGuard {
    sample: Arc<Sample>,
    external: bool,
    min_free_bytes: u64,
}
const MAX_AGE: Duration = Duration::from_millis(250);
#[derive(Debug)]
struct Sample {
    origin: Instant,
    generation: AtomicU64,
    timestamp: AtomicU64,
    primary: AtomicU64,
    external: AtomicU64,
}
impl AuditStorageGuard {
    /// Use real filesystem capacity.
    pub fn new(
        primary: PathBuf,
        external: Option<PathBuf>,
        min_free_bytes: u64,
    ) -> Result<Self, AuditStorageError> {
        Self::with_probe(
            primary,
            external,
            min_free_bytes,
            Arc::new(StatvfsHeadroomProbe),
        )
    }
    /// Use an installation-specific capacity source.
    pub fn with_probe(
        primary: PathBuf,
        external: Option<PathBuf>,
        min_free_bytes: u64,
        probe: Arc<dyn HeadroomProbe>,
    ) -> Result<Self, AuditStorageError> {
        if min_free_bytes == 0 {
            return Err(AuditStorageError::InvalidThreshold);
        }
        let sample = Arc::new(Sample {
            origin: Instant::now(),
            generation: 0.into(),
            timestamp: 0.into(),
            primary: 0.into(),
            external: 0.into(),
        });
        let weak = Arc::downgrade(&sample);
        let configured = external.is_some();
        std::thread::Builder::new()
            .name("audit-headroom".into())
            .spawn(move || {
                while let Some(s) = weak.upgrade() {
                    // Timestamp before either syscall. A delayed result cannot restore admission.
                    let start = s.origin.elapsed().as_millis() as u64;
                    let p = probe.available_bytes(&primary).unwrap_or(0);
                    let e = external
                        .as_deref()
                        .map_or(u64::MAX, |path| probe.available_bytes(path).unwrap_or(0));
                    s.generation.fetch_add(1, SeqCst);
                    s.primary.store(p, SeqCst);
                    s.external.store(e, SeqCst);
                    s.timestamp.store(start, SeqCst);
                    s.generation.fetch_add(1, SeqCst);
                    drop(s);
                    std::thread::sleep(Duration::from_millis(20));
                }
            })
            .map_err(|_| AuditStorageError::AuditStorageExhausted)?;
        Ok(Self {
            sample,
            external: configured,
            min_free_bytes,
        })
    }
    /// Read a coherent sample without waiting for the filesystem or the sampler.
    /// Missing, stale and contended samples fail closed.
    pub fn check_headroom(&self) -> Result<HeadroomSnapshot, AuditStorageError> {
        let s = &self.sample;
        for _ in 0..16 {
            let generation = s.generation.load(SeqCst);
            if generation == 0 {
                return Err(AuditStorageError::AuditStorageExhausted);
            }
            if !generation.is_multiple_of(2) {
                std::hint::spin_loop();
                continue;
            }
            let primary = s.primary.load(SeqCst);
            let external = s.external.load(SeqCst);
            let sampled = Duration::from_millis(s.timestamp.load(SeqCst));
            if generation != s.generation.load(SeqCst) {
                std::hint::spin_loop();
                continue;
            }
            if s.origin.elapsed().saturating_sub(sampled) > MAX_AGE
                || primary.min(external) < self.min_free_bytes
            {
                return Err(AuditStorageError::AuditStorageExhausted);
            }
            return Ok(HeadroomSnapshot {
                primary,
                external: self.external.then_some(external),
            });
        }
        Err(AuditStorageError::AuditStorageExhausted)
    }
}
impl task_runtime_runtime::motion::AuditStorageProbe for AuditStorageGuard {
    fn available_bytes(&self) -> io::Result<u64> {
        let s = self.check_headroom().map_err(io::Error::other)?;
        Ok(s.primary.min(s.external.unwrap_or(u64::MAX)))
    }
}
/// In-memory stop channel. Implementations must not wait for durable writes.
pub trait ExecutionHaltHook: Send + Sync {
    /// Stop active side effects immediately.
    fn halt_side_effects(&self, reason: StopReason);
}
impl ExecutionHaltHook for task_runtime_runtime::runtime::Runtime {
    fn halt_side_effects(&self, reason: StopReason) {
        self.stop_all_motion_envelopes(reason);
    }
}
/// Check immediately before intent and on each execution tick.
#[cfg(target_os = "linux")]
pub(crate) fn admit(
    guard: &AuditStorageGuard,
    hook: &dyn ExecutionHaltHook,
) -> Result<(), ReasonCode> {
    guard.check_headroom().map(|_| ()).map_err(|_| {
        hook.halt_side_effects(StopReason::AuditStorageExhausted);
        ReasonCode::DependencyUnavailable
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        os::unix::fs::{symlink, PermissionsExt},
    };
    #[test]
    fn portable_private_stores_and_artifacts() -> io::Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("file");
        let link = dir.path().join("link");
        let mut sink = AuditLedgerSink::open(&path)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700))?;
        assert!(AuditLedgerSink::open(&path).is_err());
        crate::open_sensor_pack(&path)?;
        symlink(&path, &link)?;
        assert!(AuditLedgerSink::open(&link).is_err());
        assert!(crate::open_sensor_pack(&link).is_err());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o750))?;
        assert!(AuditLedgerSink::open(&path).is_err());
        assert!(crate::open_sensor_pack(&path).is_err());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700))?;
        fs::hard_link(&path, dir.path().join("alias"))?;
        assert!(AuditLedgerSink::open(&path).is_err());
        assert!(crate::open_sensor_pack(&path).is_err());
        assert!(sink.append(&serde_json::json!({"seq":1})).is_err());
        assert!(fs::read(path)?.is_empty());
        Ok(())
    }
    #[test]
    fn portable_capacity_limits_and_probe_failure() -> io::Result<()> {
        let dir = tempfile::tempdir()?;
        for n in [0, 1025] {
            assert!(DisposableTelemetryRing::new(n).is_err());
        }
        for n in [1, 1024] {
            DisposableTelemetryRing::new(n)?;
        }
        let root = dir.path();
        assert!(AuditStorageGuard::new(root.into(), None, 0).is_err());
        let guard = AuditStorageGuard::new(root.into(), Some(root.join("missing")), 1)
            .map_err(io::Error::other)?;
        assert!(guard.check_headroom().is_err());
        Ok(())
    }
}

#[test]
fn portable_ledger_rollback_and_torn_tail() -> io::Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("ledger");
    let mut sink = AuditLedgerSink::open(&path)?;
    sink.append(&serde_json::json!(1))?;
    assert!(sink
        .transaction(|f| {
            f.write_all(b"partial")?;
            Err(io::ErrorKind::WriteZero.into())
        })
        .is_err());
    assert_eq!(std::fs::read(&path)?, b"1\n");
    std::fs::write(&path, b"1\npartial")?;
    assert!(AuditLedgerSink::open(&path).is_err());
    assert!(sink.append(&serde_json::json!(2)).is_err());
    Ok(())
}

#[test]
fn portable_stalled_checkpoint_expires_without_blocking_readers() -> io::Result<()> {
    use std::sync::{atomic::AtomicBool, mpsc, Mutex};
    #[derive(Debug)]
    struct Stall(AtomicBool, Mutex<mpsc::Receiver<()>>);
    impl HeadroomProbe for Stall {
        fn available_bytes(&self, dir: &Path) -> io::Result<u64> {
            if dir == Path::new("external") && self.0.swap(true, SeqCst) {
                let _ = self.1.lock().unwrap_or_else(|e| e.into_inner()).recv();
            }
            Ok(1000)
        }
    }
    let (tx, rx) = mpsc::channel();
    let guard = AuditStorageGuard::with_probe(
        "primary".into(),
        Some("external".into()),
        1,
        Arc::new(Stall(false.into(), Mutex::new(rx))),
    )
    .map_err(io::Error::other)?;
    let deadline = Instant::now() + Duration::from_secs(2);
    while guard.check_headroom().is_err() {
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(1));
    }
    std::thread::sleep(MAX_AGE + Duration::from_millis(30));
    let (done, result) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = done.send(guard.check_headroom().is_err());
    });
    assert_eq!(result.recv_timeout(Duration::from_millis(100)), Ok(true));
    drop(tx);
    Ok(())
}

#[test]
fn portable_zero_total_inodes_filesystem_reports_available_bytes() -> io::Result<()> {
    assert_eq!(statvfs_available_bytes(0, 0, 1024, 4096, false)?, 4_194_304);
    assert_eq!(statvfs_available_bytes(1000, 0, 1024, 4096, false)?, 0);
    assert_eq!(statvfs_available_bytes(0, 0, 1024, 4096, true)?, 0);
    Ok(())
}

#[test]
fn portable_seqlock_retries_without_false_exhaustion() -> io::Result<()> {
    #[derive(Debug)]
    struct Healthy;
    impl HeadroomProbe for Healthy {
        fn available_bytes(&self, _: &Path) -> io::Result<u64> {
            Ok(4096)
        }
    }
    let guard = AuditStorageGuard::with_probe("p".into(), None, 1, Arc::new(Healthy))
        .map_err(io::Error::other)?;
    let deadline = Instant::now() + Duration::from_secs(2);
    while guard.check_headroom().is_err() {
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(1));
    }
    for _ in 0..50_000 {
        assert!(guard.check_headroom().is_ok());
    }
    Ok(())
}
