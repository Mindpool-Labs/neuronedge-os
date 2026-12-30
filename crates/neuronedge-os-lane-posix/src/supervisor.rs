//! Execution lifetime, process ownership and revocation.
use crate::{
    bridge::BrokerEgressBridge, bridge::LaneBEgressBridge, browser::BrowserGuardFederation, *,
};
use neuronedge_os_types::{SessionId, TenantId};
use std::{
    collections::HashMap,
    fs::File,
    io::ErrorKind,
    net::Shutdown,
    os::unix::{
        fs::PermissionsExt,
        net::{UnixListener, UnixStream},
    },
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc, Arc, Mutex, Weak,
    },
    thread,
    time::{Duration, Instant},
};
use std::{
    io::{Seek, Write},
    os::unix::fs::OpenOptionsExt,
    sync::atomic::AtomicU64,
};
use tempfile::TempDir;
use tokio::sync::RwLock;

pub(crate) fn private_dir() -> Result<TempDir> {
    let d = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()?;
    Ok(d)
}
#[derive(Debug, Default)]
struct Registry {
    sessions: HashMap<SessionId, Instant>,
    handles: HashMap<String, Instant>,
    active: HashMap<(SessionId, String), Weak<Execution>>,
    blocked_until: Option<Instant>,
}
impl Registry {
    fn size(&mut self) -> usize {
        let now = Instant::now();
        self.sessions.retain(|_, until| *until > now);
        self.handles.retain(|_, until| *until > now);
        self.blocked_until = self.blocked_until.filter(|t| *t > now);
        self.active.retain(|_, v| v.strong_count() > 0);
        self.active.len() + self.sessions.len() + self.handles.len()
    }
}
/// One registry for all tenants. Revocations outlive every existing admission.
/// Only the trusted host can supply a fresh admission for a retired ID.
#[derive(Debug)]
pub struct RevocationRegistry {
    tenants: Mutex<HashMap<TenantId, Registry>>,
    max_entries_per_tenant: usize,
}
impl Default for RevocationRegistry {
    fn default() -> Self {
        Self::new(4096)
    }
}
impl RevocationRegistry {
    /// At capacity, reject admission. Never evict a live revocation.
    pub fn new(max_entries_per_tenant: usize) -> Self {
        Self {
            tenants: Mutex::default(),
            max_entries_per_tenant,
        }
    }
    fn register(&self, e: &Arc<Execution>) -> Result<()> {
        let mut all = self.tenants.lock().map_err(|_| Stopped)?;
        let r = all.entry(e.tenant.clone()).or_default();
        if r.size() >= self.max_entries_per_tenant
            || r.blocked_until.is_some()
            || r.sessions.contains_key(&e.session)
            || r.handles.contains_key(&e.handle)
            || r.active.keys().any(|(_, h)| h == &e.handle)
        {
            return Err(Stopped);
        }
        r.active
            .insert((e.session.clone(), e.handle.clone()), Arc::downgrade(e));
        Ok(())
    }
    /// Register a supervised execution before the test guest connects.
    #[cfg(feature = "test-driver")]
    pub fn register_test_execution(
        &self,
        tenant: TenantId,
        session: SessionId,
    ) -> Result<Arc<Execution>> {
        let dir = private_dir()?.keep();
        let execution = Arc::new(Execution {
            tenant,
            session,
            gate: None,
            staged: AtomicU64::new(0),
            in_flight: RwLock::new(()),
            handle: "handle".into(),
            deadline: Instant::now() + Duration::from_secs(60),
            cancelled: AtomicBool::new(false),
            cancellation: Default::default(),
            backend_connected: AtomicBool::new(false),
            resources: Mutex::new(Resources {
                dirs: vec![dir.clone()],
                ..Default::default()
            }),
            dispatch_lock: Mutex::new(()),
            path: dir,
        });
        self.register(&execution)?;
        Ok(execution)
    }
    /// A configured supervisor alone does not prove the driver can launch.
    /// Count only validated VM drivers with an established guest connection.
    pub fn has_live_backend(&self) -> bool {
        self.tenants.lock().is_ok_and(|all| {
            all.values()
                .flat_map(|r| r.active.values())
                .filter_map(Weak::upgrade)
                .any(|e| {
                    e.backend_connected.load(Ordering::Acquire)
                        && !e.cancelled.load(Ordering::Acquire)
                        && Instant::now() < e.deadline
                })
        })
    }
    /// Cancel browser work and drain only admitted calls. An operator callback
    /// can itself request disable, so never wait for the callback to return.
    pub async fn disable_browser(&self) -> Result<()> {
        let running: Vec<_> = {
            let all = self.tenants.lock().map_err(|_| Stopped)?;
            all.values()
                .flat_map(|r| r.active.values())
                .filter_map(Weak::upgrade)
                .filter(|e| e.gate.is_some())
                .collect()
        };
        for e in &running {
            e.kill();
        }
        for e in running {
            let _guard = e.in_flight.write().await;
        }
        Ok(())
    }
    /// Stop all registered workers, including sessionless handles.
    pub async fn revoke_tenant(&self, tenant: &TenantId) -> Result<()> {
        let running = {
            let mut all = self.tenants.lock().unwrap_or_else(|e| e.into_inner());
            let r = all.entry(tenant.clone()).or_default();
            r.blocked_until = Some(Instant::now() + Duration::from_secs(3600));
            r.active
                .values()
                .filter_map(Weak::upgrade)
                .collect::<Vec<_>>()
        };
        for e in &running {
            e.cancelled.store(true, Ordering::SeqCst);
            e.kill();
        }
        let mut result = Ok(());
        for e in running {
            drop(e.in_flight.write().await);
            if let Err(err) = tokio::task::spawn_blocking(move || e.cleanup())
                .await
                .unwrap_or(Err(Stopped))
            {
                result = Err(err);
            }
        }
        result
    }
    /// Revoke current and future work in this tenant session.
    pub async fn revoke_session(&self, tenant: &TenantId, id: &SessionId) -> Result<()> {
        self.revoke(tenant, Some(id), None).await
    }
    /// Revoke a tenant handle, including before launch.
    pub async fn revoke_handle(&self, tenant: &TenantId, id: &str) -> Result<()> {
        if id.is_empty() || id.len() > 256 {
            return Err(Denied);
        }
        self.revoke(tenant, None, Some(id)).await
    }
    async fn revoke(
        &self,
        tenant: &TenantId,
        session: Option<&SessionId>,
        handle: Option<&str>,
    ) -> Result<()> {
        let running = {
            let mut all = self.tenants.lock().map_err(|_| Stopped)?;
            let r = all.entry(tenant.clone()).or_default();
            // Admission and revocation share the maximum one-hour execution lifetime.
            let until = Instant::now() + Duration::from_secs(3600);
            if r.size() >= self.max_entries_per_tenant
                && !session.is_some_and(|s| r.sessions.contains_key(s))
                && !handle.is_some_and(|h| r.handles.contains_key(h))
            {
                r.blocked_until = Some(until);
            } else if let Some(id) = session {
                r.sessions.insert(id.clone(), until);
            } else if let Some(id) = handle {
                r.handles.insert(id.into(), until);
            }
            let list: Vec<_> = r
                .active
                .iter()
                .filter(|((s, h), _)| session == Some(s) || handle == Some(h.as_str()))
                .filter_map(|(_, e)| e.upgrade())
                .collect();
            for e in &list {
                e.cancelled.store(true, Ordering::SeqCst);
            }
            list
        };
        for e in &running {
            e.kill();
        }
        let mut result = Ok(());
        for e in running {
            // As in the watchdog, never hold the barrier across cleanup.
            drop(e.in_flight.write().await);
            // Cleanup can wait for a synchronous runtime dispatch to unwind.
            if let Err(err) = tokio::task::spawn_blocking(move || e.cleanup())
                .await
                .unwrap_or(Err(Stopped))
            {
                result = Err(err)
            }
        }
        result
    }
}
#[derive(Debug, Default)]
struct Resources {
    child: Option<Child>,
    socket: Option<UnixStream>,
    scratch: Option<File>,
    dirs: Vec<PathBuf>,
}
/// One registered execution with a fixed deadline.
pub struct Execution {
    tenant: TenantId,
    session: SessionId,
    gate: Option<Arc<dyn browser::LiveCapabilityGate>>,
    staged: AtomicU64,
    in_flight: RwLock<()>,
    handle: String,
    deadline: Instant,
    cancelled: AtomicBool,
    cancellation: tokio::sync::Notify,
    backend_connected: AtomicBool,
    resources: Mutex<Resources>,
    dispatch_lock: Mutex<()>,
    path: PathBuf,
}
impl std::fmt::Debug for Execution {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Execution")
    }
}
impl Execution {
    pub(crate) async fn admit_call(&self) -> Result<tokio::sync::RwLockReadGuard<'_, ()>> {
        let guard = self.in_flight.read().await;
        self.check()?;
        Ok(guard)
    }
    /// Tenant that owns this call.
    pub fn tenant(&self) -> &TenantId {
        &self.tenant
    }
    pub(crate) fn reserve_bytes(&self, n: u64) -> Result<()> {
        self.check()?;
        let mut cur = self.staged.load(Ordering::Relaxed);
        loop {
            let next = cur
                .checked_add(n)
                .filter(|v| *v <= 16_u64 << 30)
                .ok_or(Denied)?;
            match self
                .staged
                .compare_exchange_weak(cur, next, Ordering::Relaxed, Ordering::Relaxed)
            {
                Ok(_) => return Ok(()),
                Err(actual) => cur = actual,
            }
        }
    }
    pub(crate) fn jail_dir(&self, base: &Path) -> Result<PathBuf> {
        let mut r = self.resources.lock().map_err(|_| Stopped)?;
        self.check()?;
        let path = tempfile::Builder::new()
            .prefix("lane-")
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir_in(base)?
            .keep();
        r.dirs.push(path.clone());
        let id = path.file_name().ok_or(Denied)?;
        std::fs::create_dir_all(path.join("firecracker").join(id).join("root"))?;
        Ok(path)
    }
    /// Session identifier bound to this call.
    pub fn session(&self) -> &SessionId {
        &self.session
    }
    /// Unique execution identifier.
    pub fn handle(&self) -> &str {
        &self.handle
    }
    /// Reject cancelled or expired work.
    pub fn check(&self) -> Result<()> {
        if let Some(gate) = &self.gate {
            if !gate.is_enabled(&self.tenant, &self.session, "cap_browser") {
                self.cancelled.store(true, Ordering::SeqCst);
                return Err(PosixLaneError::CapabilityPackDisabled("cap_browser"));
            }
        }
        if self.cancelled.load(Ordering::SeqCst) || Instant::now() >= self.deadline {
            return Err(Stopped);
        }
        Ok(())
    }
    /// Serialize final authorization with the operation that starts dispatch.
    /// Do not wait for human input inside this callback.
    pub fn dispatch<T>(&self, start: impl FnOnce() -> Result<T>) -> Result<T> {
        let _lock = self.dispatch_lock.lock().map_err(|_| Stopped)?;
        self.check()?;
        start()
    }
    /// Private per-execution directory.
    pub fn dir(&self) -> &Path {
        &self.path
    }
    /// Remaining time for host I/O.
    pub fn remaining(&self) -> Result<Duration> {
        self.check()?;
        self.deadline
            .checked_duration_since(Instant::now())
            .ok_or(Stopped)
    }
    /// Spawn exactly one child under supervisor ownership.
    pub fn spawn(&self, cmd: &mut Command) -> Result<()> {
        let mut r = self.resources.lock().map_err(|_| Stopped)?;
        self.check()?;
        if r.child.is_some() || !Path::new(cmd.get_program()).is_absolute() {
            return Err(Denied);
        }
        r.child = Some(
            cmd.env_clear()
                .current_dir(&self.path)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()?,
        );
        Ok(())
    }
    /// Create an exclusive sparse scratch disk, retained for scrubbing.
    pub fn scratch(&self, mib: u32) -> Result<()> {
        self.scratch_in(&self.path, mib)
    }
    pub(crate) fn scratch_in(&self, dir: &Path, mib: u32) -> Result<()> {
        if !(1..=256).contains(&mib) {
            return Err(Denied);
        }
        let mut r = self.resources.lock().map_err(|_| Stopped)?;
        self.check()?;
        let file = File::options()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(dir.join("scratch"))?;
        file.set_len(u64::from(mib) << 20)?;
        r.scratch = Some(file);
        Ok(())
    }
    /// Wait for a guest-initiated connection.
    pub fn accept(&self, listener: UnixListener) -> Result<UnixStream> {
        listener.set_nonblocking(true)?;
        loop {
            self.check()?;
            match listener.accept() {
                Ok((s, _)) => {
                    s.set_nonblocking(false)?;
                    return Ok(s);
                }
                Err(err) if err.kind() == ErrorKind::WouldBlock => self.poll_child()?,
                Err(err) => return Err(err.into()),
            }
        }
    }
    pub(crate) fn poll_child(&self) -> Result<()> {
        self.check()?;
        if let Some(child) = self.resources.lock().map_err(|_| Stopped)?.child.as_mut() {
            if child.try_wait()?.is_some() {
                return Err(Stopped);
            }
        }
        thread::sleep(Duration::from_millis(5));
        Ok(())
    }
    pub(crate) async fn cancelled(&self) {
        let signal = self.cancellation.notified();
        if !self.cancelled.load(Ordering::Acquire) {
            signal.await;
        }
    }
    fn kill(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
        self.cancellation.notify_waiters();
        let mut r = self.resources.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(s) = r.socket.take() {
            let _ = s.shutdown(Shutdown::Both);
        }
        if let Some(child) = r.child.as_mut() {
            let _ = child.kill();
        }
    }
    fn cleanup(&self) -> Result<()> {
        let _drain = self.dispatch_lock.lock().unwrap_or_else(|p| p.into_inner());
        let mut r = self.resources.lock().unwrap_or_else(|p| p.into_inner());
        r.finish()
    }
}
// Keep the file descriptor and directory list together until both operations succeed.
static RETRY: Mutex<Vec<Resources>> = Mutex::new(Vec::new());
impl Resources {
    fn finish(&mut self) -> Result<()> {
        let r = self;
        if let Some(child) = r.child.as_mut() {
            child.wait()?;
        }
        r.child = None;
        if let Some(file) = r.scratch.as_mut() {
            file.rewind()?;
            let mut remaining = file.metadata()?.len();
            let zero = [0; 65536];
            while remaining > 0 {
                let n = remaining.min(zero.len() as u64);
                file.write_all(&zero[..n as usize])?;
                remaining -= n;
            }
            file.sync_all()?;
            file.set_len(0)?;
        }
        r.scratch = None;
        while let Some(path) = r.dirs.last() {
            match std::fs::remove_dir_all(path) {
                Err(err) if err.kind() != ErrorKind::NotFound => return Err(err.into()),
                _ => {
                    r.dirs.pop();
                }
            }
        }
        Ok(())
    }
}
impl Drop for Execution {
    fn drop(&mut self) {
        self.kill();
        if self.cleanup().is_err() {
            let r = self.resources.get_mut().unwrap_or_else(|p| p.into_inner());
            RETRY
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .push(std::mem::take(r));
        }
    }
}

pub(crate) mod sealed {
    pub trait Driver {}
}
#[cfg(any(test, feature = "test-driver"))]
impl<T> sealed::Driver for T {}
#[cfg(not(any(test, feature = "test-driver")))]
impl sealed::Driver for apple_vz::AppleVzBackend {}
#[cfg(not(any(test, feature = "test-driver")))]
impl sealed::Driver for firecracker::FirecrackerBackend {}
/// Trusted drivers must use Execution::spawn for every VMM.
pub trait PosixVmDriver: sealed::Driver {
    /// Isolation mechanism used by this driver.
    fn kind(&self) -> PosixVmBackendKind;
    /// Start the VM and return its one private guest channel.
    fn launch(&self, e: &Execution, secrets: &dyn KnownSecrets) -> Result<UnixStream>;
}
/// Local test agent only. This driver provides no sandbox and cannot be
/// selected from backend configuration. The final argument is the UDS path.
#[cfg(any(test, feature = "test-driver"))]
#[derive(Debug)]
pub struct VsockSessionDriver {
    /// Trusted test executable.
    pub program: PathBuf,
    /// Fixed harness arguments, never taken from guest input.
    pub args: Vec<String>,
}
#[cfg(any(test, feature = "test-driver"))]
impl PosixVmDriver for VsockSessionDriver {
    fn kind(&self) -> PosixVmBackendKind {
        PosixVmBackendKind::TestDriver
    }
    fn launch(&self, e: &Execution, _: &dyn KnownSecrets) -> Result<UnixStream> {
        let path = e.dir().join("agent.sock");
        let listener = UnixListener::bind(&path)?;
        e.scratch(1)?;
        e.spawn(Command::new(&self.program).args(&self.args).arg(path))?;
        e.accept(listener)
    }
}
fn admission_deadline(issued: Instant, timeout: Duration) -> Result<Instant> {
    let now = Instant::now();
    if issued > now {
        return Err(Denied);
    }
    let end = issued
        .checked_add(Duration::from_secs(3600))
        .ok_or(Denied)?;
    if now >= end {
        return Err(Stopped);
    }
    Ok(end.min(now + timeout))
}
/// Authenticated admission context.
#[derive(Debug)]
pub struct PosixRunRequest<'a> {
    /// Original host authorization time, preserved across all retries.
    pub authorized_at: Instant,
    /// Tenant owner.
    pub tenant: &'a TenantId,
    /// Session owner.
    pub session: &'a SessionId,
    /// Tenant-local execution ID.
    pub handle: &'a str,
    /// Validated before launch.
    pub input: PosixWorkspaceInput,
}
/// Host-owned execution policy.
#[derive(Debug)]
pub struct PosixLaneSupervisor<'a> {
    /// Registry shared with the cancellation path.
    pub registry: &'a RevocationRegistry,
    /// Absolute runtime limit measured from admission.
    pub timeout: Duration,
    /// Combined guest output bound.
    pub max_output_bytes: usize,
}
impl PosixLaneSupervisor<'_> {
    /// Retry incomplete wipes and removals, retaining failures for the next sweep.
    pub fn retry_cleanup() -> Result<()> {
        let mut queue = RETRY.lock().map_err(|_| Stopped)?;
        queue.retain_mut(|r| r.finish().is_err());
        if queue.is_empty() {
            Ok(())
        } else {
            Err(Stopped)
        }
    }
    /// Admit a session, start the watchdog, and service only typed events.
    #[allow(clippy::too_many_arguments)]
    pub fn run(
        &self,
        request: PosixRunRequest<'_>,
        driver: &dyn PosixVmDriver,
        secrets: &dyn KnownSecrets,
        bridge: &BrokerEgressBridge<'_>,
        mut browser: Option<&mut BrowserGuardFederation<'_>>,
    ) -> Result<GuestEvent> {
        validate_backend(driver.kind())?;
        Self::retry_cleanup()?;
        let PosixRunRequest {
            authorized_at,
            tenant,
            session,
            handle,
            input,
        } = request;
        if handle.len() > 256
            || handle.is_empty()
            || !(1..=MAX_LANE_B_FRAME_BYTES).contains(&self.max_output_bytes)
            || !(1..=3600000).contains(&self.timeout.as_millis())
        {
            return Err(Denied);
        }
        let deadline = admission_deadline(authorized_at, self.timeout)?;
        input.validate(tenant, session, secrets)?;
        let timeout_ms = self.timeout.as_millis() as u64;
        let command = if input.command == PosixToolCommand::BrowserGuard {
            if !input.args.is_empty() || !input.files.is_empty() || !input.env.is_empty() {
                return Err(Denied);
            }
            browser.as_ref().ok_or(Denied)?.ready(tenant, session)?;
            GuestCommand::BrowserSession { timeout_ms }
        } else {
            if browser.is_some() {
                return Err(Denied);
            }
            GuestCommand::Exec {
                tool: input.command,
                args: input.args,
                env: input.env,
                files: input.files,
                max_output_bytes: self.max_output_bytes,
                timeout_ms,
            }
        };
        secrets.check(&encode(&command)?)?;
        let dir = private_dir()?;
        let e = Arc::new(Execution {
            tenant: tenant.clone(),
            session: session.clone(),
            gate: browser.as_ref().map(|b| b.gate.clone()),
            staged: AtomicU64::new(0),
            in_flight: RwLock::new(()),
            handle: handle.into(),
            deadline,
            cancelled: AtomicBool::new(false),
            cancellation: Default::default(),
            backend_connected: AtomicBool::new(false),
            path: dir.path().into(),
            resources: Mutex::new(Resources {
                dirs: vec![dir.keep()],
                ..Default::default()
            }),
            dispatch_lock: Mutex::new(()),
        });
        self.registry.register(&e)?;
        let (tx, rx) = mpsc::channel::<()>();
        let watch = e.clone();
        let watchdog = thread::Builder::new().spawn(move || {
            while watch.check().is_ok() {
                let left = deadline.saturating_duration_since(Instant::now());
                let interval = if watch.gate.is_some() {
                    left.min(Duration::from_millis(10))
                } else {
                    left
                };
                if !matches!(
                    rx.recv_timeout(interval),
                    Err(mpsc::RecvTimeoutError::Timeout)
                ) {
                    break;
                }
            }
            watch.kill();
            // kill prevents new admissions. Drain existing calls, then release
            // the barrier before cleanup waits for a dispatch callback. That
            // callback can itself be waiting for disable_browser to drain.
            drop(watch.in_flight.blocking_write());
            watch.cleanup()
        })?;
        let result = (|| {
            let mut stream = driver.launch(&e, secrets)?;
            {
                let mut r = e.resources.lock().map_err(|_| Stopped)?;
                e.check()?;
                r.socket = Some(stream.try_clone()?);
                if matches!(
                    driver.kind(),
                    PosixVmBackendKind::AppleVirtualizationMacOs
                        | PosixVmBackendKind::FirecrackerLinux
                ) {
                    e.backend_connected.store(true, Ordering::Release);
                }
            }
            let send = |s: &mut UnixStream, msg: &GuestCommand| -> Result<()> {
                secrets.check(&encode(msg)?)?;
                e.dispatch(|| write_frame(s, msg))
            };
            send(&mut stream, &command)?;
            loop {
                let event: GuestEvent = read_frame(&mut stream)?;
                e.check()?;
                match event {
                    GuestEvent::ExecResult {
                        ref stdout,
                        ref stderr,
                        duration_ms,
                        ..
                    } => {
                        if stdout.len() + stderr.len() > self.max_output_bytes
                            || duration_ms > timeout_ms
                        {
                            return Err(Denied);
                        }
                        if let Some(b) = &browser {
                            b.finished()?
                        }
                        secrets.check(stdout)?;
                        secrets.check(stderr)?;
                        return Ok(event);
                    }
                    GuestEvent::EgressRequest { .. } => {
                        let deadline = if let Some(b) = &mut browser {
                            let destination = bridge
                                .gate
                                .authorize_browser_egress(&e, &event)
                                .ok_or(Denied)?;
                            Some(b.egress(&event, &destination)?)
                        } else {
                            None
                        };
                        let reply = bridge.forward(
                            &e,
                            event,
                            &input.egress_placeholders,
                            secrets,
                            deadline,
                        )?;
                        send(&mut stream, &GuestCommand::EgressResponse(reply))?;
                    }
                    other => {
                        let b = browser.as_mut().ok_or(Denied)?;
                        if let Some(reply) = b.receive(&e, other)? {
                            send(&mut stream, &reply)?
                        }
                    }
                }
            }
        })();
        let live = e.check();
        drop(tx);
        watchdog.join().map_err(|_| Stopped)??;
        live?;
        result
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    fn execution(n: u8) -> Arc<Execution> {
        let dir = private_dir().unwrap().keep();
        Arc::new(Execution {
            tenant: TenantId::parse(&format!("ten_{n:032x}")).unwrap(),
            session: SessionId::parse(&format!("sess_{:032x}", 1)).unwrap(),
            gate: None,
            staged: AtomicU64::new(0),
            in_flight: RwLock::new(()),
            handle: "handle".into(),
            deadline: Instant::now() + Duration::from_secs(60),
            cancelled: AtomicBool::new(false),
            cancellation: Default::default(),
            backend_connected: AtomicBool::new(false),
            resources: Mutex::new(Resources {
                dirs: vec![dir.clone()],
                ..Default::default()
            }),
            dispatch_lock: Mutex::new(()),
            path: dir,
        })
    }
    #[tokio::test]
    async fn revoke_waits_for_inflight_and_rejects_late_poll() {
        let registry = Arc::new(RevocationRegistry::default());
        let a = execution(1);
        let b = execution(2);
        registry.register(&a).unwrap();
        registry.register(&b).unwrap();
        let late = a.admit_call();
        let guard = a.admit_call().await.unwrap();
        let t = a.tenant.clone();
        let task = tokio::spawn(async move { registry.revoke_handle(&t, "handle").await });
        tokio::task::yield_now().await;
        assert!(a.check().is_err());
        assert!(!task.is_finished());
        b.check().unwrap();
        drop(guard);
        task.await.unwrap().unwrap();
        assert!(late.await.is_err());
    }
    #[tokio::test]
    async fn disable_drains_browser_only() {
        let registry = Arc::new(RevocationRegistry::default());
        let mut browser = execution(1);
        Arc::get_mut(&mut browser).unwrap().gate = Some(Arc::new(browser::BrowserCapabilityGate(
            Arc::new(AtomicBool::new(true)),
        )));
        let other = execution(2);
        registry.register(&browser).unwrap();
        registry.register(&other).unwrap();
        let call = browser.admit_call().await.unwrap();
        let disable = tokio::spawn(async move { registry.disable_browser().await });
        tokio::task::yield_now().await;
        assert!(browser.check().is_err());
        other.check().unwrap();
        assert!(!disable.is_finished());
        drop(call);
        disable.await.unwrap().unwrap();
    }
    #[test]
    fn expired_revocations_release_quota() {
        let mut r = Registry {
            blocked_until: Some(Instant::now()),
            ..Default::default()
        };
        r.handles.insert("old".into(), Instant::now());
        assert!(admission_deadline(
            Instant::now() - Duration::from_secs(3600),
            Duration::from_secs(1)
        )
        .is_err());
        assert_eq!(r.size(), 0);
        assert!(r.blocked_until.is_none());
    }
    #[test]
    fn staging_stops_on_the_next_chunk() {
        struct Switch(AtomicU64);
        impl browser::LiveCapabilityGate for Switch {
            fn is_enabled(&self, _: &TenantId, _: &SessionId, _: &str) -> bool {
                self.0.fetch_add(1, Ordering::SeqCst) < 3
            }
        }
        let mut e = execution(1);
        Arc::get_mut(&mut e).unwrap().gate = Some(Arc::new(Switch(AtomicU64::new(0))));
        let src = e.dir().join("image");
        std::fs::write(&src, vec![0; 131072]).unwrap();
        let pin = neuronedge_os_types::Sha256Digest::from_bytes([0; 32]);
        assert!(matches!(
            executable(&e, &src, "copy", pin),
            Err(PosixLaneError::CapabilityPackDisabled("cap_browser"))
        ));
        assert_eq!(e.dir().join("copy").metadata().unwrap().len(), 65536);
        let mut expired = execution(2);
        Arc::get_mut(&mut expired).unwrap().deadline = Instant::now();
        assert!(matches!(
            executable(&expired, &src, "late", pin),
            Err(Stopped)
        ));
    }
    #[test]
    fn private_executable_pin_and_chunk_budget() {
        use neuronedge_os_crypto_fips::FipsHasher;
        use neuronedge_os_crypto_traits::Hasher;
        let e = execution(1);
        let src = e.dir().join("src");
        let bytes = vec![1; 65537];
        let pin = neuronedge_os_types::Sha256Digest::from_bytes(FipsHasher.sha256(&bytes));
        std::fs::write(&src, &bytes).unwrap();
        let copy = executable(&e, &src, "copy", pin).unwrap();
        std::fs::write(&src, b"replacement").unwrap();
        assert_eq!(std::fs::read(copy).unwrap(), bytes);
        assert!(executable(&e, &src, "bad", pin).is_err());
        let alias = e.dir().join("link");
        std::os::unix::fs::symlink(&src, &alias).unwrap();
        assert!(executable(&e, &alias, "alias", pin).is_err());
        std::fs::write(&src, &bytes).unwrap();
        e.staged.store((16_u64 << 30) - 65536, Ordering::Relaxed);
        assert!(executable(&e, &src, "limited", pin).is_err());
        assert_eq!(e.dir().join("limited").metadata().unwrap().len(), 65536);
        e.kill();
        assert!(matches!(executable(&e, &src, "late", pin), Err(Stopped)));
    }
    #[test]
    fn retry_retains_failed_path_and_scrubs_scratch() {
        let e = execution(1);
        e.scratch(1).unwrap();
        let path = e.dir().join("scratch");
        assert_eq!(path.metadata().unwrap().permissions().mode() & 0o777, 0o600);
        let root = e.dir().to_owned();
        let blocker = root.join("blocker");
        std::fs::write(&blocker, b"x").unwrap();
        e.resources.lock().unwrap().dirs.push(blocker.clone());
        drop(e);
        assert!(PosixLaneSupervisor::retry_cleanup().is_err());
        assert_eq!(path.metadata().unwrap().len(), 0);
        std::fs::remove_file(blocker).unwrap();
        PosixLaneSupervisor::retry_cleanup().unwrap();
        assert!(!root.exists());
    }
}
