use super::{wire::*, *};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use neuronedge_os_crypto_traits::SecretBytes;
use neuronedge_os_types::{SessionId, TenantId};
use std::{
    collections::BTreeSet,
    path::PathBuf,
    process::Stdio,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::{
    io::AsyncReadExt,
    process::{Child, ChildStdin, ChildStdout, Command},
    sync::{oneshot, watch, Semaphore},
};
use zeroize::Zeroizing;

/// Unique broker-assigned invocation number.
#[derive(Clone, Copy, Debug, Ord, PartialOrd, PartialEq, Eq)]
pub struct ExecutionHandleId(pub u64);
/// Local hard limits independent of the signed ceilings.
#[derive(Clone, Debug)]
pub struct WasmLanePolicy {
    /// Maximum simultaneous children.
    pub max_concurrent_executions: usize,
    /// Per-tenant share of the global child limit.
    pub max_concurrent_per_tenant: usize,
    /// Refuse new work when a tenant exhausts its session revocation budget.
    pub max_revoked_sessions_per_tenant: usize,
    /// Only artifacts beneath this directory are accepted.
    pub wasm_module_root: Option<PathBuf>,
    /// Empty disables filtering. Otherwise an absent tenant has no grants.
    pub allowed_modules_by_tenant: BTreeMap<TenantId, BTreeSet<String>>,
    /// Per-invocation resource ceilings.
    pub limits: ExecutionLimits,
    /// Maximum callback count.
    pub max_host_calls: usize,
    /// Maximum decoded request or response.
    pub max_host_call_bytes: usize,
}
/// Caller grants and invocation data.
#[derive(Clone)]
pub struct WasmExecutionRequest {
    /// Unique invocation.
    pub handle_id: ExecutionHandleId,
    /// Owning tenant.
    pub tenant: TenantId,
    /// Owning session.
    pub session: SessionId,
    /// Local serialized artifact.
    pub path: PathBuf,
    /// Signed attestation.
    pub manifest: WasmModuleManifest,
    /// Requested resources.
    pub limits: ExecutionLimits,
    /// Caller grant, intersected with compiler grant.
    pub allowed_host_imports: Vec<String>,
    /// Private guest input.
    pub input: Zeroizing<Vec<u8>>,
}
/// Successful guest accounting.
#[derive(Clone)]
pub struct WasmExecutionReport {
    /// Invocation charged.
    pub handle_id: ExecutionHandleId,
    /// Guest status.
    pub exit_code: i32,
    /// Metered instruction cost.
    pub fuel_consumed: u64,
    /// Combined guest output including diagnostics.
    pub output_bytes: usize,
    /// Dispatched operations.
    pub host_calls_used: usize,
    /// End-to-end elapsed milliseconds.
    pub wall_ms: u64,
    /// Stdout and structured writes in guest order.
    pub stdout: Zeroizing<Vec<u8>>,
    /// Bounded printable diagnostics, always untrusted.
    pub stderr_summary: Zeroizing<String>,
}
// Join guest and worker diagnostics before matching secrets across the boundary.
struct Completion {
    exit_code: i32,
    fuel_consumed: u64,
    output_bytes: usize,
    host_calls_used: usize,
    stdout: Zeroizing<Vec<u8>>,
    stderr: Zeroizing<Vec<u8>>,
}
/// An invocation-scoped callback. Implementations must yield promptly and
/// support cancellation by drop. Do not detach work from this future.
#[async_trait::async_trait]
pub trait HostImportHandler: Send + Sync + 'static {
    /// Execute a permitted request in the caller's authorization context.
    async fn call(&self, op: &str, payload: &[u8]) -> Result<Vec<u8>, WasmLaneError>;
}
type Session = (TenantId, SessionId);
type Key = (TenantId, SessionId, ExecutionHandleId);
enum WorkerChild {
    Direct(Child),
    #[cfg(target_os = "linux")]
    Launched(tokio::net::UnixStream),
}
impl WorkerChild {
    fn kill(&mut self) {
        match self {
            Self::Direct(c) => {
                let _ = c.start_kill();
            }
            #[cfg(target_os = "linux")]
            Self::Launched(s) => {
                let _ = rustix::net::shutdown(s, rustix::net::Shutdown::Write);
            }
        }
    }
    async fn wait(&mut self) -> std::io::Result<bool> {
        match self {
            Self::Direct(c) => Ok(c.wait().await?.success()),
            #[cfg(target_os = "linux")]
            Self::Launched(s) => Ok(s.read_u8().await? == 1),
        }
    }
}
struct Active {
    cancel: watch::Sender<bool>,
    done: watch::Receiver<bool>,
    child: Option<WorkerChild>,
}
impl Active {
    fn stop(&mut self) {
        self.cancel.send_replace(true);
        if let Some(child) = &mut self.child {
            child.kill();
        }
    }
}
#[derive(Default)]
struct RevocationRegistry {
    sessions: BTreeSet<Session>,
    handles: BTreeSet<Key>,
    // One watermark per tenant replaces an unbounded set of failed invocation IDs.
    retired: BTreeMap<TenantId, ExecutionHandleId>,
    tenant_slots: BTreeMap<TenantId, std::sync::Weak<Semaphore>>,
    active: BTreeMap<Key, Active>,
}
impl RevocationRegistry {
    fn retire(&mut self, key: &Key) {
        self.handles.remove(key);
        self.retired
            .entry(key.0.clone())
            .and_modify(|v| *v = (*v).max(key.2))
            .or_insert(key.2);
    }
}
/// Fail closed unless the operator explicitly permits development confinement.
#[derive(Default, Debug)]
pub struct WasmSupervisorConfig {
    /// Permit macOS preview or Linux without full Landlock enforcement.
    pub allow_dev_confinement: bool,
    /// Operator-supplied SHA-256 of the runtime-only launcher and worker.
    pub worker_sha256: Option<Sha256Digest>,
    /// Exact values to remove from guest output and diagnostics.
    pub known_secrets: Vec<SecretBytes>,
}
impl WasmSupervisorConfig {
    fn check_ready(&self, event: WorkerToBroker) -> Result<(), WasmLaneError> {
        match event {
            WorkerToBroker::Ready {
                fips_active: false, ..
            } if cfg!(feature = "fips") => Err(WorkerFailed),
            WorkerToBroker::Ready {
                fips_active: _,
                confinement_level: ConfinementLevel::LinuxLandlockSeccomp,
            } => Ok(()),
            WorkerToBroker::Ready { .. } if self.allow_dev_confinement => Ok(()),
            WorkerToBroker::Ready { .. } | WorkerToBroker::Failed(_) => Err(WorkerFailed),
            _ => Err(Protocol),
        }
    }
}
struct Registration<'a> {
    lane: &'a WasmLaneSupervisor,
    key: Key,
    finish: watch::Sender<bool>,
    armed: bool,
}
impl Drop for Registration<'_> {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let mut registry = self.lane.lock();
        if let Some(mut active) = registry.active.remove(&self.key) {
            active.stop();
        }
        registry.retire(&self.key);
        self.finish.send_replace(true);
    }
}
/// Shared admission, callback and revocation authority.
#[derive(Clone)]
pub struct WasmLaneSupervisor {
    worker: PathBuf,
    roots: Arc<TrustRoots>,
    policy: Arc<WasmLanePolicy>,
    #[cfg(target_os = "linux")]
    launcher: Option<Arc<crate::launcher::Launcher>>,
    slots: Arc<Semaphore>,
    registry: Arc<Mutex<RevocationRegistry>>,
    config: Arc<WasmSupervisorConfig>,
}
impl std::fmt::Debug for WasmLaneSupervisor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WasmLaneSupervisor")
            .field("policy", &self.policy)
            .finish_non_exhaustive()
    }
}
type Spawned = (
    WorkerChild,
    Option<ChildStdin>,
    Option<ChildStdout>,
    Option<tokio::process::ChildStderr>,
    Option<tempfile::TempDir>,
);
impl WasmLaneSupervisor {
    /// Attach the verified launcher before the daemon applies its irreversible filter.
    #[cfg(target_os = "linux")]
    pub fn prepare_launcher(&mut self) -> std::io::Result<u32> {
        let pin = self
            .config
            .worker_sha256
            .ok_or(std::io::ErrorKind::PermissionDenied)?;
        let launcher = crate::launcher::Launcher::start(
            &self.worker,
            pin,
            self.config.allow_dev_confinement,
            self.policy.max_concurrent_executions,
        )?;
        let fd = launcher.fd();
        self.launcher = Some(Arc::new(launcher));
        Ok(fd)
    }
    /// Check actual daemon launch capability.
    pub fn available(&self) -> bool {
        if self.policy.wasm_module_root.is_none() {
            return false;
        }
        #[cfg(target_os = "linux")]
        return self.launcher.as_ref().is_some_and(|l| l.live());
        #[cfg(not(target_os = "linux"))]
        true
    }
    fn spawn(&self) -> std::io::Result<Spawned> {
        #[cfg(target_os = "linux")]
        if let Some(l) = &self.launcher {
            let (s, i, o, e) = l.spawn()?;
            return Ok((WorkerChild::Launched(s), Some(i), Some(o), Some(e), None));
        }
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()?;
        let mut c = with_spawn_lock(|| {
            Command::new(&self.worker)
                .arg("--worker")
                .args(
                    self.config
                        .allow_dev_confinement
                        .then_some("--allow-dev-confinement"),
                )
                .env_clear()
                .current_dir(dir.path())
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .kill_on_drop(true)
                .spawn()
        })?;
        let (i, o, e) = (c.stdin.take(), c.stdout.take(), c.stderr.take());
        Ok((WorkerChild::Direct(c), i, o, e, Some(dir)))
    }
    /// Public compiler pins for host key-role checks at startup.
    pub fn compiler_roots(&self) -> &TrustRoots {
        &self.roots
    }

    /// Use a trusted absolute worker path and trusted compiler roots.
    pub fn new(
        worker: PathBuf,
        roots: TrustRoots,
        policy: WasmLanePolicy,
    ) -> Result<Self, WasmLaneError> {
        Self::with_config(worker, roots, policy, WasmSupervisorConfig::default())
    }
    /// Set developer confinement and exact secret values explicitly.
    pub fn with_config(
        worker: PathBuf,
        roots: TrustRoots,
        policy: WasmLanePolicy,
        config: WasmSupervisorConfig,
    ) -> Result<Self, WasmLaneError> {
        if !worker.is_absolute()
            || !(1..=Semaphore::MAX_PERMITS).contains(&policy.max_concurrent_executions)
            || !(1..=policy.max_concurrent_executions).contains(&policy.max_concurrent_per_tenant)
            || policy.max_revoked_sessions_per_tenant == 0
            || policy.max_host_call_bytes > MAX_PAYLOAD_BYTES
        {
            return Err(LimitExceeded);
        }
        Ok(Self {
            worker,
            roots: Arc::new(roots),
            slots: Arc::new(Semaphore::new(policy.max_concurrent_executions)),
            policy: Arc::new(policy),
            #[cfg(target_os = "linux")]
            launcher: None,
            registry: Default::default(),
            config: Arc::new(config),
        })
    }
    fn lock(&self) -> std::sync::MutexGuard<'_, RevocationRegistry> {
        self.registry.lock().unwrap_or_else(|e| e.into_inner())
    }
    /// Hold an active registration at the pre-launch cancellation point.
    #[cfg(test)]
    pub fn hold_registration(
        &self,
        tenant: TenantId,
        session: SessionId,
    ) -> tokio::task::JoinHandle<()> {
        let key = (tenant, session, ExecutionHandleId(1));
        let (cancel, mut revoked) = watch::channel(false);
        let (finish, done) = watch::channel(false);
        let lane = self.clone();
        assert!(lane
            .lock()
            .active
            .insert(
                key.clone(),
                Active {
                    cancel,
                    done,
                    child: None
                }
            )
            .is_none());
        tokio::spawn(async move {
            let _registration = Registration {
                lane: &lane,
                key,
                finish,
                armed: true,
            };
            assert!(revoked.changed().await.is_ok() && *revoked.borrow());
        })
    }
    /// Inspect the actual tenant revocation budget in the loopback tests.
    #[cfg(test)]
    pub fn revoked_count(&self, tenant: &TenantId) -> usize {
        self.lock()
            .sessions
            .iter()
            .filter(|(t, _)| t == tenant)
            .count()
    }
    /// Permanently cancel an invocation and wait for reaping.
    pub async fn revoke_handle(
        &self,
        tenant: &TenantId,
        session: &SessionId,
        handle_id: ExecutionHandleId,
    ) {
        let id = (tenant.clone(), session.clone(), handle_id);
        let done = {
            let mut r = self.lock();
            if !r.active.contains_key(&id) {
                if r.handles.iter().filter(|(t, _, _)| t == tenant).count()
                    >= self.policy.max_revoked_sessions_per_tenant
                {
                    r.retired
                        .insert(tenant.clone(), ExecutionHandleId(u64::MAX));
                } else {
                    r.handles.insert(id.clone());
                }
            }
            r.active.get_mut(&id).map(|a| {
                a.stop();
                a.done.clone()
            })
        };
        if let Some(mut done) = done {
            let _ = done.wait_for(|v| *v).await;
        }
    }
    /// Stop all current tenant invocations without consulting durable state.
    pub async fn revoke_tenant(&self, tenant: &TenantId) {
        let waits = self
            .lock()
            .active
            .iter_mut()
            .filter(|((t, _, _), _)| t == tenant)
            .map(|(_, a)| {
                a.stop();
                a.done.clone()
            })
            .collect::<Vec<_>>();
        for mut done in waits {
            let _ = done.wait_for(|v| *v).await;
        }
    }
    /// Cancel all matching invocations and prevent future admission.
    pub async fn revoke_session(&self, tenant: &TenantId, session: &SessionId) {
        let key = (tenant.clone(), session.clone());
        let waits = {
            let mut r = self.lock();
            if r.sessions.iter().filter(|(t, _)| t == tenant).count()
                < self.policy.max_revoked_sessions_per_tenant
            {
                r.sessions.insert(key);
            }
            let full = r.sessions.iter().filter(|(t, _)| t == tenant).count()
                >= self.policy.max_revoked_sessions_per_tenant;
            r.active
                .iter_mut()
                .filter(|((t, s, _), _)| t == tenant && (full || s == session))
                .map(|(_, a)| {
                    a.stop();
                    a.done.clone()
                })
                .collect::<Vec<_>>()
        };
        for mut done in waits {
            let _ = done.wait_for(|v| *v).await;
        }
    }
    /// Verify before spawn. A separate owner task reaps even on caller cancellation.
    pub async fn execute(
        &self,
        req: WasmExecutionRequest,
        handler: Arc<dyn HostImportHandler>,
    ) -> Result<WasmExecutionReport, WasmLaneError> {
        let start = Instant::now();
        req.limits.check(self.policy.limits)?;
        let deadline = start
            .checked_add(Duration::from_millis(req.limits.wall_ms))
            .ok_or(LimitExceeded)?;
        let tenant_slots = {
            let mut r = self.lock();
            r.tenant_slots.retain(|_, v| v.strong_count() > 0);
            let weak = r.tenant_slots.entry(req.tenant.clone()).or_default();
            let slots = weak
                .upgrade()
                .unwrap_or_else(|| Arc::new(Semaphore::new(self.policy.max_concurrent_per_tenant)));
            *weak = Arc::downgrade(&slots);
            slots
        };
        let permits = Arc::new((
            tenant_slots.try_acquire_owned().map_err(|_| Saturated)?,
            self.slots
                .clone()
                .try_acquire_owned()
                .map_err(|_| Saturated)?,
        ));
        let this = self.clone();
        let (mut tx, rx) = oneshot::channel();
        tokio::spawn(async move {
            let result = this
                .run(req, handler, &mut tx, start, deadline, &permits)
                .await;
            drop(permits);
            let _ = tx.send(result);
        });
        rx.await.map_err(|_| WorkerFailed)?
    }
    fn init(&self, req: &WasmExecutionRequest) -> Result<Zeroizing<Vec<u8>>, WasmLaneError> {
        if !self.policy.allowed_modules_by_tenant.is_empty()
            && !self
                .policy
                .allowed_modules_by_tenant
                .get(&req.tenant)
                .is_some_and(|ids| ids.contains(&req.manifest.module_id))
        {
            return Err(HostDenied);
        }
        let bytes = Zeroizing::new(artifact(
            self.policy
                .wasm_module_root
                .as_deref()
                .ok_or(InvalidArtifact)?,
            &req.path,
        )?);
        let m = &req.manifest;
        m.verify(&self.roots, &bytes, req.limits, self.policy.limits)?;
        if req.input.len().saturating_add(bytes.len()) > MAX_PAYLOAD_BYTES
            || req.allowed_host_imports.len() > 64
            || !req.allowed_host_imports.iter().all(|op| identifier(op))
        {
            return Err(LimitExceeded);
        }
        encode(&BrokerToWorker::Init {
            manifest: Box::new(m.clone()),
            trusted_signer_key_id: m.signer_key_id.clone(),
            trusted_root_hex: hex::encode(self.roots.get(&m.signer_key_id).ok_or(UntrustedSigner)?),
            cwasm_bytes_b64: B64.encode(&*bytes).into(),
            input_bytes_b64: B64.encode(&*req.input).into(),
            effective_limits: req.limits,
            policy_limits: self.policy.limits,
            max_host_call_bytes: self.policy.max_host_call_bytes,
        })
    }
    async fn run(
        &self,
        req: WasmExecutionRequest,
        handler: Arc<dyn HostImportHandler>,
        tx: &mut oneshot::Sender<Result<WasmExecutionReport, WasmLaneError>>,
        start: Instant,
        deadline: Instant,
        permits: &Arc<(
            tokio::sync::OwnedSemaphorePermit,
            tokio::sync::OwnedSemaphorePermit,
        )>,
    ) -> Result<WasmExecutionReport, WasmLaneError> {
        let id = (req.tenant.clone(), req.session.clone(), req.handle_id);
        let session = (req.tenant.clone(), req.session.clone());
        let (cancel, mut revoked) = watch::channel(false);
        let (finish, done) = watch::channel(false);
        {
            let mut r = self.lock();
            if r.sessions.contains(&session)
                || r.sessions.iter().filter(|(t, _)| t == &req.tenant).count()
                    >= self.policy.max_revoked_sessions_per_tenant
                || r.handles.contains(&id)
                || r.retired
                    .get(&req.tenant)
                    .is_some_and(|v| *v >= req.handle_id)
            {
                return Err(Revoked);
            }
            if r.active.contains_key(&id) {
                return Err(DuplicateHandle);
            }
            r.active.insert(
                id.clone(),
                Active {
                    cancel,
                    done,
                    child: None,
                },
            );
        }
        let mut registration = Registration {
            lane: self,
            key: id.clone(),
            finish,
            armed: true,
        };
        let this = self.clone();
        let hold = permits.clone();
        let prepare = tokio::task::spawn_blocking(move || {
            // A stalled mount must still consume its tenant and global quotas.
            let _hold = hold;
            this.init(&req).map(|init| (req, init))
        });
        let (req, init) = tokio::select! {
            biased;
            _=revoked.changed()=>return Err(Revoked),
            _=tx.closed()=>return Err(Revoked),
            r=tokio::time::timeout_at(deadline.into(),prepare)=>r.map_err(|_|DeadlineExceeded)?.map_err(|_|WorkerFailed)??,
        };
        if Instant::now() >= deadline {
            return Err(DeadlineExceeded);
        }
        let (child, stdin, stdout, stderr, _dir) = self.spawn().map_err(|_| WorkerFailed)?;
        {
            let mut r = self.lock();
            let active = r.active.get_mut(&id).ok_or(WorkerFailed)?;
            active.child = Some(child);
            let cancelled = *revoked.borrow();
            if cancelled {
                active.stop();
            }
        }
        let mut result = {
            let callback_cancel = revoked.clone();
            let work = async {
                let mut diagnostics = Zeroizing::new(Vec::new());
                let read = async {
                    stderr
                        .ok_or(WorkerFailed)?
                        .take(MAX_STDERR as u64)
                        .read_to_end(&mut diagnostics)
                        .await
                        .map_err(|_| WorkerFailed)?;
                    Ok::<_, WasmLaneError>(())
                };
                let ipc = async {
                    let mut input = stdin.ok_or(WorkerFailed)?;
                    let mut stdout = stdout.ok_or(WorkerFailed)?;
                    self.config.check_ready(receive(&mut stdout).await?)?;
                    send(&mut input, &init).await?;
                    self.exchange(&req, &*handler, input, stdout, deadline, callback_cancel)
                        .await
                };
                let (mut completed, ()) = tokio::try_join!(ipc, read)?;
                completed.stderr.extend_from_slice(&diagnostics);
                Ok(WasmExecutionReport {
                    handle_id: req.handle_id,
                    exit_code: completed.exit_code,
                    fuel_consumed: completed.fuel_consumed,
                    output_bytes: completed.output_bytes,
                    host_calls_used: completed.host_calls_used,
                    wall_ms: 0,
                    stdout: self.config.scrub(&completed.stdout),
                    stderr_summary: printable(&self.config.scrub(&completed.stderr))
                        .take(MAX_STDERR)
                        .collect::<String>()
                        .into(),
                })
            };
            tokio::pin!(work);
            tokio::select! {
                biased;
                _=revoked.changed()=>Err(Revoked),
                _=tx.closed()=>Err(Revoked),
                v=tokio::time::timeout(deadline.saturating_duration_since(Instant::now()),&mut work)=>v.unwrap_or(Err(DeadlineExceeded)),
            }
        };
        {
            let mut r = self.lock();
            let active = r.active.get_mut(&id).ok_or(WorkerFailed)?;
            if result.is_err() {
                active.stop();
            }
        }
        // Keep the child reachable by revocation while waiting for exit.
        let wait = || {
            std::future::poll_fn(|cx| {
                let mut registry = self.lock();
                let Some(child) = registry.active.get_mut(&id).and_then(|a| a.child.as_mut())
                else {
                    return std::task::Poll::Ready(Err(WorkerFailed));
                };
                let mut waiting = std::pin::pin!(child.wait());
                std::future::Future::poll(waiting.as_mut(), cx).map_err(|_| WorkerFailed)
            })
        };
        if result.is_ok() {
            result = tokio::select! {
                biased;
                _=revoked.changed()=>Err(Revoked),
                _=tx.closed()=>Err(Revoked),
                status=tokio::time::timeout(deadline.saturating_duration_since(Instant::now()),wait())=>match status{
                    Ok(Ok(true))=>result,
                    Err(_)=>Err(DeadlineExceeded),
                    _=>Err(WorkerFailed)
                }
            };
        }
        if result.is_err() {
            if let Some(active) = self.lock().active.get_mut(&id) {
                active.stop();
            }
            if wait().await.is_err() {
                result = Err(WorkerFailed)
            }
        }
        let mut r = self.lock();
        if *revoked.borrow() && result.is_ok() {
            result = Err(Revoked);
        }
        r.active.remove(&id);
        if result.is_err() {
            r.retire(&id);
        }
        registration.armed = false;
        drop(r);
        if let Ok(report) = &mut result {
            report.wall_ms = start.elapsed().as_millis() as u64;
        }
        registration.finish.send_replace(true);
        result
    }
    async fn exchange(
        &self,
        req: &WasmExecutionRequest,
        handler: &dyn HostImportHandler,
        mut input: ChildStdin,
        mut output: ChildStdout,
        deadline: Instant,
        revoked: watch::Receiver<bool>,
    ) -> Result<Completion, WasmLaneError> {
        let mut calls = 0;
        loop {
            match receive(&mut output).await? {
                WorkerToBroker::Ready { .. } => return Err(Protocol),
                WorkerToBroker::Failed(e) => return Err(e),
                WorkerToBroker::HostCall { op, payload } => {
                    if calls >= self.policy.max_host_calls
                        || !req.manifest.allowed_host_imports.contains(&op)
                        || !req.allowed_host_imports.contains(&op)
                    {
                        return Err(HostDenied);
                    }
                    let data =
                        Zeroizing::new(B64.decode(payload.as_bytes()).map_err(|_| Protocol)?);
                    if data.len() > self.policy.max_host_call_bytes {
                        return Err(HostDenied);
                    }
                    calls += 1;
                    let mut callback = std::pin::pin!(async { handler.call(&op, &data).await });
                    let response = Zeroizing::new(
                        std::future::poll_fn(|cx| {
                            if *revoked.borrow() {
                                return std::task::Poll::Ready(Err(Revoked));
                            }
                            if Instant::now() >= deadline {
                                return std::task::Poll::Ready(Err(DeadlineExceeded));
                            }
                            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                                std::future::Future::poll(callback.as_mut(), cx)
                            }))
                            .unwrap_or(std::task::Poll::Ready(Err(WorkerFailed)))
                        })
                        .await?,
                    );
                    if response.len() > self.policy.max_host_call_bytes {
                        return Err(HostDenied);
                    }
                    send(
                        &mut input,
                        &encode(&BrokerToWorker::HostCallResult {
                            payload: B64.encode(&*response).into(),
                        })?,
                    )
                    .await?;
                }
                WorkerToBroker::Completed {
                    exit_code,
                    fuel_consumed,
                    output_bytes,
                    stdout,
                    stderr,
                } => {
                    let stdout =
                        Zeroizing::new(B64.decode(stdout.as_bytes()).map_err(|_| Protocol)?);
                    let err = Zeroizing::new(B64.decode(stderr.as_bytes()).map_err(|_| Protocol)?);
                    if fuel_consumed > req.limits.fuel
                        || output_bytes > req.limits.output_bytes
                        || err.len() > MAX_STDERR
                        || stdout.len() + err.len().min(MAX_STDERR) > output_bytes
                        || err.len() != output_bytes.saturating_sub(stdout.len()).min(MAX_STDERR)
                    {
                        return Err(Protocol);
                    }
                    return Ok(Completion {
                        exit_code,
                        fuel_consumed,
                        output_bytes,
                        host_calls_used: calls,
                        stdout,
                        stderr: err,
                    });
                }
            }
        }
    }
}
fn printable(data: &[u8]) -> impl Iterator<Item = char> + '_ {
    data.iter().map(|&b| {
        if b.is_ascii_graphic() || b == b' ' {
            char::from(b)
        } else {
            '?'
        }
    })
}

impl std::fmt::Debug for WasmExecutionReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WasmExecutionReport")
            .field("handle_id", &self.handle_id)
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for WasmExecutionRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WasmExecutionRequest")
            .field("handle_id", &self.handle_id)
            .finish_non_exhaustive()
    }
}

impl WasmSupervisorConfig {
    // Scan the original bytes, including invalid UTF-8 and overlapping matches.
    // Mask in place in a separate buffer to preserve byte limits and offsets.
    fn scrub(&self, data: &[u8]) -> Zeroizing<Vec<u8>> {
        use memchr::memmem;
        let mut out = Zeroizing::new(data.to_vec());
        for secret in self.known_secrets.iter().filter(|s| !s.is_empty()) {
            let s = secret.as_slice();
            let finder = memmem::Finder::new(s);
            let mut pos = 0;
            while let Some(offset) = finder.find(&data[pos..]) {
                pos += offset;
                out[pos..pos + s.len()].fill(b'*');
                pos += 1;
            }
            // Mask any trailing prefix of a known secret that may have been truncated at the buffer cap.
            let min_prefix = s.len().min(4);
            let max_prefix = s.len().saturating_sub(1).min(data.len());
            for prefix_len in (min_prefix..=max_prefix).rev() {
                if data.ends_with(&s[..prefix_len]) {
                    let tail_start = data.len() - prefix_len;
                    out[tail_start..].fill(b'*');
                    break;
                }
            }
        }
        for prefix in [
            b"ghp_".as_slice(),
            b"github_pat_",
            b"sk-",
            b"AKIA",
            b"xoxb-",
        ] {
            let mut pos = 0;
            while let Some(offset) = memmem::find(&data[pos..], prefix) {
                let start = pos + offset;
                pos = start + prefix.len();
                let boundary_ok = start == 0
                    || !data
                        .get(start - 1)
                        .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_');
                let suffix_start = pos;
                while data
                    .get(pos)
                    .is_some_and(|b| b.is_ascii_alphanumeric() || b"_-+/=.".contains(b))
                {
                    pos += 1;
                }
                if boundary_ok && pos - suffix_start >= 8 {
                    out[start..pos].fill(b'*');
                }
            }
        }
        let mut pos = 0;
        while let Some(offset) = memmem::find(&data[pos..], b"-----BEGIN ") {
            let start = pos + offset;
            pos = start + 11;
            let header = &data[pos..data.len().min(pos + 80)];
            if let Some(end) = memmem::find(header, b"PRIVATE KEY-----") {
                pos += end + b"PRIVATE KEY-----".len();
                pos = memmem::find(&data[pos..], b"PRIVATE KEY-----")
                    .map_or(data.len(), |n| pos + n + b"PRIVATE KEY-----".len());
                out[start..pos].fill(b'*');
            }
        }
        out
    }
}

#[test]
fn ready_requires_explicit_dev_opt_in() {
    let mut config = WasmSupervisorConfig::default();
    let ready = |confinement_level| WorkerToBroker::Ready {
        confinement_level,
        fips_active: true,
    };
    assert_eq!(
        config.check_ready(WorkerToBroker::Ready {
            confinement_level: ConfinementLevel::LinuxLandlockSeccomp,
            fips_active: false
        }),
        if cfg!(feature = "fips") {
            Err(WorkerFailed)
        } else {
            Ok(())
        }
    );
    assert_eq!(
        config.check_ready(ready(ConfinementLevel::LinuxLandlockSeccomp)),
        Ok(())
    );
    for level in [
        ConfinementLevel::MacOsDevPreview,
        ConfinementLevel::LinuxDevNoLandlock,
    ] {
        config.allow_dev_confinement = false;
        assert_eq!(config.check_ready(ready(level)), Err(WorkerFailed));
        config.allow_dev_confinement = true;
        assert_eq!(config.check_ready(ready(level)), Ok(()));
    }
    assert_eq!(
        config.check_ready(WorkerToBroker::HostCall {
            op: "echo".into(),
            payload: String::new().into()
        }),
        Err(Protocol)
    );
}
