//! Session ownership, observation limits and irreversible containment.
use super::*;
use neuronedge_os_crypto_traits::Hasher;
use neuronedge_os_types::{
    sinkhole_frames_chain_start, sinkhole_frames_chain_step, BootSessionEpoch, ContainmentMode,
    DefenseEventKind, Sha256Digest, SinkholeBoundsV1, SinkholeCaptureFrameV1, SinkholeChannel,
    SinkholeCloseReason as Close, MAX_SINKHOLE_FRAME_BYTES,
};
use std::{collections::BTreeSet, fs::File, time::Duration};
use task_runtime_store::{SessionSinkholeRecord, SinkholeQuotaLimits};
use tokio::{sync::Mutex as AsyncMutex, time::Instant as Tick};
mod capture;
mod pipe;
use capture::Storage;
use pipe::Pack;
fn hash(bytes: &[u8]) -> [u8; 32] {
    neuronedge_os_crypto_fips::FipsHasher.sha256(bytes)
}
type Target = (TenantId, TaskId, SessionId);
#[derive(Default)]
enum Phase {
    #[default]
    Active,
    EngagingSinkhole,
    SinkholeObserve {
        route: Arc<Route>,
        timer: tokio::task::AbortHandle,
    },
    HardKill {
        route: Option<Arc<Route>>,
        close: Close,
    },
}
struct Session {
    target: Target,
    phase: Mutex<Phase>,
    retrying: std::sync::atomic::AtomicBool,
    reservation: Mutex<Option<capture::Reservation>>,
}
pub(super) struct Route {
    session: std::sync::Weak<Session>,
    uid: u32,
    boot: BootSessionEpoch,
    started: Tick,
    deadline: Tick,
    row: SessionSinkholeRecord,
    workspaces: BTreeSet<WorkspaceStorageId>,
    pack: AsyncMutex<Pack>,
    io: AsyncMutex<Capture>,
}
struct Capture {
    file: File,
    count: u32,
    bytes: u32,
    chain: Sha256Digest,
}
#[cfg(test)]
type GatePause = (
    bool,
    tokio::sync::oneshot::Sender<()>,
    tokio::sync::oneshot::Receiver<()>,
);
pub(super) struct SinkholeRouter {
    sessions: Mutex<BTreeMap<SessionKey, Arc<Session>>>,
    storage: Option<Arc<Storage>>,
    limits: SinkholeQuotaLimits,
    finish: [AsyncMutex<()>; 32],
    pub(super) events: Mutex<containment::EventIndex>,
    #[cfg(any(test, feature = "test-sinkhole-harness"))]
    hooks: Mutex<Harness>,
    #[cfg(test)]
    pause: Mutex<Option<GatePause>>,
}
#[cfg(any(test, feature = "test-sinkhole-harness"))]
#[derive(Debug, Default, Clone, Copy)]
struct Harness {
    #[cfg(not(target_os = "linux"))]
    simulate: bool,
    delay_ms: u64,
    fail_write: bool,
    fail_pack: bool,
    scan_error: bool,
    responder_delay_ms: u64,
}
impl SinkholeRouter {
    pub(super) fn new(s: &Settings) -> Result<Self, DaemonError> {
        Ok(Self {
            sessions: Default::default(),
            finish: Default::default(),
            events: Default::default(),
            storage: s
                .forensic_dir
                .as_ref()
                .map(|p| Storage::new(p, &s.state_dir, s.max_total_forensic_bytes).map(Arc::new))
                .transpose()?,
            limits: SinkholeQuotaLimits {
                max_per_tenant_sinkholes: s.max_per_tenant_sinkholes,
                max_concurrent_sinkholes: s.max_concurrent_sinkholes,
            },
            #[cfg(any(test, feature = "test-sinkhole-harness"))]
            hooks: Default::default(),
            #[cfg(test)]
            pause: Default::default(),
        })
    }
    pub(super) fn finish(&self, s: &SessionId) -> &AsyncMutex<()> {
        &self.finish[usize::from(hash(s.as_str().as_bytes())[0]) % self.finish.len()]
    }
    pub(super) fn stop_task(&self, t: &TenantId, k: &TaskId) -> Option<SessionId> {
        let v = self
            .list()
            .into_iter()
            .find(|v| &v.target.0 == t && &v.target.1 == k)?;
        v.stop(Close::OperatorEscalated);
        Some(v.target.2.clone())
    }
    fn supported(&self) -> bool {
        #[cfg(all(not(target_os = "linux"), any(test, feature = "test-sinkhole-harness")))]
        if self.hooks.lock().is_ok_and(|h| h.simulate) {
            return true;
        }
        sandbox::supports_strict_honeypot_confinement()
    }
    fn get(&self, t: &TenantId, s: &SessionId) -> Option<Arc<Session>> {
        self.sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&(t.clone(), s.clone()))
            .cloned()
    }
    pub(super) fn matches(&self, t: &TenantId, k: &TaskId, s: &SessionId) -> bool {
        self.get(t, s).is_some_and(|v| {
            v.target.1 == *k
                && matches!(
                    *v.lock(),
                    Phase::EngagingSinkhole | Phase::SinkholeObserve { .. }
                )
        })
    }
    pub(super) fn route(
        &self,
        uid: u32,
        req: &DaemonRequest,
        boot: &BootSessionEpoch,
    ) -> Result<Option<Arc<Route>>, DaemonError> {
        use DaemonRequest::*;
        let (t, s) = match req {
            Infer {
                tenant_id,
                session_id,
                ..
            }
            | RunWasmTool {
                tenant_id,
                session_id,
                ..
            }
            | WipeSession {
                tenant_id,
                session_id,
            }
            | RevokeLaneSession {
                tenant_id,
                session_id,
            }
            | CloseSession {
                tenant_id,
                session_id,
            } => (tenant_id, session_id),
            _ => return Ok(None),
        };
        let Some(session) = self.get(t, s) else {
            return Ok(None);
        };
        let phase = session.lock();
        match &*phase {
            Phase::Active => Ok(None),
            Phase::SinkholeObserve { route, .. }
                if route.uid == uid
                    && &route.boot == boot
                    && matches!(req, Infer { .. } | RunWasmTool { .. }) =>
            {
                Ok(Some(route.clone()))
            }
            _ => Err(Denied),
        }
    }
    fn list(&self) -> Vec<Arc<Session>> {
        self.sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .cloned()
            .collect()
    }
}
impl Session {
    fn lock(&self) -> std::sync::MutexGuard<'_, Phase> {
        self.phase.lock().unwrap_or_else(|e| e.into_inner())
    }
    fn stop(&self, close: Close) {
        let mut phase = self.lock();
        if matches!(*phase, Phase::HardKill { .. }) {
            return;
        }
        let route = if let Phase::SinkholeObserve { route, timer } = &*phase {
            timer.abort();
            Some(route.clone())
        } else {
            None
        };
        *phase = Phase::HardKill { route, close };
    }
}
impl NeuronEdgeOsDaemon {
    #[cfg(any(test, feature = "test-sinkhole-harness"))]
    /// Inject isolated test faults. Linux always uses the installed executable.
    pub fn set_sinkhole_harness(&self, delay_ms: u64, fail_write: bool, fail_pack: bool) {
        *self
            .sinkholes
            .hooks
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Harness {
            #[cfg(not(target_os = "linux"))]
            simulate: true,
            delay_ms,
            fail_write,
            fail_pack,
            ..Default::default()
        };
    }
    #[cfg(any(test, feature = "test-sinkhole-harness"))]
    /// Exercise detector failure and the pipe timeout without changing policy.
    pub fn set_sinkhole_io_faults(&self, scan_error: bool, responder_delay_ms: u64) {
        let mut hooks = self
            .sinkholes
            .hooks
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        hooks.scan_error = scan_error;
        hooks.responder_delay_ms = responder_delay_ms;
    }
    #[cfg(test)]
    #[allow(dead_code)]
    pub(crate) fn pause_sinkhole(
        &self,
        engage: bool,
    ) -> (
        tokio::sync::oneshot::Receiver<()>,
        tokio::sync::oneshot::Sender<()>,
    ) {
        let (arrived, wait) = tokio::sync::oneshot::channel();
        let (resume, go) = tokio::sync::oneshot::channel();
        *self
            .sinkholes
            .pause
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some((engage, arrived, go));
        (wait, resume)
    }
    #[cfg(test)]
    async fn pause_gate(&self, engage: bool) {
        let pause = self
            .sinkholes
            .pause
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take_if(|v| v.0 == engage);
        if let Some((_, arrived, go)) = pause {
            let _ = arrived.send(());
            let _ = go.await;
        }
    }
    #[cfg(test)]
    #[allow(dead_code)]
    pub(crate) async fn pack_killed(
        &self,
        t: &TenantId,
        s: &SessionId,
    ) -> Result<Arc<std::sync::atomic::AtomicBool>, DaemonError> {
        let session = self.sinkholes.get(t, s).ok_or(Denied)?;
        let route = match &*session.lock() {
            Phase::SinkholeObserve { route, .. } => route.clone(),
            _ => return Err(Denied),
        };
        let flag = route.pack.lock().await.killed.clone();
        Ok(flag)
    }
    #[cfg(test)]
    #[allow(dead_code)]
    pub(crate) fn suppress_timer(&self, t: &TenantId, s: &SessionId) -> Result<(), DaemonError> {
        let session = self.sinkholes.get(t, s).ok_or(Denied)?;
        let phase = session.lock();
        let Phase::SinkholeObserve { timer, .. } = &*phase else {
            return Err(Denied);
        };
        timer.abort();
        Ok(())
    }
    pub(super) async fn sinkhole_status(
        &self,
        t: TenantId,
        s: Option<SessionId>,
    ) -> Result<ResponsePayload, DaemonError> {
        let sessions = self
            .runtime
            .list_session_sinkholes(Some(&t))
            .await?
            .into_iter()
            .filter(|r| s.as_ref().is_none_or(|s| s == &r.session_id))
            .map(|r| SinkholeStatusPayload {
                tenant_id: r.tenant_id,
                task_id: r.task_id,
                session_id: r.session_id,
                engaged_at_ms: r.engaged_at_ms,
                expires_at_ms: r.expires_at_ms,
                close_reason: r.close_reason,
                capture_manifest_digest: r.capture_manifest_digest.map(|d| d.to_oags_string()),
            })
            .collect();
        Ok(ResponsePayload::SinkholeStatus { sessions })
    }
    pub(super) async fn engage(
        &self,
        p: &Principal,
        target: Target,
        reason: String,
        bounds: SinkholeBoundsV1,
        fallback: bool,
    ) -> Result<ResponsePayload, DaemonError> {
        let (t, k, s) = &target;
        let boot = self.runtime.boot_session_epoch();
        let row = self
            .reader
            .read(|tx| tx.get_session(s))?
            .filter(|r| {
                r.tenant_id == *t
                    && r.task_id == *k
                    && &r.boot_session_epoch == boot
                    && r.closed_cleanly_at_ms.is_none()
                    && r.contained_at_ms.is_none()
            })
            .ok_or(Denied)?;
        let result = |observing: bool, active: bool, outcome: Option<ResponsePayload>| {
            let containment = match outcome {
                Some(ResponsePayload::SessionContained(c)) => Some(c),
                _ => None,
            };
            ResponsePayload::SinkholeEngaged(SinkholeEngagedPayload {
                tenant_id: t.clone(),
                task_id: k.clone(),
                session_id: s.clone(),
                mode: if observing {
                    ContainmentMode::SinkholeObserve
                } else {
                    ContainmentMode::HardKill
                },
                escalated_to_hard_kill: !observing && !active,
                disposition: containment.as_ref().map(|c| c.disposition),
                containment_complete: containment.is_some_and(|c| {
                    c.checkpoint_confirmed
                        && c.tombstone_committed
                        && c.disposition == neuronedge_os_types::ContainmentDisposition::Contained
                }),
                session_still_active: active,
            })
        };
        if let Some(v) = self.sinkholes.get(t, s) {
            if v.target != target {
                return Err(Denied);
            }
            if matches!(&*v.lock(), Phase::SinkholeObserve {route,..} if Tick::now() < route.deadline)
            {
                return Ok(result(true, false, None));
            }
            // A concurrent startup or terminal transition is never re-entered.
            return Err(Denied);
        }
        let fenced = self
            .broker
            .containment_fence()
            .is_fenced(t, Some(k), Some(s));
        let reservation = self
            .sinkholes
            .storage
            .as_ref()
            .and_then(|d| d.admit(s, bounds.max_capture_bytes).ok());
        let valid = !reason.trim().is_empty() && reason.len() <= 256;
        let ready = valid
            && bounds.validate().is_ok()
            && self.sinkholes.supported()
            && self.host.honeypot().is_some()
            && !fenced
            && reservation.is_some()
            && self
                .reader
                .read(|tx| tx.check_sinkhole_quota(t, k, s, self.sinkholes.limits))
                .is_ok();
        if !ready {
            if !fallback
                && !fenced
                && !self.sinkholes.matches(t, k, s)
                && !self.runtime.has_session_tombstone(s).await?
            {
                return Ok(result(false, true, None));
            }
            let reason = if valid {
                reason
            } else {
                "invalid observation request".into()
            };
            let outcome = self
                .contain(p, t.clone(), k.clone(), s.clone(), reason.clone())
                .await?;
            if matches!(&outcome,ResponsePayload::SessionContained(c) if !c.checkpoint_confirmed || c.disposition != neuronedge_os_types::ContainmentDisposition::Contained)
            {
                let v = Arc::new(Session {
                    target: target.clone(),
                    phase: Mutex::new(Phase::HardKill {
                        route: None,
                        close: Close::OperatorEscalated,
                    }),
                    retrying: Default::default(),
                    reservation: Default::default(),
                });
                self.retry_kill(v, &reason, &format!("uid:{}", p.uid));
            }
            return Ok(result(false, false, Some(outcome)));
        }
        let session = {
            let mut sessions = self.sinkholes.sessions.lock().map_err(|_| Denied)?;
            if self
                .sessions
                .lock()
                .map_err(|_| Denied)?
                .revoked
                .contains_key(&(t.clone(), s.clone()))
            {
                return Err(Denied);
            }
            let session = sessions
                .entry((t.clone(), s.clone()))
                .or_insert_with(|| {
                    Arc::new(Session {
                        target: target.clone(),
                        phase: Default::default(),
                        retrying: Default::default(),
                        reservation: Mutex::new(reservation),
                    })
                })
                .clone();
            {
                let mut phase = session.lock();
                if !matches!(*phase, Phase::Active) {
                    return Err(Denied);
                }
                *phase = Phase::EngagingSinkhole;
            }
            session
        };
        let actor = format!("uid:{}", p.uid);
        if let Err(close) = self
            .start_observation(&session, row.peer_uid, &reason, &actor, bounds)
            .await
        {
            let outcome = self
                .escalate_sinkhole_to_hard_kill(session, close, &reason, &actor)
                .await?;
            return Ok(result(false, false, Some(outcome)));
        }
        Ok(result(true, false, None))
    }
    async fn start_observation(
        &self,
        session: &Arc<Session>,
        uid: u32,
        reason: &str,
        actor: &str,
        bounds: SinkholeBoundsV1,
    ) -> Result<(), Close> {
        let (t, k, s) = &session.target;
        let failed = Close::PackUnavailable;
        if self
            .broker
            .containment_fence()
            .is_fenced(t, Some(k), Some(s))
        {
            return Err(Close::OperatorEscalated);
        }
        let derived = self.stop(t, k, s).map_err(|_| Close::OperatorEscalated)?;
        let workspaces = {
            let bindings = self.workspaces.lock().await;
            [s, &derived]
                .into_iter()
                .filter_map(|s| bindings.get(&(t.clone(), s.clone())))
                .flatten()
                .cloned()
                .collect()
        };
        let started = Tick::now();
        let deadline = started + Duration::from_millis(bounds.max_ttl_ms);
        let boot = self.runtime.boot_session_epoch();
        let row = self
            .runtime
            .engage_session_sinkhole(t, k, s, reason, actor, boot, &bounds, self.sinkholes.limits)
            .await
            .map_err(|_| Close::OperatorEscalated)?;
        let fence = self.broker.containment_fence();
        let until = Tick::now() + Duration::from_secs(5);
        while fence.in_flight_sends(t, Some(k), Some(s)) != 0 && Tick::now() < until {
            tokio::time::sleep(Duration::from_millis(10)).await
        }
        if self
            .drain_pair(t, s, &derived)
            .await
            .iter()
            .any(|r| !r.success)
            || fence.in_flight_sends(t, Some(k), Some(s)) != 0
        {
            return Err(Close::OperatorEscalated);
        }
        self.record_event(
            k,
            s,
            DefenseEventKind::SinkholeEngaged,
            Sha256Digest::from_bytes(hash(reason.as_bytes())),
        )
        .await
        .map_err(|_| Close::OperatorEscalated)?;

        if !matches!(*session.lock(), Phase::EngagingSinkhole) {
            return Err(failed);
        }
        let mut pack = self.spawn_pack().await.map_err(|_| failed)?;
        if pack
            .query(SinkholeChannel::InferencePrompt, 0)
            .await
            .is_err()
        {
            return Err(failed);
        }
        let _launch = self.sinkholes.finish(s).lock().await;
        if !matches!(*session.lock(), Phase::EngagingSinkhole) {
            return Err(Close::OperatorEscalated);
        }
        let storage = self
            .sinkholes
            .storage
            .as_ref()
            .ok_or(Close::StorageUnavailable)?;
        let file = match storage.create(s) {
            Ok(f) => f,
            Err(_) => {
                return Err(Close::StorageUnavailable);
            }
        };
        let route = Arc::new(Route {
            session: Arc::downgrade(session),
            uid,
            boot: boot.clone(),
            started,
            deadline,
            row,
            workspaces,
            pack: AsyncMutex::new(pack),
            io: AsyncMutex::new(Capture {
                file,
                count: 0,
                bytes: 0,
                chain: sinkhole_frames_chain_start(hash),
            }),
        });
        let observer = Arc::downgrade(&self.observer);
        let weak = Arc::downgrade(session);
        let timer = self.observer.executor.spawn(async move {
            tokio::time::sleep_until(deadline).await;
            if let (Some(d), Some(v)) =
                (observer.upgrade().and_then(|o| o.daemon()), weak.upgrade())
            {
                // Run separately so cancelling the timer cannot cancel the tombstone.
                tokio::spawn(async move {
                    d.terminate(v, Close::TtlExpired).await;
                });
            }
        });
        #[cfg(test)]
        self.pause_gate(true).await;
        let clear = matches!(self.runtime.has_session_tombstone(s).await, Ok(false));
        {
            let mut phase = session.lock();
            if clear
                && matches!(
                    self.reader.read(|tx| tx.has_session_tombstone(s)),
                    Ok(false)
                )
                && matches!(*phase, Phase::EngagingSinkhole)
                && Tick::now() < deadline
                && self.host.honeypot().is_some()
            {
                *phase = Phase::SinkholeObserve {
                    route,
                    timer: timer.abort_handle(),
                };
                return Ok(());
            }
        }
        timer.abort();
        // Drop closes the cancellation channel. Preserve the file for sealing.
        Err(if Tick::now() >= deadline {
            Close::TtlExpired
        } else {
            failed
        })
    }
    async fn terminate(&self, v: Arc<Session>, close: Close) {
        if self
            .escalate_sinkhole_to_hard_kill(v, close, close.wire(), "runtime")
            .await
            .is_err()
        {
            tracing::error!("observation containment incomplete")
        }
    }
    pub(crate) fn disable_sinkholes(&self) {
        for v in self.sinkholes.list() {
            let Some(d) = self.observer.daemon() else {
                continue;
            };
            if matches!(
                *v.lock(),
                Phase::EngagingSinkhole | Phase::SinkholeObserve { .. }
            ) {
                v.stop(Close::PackUnavailable);
                self.observer.executor.spawn(async move {
                    let _ = d.finish_kill(v, "pack disabled", "runtime").await;
                });
            }
        }
    }
    pub(super) async fn wait_disabled(&self) {
        for v in self.sinkholes.list() {
            if matches!(
                *v.lock(),
                Phase::HardKill {
                    close: Close::PackUnavailable,
                    ..
                }
            ) {
                let _ = tokio::time::timeout(Duration::from_secs(5), async {
                    while !self
                        .runtime
                        .has_session_tombstone(&v.target.2)
                        .await
                        .unwrap_or(false)
                    {
                        tokio::time::sleep(Duration::from_millis(5)).await
                    }
                })
                .await;
            }
        }
    }
    pub(super) async fn contain_observation(
        &self,
        t: &TenantId,
        k: &TaskId,
        s: &SessionId,
        reason: &str,
        uid: u32,
    ) -> Option<Result<ResponsePayload, DaemonError>> {
        let v = self.sinkholes.get(t, s)?;
        if &v.target.1 != k {
            return Some(Err(Denied));
        }
        Some(
            self.escalate_sinkhole_to_hard_kill(
                v,
                Close::OperatorEscalated,
                reason,
                &format!("uid:{uid}"),
            )
            .await,
        )
    }
    pub(super) async fn finish_defense(
        &self,
        t: &TenantId,
        k: &TaskId,
        reason: &str,
        actor: &str,
    ) -> Option<Result<ResponsePayload, DaemonError>> {
        let s = self.sinkholes.stop_task(t, k)?;
        let v = self.sinkholes.get(t, &s)?;
        Some(self.finish_kill(v, reason, actor).await)
    }
    async fn escalate_sinkhole_to_hard_kill(
        &self,
        v: Arc<Session>,
        close: Close,
        reason: &str,
        actor: &str,
    ) -> Result<ResponsePayload, DaemonError> {
        v.stop(close);
        self.finish_kill(v, reason, actor).await
    }
    async fn finish_kill(
        &self,
        v: Arc<Session>,
        reason: &str,
        actor: &str,
    ) -> Result<ResponsePayload, DaemonError> {
        let response = self.kill_once(&v, reason, actor).await;
        if !matches!(&response, Ok(ResponsePayload::SessionContained(c)) if c.checkpoint_confirmed)
        {
            self.retry_kill(v, reason, actor);
        }
        response
    }
    // Do not wait for capture I/O or a durable tombstone on this path.
    pub(super) async fn terminate_tenant_sinkholes(&self, tenant: &TenantId) {
        let mut kills = tokio::task::JoinSet::new();
        for session in self
            .sinkholes
            .list()
            .into_iter()
            .filter(|v| &v.target.0 == tenant)
        {
            session.stop(Close::StorageUnavailable);
            if let Phase::HardKill {
                route: Some(route), ..
            } = &*session.lock()
            {
                let route = route.clone();
                kills.spawn(async move {
                    if tokio::time::timeout(Duration::from_secs(2), async {
                        route.pack.lock().await.kill().await;
                    })
                    .await
                    .is_err()
                    {
                        tracing::error!("sinkhole worker termination timed out");
                    }
                });
            }
            self.retry_kill(session, "storage_unavailable", "revocation_authority");
        }
        while let Some(result) = kills.join_next().await {
            if result.is_err() {
                tracing::error!("sinkhole worker termination failed");
            }
        }
    }
    fn retry_kill(&self, v: Arc<Session>, reason: &str, actor: &str) {
        use std::sync::atomic::Ordering;
        if !v.retrying.swap(true, Ordering::AcqRel) {
            let observer = Arc::downgrade(&self.observer);
            let (reason, actor) = (reason.to_owned(), actor.to_owned());
            self.observer.executor.spawn(async move {
                let mut delay = 1;
                loop {
                    tokio::time::sleep(Duration::from_secs(delay)).await;
                    let Some(d) = observer.upgrade().and_then(|o| o.daemon()) else { break };
                    if matches!(d.kill_once(&v,&reason,&actor).await, Ok(ResponsePayload::SessionContained(c)) if c.checkpoint_confirmed) {
                        v.retrying.store(false, Ordering::Release);
                        break;
                    }
                    delay = (delay*2).min(30);
                }
            });
        }
    }
    async fn kill_once(
        &self,
        v: &Session,
        reason: &str,
        actor: &str,
    ) -> Result<ResponsePayload, DaemonError> {
        let (t, k, s) = &v.target;
        let _guard = self.sinkholes.finish(s).lock().await;
        let derived = self.stop(t, k, s)?;
        let (route, close) = match &*v.lock() {
            Phase::HardKill { route, close } => (route.clone(), *close),
            _ => return Err(Denied),
        };
        let tomb = self
            .runtime
            .commit_session_tombstone_with_close_reason(
                t,
                k,
                s,
                reason,
                actor,
                self.runtime.boot_session_epoch(),
                close,
            )
            .await;
        if tomb.is_err() {
            self.broker.containment_fence().halt_new_sends();
        }
        let outcome = self
            .runtime
            .quarantine_task_for_sinkhole_escalation(t, k, reason, actor, close)
            .await;
        let mut subsystems = self.drain_pair(t, s, &derived).await;
        let committed = tomb.is_ok();
        let drained = outcome.is_ok_and(|r| r.drain_complete);
        subsystems.push(SubsystemContainmentStatus {
            subsystem: "runtime".into(),
            configured: true,
            success: drained,
        });
        let in_flight_sends = self
            .broker
            .containment_fence()
            .in_flight_sends(t, Some(k), Some(s));
        if let Some(route) = &route {
            // Wait for a pending append only after the permanent fence has committed.
            drop(route.io.lock().await);
            route.pack.lock().await.kill().await;
            if let Phase::HardKill { route, .. } = &mut *v.lock() {
                *route = None;
            }
        }
        let confirmed = match tomb {
            Ok(tomb) if in_flight_sends == 0 && subsystems.iter().all(|r| r.success) => {
                self.complete_tombstone(&tomb).await.is_ok()
            }
            _ => false,
        };
        if confirmed {
            self.sinkholes
                .sessions
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&(t.clone(), s.clone()));
            v.reservation
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take();
        }
        Ok(ResponsePayload::SessionContained(ContainmentPayload {
            tenant_id: t.clone(),
            task_id: k.clone(),
            session_id: s.clone(),
            disposition: if confirmed {
                neuronedge_os_types::ContainmentDisposition::Contained
            } else {
                neuronedge_os_types::ContainmentDisposition::Draining
            },
            in_flight_sends,
            tombstone_committed: committed,
            checkpoint_confirmed: confirmed,
            subsystems,
        }))
    }
}
