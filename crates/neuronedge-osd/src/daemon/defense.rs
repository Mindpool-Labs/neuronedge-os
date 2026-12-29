use super::*;
mod friction;
mod telemetry;
pub(super) use friction::Bursts;
use friction::{window, Freeze, Window};
use neuronedge_os_crypto_fips::FipsHasher;
use neuronedge_os_crypto_traits::Hasher;
use neuronedge_os_egress::{DefensePolicyLookup, TripwireMatch, TripwireObserver};
use neuronedge_os_types::FrictionSignalKind;
use neuronedge_os_types::{DefenseEventKind, DefenseSeverity, SecretRef, Sha256Digest, TaintClass};
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    OnceLock, Weak,
};
use std::time::Instant as Tick;
use task_runtime_store::{DefensePolicyState, WorkspaceAttachOutcome};
pub(super) use telemetry::DefenseTelemetryEmitter;
use tokio::sync::{mpsc, oneshot};
use zeroize::Zeroizing;

#[derive(Default, Debug)]
pub(super) struct Lookup(OnceLock<Weak<DaemonState>>);
impl Lookup {
    pub(super) fn bind(&self, d: &NeuronEdgeOsDaemon) -> Result<(), DaemonError> {
        self.0.set(Arc::downgrade(&d.shared)).map_err(|_| Denied)
    }
}
impl DefensePolicyLookup for Lookup {
    fn policy_for_tenant(&self, t: &TenantId) -> DefensePolicyV1 {
        self.0
            .get()
            .and_then(Weak::upgrade)
            .and_then(|d| d.runtime.effective_defense_policy(t).ok())
            .map(|v| v.policy)
            .unwrap_or_else(DefensePolicyV1::strict_default)
    }
}
impl Sessions {
    // A lane alias is authoritative only for an open task in this tenant.
    fn dispatch_task(&self, t: &TenantId, s: &SessionId) -> Option<TaskId> {
        if let Some(task) = self.active_session_tasks.get(&(t.clone(), s.clone())) {
            return Some(task.clone());
        }
        let task = TaskId::parse(&format!("task_{}", s.as_str().strip_prefix("sess_")?)).ok()?;
        self.active_task_sessions
            .get(&task)
            .filter(|(tenant, _)| tenant == t)
            .map(|_| task)
    }
    fn authenticated_session(&self, t: &TenantId, task: &TaskId) -> Option<SessionId> {
        self.active_task_sessions
            .get(task)
            .filter(|(tenant, _)| tenant == t)
            .map(|(_, s)| s.clone())
    }
}
struct Target {
    state: Weak<DaemonState>,
    router: Option<Weak<crate::InferenceRouter>>,
    a: Option<Weak<neuronedge_os_lane_wasm::WasmLaneSupervisor>>,
    b: Option<Weak<neuronedge_os_lane_posix::PosixLaneSupervisor<'static>>>,
}
// A foreign match must not revoke the session. Suspend admission only until
// its mark commits. If a callback races the index lock, the worker resolves
// the task before lifting the short conservative hold.
#[derive(Default, Debug)]
pub(crate) struct PendingTaint {
    observer: OnceLock<Weak<Observer>>,
    unresolved: AtomicUsize,
    commits: AtomicUsize,
    tasks: Mutex<BTreeMap<String, usize>>,
}
impl PendingTaint {
    pub(crate) fn signal(&self, tenant: &str, task: &str, signal: FrictionSignalKind) -> bool {
        if let (Some(observer), Ok(t), Ok(id)) = (
            self.observer.get().and_then(Weak::upgrade),
            TenantId::parse(tenant),
            TaskId::parse(task),
        ) {
            return observer.friction(&t, &id, signal).is_ok();
        }
        false
    }
    pub(crate) fn escalation(
        &self,
        intent: &task_runtime_core::records::action_intent::ActionIntent,
    ) {
        if let (Some(observer), Ok(t), Ok(id)) = (
            self.observer.get().and_then(Weak::upgrade),
            TenantId::parse(intent.org_id.as_str()),
            TaskId::parse(intent.task_id.as_str()),
        ) {
            let _ = observer.record(
                &t,
                &id,
                FrictionSignalKind::TaintToSideEffectEscalation,
                Some((intent.action_id.clone(), intent.attempt_id.clone())),
            );
        }
    }
    pub(crate) fn begin(&self, task: Option<&TaskId>) -> bool {
        if let Some(task) = task {
            if let Ok(mut tasks) = self.tasks.try_lock() {
                *tasks.entry(task.as_str().into()).or_default() += 1;
                return true;
            }
        }
        self.unresolved.fetch_add(1, Ordering::SeqCst);
        false
    }
    fn resolve(&self, task: &TaskId) -> Result<(), DaemonError> {
        let mut tasks = self.tasks.lock().map_err(|_| Denied)?;
        *tasks.entry(task.as_str().into()).or_default() += 1;
        self.unresolved.fetch_sub(1, Ordering::SeqCst);
        Ok(())
    }
    pub(crate) fn committed(&self, task: &TaskId) -> Result<(), DaemonError> {
        let mut tasks = self.tasks.lock().map_err(|_| Denied)?;
        let count = tasks.get_mut(task.as_str()).ok_or(Denied)?;
        self.commits.fetch_add(1, Ordering::SeqCst);
        *count -= 1;
        if *count == 0 {
            tasks.remove(task.as_str());
        }
        Ok(())
    }
    // A complete begin/commit cycle during the read also invalidates its snapshot.
    pub(crate) fn permits_snapshot(&self, task: &str, read: impl FnOnce() -> bool) -> bool {
        let before = self.commits.load(Ordering::SeqCst);
        self.permits(task)
            && read()
            && self.permits(task)
            && before == self.commits.load(Ordering::SeqCst)
    }
    // The runtime's activation hook has no task argument.
    pub(crate) fn motion_permitted(&self) -> bool {
        self.tasks
            .lock()
            .is_ok_and(|tasks| tasks.is_empty() && self.unresolved.load(Ordering::SeqCst) == 0)
    }
    pub(crate) fn permits(&self, task: &str) -> bool {
        self.tasks.lock().is_ok_and(|tasks| {
            self.unresolved.load(Ordering::SeqCst) == 0 && !tasks.contains_key(task)
        })
    }
}
struct Event {
    indexed: bool,
    daemon: NeuronEdgeOsDaemon,
    tenant: TenantId,
    task: Option<TaskId>,
    session: SessionId,
    hit: TripwireMatch,
    own: bool,
}
enum Work {
    Freeze(Box<Freeze>),
    Event(Box<Event>),
    Drain(oneshot::Sender<bool>),
}
pub(crate) struct Observer {
    pub(crate) executor: tokio::runtime::Handle,
    pub(super) pending: Arc<PendingTaint>,
    target: OnceLock<Target>,
    tx: mpsc::UnboundedSender<Work>,
}
impl fmt::Debug for Observer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TripwireObserver")
    }
}
impl Observer {
    pub(super) fn new() -> Result<Self, DaemonError> {
        // Startup precedes the service executor. Keep a FIFO worker alive even for
        // synchronous lane callbacks and disconnected clients.
        let executor = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let handle = executor.handle().clone();
        let (tx, mut rx) = mpsc::unbounded_channel();
        std::thread::Builder::new()
            .name("defense-events".into())
            .spawn(move || {
                executor.block_on(async move {
                    let mut success = true;
                    let mut drains = Vec::new();
                    while let Some(work) = rx.recv().await {
                        match work {
                            Work::Freeze(freeze) => {
                                let (done, completion) = tokio::sync::watch::channel(false);
                                drains.retain(|r: &tokio::sync::watch::Receiver<bool>| {
                                    if r.has_changed().is_err() {
                                        success &= *r.borrow();
                                        false
                                    } else {
                                        true
                                    }
                                });
                                drains.push(completion);
                                tokio::spawn(async move {
                                    if let Err(error) = freeze.run().await {
                                        if matches!(
                                            error,
                                            DaemonError::Operator(
                                                OperatorErrorCode::CheckpointUnavailable
                                            )
                                        ) {
                                            if let Ok(mut tracker) = freeze.daemon.bursts.lock() {
                                                tracker.checkpoint_failures += 1;
                                            }
                                        }
                                        tracing::error!(
                                            "friction containment or checkpoint failed"
                                        );
                                        return;
                                    }
                                    done.send_replace(true);
                                });
                            }
                            Work::Event(event) => {
                                if event.run().await.is_err() {
                                    success = false;
                                    tracing::error!("defense event persistence failed");
                                }
                            }
                            Work::Drain(reply) => {
                                let pending = drains.clone();
                                tokio::spawn(async move {
                                    let mut ok = success;
                                    for mut done in pending {
                                        if !*done.borrow_and_update()
                                            && done.changed().await.is_err()
                                        {
                                            ok = false;
                                        }
                                    }
                                    let _ = reply.send(ok);
                                });
                            }
                        }
                    }
                })
            })?;
        Ok(Self {
            executor: handle,
            tx,
            pending: Default::default(),
            target: OnceLock::new(),
        })
    }
    pub(super) fn bind(&self, d: &NeuronEdgeOsDaemon) -> Result<(), DaemonError> {
        self.pending
            .observer
            .set(Arc::downgrade(&d.observer))
            .map_err(|_| Denied)?;
        self.target
            .set(Target {
                state: Arc::downgrade(&d.shared),
                router: d.inference_router.as_ref().map(Arc::downgrade),
                a: d.lane_a.as_ref().map(Arc::downgrade),
                b: d.lane_b.as_ref().map(Arc::downgrade),
            })
            .map_err(|_| Denied)
    }
    pub(crate) fn daemon(&self) -> Option<NeuronEdgeOsDaemon> {
        let target = self.target.get()?;
        Some(NeuronEdgeOsDaemon {
            shared: target.state.upgrade()?,
            lane_a: target.a.as_ref().and_then(Weak::upgrade),
            lane_b: target.b.as_ref().and_then(Weak::upgrade),
            inference_router: target.router.as_ref().and_then(Weak::upgrade),
        })
    }
    fn enqueue(
        &self,
        t: &TenantId,
        task: Option<&TaskId>,
        s: &SessionId,
        hit: &TripwireMatch,
        own: bool,
    ) {
        let Some(daemon) = self.daemon() else { return };
        let task = task
            .cloned()
            .or_else(|| daemon.sessions.try_lock().ok()?.dispatch_task(t, s));
        if own {
            if let Some(k) = &task {
                daemon.sinkholes.stop_task(t, k);
            }
        }
        let event = Event {
            indexed: !own && self.pending.begin(task.as_ref()),
            daemon,
            tenant: t.clone(),
            task,
            session: s.clone(),
            hit: hit.clone(),
            own,
        };
        if self.tx.send(Work::Event(Box::new(event))).is_err() {
            tracing::error!("defense worker unavailable");
        }
    }
}
impl TripwireObserver for Observer {
    fn on_friction(
        &self,
        t: &TenantId,
        task: Option<&TaskId>,
        s: &SessionId,
        signal: FrictionSignalKind,
    ) -> Result<(), neuronedge_os_egress::EgressError> {
        let denied = neuronedge_os_egress::EgressError::RequestDenied;
        let daemon = self.daemon().ok_or(denied)?;
        let bound = daemon
            .sessions
            .lock()
            .map_err(|_| denied)?
            .dispatch_task(t, s);
        let task = match (bound, task) {
            (Some(bound), Some(id)) if &bound != id => return Err(denied),
            (Some(bound), _) => bound,
            (None, Some(id)) if containment::alias(id).as_ref().ok() == Some(s) => id.clone(),
            _ => return Err(denied),
        };
        self.friction(t, &task, signal).map_err(|_| denied)
    }
    fn on_own_live_match(
        &self,
        t: &TenantId,
        task: Option<&TaskId>,
        s: &SessionId,
        h: &TripwireMatch,
    ) {
        self.enqueue(t, task, s, h, true)
    }
    fn on_foreign_or_retired_match(
        &self,
        t: &TenantId,
        task: Option<&TaskId>,
        s: &SessionId,
        h: &TripwireMatch,
    ) {
        self.enqueue(t, task, s, h, false)
    }
}
fn digest(bytes: &[u8]) -> Sha256Digest {
    Sha256Digest::from_bytes(FipsHasher.sha256(bytes))
}
impl Event {
    async fn run(&self) -> Result<(), DaemonError> {
        let (d, t, s, h) = (&self.daemon, &self.tenant, &self.session, &self.hit);
        let task = self
            .task
            .clone()
            .or_else(|| d.sessions.lock().ok()?.dispatch_task(t, s))
            .or_else(|| TaskId::parse(&format!("task_{}", s.as_str().strip_prefix("sess_")?)).ok())
            .ok_or_else(|| {
                if !self.own {
                    d.observer.pending.unresolved.fetch_sub(1, Ordering::SeqCst);
                }
                Denied
            })?;
        if !self.own && !self.indexed {
            d.observer.pending.resolve(&task)?;
        }
        // Runtime adapters use a task-derived session alias. Receipts must
        // name the authenticated session stored for that task.
        let id = Id::parse(task.as_str()).map_err(|_| Denied)?;
        let lookup = d.reader.read(|tx| {
            if !tx
                .get_task(&id)?
                .is_some_and(|row| row.org_id.as_str() == t.as_str())
            {
                return Err(task_runtime_core::reason::ReasonCode::AuthorityDenied.into());
            }
            Ok(tx
                .get_active_session_for_task(&task)?
                .filter(|row| &row.tenant_id == t)
                .map(|row| row.session_id))
        });
        let authenticated = match lookup {
            Ok(session) => session,
            Err(task_runtime_store::StoreError::Reason(_)) => return Err(Denied),
            Err(_) if self.own => {
                d.broker.containment_fence().halt_all_dispatch();
                let real = d
                    .sessions
                    .lock()
                    .map_err(|_| Denied)?
                    .authenticated_session(t, &task);
                let session = real.as_ref().unwrap_or(s);
                let derived = d.stop(t, &task, session)?;
                if d.finish_defense(t, &task, "placeholder_tripwire_triggered", "tripwire")
                    .await
                    .is_none()
                {
                    d.drain_pair(t, session, &derived).await;
                }
                return Err(Denied);
            }
            Err(e) => return Err(e.into()),
        };
        let s = authenticated.as_ref().unwrap_or(s);
        let mut metadata = serde_json::json!({"placeholder_id":h.placeholder_id,"transform":h.transform.wire(),"connector_id":h.connector_id});
        if self.own {
            metadata["is_decoy"] = h.is_decoy.into();
        }
        let hash = digest(&task_runtime_core::canonical::bytes(&metadata).map_err(|_| Denied)?);
        if !self.own {
            d.commit_taint(
                t,
                &task,
                TaintClass::CrossSessionArtifact,
                &hash.to_oags_string(),
            )
            .await?;
            d.observer.pending.committed(&task)?;
            return d
                .record_event(&task, s, DefenseEventKind::TaintEscalated, hash)
                .await;
        }
        let derived = d.stop(t, &task, s)?;
        let reason = "placeholder_tripwire_triggered";
        if let Some(outcome) = d.finish_defense(t, &task, reason, "tripwire").await {
            outcome?;
            return d
                .record_event(&task, s, DefenseEventKind::CanaryTripped, hash)
                .await;
        }
        let persist = async {
            if authenticated.is_some() {
                d.runtime
                    .commit_session_tombstone(
                        t,
                        &task,
                        s,
                        reason,
                        "tripwire",
                        d.runtime.boot_session_epoch(),
                    )
                    .await?;
            }
            d.runtime
                .quarantine_task_for_defense(t, &task, reason, "daemon")
                .await
        };
        let (drained, committed) = tokio::join!(d.drain_pair(t, s, &derived), persist);
        if committed.as_ref().is_err_and(|e| {
            e.reason_code == task_runtime_core::reason::ReasonCode::DependencyUnavailable
        }) {
            d.broker.containment_fence().halt_all_dispatch();
        }
        committed?;
        if authenticated.is_some() {
            d.record_event(&task, s, DefenseEventKind::CanaryTripped, hash)
                .await?;
        }
        if drained.iter().any(|r| !r.success)
            || d.broker
                .containment_fence()
                .in_flight_sends(t, Some(&task), Some(s))
                != 0
        {
            return Err(Denied);
        }
        if authenticated.is_some() {
            d.runtime.mark_session_tombstone_contained(t, s).await?;
        }
        Ok(())
    }
}
pub(super) fn policy_error(e: task_runtime_core::error::RuntimeError) -> DaemonError {
    if e.reason_code == task_runtime_core::reason::ReasonCode::DependencyUnavailable {
        DaemonError::Operator(OperatorErrorCode::CheckpointUnavailable)
    } else {
        e.into()
    }
}
impl From<DefensePolicyState> for ResponsePayload {
    fn from(v: DefensePolicyState) -> Self {
        Self::DefensePolicyApplied(DefensePolicyAppliedPayload {
            tenant_id: v.tenant_id,
            policy: v.policy,
            effective_policy_digest: v.effective_policy_digest.to_oags_string(),
            policy_revision: v.policy_revision,
        })
    }
}
impl NeuronEdgeOsDaemon {
    #[cfg(test)]
    #[allow(dead_code)]
    pub(crate) fn deliver_canary(
        &self,
        t: &TenantId,
        k: &TaskId,
        s: &SessionId,
        hit: &TripwireMatch,
    ) {
        self.observer.on_own_live_match(t, Some(k), s, hit);
    }
    /// Wait for all previously reported matches and report any persistence failure.
    pub async fn drain_tripwire_events(&self) -> Result<(), DaemonError> {
        let (tx, rx) = oneshot::channel();
        self.observer.tx.send(Work::Drain(tx)).map_err(|_| Denied)?;
        if rx.await.map_err(|_| Denied)? {
            Ok(())
        } else if self.broker.containment_fence().is_globally_halted()
            || self.bursts.lock().map_err(|_| Denied)?.checkpoint_failures > 0
        {
            Err(DaemonError::Operator(
                OperatorErrorCode::CheckpointUnavailable,
            ))
        } else {
            Err(Denied)
        }
    }
    pub(super) async fn record_event(
        &self,
        task: &TaskId,
        s: &SessionId,
        kind: DefenseEventKind,
        hash: Sha256Digest,
    ) -> Result<(), DaemonError> {
        let subject = neuronedge_os_receipts::ReceiptSubject::Session {
            session_id: s.clone(),
            task_id: task.clone(),
        };
        let (entry, proof) = self
            .runtime
            .record_and_confirm_defense_event(
                subject,
                kind,
                DefenseSeverity::High,
                kind.default_atlas_ttp().map(|id| id.wire().into()),
                digest(kind.wire().as_bytes()),
                hash,
            )
            .await?;
        self.telemetry.offer(self, &entry);
        if matches!(
            kind,
            DefenseEventKind::CanaryTripped
                | DefenseEventKind::SinkholeEngaged
                | DefenseEventKind::SinkholeClosed
        ) && proof.is_none()
        {
            return Err(Denied);
        }
        Ok(())
    }
    // The store has no attachment listing API. Read only the keys of
    // quarantined or cleanly closed tasks. Retry interrupted detach operations.
    pub(super) async fn release_prior_workspaces(
        &self,
        path: &std::path::Path,
    ) -> Result<(), DaemonError> {
        let rows = {
            let db = rusqlite::Connection::open_with_flags(
                path,
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
            )
            .map_err(|_| Denied)?;
            let mut query = db
                .prepare(
                    "SELECT a.tenant_id, a.task_id, a.workspace_storage_id
                 FROM workspace_attachments a
                 WHERE EXISTS (SELECT 1 FROM task_quarantines q WHERE a.task_id=q.task_id AND a.tenant_id=q.tenant_id)
                    OR EXISTS (SELECT 1 FROM sessions s WHERE s.task_id=a.task_id AND s.tenant_id=a.tenant_id
                               AND s.closed_cleanly_at_ms IS NOT NULL)",
                )
                .map_err(|_| Denied)?;
            let rows = query
                .query_map([], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                    ))
                })
                .map_err(|_| Denied)?;
            rows.collect::<Result<Vec<_>, _>>().map_err(|_| Denied)?
        };
        for (tenant, task, storage) in rows {
            self.runtime
                .detach_workspace(
                    &TenantId::parse(&tenant).map_err(|_| Denied)?,
                    &TaskId::parse(&task).map_err(|_| Denied)?,
                    &WorkspaceStorageId::parse(&storage).map_err(|_| Denied)?,
                )
                .await?;
        }
        Ok(())
    }
    pub(super) async fn verify_policies(
        &self,
        policies: &BTreeMap<TenantId, DefensePolicyV1>,
    ) -> Result<(), DaemonError> {
        for (tenant, policy) in policies {
            policy.validate().map_err(|_| Denied)?;
            let expected = policy
                .digest(|bytes| FipsHasher.sha256(bytes))
                .map_err(|_| Denied)?;
            self.runtime.finalize_pending_defense_policy(tenant).await?;
            if self
                .runtime
                .effective_defense_policy(tenant)?
                .effective_policy_digest
                != expected
            {
                return Err(Denied);
            }
        }
        Ok(())
    }
    pub(super) fn defense_status(
        &self,
        tenant_id: TenantId,
        task_id: Option<TaskId>,
    ) -> Result<ResponsePayload, DaemonError> {
        let v = self.runtime.effective_defense_policy(&tenant_id)?;
        let mut p = DefenseStatusPayload {
            friction_score: None,
            friction_buffer_drops: self.bursts.lock().map_err(|_| Denied)?.drops,
            telemetry_drops: self.telemetry.drops.load(Ordering::Relaxed),
            defense_telemetry_opt_in: self.telemetry.tenant.as_ref() == Some(&tenant_id),
            tenant_id,
            task_id,
            policy: v.policy,
            policy_revision: v.policy_revision,
            effective_policy_digest: v.effective_policy_digest.to_oags_string(),
            task_taint_classes: None,
            task_taint_set_digest: None,
            lane_scrub_hits: None,
        };
        if let Some(task) = &p.task_id {
            let id = Id::parse(task.as_str()).map_err(|_| Denied)?;
            let (classes, hash) = self.reader.read(|tx| {
                if !tx
                    .get_task(&id)?
                    .is_some_and(|r| r.org_id.as_str() == p.tenant_id.as_str())
                {
                    return Err(task_runtime_core::reason::ReasonCode::AuthorityDenied.into());
                }
                tx.task_taint_classes(&id)
            })?;
            let tracker = self.bursts.lock().map_err(|_| Denied)?;
            let pending = tracker
                .fallback
                .get(&(p.tenant_id.clone(), task.clone()))
                .copied()
                .unwrap_or_default();
            p.friction_score = Some(
                self.runtime
                    .task_friction_score(&p.tenant_id, task)?
                    .saturating_add(u64::from(pending)),
            );
            drop(tracker);
            p.task_taint_classes = Some(classes);
            p.task_taint_set_digest = Some(hash.to_oags_string());
            p.lane_scrub_hits = Some(
                self.scrub_hits
                    .lock()
                    .map_err(|_| Denied)?
                    .get(task)
                    .copied()
                    .unwrap_or_default(),
            );
        }
        Ok(ResponsePayload::DefenseStatus(p))
    }
    fn checked_task(&self, state: &Sessions, key: &SessionKey) -> Result<TaskId, DaemonError> {
        let task = state.active_session_tasks.get(key).ok_or(Denied)?;
        if !self.observer.pending.permits(task.as_str())
            || state.revoked.contains_key(key)
            || state.closing.contains(key)
            || self
                .broker
                .containment_fence()
                .is_fenced(&key.0, Some(task), Some(&key.1))
        {
            return Err(Denied);
        }
        Ok(task.clone())
    }
    pub(crate) fn active_task(&self, t: &TenantId, s: &SessionId) -> Result<TaskId, DaemonError> {
        let state = self.sessions.lock().map_err(|_| Denied)?;
        self.checked_task(&state, &(t.clone(), s.clone()))
    }
    /// Return the shared detector for trusted host integrations.
    pub fn placeholder_tripwire(&self) -> Arc<PlaceholderTripwire> {
        self.tripwire.clone()
    }
    fn issue<T>(
        &self,
        t: &TenantId,
        s: &SessionId,
        w: Option<&WorkspaceStorageId>,
        f: impl FnOnce() -> Result<T, DaemonError>,
    ) -> Result<T, DaemonError> {
        let key = (t.clone(), s.clone());
        let bindings = self.workspaces.try_lock().map_err(|_| Denied)?;
        let state = self.sessions.lock().map_err(|_| Denied)?;
        self.checked_task(&state, &key)?;
        if w.is_some_and(|w| !bindings.get(&key).is_some_and(|set| set.contains(w))) {
            return Err(Denied);
        }
        f()
    }
    /// Issue a live reference under verified confinement.
    pub fn issue_session_placeholder_in_workspace(
        &self,
        meta: SecretBindingMeta,
        workspace_storage_id: Option<WorkspaceStorageId>,
        secret: SecretBytes,
    ) -> Result<SecretRef, DaemonError> {
        self.issue(
            &meta.tenant_id.clone(),
            &meta.session_id.clone(),
            workspace_storage_id.as_ref(),
            || {
                self.vault
                    .issue_live_placeholder_in_workspace(
                        self.verified_report()?,
                        meta,
                        workspace_storage_id.clone(),
                        secret,
                        &FipsCsprng,
                    )
                    .map_err(|_| Denied)
            },
        )
    }
    /// Issue a fixed preview credential in an active session.
    pub fn issue_session_synthetic_placeholder_in_workspace(
        &self,
        meta: SecretBindingMeta,
        workspace_storage_id: Option<WorkspaceStorageId>,
    ) -> Result<SecretRef, DaemonError> {
        self.issue(
            &meta.tenant_id.clone(),
            &meta.session_id.clone(),
            workspace_storage_id.as_ref(),
            || {
                self.vault
                    .issue_synthetic_placeholder_in_workspace(
                        meta,
                        workspace_storage_id.clone(),
                        &FipsCsprng,
                    )
                    .map_err(|_| Denied)
            },
        )
    }
    /// Issue an opaque decoy without vault credentials.
    pub fn issue_session_decoy(
        &self,
        t: &TenantId,
        s: &SessionId,
        w: Option<WorkspaceStorageId>,
    ) -> Result<Zeroizing<String>, DaemonError> {
        self.issue(t, s, w.as_ref(), || {
            self.tripwire
                .issue_decoy_placeholder(t, s, w.clone(), &FipsCsprng)
                .map_err(|_| Denied)
        })
    }
    /// Register newly provisioned storage with the runtime.
    pub async fn register_clean_workspace(
        &self,
        t: &TenantId,
        w: &WorkspaceStorageId,
    ) -> Result<(), DaemonError> {
        Ok(self.runtime.register_clean_workspace(t, w).await?)
    }
    /// Commit inherited marks before publishing a workspace binding.
    pub async fn attach_session_workspace(
        &self,
        t: &TenantId,
        s: &SessionId,
        w: &WorkspaceStorageId,
        writable: bool,
    ) -> Result<WorkspaceAttachOutcome, DaemonError> {
        let mut bindings = self.workspaces.lock().await;
        let task = self.active_task(t, s)?;
        let key = (t.clone(), s.clone());
        let outcome = self.runtime.attach_workspace(t, &task, w, writable).await?;
        bindings.entry(key).or_default().insert(w.clone());
        self.tripwire.bind_session_workspace(t, s, w.clone());
        self.tripwire
            .bind_session_workspace(t, &containment::alias(&task)?, w.clone());
        self.report_readers(
            t,
            &outcome.escalated_task_ids,
            digest(w.as_str().as_bytes()),
        )
        .await;
        self.active_task(t, s)?;
        Ok(outcome)
    }
    async fn report_readers(&self, t: &TenantId, readers: &[TaskId], hash: Sha256Digest) {
        for task in readers {
            let session = self
                .sessions
                .lock()
                .ok()
                .and_then(|state| state.authenticated_session(t, task));
            if let Some(session) = session {
                if self
                    .record_event(task, &session, DefenseEventKind::TaintEscalated, hash)
                    .await
                    .is_err()
                {
                    tracing::warn!("could not record reader taint receipt");
                }
            }
        }
    }
    async fn commit_taint(
        &self,
        t: &TenantId,
        task: &TaskId,
        class: TaintClass,
        source: &str,
    ) -> Result<(), DaemonError> {
        let outcome = self
            .runtime
            .record_task_taint(t, task, class, source)
            .await?;
        self.report_readers(t, &outcome.affected_reader_tasks, digest(source.as_bytes()))
            .await;
        Ok(())
    }
    /// Remove access while retaining the workspace's marks and fingerprints.
    pub async fn detach_session_workspace(
        &self,
        t: &TenantId,
        s: &SessionId,
        w: &WorkspaceStorageId,
    ) -> Result<(), DaemonError> {
        let mut bindings = self.workspaces.lock().await;
        let task = self.active_task(t, s)?;
        let set = bindings
            .get_mut(&(t.clone(), s.clone()))
            .filter(|set| set.contains(w))
            .ok_or(Denied)?;
        self.runtime.detach_workspace(t, &task, w).await?;
        set.remove(w);
        let alias = containment::alias(&task)?;
        self.tripwire.unbind_session_workspace(t, s);
        self.tripwire.unbind_session_workspace(t, &alias);
        for other in set.iter() {
            self.tripwire.bind_session_workspace(t, s, other.clone());
            self.tripwire
                .bind_session_workspace(t, &alias, other.clone());
        }
        Ok(())
    }
    pub(super) async fn detach_all(&self, t: &TenantId, s: &SessionId) -> Result<(), DaemonError> {
        let mut bindings = self.workspaces.lock().await;
        let key = (t.clone(), s.clone());
        if let Some(set) = bindings.get(&key) {
            // A prior close may have committed before a failed detach. The
            // session row retains the task identity for an administrator retry.
            let task = self
                .reader
                .read(|tx| tx.get_session(s))?
                .filter(|row| &row.tenant_id == t)
                .ok_or(Denied)?
                .task_id;
            for w in set {
                self.runtime.detach_workspace(t, &task, w).await?;
            }
            self.tripwire
                .unbind_session_workspace(t, &containment::alias(&task)?);
            bindings.remove(&key);
            self.sessions
                .lock()
                .map_err(|_| Denied)?
                .pending_detach
                .remove(&task);
        }
        self.tripwire.unbind_session_workspace(t, s);
        Ok(())
    }
    /// Release a page only after capability admission and durable classification.
    pub async fn ingest_browser_content(
        &self,
        t: &TenantId,
        s: &SessionId,
        source: &str,
        content: Vec<u8>,
    ) -> Result<Vec<u8>, DaemonError> {
        use neuronedge_os_lane_posix::browser::LiveCapabilityGate;
        if !self.host.live_gate().is_enabled(t, s, "cap_browser") {
            return Err(Denied);
        }
        self.ingest_external_content(t, s, Some(TaintClass::UntrustedWeb), source, content)
            .await
    }
    /// Classify repository content before returning any bytes.
    pub async fn ingest_repo_content(
        &self,
        t: &TenantId,
        s: &SessionId,
        source: &str,
        content: Vec<u8>,
    ) -> Result<Vec<u8>, DaemonError> {
        self.ingest_external_content(
            t,
            s,
            Some(TaintClass::UntrustedRepoContent),
            source,
            content,
        )
        .await
    }
    /// Persist an explicit source class or the conservative external feed default.
    pub async fn ingest_external_content(
        &self,
        t: &TenantId,
        s: &SessionId,
        class: Option<TaintClass>,
        source: &str,
        content: Vec<u8>,
    ) -> Result<Vec<u8>, DaemonError> {
        let task = self.active_task(t, s)?;
        self.commit_taint(
            t,
            &task,
            class.unwrap_or_else(TaintClass::default_unknown_source),
            source,
        )
        .await?;
        self.active_task(t, s)?;
        Ok(content)
    }
    pub(crate) fn check_lane_task(
        &self,
        t: &TenantId,
        s: &SessionId,
        task: &TaskId,
    ) -> Result<(), DaemonError> {
        if &containment::alias(task)? != s {
            return (self.active_task(t, s)? == *task)
                .then_some(())
                .ok_or(Denied);
        }
        let id = Id::parse(task.as_str()).map_err(|_| Denied)?;
        let allowed = self.reader.read(|tx| {
            Ok(tx
                .get_task(&id)?
                .is_some_and(|row| row.org_id.as_str() == t.as_str())
                && !tx.is_task_contained_or_quarantined(&id)?)
        })?;
        let state = self.sessions.lock().map_err(|_| Denied)?;
        let key = (t.clone(), s.clone());
        if !allowed
            || state.revoked.contains_key(&key)
            || state.closing.contains(&key)
            || !self.observer.pending.permits(task.as_str())
            || self
                .broker
                .containment_fence()
                .is_fenced(t, Some(task), Some(s))
        {
            return Err(Denied);
        }
        if let Some(real) = state.authenticated_session(t, task) {
            self.checked_task(&state, &(t.clone(), real))?;
        }
        Ok(())
    }
    /// Commit tool exposure and remove credential echoes before returning output.
    pub async fn scrub_posix_lane_output(
        &self,
        t: &TenantId,
        s: &SessionId,
        task: &TaskId,
        data: &[u8],
    ) -> Result<(Vec<u8>, usize), DaemonError> {
        self.check_lane_task(t, s, task)?;
        self.commit_taint(
            t,
            task,
            TaintClass::UntrustedToolOutput,
            &digest(data).to_oags_string(),
        )
        .await?;
        self.scrub_output(t, s, task, data)
    }
    pub(crate) fn scrub_output(
        &self,
        t: &TenantId,
        s: &SessionId,
        task: &TaskId,
        data: &[u8],
    ) -> Result<(Vec<u8>, usize), DaemonError> {
        let result = self.tripwire.scrub_lane_output(t, s, data);
        self.check_lane_task(t, s, task)?;
        if result.1 > 0 {
            self.observer
                .friction(t, task, FrictionSignalKind::PlaceholderEchoAttempt)?;
            let mut hits = self.scrub_hits.lock().map_err(|_| Denied)?;
            let count = hits.entry(task.clone()).or_default();
            *count = count.saturating_add(result.1 as u64);
        }
        Ok(result)
    }
}
