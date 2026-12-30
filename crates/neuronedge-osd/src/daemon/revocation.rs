//! Authenticate customer directives before installing any local fences.
use super::*;
use containment::alias;
use neuronedge_os_crypto_fips::{FipsEd25519Verifier, FipsHasher};
use neuronedge_os_crypto_traits::{Csprng, Ed25519Verifier, Hasher};
use neuronedge_os_types::{
    DefenseEventKind, RevocationDirectiveV1, RevocationScopeV1 as Scope, Sha256Digest,
    MAX_REVOCATION_DIRECTIVE_BYTES, OFFLINE_REVOCATION_FUTURE_SKEW_MS, REVOCATION_CLOCK_SKEW_MS,
};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use task_runtime_adapters::traits::CoordinatorClient;
use task_runtime_core::coordinator::RevocationPollError;
use task_runtime_store::{BeginRevocationDirective, RevocationBeginOutcome, StoreError};
use RevocationApplyStatus as Status;

const ACTOR: &str = "revocation_authority";
pub(super) const SESSION_ACTOR: &str = "session_revocation_authority";
type Targets = BTreeSet<(TaskId, SessionId)>;
#[derive(Clone, Copy)]
pub(super) enum Source {
    LocalOfflineImport,
    CoordinatorRelay,
}
fn now() -> Result<u64, DaemonError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Denied)?
        .as_millis()
        .try_into()
        .map_err(|_| Denied)
}

pub(super) struct Relay {
    client: Option<Arc<dyn CoordinatorClient>>,
    tenants: BTreeSet<TenantId>,
    installation: Option<String>,
    drain_timeout: Mutex<Duration>,
    interval: u64,
    pins: config::Pins,
    status: Mutex<&'static str>,
    cursors: tokio::sync::Mutex<BTreeMap<TenantId, u64>>,
}
impl Relay {
    pub(super) fn new(
        client: Option<Arc<Client>>,
        tenants: BTreeSet<TenantId>,
        installation: Option<String>,
        interval: u64,
        pins: config::Pins,
    ) -> Self {
        let status = if client.is_some() && !tenants.is_empty() {
            "starting"
        } else {
            "disabled"
        };
        Self {
            client: client.map(|c| c as Arc<dyn CoordinatorClient>),
            tenants,
            installation,
            drain_timeout: Mutex::new(Duration::from_secs(10)),
            interval,
            pins,
            status: Mutex::new(status),
            cursors: Default::default(),
        }
    }
    pub(super) fn status(&self) -> &'static str {
        *self.status.lock().unwrap_or_else(|e| e.into_inner())
    }
    fn drain_limit(&self) -> Duration {
        *self.drain_timeout.lock().unwrap_or_else(|e| e.into_inner())
    }
    fn set(&self, status: &'static str) {
        *self.status.lock().unwrap_or_else(|e| e.into_inner()) = status;
    }
}
struct Claim<'a> {
    tenant: &'a TenantId,
    scope: &'a Scope,
    digest: Sha256Digest,
    reason: &'a str,
    collision: bool,
    ids: Vec<Id>,
    targets: Targets,
}
impl NeuronEdgeOsDaemon {
    fn authenticate(
        &self,
        t: &TenantId,
        d: &RevocationDirectiveV1,
        source: Source,
    ) -> Result<Option<(Sha256Digest, u64)>, DaemonError> {
        if &d.tenant_id != t || !self.relay.tenants.contains(t) {
            return Err(Denied);
        }
        let skew = match source {
            Source::CoordinatorRelay if !matches!(d.scope, Scope::TenantAllActiveSessions {}) => {
                return Err(Denied)
            }
            Source::CoordinatorRelay => REVOCATION_CLOCK_SKEW_MS,
            Source::LocalOfflineImport => OFFLINE_REVOCATION_FUTURE_SKEW_MS,
        };
        d.validate_structure().map_err(|_| Denied)?;
        if serde_json::to_vec(d).map_err(|_| Denied)?.len() > MAX_REVOCATION_DIRECTIVE_BYTES {
            return Err(Denied);
        }
        if d.target_installation_id
            .as_ref()
            .is_some_and(|v| Some(v) != self.relay.installation.as_ref())
        {
            tracing::warn!(tenant=%t.as_str(),"revocation_target_mismatch");
            return Ok(None);
        }
        let time = now()?;
        if time > d.expires_at_ms.saturating_add(REVOCATION_CLOCK_SKEW_MS) {
            return Err(DaemonError::Operator(OperatorErrorCode::RevocationExpired));
        }
        if d.issued_at_ms > time.saturating_add(skew) {
            return Err(DaemonError::Operator(
                OperatorErrorCode::RevocationFutureClockSkew,
            ));
        }
        let key = self
            .relay
            .pins
            .get(&(t.clone(), d.authority_key_id.clone()))
            .ok_or(Denied)?;
        let mut sig = [0; 64];
        hex::decode_to_slice(&d.signature_hex, &mut sig).map_err(|_| Denied)?;
        let payload = d.signing_payload().map_err(|_| Denied)?;
        FipsEd25519Verifier
            .verify(key, &payload, &sig)
            .map_err(|_| Denied)?;
        Ok(Some((
            Sha256Digest::from_bytes(FipsHasher.sha256(&payload)),
            d.issued_at_ms.saturating_add(skew),
        )))
    }

    // No database access, motion locks or awaits while the admission lock is held.
    fn barrier(
        &self,
        t: &TenantId,
        scope: &Scope,
        cutoff: u64,
        ids: &[Id],
    ) -> Result<Targets, DaemonError> {
        let mut sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        let mut targets = Targets::new();
        match scope {
            Scope::Session {
                task_id,
                session_id,
            } => {
                if !ids.is_empty()
                    || sessions
                        .active_session_tasks
                        .get(&(t.clone(), session_id.clone()))
                        == Some(task_id)
                {
                    targets.insert((task_id.clone(), session_id.clone()));
                }
                return Ok(targets);
            }
            Scope::Task { task_id } => {
                sessions
                    .quarantined_tasks
                    .insert((t.clone(), task_id.clone()));
            }
            Scope::TenantAllActiveSessions {} => {
                let high = sessions
                    .tenant_cutoff_epoch_ms
                    .entry(t.clone())
                    .or_default();
                *high = (*high).max(cutoff);
            }
        }
        for id in ids {
            let task = TaskId::parse(id.as_str()).map_err(|_| Denied)?;
            sessions.quarantined_tasks.insert((t.clone(), task.clone()));
            targets.insert((task.clone(), alias(&task)?));
        }
        let matches = |task: &TaskId, time: Option<u64>| match scope {
            Scope::Task { task_id } => task_id == task,
            _ => {
                time.is_none_or(|ms| ms <= cutoff)
                    || alias(task).is_ok_and(|s| targets.contains(&(task.clone(), s)))
            }
        };
        let mut live = Targets::new();
        for (key, task) in &sessions.active_session_tasks {
            if &key.0 == t && matches(task, sessions.opened.get(key).copied().flatten()) {
                live.insert((task.clone(), key.1.clone()));
            }
        }
        for (key, owner) in &sessions.owners {
            if &key.0 != t || sessions.active_session_tasks.contains_key(key) {
                continue;
            }
            if let Some(task) = &owner.lane_task {
                if matches(task, owner.opened_at_ms) {
                    live.insert((task.clone(), key.1.clone()));
                }
            }
        }
        targets.extend(live);
        Ok(targets)
    }
    fn fence_targets(
        &self,
        t: &TenantId,
        targets: &Targets,
        session_only: bool,
    ) -> Result<(), DaemonError> {
        let mut failures = 0;
        for (k, s) in targets {
            if session_only {
                self.broker
                    .containment_fence()
                    .fence_session(t.clone(), s.clone());
                self.block_session(t, s);
            } else if self
                .host
                .with_motion_owner(k.as_str(), t.as_str(), || self.stop(t, k, s))
                .is_err()
            {
                failures += 1;
            }
        }
        if failures != 0 {
            tracing::error!(failures, "revocation fences incomplete");
            return Err(Denied);
        }
        Ok(())
    }

    pub(super) async fn apply_revocation_directive(
        &self,
        t: &TenantId,
        d: &RevocationDirectiveV1,
        source: Source,
    ) -> Result<Status, DaemonError> {
        let Some((digest, mut cutoff)) = self.authenticate(t, d, source)? else {
            return Ok(Status::IgnoredTargetMismatch);
        };
        let mut degraded = false;
        match self.reader.get_applied_revocation_directive(t, &digest) {
            Ok(Some(r)) if r.status == "applied" => return Ok(Status::AlreadyApplied),
            Ok(Some(r)) => cutoff = r.cutoff_at_ms.try_into().map_err(|_| Denied)?,
            Ok(None) => {}
            Err(StoreError::Sqlite(_) | StoreError::Io(_)) => degraded = true,
            Err(_) => return Err(Denied),
        }
        let ids = if degraded {
            vec![]
        } else {
            match self
                .reader
                .read(|tx| tx.revocation_targets(t, &d.scope, cutoff as i64))
            {
                Ok(ids) => ids,
                Err(StoreError::Sqlite(_) | StoreError::Io(_)) => {
                    degraded = true;
                    vec![]
                }
                Err(_) => return Err(Denied),
            }
        };
        let targets = self.barrier(t, &d.scope, cutoff, &ids)?;
        let fenced = self.fence_targets(t, &targets, matches!(d.scope, Scope::Session { .. }));
        if degraded {
            return Err(self.storage_failure(t).await);
        }
        let _lock = self.revocation_apply_lock.lock().await;
        let outcome =
            self.reader
                .begin_revocation_directive_and_quarantine(BeginRevocationDirective {
                    directive: d,
                    directive_digest: digest,
                    source: match source {
                        Source::CoordinatorRelay => "coordinator_relay",
                        Source::LocalOfflineImport => "local_offline_import",
                    },
                    cutoff_at_ms: cutoff as i64,
                    applied_at_ms: now()? as i64,
                    boot_session_epoch: self.runtime.boot_session_epoch(),
                });
        let (ids, collision) = match outcome {
            Err(StoreError::Sqlite(_) | StoreError::Io(_)) => {
                return Err(self.storage_failure(t).await)
            }
            Err(_) => return Err(Denied),
            Ok(RevocationBeginOutcome::AlreadyApplied { .. }) => return Ok(Status::AlreadyApplied),
            Ok(RevocationBeginOutcome::Started {
                affected_task_ids,
                equivocation_detected,
            }) => (affected_task_ids, equivocation_detected),
            Ok(RevocationBeginOutcome::ResumeApplying {
                record,
                affected_task_ids,
            }) => (affected_task_ids, record.equivocation_detected),
        };
        if fenced.is_err() {
            return Ok(Status::Draining);
        }
        self.finish_claim(
            Claim {
                tenant: t,
                scope: &d.scope,
                digest,
                reason: d.reason_code.wire(),
                collision,
                ids,
                targets,
            },
            cutoff,
        )
        .await
    }

    async fn storage_failure(&self, t: &TenantId) -> DaemonError {
        self.broker.containment_fence().halt_new_sends();
        self.runtime.stop_tenant_motion(t);
        let keys = {
            let mut state = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            state.halted_tenants.insert(t.clone());
            state
                .owners
                .keys()
                .chain(state.active_session_tasks.keys())
                .filter(|(tenant, _)| tenant == t)
                .map(|(_, s)| s.clone())
                .collect::<BTreeSet<_>>()
        };
        for s in &keys {
            self.broker
                .containment_fence()
                .fence_session(t.clone(), s.clone());
            self.block_session(t, s);
        }
        for s in &keys {
            self.vault.revoke_session(t, s);
            self.tripwire.unbind_session_workspace(t, s);
        }
        self.vault.revoke_tenant(t);
        let a = async {
            if let Some(l) = &self.lane_a {
                l.revoke_tenant(t).await;
                for s in &keys {
                    l.revoke_session(t, s).await;
                }
            }
        };
        let b = async {
            if let Some(l) = &self.lane_b {
                if l.registry.revoke_tenant(t).await.is_err() {
                    tracing::error!("tenant worker cleanup failed");
                }
            }
        };
        let kv = async {
            if let Some(local) = self.inference_router.as_ref().and_then(|r| r.local.clone()) {
                let tenant = t.clone();
                if !tokio::task::spawn_blocking(move || local.drain_tenant(&tenant))
                    .await
                    .unwrap_or(false)
                {
                    tracing::error!("tenant inference cleanup failed");
                }
            }
        };
        let cleanup = tokio::time::timeout(self.relay.drain_limit(), async {
            tokio::join!(a, b, kv);
        });
        let (result, ()) = tokio::join!(cleanup, self.terminate_tenant_sinkholes(t));
        if result.is_err() {
            tracing::error!("tenant cleanup timed out");
        }
        DaemonError::Io(std::io::Error::other("revocation storage unavailable"))
    }

    async fn finish_claim(&self, claim: Claim<'_>, cutoff: u64) -> Result<Status, DaemonError> {
        let Claim {
            tenant: t,
            scope,
            digest,
            reason,
            collision,
            ids,
            mut targets,
        } = claim;
        let session_only = matches!(scope, Scope::Session { .. });
        targets.extend(self.barrier(t, scope, cutoff, &ids)?);
        let fenced = self.fence_targets(t, &targets, session_only).is_ok();
        if let Scope::Session {
            task_id,
            session_id,
        } = scope
        {
            if self
                .runtime
                .record_session_only_tombstone(t, task_id, session_id, reason, SESSION_ACTOR)
                .is_err()
            {
                return Ok(Status::Draining);
            }
        }
        let grants = async {
            session_only
                || self
                    .runtime
                    .revoke_active_grants_scoped(t.as_str(), &ids, reason, ACTOR)
                    .await
                    .is_ok()
        };
        let mut drains = tokio::task::JoinSet::new();
        for (task, session) in &targets {
            let daemon = self.clone();
            let (t, k, s) = (t.clone(), task.clone(), session.clone());
            let reason = reason.to_owned();
            drains.spawn(async move {
                let mut success = true;
                // This lookup is exact. Only an existing observation has already
                // fenced its task and revoked grants at engagement.
                if let Some(result) = daemon
                    .contain_observation(&t, &k, &s, &reason, rustix::process::geteuid().as_raw())
                    .await
                {
                    success = matches!(result, Ok(ResponsePayload::SessionContained(ref r))
                        if r.tombstone_committed && r.subsystems.iter().all(|v| v.success));
                }
                // Aliases are separate members of the target set. Drain each exactly once.
                let statuses = daemon.drain_pair(&t, &s, &s).await;
                success && statuses.iter().all(|v| v.success)
            });
        }
        if !session_only {
            for id in &ids {
                let runtime = self.runtime.clone();
                let tenant = t.clone();
                let reason = reason.to_owned();
                let task = TaskId::parse(id.as_str()).map_err(|_| Denied)?;
                drains.spawn(async move {
                    runtime
                        .quarantine_task_for_defense(&tenant, &task, &reason, ACTOR)
                        .await
                        .is_ok()
                });
            }
        }
        let workers = async move {
            let mut ok = true;
            while let Some(result) = drains.join_next().await {
                ok &= result.unwrap_or(false);
            }
            ok
        };
        let limit = self.relay.drain_limit();
        let (grants, workers) = tokio::join!(
            tokio::time::timeout(limit, grants),
            tokio::time::timeout(limit, workers)
        );
        if !fenced
            || !grants.unwrap_or(false)
            || !workers.unwrap_or(false)
            || targets.iter().any(|(k, s)| {
                self.broker.containment_fence().in_flight_sends(
                    t,
                    (!session_only).then_some(k),
                    Some(s),
                ) != 0
            })
        {
            return Ok(Status::Draining);
        }
        if session_only {
            for (_, session) in &targets {
                let finalize = async {
                    let _guard = self.sinkholes.finish(session).lock().await;
                    let row = self
                        .runtime
                        .list_session_tombstones()
                        .await?
                        .into_iter()
                        .find(|row| &row.tenant_id == t && &row.session_id == session)
                        .ok_or(Denied)?;
                    self.complete_tombstone(&row).await
                };
                if !matches!(tokio::time::timeout(limit, finalize).await, Ok(Ok(()))) {
                    return Ok(Status::Draining);
                }
            }
            let mut state = self.sessions.lock().map_err(|_| Denied)?;
            for (k, s) in &targets {
                let key = (t.clone(), s.clone());
                if state.active_task_sessions.get(k) == Some(&key) {
                    state.active_task_sessions.remove(k);
                }
                state.active_session_tasks.remove(&key);
                state.opened.remove(&key);
                self.tripwire.unlink_session_alias(t, s);
            }
        }
        for kind in [
            DefenseEventKind::RevocationEquivocation,
            DefenseEventKind::FleetRevocationApplied,
        ] {
            if kind == DefenseEventKind::RevocationEquivocation && !collision {
                continue;
            }
            match tokio::time::timeout(
                limit,
                self.runtime
                    .append_revocation_defense_receipt(t, &digest, kind, digest),
            )
            .await
            {
                Ok(Ok(_)) => {}
                Err(_) => return Ok(Status::Draining),
                Ok(Err(e)) => {
                    // Runtime errors do not retain SQLite provenance. Only a
                    // direct store failure can justify halting unrelated tenants.
                    if e.reason_code != task_runtime_core::reason::ReasonCode::DependencyUnavailable
                    {
                        tracing::error!(reason=?e.reason_code, "revocation receipt pending");
                    }
                    return Ok(Status::Draining);
                }
            }
        }
        // The handle owns a bounded confirmation attempt. A slow sink cannot
        // keep an otherwise complete directive in the applying state.
        {
            let _executor = self.observer.executor.enter();
            drop(self.runtime.confirm_latest_checkpoint());
        }
        match self
            .reader
            .complete_revocation_directive(t, &digest, now()? as i64)
        {
            Ok(_) => Ok(Status::Applied),
            Err(StoreError::Sqlite(_) | StoreError::Io(_)) => Err(self.storage_failure(t).await),
            Err(_) => Ok(Status::Draining),
        }
    }

    pub(super) fn restore_revocation_barriers(&self) -> Result<(), DaemonError> {
        // The store API enumerates only incomplete claims. Completed cutoffs
        // also apply to tasks first presented after this restart.
        let db = rusqlite::Connection::open_with_flags(
            &self.store_path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .map_err(|_| Denied)?;
        let mut query = db.prepare("SELECT tenant_id, target_task_id, MAX(cutoff_at_ms)
            FROM applied_revocation_directives WHERE scope_kind IN ('task','tenant_all_active_sessions')
            GROUP BY tenant_id, target_task_id
            UNION SELECT tenant_id, task_id, 0 FROM task_quarantines").map_err(|_| Denied)?;
        let rows = query
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, Option<String>>(1)?,
                    r.get::<_, i64>(2)?,
                ))
            })
            .map_err(|_| Denied)?;
        for row in rows {
            let (tenant, task, cutoff) = row.map_err(|_| Denied)?;
            let t = TenantId::parse(&tenant).map_err(|_| Denied)?;
            let scope = match task {
                Some(id) => Scope::Task {
                    task_id: TaskId::parse(&id).map_err(|_| Denied)?,
                },
                None => Scope::TenantAllActiveSessions {},
            };
            self.barrier(&t, &scope, cutoff.try_into().map_err(|_| Denied)?, &[])?;
        }
        Ok(())
    }

    pub(super) async fn recover_revocations(&self) -> Result<(), DaemonError> {
        let mut pending = false;
        for r in self.reader.list_incomplete_revocation_directives()? {
            let _lock = self.revocation_apply_lock.lock().await;
            let t = &r.tenant_id;
            if self
                .reader
                .get_applied_revocation_directive(t, &r.directive_digest)?
                .is_some_and(|v| v.status == "applied")
            {
                continue;
            }
            let ids = self.reader.read(|tx| {
                let mut ids = tx.revocation_targets(t, &r.scope, r.cutoff_at_ms)?;
                // A task may have reached a terminal state after the original claim.
                // Include durable quarantines when rebuilding that claim on restart.
                if !matches!(r.scope, Scope::Session { .. }) {
                    for task in tx.list_tasks(&Id::parse(t.as_str())?)? {
                        let id = task.task_id;
                        if !task.state.is_terminal() || !tx.is_task_contained_or_quarantined(&id)? {
                            continue;
                        }
                        let selected = match &r.scope {
                            Scope::Task { task_id } => task_id.as_str() == id.as_str(),
                            Scope::TenantAllActiveSessions {} => tx
                                .task_created_at_ms(&id)?
                                .is_none_or(|ms| ms <= r.cutoff_at_ms),
                            Scope::Session { .. } => false,
                        };
                        if selected {
                            ids.push(id);
                        }
                    }
                }
                Ok(ids)
            })?;
            let status = self
                .finish_claim(
                    Claim {
                        tenant: t,
                        scope: &r.scope,
                        digest: r.directive_digest,
                        reason: &r.reason_code,
                        collision: r.equivocation_detected,
                        ids,
                        targets: Targets::new(),
                    },
                    r.cutoff_at_ms.try_into().map_err(|_| Denied)?,
                )
                .await;
            if !matches!(status, Ok(Status::Applied)) {
                pending = true;
            }
        }
        if pending {
            self.relay.set("degraded");
        } else if self.relay.client.is_none() {
            self.relay.set("disabled");
        }
        Ok(())
    }
}
pub(super) fn alias_task(s: &SessionId) -> Option<TaskId> {
    TaskId::parse(&format!("task_{}", s.as_str().strip_prefix("sess_")?)).ok()
}

impl NeuronEdgeOsDaemon {
    /// Drain opted-in directives before the runtime polls and attempts signed
    /// completion. A missing digest keeps the fence closed until the next poll.
    pub async fn coordinate_once(
        &self,
        principal: &task_runtime_runtime::runtime::Principal,
    ) -> Duration {
        let Ok(service) = self.runtime.coordinator() else {
            return Duration::from_secs(2);
        };
        if self.runtime.reconnect_fence_closed() {
            self.poll_relay(None, 0).await;
        }
        // A successful runtime poll also flushes projections.
        if let Err(error) = service.poll_once(principal).await {
            tracing::warn!(reason=%error.reason_code, "coordinator poll failed");
            if let Err(error) = service.flush_projections(principal).await {
                tracing::warn!(reason=%error.reason_code, "projection flush failed");
            }
        }
        Duration::from_secs(
            self.reporting
                .as_ref()
                .map_or(2, |r| r.client.delay(self.runtime.reconnect_fence_closed())),
        )
    }

    async fn poll_revocation_relay(
        &self,
        only: Option<&TenantId>,
    ) -> Result<(), RevocationPollError> {
        let client = self
            .relay
            .client
            .as_ref()
            .ok_or(RevocationPollError::UnsupportedByCoordinator)?;
        self.sweep_client(only, client.as_ref()).await
    }
    async fn sweep_client(
        &self,
        only: Option<&TenantId>,
        client: &dyn CoordinatorClient,
    ) -> Result<(), RevocationPollError> {
        let mut cursors = self.relay.cursors.lock().await;
        let mut failed = false;
        let mut poll_error = None;
        for t in self
            .relay
            .tenants
            .iter()
            .filter(|t| only.is_none_or(|v| v == *t))
        {
            let cursor = cursors.entry(t.clone()).or_default();
            for _ in 0..5 {
                let page = match client.poll_revocation_directives(*cursor, 20).await {
                    Ok(page) => page,
                    Err(e) => {
                        poll_error = Some(e);
                        break;
                    }
                };
                if page.rejected_count > 0 {
                    tracing::warn!(count = page.rejected_count, "invalid relay items");
                }
                for d in page.directives {
                    match self
                        .apply_revocation_directive(t, &d, Source::CoordinatorRelay)
                        .await
                    {
                        Ok(Status::Draining) | Err(DaemonError::Io(_)) => failed = true,
                        Err(_) => tracing::warn!(tenant=%t.as_str(),"rejected relay directive"),
                        Ok(_) => {}
                    }
                }
                let next = page.max_page_epoch.unwrap_or(0);
                if !page.has_more || next <= *cursor {
                    *cursor = 0;
                    break;
                }
                *cursor = next;
            }
        }
        if let Some(e) = poll_error {
            return Err(e);
        }
        if failed {
            return Err(RevocationPollError::Transport(
                task_runtime_core::reason::ReasonCode::DependencyUnavailable,
            ));
        }
        Ok(())
    }
    async fn poll_relay(&self, only: Option<&TenantId>, previous: u64) -> Duration {
        self.relay_delay(self.poll_revocation_relay(only).await, previous)
    }
    fn relay_delay(&self, result: Result<(), RevocationPollError>, previous: u64) -> Duration {
        let base = self.relay.interval;
        let (status, delay, cap) = match result {
            Ok(())
                if self
                    .reader
                    .list_incomplete_revocation_directives()
                    .is_ok_and(|rows| rows.is_empty()) =>
            {
                ("active", base, u64::MAX)
            }
            Err(RevocationPollError::UnsupportedByCoordinator) => {
                ("unsupported", previous.max(base).saturating_mul(2), 900)
            }
            Err(RevocationPollError::RateLimited) => {
                ("degraded", previous.max(base).saturating_mul(2), 120)
            }
            _ => ("degraded", base, u64::MAX),
        };
        self.relay.set(status);
        Self::jitter(delay, cap)
    }
    fn jitter(delay: u64, cap: u64) -> Duration {
        let mut random = [0; 2];
        let jitter = if FipsCsprng.fill_bytes(&mut random).is_ok() {
            800 + u64::from(u16::from_le_bytes(random)) % 401
        } else {
            1000
        };
        Duration::from_millis(delay.saturating_mul(jitter).min(cap.saturating_mul(1000)))
    }
    pub(super) async fn sync_revocations(
        &self,
        t: &TenantId,
    ) -> Result<ResponsePayload, DaemonError> {
        if !self.relay.tenants.contains(t) || self.relay.client.is_none() {
            return Err(Denied);
        }
        self.poll_relay(Some(t), 0).await;
        Ok(ResponsePayload::RevocationsSynced {
            status: self.relay.status().into(),
        })
    }
    pub(super) fn start_relay(&self) {
        let recovery = Arc::downgrade(&self.observer);
        self.observer.executor.spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(5)).await;
                let Some(daemon) = recovery.upgrade().and_then(|v| v.daemon()) else {
                    break;
                };
                if daemon.recover_revocations().await.is_err() {
                    daemon.relay.set("degraded");
                }
            }
        });
        if self.relay.client.is_none() || self.relay.tenants.is_empty() {
            return;
        }
        let observer = Arc::downgrade(&self.observer);
        let initial = Self::jitter(self.relay.interval, u64::MAX);
        self.observer.executor.spawn(async move {
            let mut delay = initial;
            loop {
                tokio::time::sleep(delay).await;
                let Some(daemon) = observer.upgrade().and_then(|v| v.daemon()) else {
                    break;
                };
                delay = daemon.poll_relay(None, delay.as_secs()).await;
            }
        });
    }
}

#[cfg(test)]
impl NeuronEdgeOsDaemon {
    pub(crate) fn has_tenant_cutoff(&self, tenant: &TenantId, at: u64) -> bool {
        self.sessions.lock().is_ok_and(|s| {
            s.tenant_cutoff_epoch_ms
                .get(tenant)
                .is_some_and(|v| *v >= at)
        })
    }
    #[allow(dead_code)]
    pub(crate) async fn hold_revocation_drain(
        &self,
        session: &SessionId,
        limit: Duration,
    ) -> tokio::sync::MutexGuard<'_, ()> {
        *self
            .relay
            .drain_timeout
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = limit;
        self.sinkholes.finish(session).lock().await
    }
    #[allow(dead_code)]
    pub(crate) async fn test_relay_apply(
        &self,
        d: &RevocationDirectiveV1,
    ) -> Result<Status, DaemonError> {
        self.apply_revocation_directive(&d.tenant_id, d, Source::CoordinatorRelay)
            .await
    }
    #[allow(dead_code)]
    pub(crate) async fn test_registration(
        &self,
        uid: u32,
        req: DaemonRequest,
    ) -> Result<ResponsePayload, DaemonError> {
        self.dispatch(SocketPlane::Agent, Principal { uid }, req)
            .await
    }
    #[allow(dead_code)]
    pub(crate) fn pause_registration(
        &self,
    ) -> (
        tokio::sync::oneshot::Receiver<()>,
        tokio::sync::oneshot::Sender<()>,
    ) {
        let (ready, wait) = tokio::sync::oneshot::channel();
        let (go, resume) = tokio::sync::oneshot::channel();
        *self.open_pause.lock().unwrap_or_else(|e| e.into_inner()) = Some((ready, resume));
        (wait, go)
    }
    #[allow(dead_code)]
    pub(crate) async fn test_sweep(
        &self,
        client: &dyn CoordinatorClient,
        previous: u64,
    ) -> (&'static str, Duration) {
        let delay = self.relay_delay(self.sweep_client(None, client).await, previous);
        (self.relay.status(), delay)
    }
}
