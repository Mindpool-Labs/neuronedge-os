use super::*;
use neuronedge_os_crypto_traits::Hasher;
use neuronedge_os_types::{
    ContainmentDisposition, DefenseEventKind, DefenseSeverity, Sha256Digest,
};
use task_runtime_core::motion::StopReason;

// The receipt ledger is append-only. Index only terminal events and read
// new rows by the sequence primary key on subsequent confirmation attempts.
#[derive(Default)]
pub(super) struct EventIndex {
    through: i64,
    terminal: BTreeMap<(String, String), u64>,
}
impl EventIndex {
    fn lookup(
        &mut self,
        path: &std::path::Path,
        s: &SessionId,
        kind: DefenseEventKind,
    ) -> Result<Option<u64>, DaemonError> {
        let key = (s.as_str().to_owned(), kind.wire().to_owned());
        if let Some(seq) = self.terminal.get(&key) {
            return Ok(Some(*seq));
        }
        let db =
            rusqlite::Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
                .map_err(|_| Denied)?;
        let mut q = db
            .prepare("SELECT seq, entry FROM neuronedge_os_receipts WHERE seq > ? ORDER BY seq")
            .map_err(|_| Denied)?;
        let mut rows = q.query([self.through]).map_err(|_| Denied)?;
        while let Some(row) = rows.next().map_err(|_| Denied)? {
            let seq = row.get::<_, i64>(0).map_err(|_| Denied)?;
            let bytes: Vec<u8> = row.get(1).map_err(|_| Denied)?;
            let v: serde_json::Value = serde_json::from_slice(&bytes).map_err(|_| Denied)?;
            if let (Some(id), Some(event)) = (
                v["subject"]["session"]["session_id"].as_str(),
                v["kind"]["defense_event"]["kind"].as_str(),
            ) {
                if event == DefenseEventKind::SessionContained.wire()
                    || event == DefenseEventKind::SinkholeClosed.wire()
                {
                    self.terminal.insert(
                        (id.to_owned(), event.to_owned()),
                        u64::try_from(seq).map_err(|_| Denied)?,
                    );
                }
            }
            self.through = seq;
        }
        Ok(self.terminal.get(&key).copied())
    }
}

#[derive(Debug)]
pub(crate) enum RecoveryError {
    Local(DaemonError),
    Pending(Vec<task_runtime_store::SessionTombstoneRecord>),
}

fn status(name: &str, configured: bool, success: bool) -> SubsystemContainmentStatus {
    SubsystemContainmentStatus {
        subsystem: name.into(),
        configured,
        success,
    }
}
pub(super) fn alias(task: &TaskId) -> Result<SessionId, DaemonError> {
    SessionId::parse(&format!(
        "sess_{}",
        task.as_str().split_once('_').ok_or(Denied)?.1
    ))
    .map_err(|_| Denied)
}

impl NeuronEdgeOsDaemon {
    pub(super) fn block_session(&self, t: &TenantId, s: &SessionId) {
        let mut sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        let key = (t.clone(), s.clone());
        let owner = sessions.owners.remove(&key).map(|o| o.uid);
        sessions
            .revoked
            .entry(key)
            .or_insert(Tombstone { owner, admin: true });
    }

    pub(super) fn stop(
        &self,
        t: &TenantId,
        task: &TaskId,
        s: &SessionId,
    ) -> Result<SessionId, DaemonError> {
        let derived = alias(task)?;
        let id = Id::parse(task.as_str()).map_err(|_| Denied)?;
        self.broker
            .containment_fence()
            .fence_pair(t.clone(), Some(task.clone()), Some(s.clone()))
            .map_err(|_| Denied)?;
        self.block_session(t, s);
        self.block_session(t, &derived);
        // Tasks without a live envelope have no motion to stop.
        let _ = self
            .runtime
            .request_stop_envelope(&id, StopReason::Cancelled);
        Ok(derived)
    }

    pub(super) async fn drain_inference(&self, t: &TenantId, s: &SessionId) -> bool {
        let Some(local) = self.inference_router.as_ref().and_then(|r| r.local.clone()) else {
            return true;
        };
        let (t, s) = (t.clone(), s.clone());
        tokio::task::spawn_blocking(move || local.drain_for_admin(&t, &s))
            .await
            .unwrap_or(false)
    }

    async fn drain_session(&self, t: &TenantId, s: &SessionId) -> Vec<SubsystemContainmentStatus> {
        self.vault.revoke_session(t, s);
        let detached = self.detach_all(t, s).await.is_ok();
        let kv = self.drain_inference(t, s);
        let a = async {
            if let Some(l) = &self.lane_a {
                l.revoke_session(t, s).await;
            }
        };
        let b = async {
            if let Some(l) = &self.lane_b {
                return l.registry.revoke_session(t, s).await.is_ok();
            }
            true
        };
        let (kv, (), b) = tokio::join!(kv, a, b);
        vec![
            status(
                "inference",
                self.inference_router
                    .as_ref()
                    .is_some_and(|r| r.local.is_some()),
                kv,
            ),
            status("lane_a", self.lane_a.is_some(), true),
            status("lane_b", self.lane_b.is_some(), b),
            status("vault", true, detached),
        ]
    }
    pub(super) async fn drain_pair(
        &self,
        t: &TenantId,
        s: &SessionId,
        derived: &SessionId,
    ) -> Vec<SubsystemContainmentStatus> {
        if derived == s {
            return self.drain_session(t, s).await;
        }
        let (mut results, other) =
            tokio::join!(self.drain_session(t, s), self.drain_session(t, derived));
        for mut r in other {
            r.subsystem.push_str("_task");
            results.push(r);
        }
        results
    }
    async fn confirm_defense(
        &self,
        task: &TaskId,
        s: &SessionId,
        reason: &str,
        actor: &str,
    ) -> bool {
        match self
            .existing_event(s, DefenseEventKind::SessionContained)
            .await
        {
            Ok(true) => return true,
            Err(_) => return false,
            Ok(false) => {}
        }
        let digest = |bytes: &[u8]| {
            Sha256Digest::from_bytes(neuronedge_os_crypto_fips::FipsHasher.sha256(bytes))
        };
        let subject = neuronedge_os_receipts::ReceiptSubject::Session {
            session_id: s.clone(),
            task_id: task.clone(),
        };
        match self
            .runtime
            .record_and_confirm_defense_event(
                subject,
                DefenseEventKind::SessionContained,
                DefenseSeverity::High,
                None,
                digest(reason.as_bytes()),
                digest(actor.as_bytes()),
            )
            .await
        {
            Ok((entry, Some(_))) => {
                self.telemetry.offer(self, &entry);
                true
            }
            _ => false,
        }
    }
    pub(crate) async fn recover_sessions(&self) -> Result<(), RecoveryError> {
        let rows = self
            .recover_local_sessions()
            .await
            .map_err(RecoveryError::Local)?;
        let mut pending = Vec::new();
        for row in rows {
            if self.complete_tombstone(&row).await.is_err() {
                pending.push(row);
            }
        }
        if pending.is_empty() {
            Ok(())
        } else {
            Err(RecoveryError::Pending(pending))
        }
    }

    // Fence and drain every session before attempting any external confirmation.
    async fn recover_local_sessions(
        &self,
    ) -> Result<Vec<task_runtime_store::SessionTombstoneRecord>, DaemonError> {
        let rows = self
            .runtime
            .quarantine_unresolved_prior_boot_sessions(self.runtime.boot_session_epoch())
            .await?;
        for r in &rows {
            if r.contained_by == revocation::SESSION_ACTOR {
                self.broker
                    .containment_fence()
                    .fence_session(r.tenant_id.clone(), r.session_id.clone());
                self.block_session(&r.tenant_id, &r.session_id);
            } else {
                self.stop(&r.tenant_id, &r.task_id, &r.session_id)?;
            }
        }
        for r in &rows {
            if r.contained_by == revocation::SESSION_ACTOR {
                continue;
            }
            if r.disposition == ContainmentDisposition::Draining {
                let results = self
                    .drain_pair(&r.tenant_id, &r.session_id, &alias(&r.task_id)?)
                    .await;
                if results.iter().any(|r| !r.success) {
                    return Err(Denied);
                }
                self.runtime
                    .drain_task_revocations(&Id::parse(r.task_id.as_str()).map_err(|_| Denied)?)
                    .await?;
            }
        }
        Ok(rows)
    }
    pub(super) async fn complete_tombstone(
        &self,
        r: &task_runtime_store::SessionTombstoneRecord,
    ) -> Result<(), DaemonError> {
        if let Some(row) = self.runtime.get_session_sinkhole(&r.session_id).await? {
            self.close_capture(row).await?;
        }
        if r.disposition == ContainmentDisposition::Contained {
            return Ok(());
        }
        if !self
            .confirm_defense(&r.task_id, &r.session_id, &r.reason, &r.contained_by)
            .await
        {
            return Err(Denied);
        }
        self.runtime
            .mark_session_tombstone_contained(&r.tenant_id, &r.session_id)
            .await?;
        Ok(())
    }
    pub(super) fn retry_tombstone(&self, r: task_runtime_store::SessionTombstoneRecord) {
        let observer = Arc::downgrade(&self.observer);
        self.observer.executor.spawn(async move {
            let mut delay = 1;
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(delay)).await;
                delay = (delay * 2).min(30);
                let Some(d) = observer.upgrade().and_then(|o| o.daemon()) else {
                    break;
                };
                let _guard = d.sinkholes.finish(&r.session_id).lock().await;
                if d.complete_tombstone(&r).await.is_ok() {
                    break;
                }
            }
        });
    }
    pub(super) async fn existing_event(
        &self,
        s: &SessionId,
        kind: DefenseEventKind,
    ) -> Result<bool, DaemonError> {
        let seq =
            self.sinkholes
                .events
                .lock()
                .map_err(|_| Denied)?
                .lookup(&self.store_path, s, kind)?;
        if let Some(seq) = seq {
            self.runtime.confirm_existing_defense_event(seq).await?;
            return Ok(true);
        }
        Ok(false)
    }
    pub(super) async fn contain(
        &self,
        p: &Principal,
        tenant_id: TenantId,
        task_id: TaskId,
        session_id: SessionId,
        reason: String,
    ) -> Result<ResponsePayload, DaemonError> {
        let (t, task, s) = (&tenant_id, &task_id, &session_id);
        let boot = self.runtime.boot_session_epoch();
        if reason.trim().is_empty() || reason.len() > 256 {
            return Err(Denied);
        }
        // Dispatch already verified the administrator and tenant scope. Never wait
        // for storage before stopping motion for a matching live session.
        {
            let sessions = self.sessions.lock().map_err(|_| Denied)?;
            if sessions
                .active_session_tasks
                .get(&(t.clone(), s.clone()))
                .is_some_and(|v| v != task)
                || sessions
                    .active_session_tasks
                    .iter()
                    .any(|((tenant, session), bound)| {
                        tenant != t && (session == s || bound == task)
                    })
            {
                return Err(Denied);
            }
        }
        let id = Id::parse(task.as_str()).map_err(|_| Denied)?;
        let derived = self
            .host
            .with_motion_owner(task.as_str(), t.as_str(), || self.stop(t, task, s))?;
        // stop publishes the revocation first. A racing engagement either saw
        // it or already installed its phase under the router lock.
        if let Some(outcome) = self.contain_observation(t, task, s, &reason, p.uid).await {
            return outcome;
        }
        let _guard = self.sinkholes.finish(s).lock().await;
        let fence = self.broker.containment_fence();
        let actor = format!("uid:{}", p.uid);
        let durable = async {
            let reader = self.reader.clone();
            let session = s.clone();
            let lookup =
                tokio::task::spawn_blocking(move || reader.read(|tx| tx.get_session(&session)))
                    .await;
            let committed = match lookup {
                Ok(Ok(Some(row)))
                    if row.tenant_id == *t
                        && row.task_id == *task
                        && &row.boot_session_epoch == boot =>
                {
                    self.runtime
                        .commit_session_tombstone(t, task, s, &reason, &actor, boot)
                        .await
                        .is_ok()
                }
                Ok(Ok(_)) => return Err(Denied),
                _ => false,
            };
            if !committed {
                fence.halt_new_sends();
            }
            let cancel = self.runtime.contain_task_as_admin(p, t, &id).await;
            Ok((committed, cancel))
        };
        // Poll both lane cancellations before waiting for the runtime handoff.
        let (mut subsystems, result) = tokio::join!(biased; self.drain_pair(t,s,&derived), durable);
        let (tombstone_committed, cancel) = result?;
        subsystems.push(status("runtime", true, cancel.is_ok()));
        let in_flight_sends = fence.in_flight_sends(t, Some(task), Some(s));
        let drained =
            tombstone_committed && in_flight_sends == 0 && subsystems.iter().all(|r| r.success);
        let checkpoint_confirmed = drained && self.confirm_defense(task, s, &reason, &actor).await;
        let disposition = if checkpoint_confirmed
            && self
                .runtime
                .mark_session_tombstone_contained(t, s)
                .await
                .is_ok()
        {
            ContainmentDisposition::Contained
        } else {
            ContainmentDisposition::Draining
        };
        Ok(ResponsePayload::SessionContained(ContainmentPayload {
            tenant_id,
            task_id,
            session_id,
            disposition,
            in_flight_sends,
            tombstone_committed,
            checkpoint_confirmed,
            subsystems,
        }))
    }
}
