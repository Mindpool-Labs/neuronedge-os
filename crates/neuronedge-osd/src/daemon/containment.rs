use super::*;
use neuronedge_os_crypto_traits::Hasher;
use neuronedge_os_types::{
    ContainmentDisposition, DefenseEventKind, DefenseSeverity, Sha256Digest,
};
use task_runtime_core::motion::StopReason;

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
    pub(crate) async fn recover_sessions(&self) -> Result<(), DaemonError> {
        let rows = self
            .runtime
            .quarantine_unresolved_prior_boot_sessions(self.runtime.boot_session_epoch())
            .await?;
        for r in &rows {
            self.stop(&r.tenant_id, &r.task_id, &r.session_id)?;
        }
        for r in rows {
            if r.disposition == ContainmentDisposition::Draining {
                let results = self
                    .drain_pair(&r.tenant_id, &r.session_id, &alias(&r.task_id)?)
                    .await;
                if results.iter().any(|r| !r.success)
                    || !self
                        .confirm_defense(&r.task_id, &r.session_id, &r.reason, &r.contained_by)
                        .await
                {
                    return Err(Denied);
                }
                self.runtime
                    .mark_session_tombstone_contained(&r.tenant_id, &r.session_id)
                    .await?;
            }
        }
        Ok(())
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
