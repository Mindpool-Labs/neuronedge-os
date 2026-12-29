use super::*;
use neuronedge_os_receipts::ReceiptSubject;
use neuronedge_os_types::{ActionId, FrictionSignalKind};

const MAX_BURST_EVENTS_PER_TASK: usize = 128;
const MAX_TRACKED_TASKS_PER_TENANT: usize = 512;
const MAX_TRACKED_TASKS: usize = 4096;
pub(super) type Window = std::collections::VecDeque<Tick>;
pub(super) fn window<'a, K: Ord + Clone>(
    map: &'a mut BTreeMap<K, Window>,
    key: &K,
    now: Tick,
) -> Option<&'a mut Window> {
    let recent = |at: &Tick| now.duration_since(*at).as_secs() < 60;
    if map.len() >= MAX_TRACKED_TASKS && !map.contains_key(key) {
        map.retain(|_, ring| ring.back().is_some_and(recent));
        if map.len() >= MAX_TRACKED_TASKS {
            return None;
        }
    }
    let ring = map.entry(key.clone()).or_default();
    while ring.front().is_some_and(|at| !recent(at)) {
        ring.pop_front();
    }
    Some(ring)
}
#[derive(Default)]
pub(in crate::daemon) struct Bursts {
    events: BTreeMap<(TenantId, TaskId), Window>,
    attempts: BTreeMap<(TenantId, TaskId), std::collections::BTreeSet<(Id, Id)>>,
    pub(super) fallback: BTreeMap<(TenantId, TaskId), u32>,
    attempts_since_cleanup: usize,
    overflow: Option<rusqlite::Connection>,
    pub(super) friction_record_failures: u64,
    pub(super) checkpoint_failures: u64,
    pub(super) drops: u64,
}
impl Bursts {
    // Keep waiting attempts at capacity without evicting a sibling or counting
    // its next poll again. SQLite owns the temporary file and removes it on close.
    fn first_attempt(
        &mut self,
        key: &(TenantId, TaskId),
        attempt: (Id, Id),
    ) -> rusqlite::Result<bool> {
        if self
            .attempts
            .get(key)
            .is_some_and(|seen| seen.contains(&attempt))
        {
            return Ok(false);
        }
        let full = self
            .attempts
            .get(key)
            .map_or(self.attempts.len() >= MAX_TRACKED_TASKS, |seen| {
                seen.len() >= MAX_BURST_EVENTS_PER_TASK
            });
        if full && self.overflow.is_none() {
            let db = rusqlite::Connection::open("")?;
            db.execute_batch(
                "PRAGMA cache_size=-512;
                CREATE TABLE seen (tenant TEXT, task TEXT, action TEXT, attempt TEXT,
                PRIMARY KEY(tenant,task,action,attempt)) WITHOUT ROWID",
            )?;
            self.overflow = Some(db);
        }
        if let Some(db) = &self.overflow {
            let params = [
                key.0.as_str(),
                key.1.as_str(),
                attempt.0.as_str(),
                attempt.1.as_str(),
            ];
            if full {
                return db
                    .execute("INSERT OR IGNORE INTO seen VALUES(?,?,?,?)", params)
                    .map(|n| n == 1);
            }
            let seen:bool = db.query_row(
                "SELECT EXISTS(SELECT 1 FROM seen WHERE tenant=? AND task=? AND action=? AND attempt=?)",
                params, |row| row.get(0)
            )?;
            if seen {
                return Ok(false);
            }
        }
        Ok(self
            .attempts
            .entry(key.clone())
            .or_default()
            .insert(attempt))
    }
    fn sample(&mut self, t: &TenantId, task: &TaskId, now: Tick) -> bool {
        if !self.events.contains_key(&(t.clone(), task.clone()))
            && self.events.keys().filter(|(tenant, _)| tenant == t).count()
                >= MAX_TRACKED_TASKS_PER_TENANT
        {
            self.events.retain(|(tenant, _), ring| {
                tenant != t
                    || ring
                        .back()
                        .is_some_and(|at| now.duration_since(*at).as_secs() < 60)
            });
            if self.events.keys().filter(|(tenant, _)| tenant == t).count()
                >= MAX_TRACKED_TASKS_PER_TENANT
            {
                self.drops = self.drops.saturating_add(1);
                return false;
            }
        }
        let Some(ring) = window(&mut self.events, &(t.clone(), task.clone()), now) else {
            self.drops = self.drops.saturating_add(1);
            return false;
        };
        if ring.len() == MAX_BURST_EVENTS_PER_TASK {
            ring.pop_front();
            self.drops = self.drops.saturating_add(1);
        }
        ring.push_back(now);
        ring.len() >= 3
    }
}

pub(super) struct Freeze {
    pub(super) daemon: NeuronEdgeOsDaemon,
    tenant: TenantId,
    task: TaskId,
    session: Option<SessionId>,
    metadata: Sha256Digest,
}
impl Observer {
    pub(crate) fn friction(
        &self,
        t: &TenantId,
        task: &TaskId,
        signal: FrictionSignalKind,
    ) -> Result<(), DaemonError> {
        self.record(t, task, signal, None)
    }
    pub(super) fn record(
        &self,
        t: &TenantId,
        task: &TaskId,
        signal: FrictionSignalKind,
        attempt: Option<(Id, Id)>,
    ) -> Result<(), DaemonError> {
        let d = self.daemon().ok_or(Denied)?;
        let mut tracker = d.bursts.lock().map_err(|_| Denied)?;
        if d.broker.containment_fence().is_fenced(t, Some(task), None) {
            return Err(Denied);
        }
        let key = (t.clone(), task.clone());
        if let Some(attempt) = attempt {
            if tracker
                .attempts
                .get(&key)
                .is_some_and(|seen| seen.contains(&attempt))
            {
                return Ok(());
            }
            // Only the current attempt of the active action can be polled again.
            // Remove completed tasks in batches without evicting a live waiter.
            if tracker.attempts_since_cleanup >= MAX_TRACKED_TASKS {
                d.reader.read(|tx| {
                    tracker.attempts.retain(|(_, task), seen| {
                        let Ok(id) = Id::parse(task.as_str()) else {
                            return false;
                        };
                        match tx.get_task(&id) {
                            Ok(Some(row)) => row
                                .active_action_id
                                .is_some_and(|action| seen.iter().any(|(a, _)| a == &action)),
                            Ok(None) => false,
                            Err(_) => true,
                        }
                    });
                    Ok(())
                })?;
                tracker.attempts_since_cleanup = 0;
            }
            tracker.attempts_since_cleanup += 1;
            match tracker.first_attempt(&key, attempt) {
                Ok(true) => {}
                Ok(false) => return Ok(()),
                Err(_) => {
                    tracker.friction_record_failures += 1;
                    return Err(Denied);
                }
            }
        }
        let weight = signal.default_weight()
            * if tracker.sample(t, task, Tick::now()) {
                2
            } else {
                1
            };
        let delta = tracker
            .fallback
            .get(&key)
            .copied()
            .unwrap_or_default()
            .saturating_add(weight);
        let (score, threshold) = match d.runtime.record_task_friction(t, task, signal, Some(delta))
        {
            Ok(outcome) => {
                tracker.fallback.remove(&key);
                if !outcome.threshold_exceeded {
                    return Ok(());
                }
                (outcome.cumulative_score, outcome.threshold)
            }
            Err(_) => {
                tracker.friction_record_failures += 1;
                tracing::warn!("friction write failed");
                let full = tracker.fallback.len() >= MAX_TRACKED_TASKS
                    && !tracker.fallback.contains_key(&key);
                if !full {
                    tracker.fallback.insert(key, delta);
                }
                let policy = d
                    .runtime
                    .effective_defense_policy(t)
                    .map(|v| v.policy)
                    .unwrap_or_else(|_| DefensePolicyV1::strict_default());
                let score = d
                    .runtime
                    .task_friction_score(t, task)
                    .unwrap_or_default()
                    .saturating_add(u64::from(delta));
                if !policy.friction_engine_enabled
                    || (!full && score < u64::from(policy.friction_freeze_threshold))
                {
                    return Ok(());
                }
                (score, policy.friction_freeze_threshold)
            }
        };
        drop(tracker);
        d.freeze_task(
            t,
            task,
            digest(format!("{}:{score}:{threshold}", signal.wire()).as_bytes()),
        )?;
        Err(Denied)
    }
}
impl NeuronEdgeOsDaemon {
    pub(crate) fn freeze_task(
        &self,
        t: &TenantId,
        task: &TaskId,
        metadata: Sha256Digest,
    ) -> Result<(), DaemonError> {
        let fence = self.broker.containment_fence();
        let observation = self.sinkholes.stop_task(t, task);
        let mut session = {
            let sessions = self.sessions.lock().map_err(|_| Denied)?;
            if observation.is_none() && fence.is_fenced(t, Some(task), None) {
                return Ok(());
            }
            let s = observation.or_else(|| sessions.authenticated_session(t, task));
            fence
                .fence_pair(t.clone(), Some(task.clone()), s.clone())
                .map_err(|_| Denied)?;
            s
        };
        let alias = containment::alias(task)?;
        self.stop(t, task, session.as_ref().unwrap_or(&alias))?;
        if let Some(s) = self.sinkholes.stop_task(t, task) {
            session = Some(s);
        }
        // The callback can hold the runtime handoff lock. Commit the store fence
        // here and finish grant revocation after the callback releases that lock.
        let now = i64::try_from(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_err(|_| Denied)?
                .as_millis(),
        )
        .map_err(|_| Denied)?;
        let id = Id::parse(task.as_str()).map_err(|_| Denied)?;
        let persisted = self.reader.immediate(|tx| {
            if !tx
                .get_task(&id)?
                .is_some_and(|row| row.org_id.as_str() == t.as_str())
            {
                return Err(task_runtime_core::reason::ReasonCode::AuthorityDenied.into());
            }
            if session.is_none() {
                session = tx.get_active_session_for_task(task)?.map(|r| r.session_id);
            }
            tx.quarantine_task(
                task,
                t,
                "friction_freeze",
                "daemon",
                self.runtime.boot_session_epoch(),
                now,
            )
        });
        if let Some(s) = &session {
            self.stop(t, task, s)?;
        }
        let daemon = self.observer.daemon().ok_or(Denied)?;
        self.observer
            .tx
            .send(Work::Freeze(Box::new(Freeze {
                daemon,
                tenant: t.clone(),
                task: task.clone(),
                session,
                metadata,
            })))
            .map_err(|_| Denied)?;
        persisted?;
        Ok(())
    }
    pub(in crate::daemon) fn enforce_friction(
        &self,
        tenant: Option<&TenantId>,
    ) -> Result<(), DaemonError> {
        let db = rusqlite::Connection::open_with_flags(
            &self.store_path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .map_err(|_| Denied)?;
        let mut query = db
            .prepare(
                "SELECT tenant_id, task_id, cumulative_score FROM task_friction_counters
             WHERE (?1 IS NULL OR tenant_id = ?1)",
            )
            .map_err(|_| Denied)?;
        let rows = query
            .query_map([tenant.map(TenantId::as_str)], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                ))
            })
            .map_err(|_| Denied)?;
        let mut policies = BTreeMap::new();
        // Take the SQLite snapshot and outstanding deltas under the same lock.
        let tracker = self.bursts.lock().map_err(|_| Denied)?;
        let mut rows = rows.peekable();
        let _ = rows.peek();
        let mut pending = tracker.fallback.clone();
        drop(tracker);
        pending.retain(|(t, _), _| tenant.is_none_or(|selected| selected == t));
        for row in rows {
            let (t, id, score) = row.map_err(|_| Denied)?;
            let t = TenantId::parse(&t).map_err(|_| Denied)?;
            let task = TaskId::parse(&id).map_err(|_| Denied)?;
            let score = score.saturating_add(i64::from(
                pending
                    .remove(&(t.clone(), task.clone()))
                    .unwrap_or_default(),
            ));
            if !policies.contains_key(&t) {
                policies.insert(t.clone(), self.runtime.effective_defense_policy(&t)?.policy);
            }
            let p = &policies[&t];
            if p.friction_engine_enabled && score >= i64::from(p.friction_freeze_threshold) {
                self.freeze_task(
                    &t,
                    &task,
                    digest(format!("policy:{score}:{}", p.friction_freeze_threshold).as_bytes()),
                )?;
            }
        }
        for ((t, task), score) in pending {
            let p = self.runtime.effective_defense_policy(&t)?.policy;
            if p.friction_engine_enabled && score >= p.friction_freeze_threshold {
                self.freeze_task(
                    &t,
                    &task,
                    digest(format!("policy:{score}:{}", p.friction_freeze_threshold).as_bytes()),
                )?;
            }
        }
        Ok(())
    }
}
impl Freeze {
    pub(super) async fn run(&self) -> Result<(), DaemonError> {
        let (d, t, task) = (&self.daemon, &self.tenant, &self.task);
        let alias = containment::alias(task)?;
        let session = self.session.as_ref();
        let s = session.unwrap_or(&alias);
        let terminal = d.finish_defense(t, task, "friction_freeze", "daemon").await;
        let routed = terminal.is_some();
        let drained = if let Some(result) = terminal {
            let ResponsePayload::SessionContained(c) = result? else {
                return Err(Denied);
            };
            c.subsystems
        } else {
            let (drained, committed) = tokio::join!(
                d.drain_pair(t, s, &alias),
                d.runtime
                    .quarantine_task_for_defense(t, task, "friction_freeze", "daemon")
            );
            committed?;
            drained
        };
        let subject = if session.is_some() {
            ReceiptSubject::Session {
                session_id: s.clone(),
                task_id: task.clone(),
            }
        } else {
            // The ledger requires an existing session or an actual action.
            let id = Id::parse(task.as_str()).map_err(|_| Denied)?;
            let Some(action) = d.reader.read(|tx| tx.list_task_attempts(&id))?.pop() else {
                if d.telemetry.tenant.as_ref() == Some(t) {
                    d.telemetry.drops.fetch_add(1, Ordering::Relaxed);
                }
                return Ok(());
            };
            ReceiptSubject::Action {
                action_id: ActionId::parse(action.action_id.as_str()).map_err(|_| Denied)?,
            }
        };
        let kind = DefenseEventKind::FrictionFreeze;
        let (entry, _) = d
            .runtime
            .record_and_confirm_defense_event(
                subject,
                kind,
                DefenseSeverity::High,
                kind.default_atlas_ttp().map(|id| id.wire().into()),
                digest(kind.wire().as_bytes()),
                self.metadata,
            )
            .await
            .map_err(policy_error)?;
        d.telemetry.offer(d, &entry);
        d.runtime
            .confirm_existing_defense_event(entry.seq)
            .await
            .map_err(|_| DaemonError::Operator(OperatorErrorCode::CheckpointUnavailable))?;

        if drained.iter().any(|r| !r.success) {
            return Err(Denied);
        }
        let fence = d.broker.containment_fence();
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while fence.in_flight_sends(t, Some(task), Some(s)) != 0 {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        })
        .await
        .map_err(|_| Denied)?;
        if session.is_some() && !routed {
            d.runtime.mark_session_tombstone_contained(t, s).await?;
        }
        Ok(())
    }
}

#[cfg(test)]
impl NeuronEdgeOsDaemon {
    pub(crate) fn saturate_bursts(&self, t: &TenantId) -> Result<(), DaemonError> {
        let mut b = self.bursts.lock().map_err(|_| Denied)?;
        for n in 10000..10000 + MAX_TRACKED_TASKS_PER_TENANT {
            b.sample(
                t,
                &TaskId::parse(&format!("task_{n:032x}")).map_err(|_| Denied)?,
                Tick::now(),
            );
        }
        Ok(())
    }
}
#[test]
fn windows_expire_and_remain_bounded() -> Result<(), DaemonError> {
    let mut b = Bursts::default();
    let t = TenantId::parse(&format!("org_{:032x}", 1)).map_err(|_| Denied)?;
    let task = TaskId::parse(&format!("task_{:032x}", 1)).map_err(|_| Denied)?;
    let now = Tick::now();
    for n in 0..130 {
        assert_eq!(b.sample(&t, &task, now), n >= 2);
    }
    assert_eq!(b.drops, 2);
    assert!(!b.sample(&t, &task, now + std::time::Duration::from_secs(61)));
    Ok(())
}

#[test]
fn tenant_capacity_preserves_other_burst_weights() -> Result<(), DaemonError> {
    let mut tracker = Bursts::default();
    let tenant = |n| TenantId::parse(&format!("org_{n:032x}")).map_err(|_| Denied);
    let task = |n| TaskId::parse(&format!("task_{n:032x}")).map_err(|_| Denied);
    let now = Tick::now();
    for n in 1..=MAX_TRACKED_TASKS {
        assert!(!tracker.sample(&tenant(1)?, &task(n)?, now));
    }
    assert_eq!(tracker.events.len(), MAX_TRACKED_TASKS_PER_TENANT);
    for n in 1..=3 {
        assert_eq!(tracker.sample(&tenant(2)?, &task(1)?, now), n == 3);
    }
    Ok(())
}

#[tokio::test]
async fn new_attempts_score_after_cache_cleanup() -> Result<(), DaemonError> {
    use crate::tests::{config, open_test_session, session_daemon, task_id, ORG};
    let dir = tempfile::tempdir()?;
    let d = session_daemon(config(dir.path()), dir.path(), &[0], &[13]);
    open_test_session(&d, 0, 1).await;
    let t = TenantId::parse(ORG).map_err(|_| Denied)?;
    let task = TaskId::parse(task_id(1).as_str()).map_err(|_| Denied)?;
    let attempt = |n| {
        Ok::<_, DaemonError>((
            Id::parse(&format!("act_{n:032x}")).map_err(|_| Denied)?,
            Id::parse(&format!("att_{n:032x}")).map_err(|_| Denied)?,
        ))
    };
    {
        let mut tracker = d.bursts.lock().map_err(|_| Denied)?;
        for n in 2..2 + MAX_TRACKED_TASKS {
            let id = TaskId::parse(&format!("task_{n:032x}")).map_err(|_| Denied)?;
            tracker
                .attempts
                .entry((t.clone(), id))
                .or_default()
                .insert(attempt(n)?);
        }
        let other = (
            t.clone(),
            TaskId::parse(&format!("task_{:032x}", 9999)).map_err(|_| Denied)?,
        );
        assert!(tracker
            .first_attempt(&other, attempt(9999)?)
            .map_err(|_| Denied)?);
        assert!(!tracker
            .first_attempt(&other, attempt(9999)?)
            .map_err(|_| Denied)?);
        assert_eq!(tracker.attempts.len(), MAX_TRACKED_TASKS);
        tracker.attempts_since_cleanup = MAX_TRACKED_TASKS;
    }
    let record = |n| {
        d.observer.record(
            &t,
            &task,
            FrictionSignalKind::TaintToSideEffectEscalation,
            Some(attempt(n)?),
        )
    };
    record(1)?;
    {
        let mut tracker = d.bursts.lock().map_err(|_| Denied)?;
        assert_eq!(tracker.attempts.len(), 1);
        let seen = tracker
            .attempts
            .get_mut(&(t.clone(), task.clone()))
            .ok_or(Denied)?;
        for n in 2..=MAX_BURST_EVENTS_PER_TASK {
            seen.insert(attempt(n)?);
        }
    }
    record(129)?;
    record(129)?;
    record(1)?;
    assert_eq!(d.runtime.task_friction_score(&t, &task)?, 8);
    Ok(())
}

#[test]
fn duplicate_overflow_waiters_remain_neutral() -> Result<(), Box<dyn std::error::Error>> {
    let mut tracker = Bursts::default();
    let t = TenantId::parse(&format!("org_{:032x}", 1)).map_err(|_| Denied)?;
    let key = (
        t,
        TaskId::parse(&format!("task_{:032x}", 1)).map_err(|_| Denied)?,
    );
    for n in 1..=MAX_BURST_EVENTS_PER_TASK + 2 {
        let attempt = (
            Id::parse(&format!("act_{n:032x}")).map_err(|_| Denied)?,
            Id::parse(&format!("att_{n:032x}")).map_err(|_| Denied)?,
        );
        assert!(tracker.first_attempt(&key, attempt.clone())?);
        assert!(!tracker.first_attempt(&key, attempt)?);
    }
    assert_eq!(tracker.attempts[&key].len(), MAX_BURST_EVENTS_PER_TASK);
    Ok(())
}
