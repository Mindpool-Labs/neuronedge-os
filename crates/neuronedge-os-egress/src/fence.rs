//! Atomic admission and containment of outbound requests.
use crate::EgressError;
use neuronedge_os_types::{ContainmentDisposition, SessionId, TaskId, TenantId};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, Mutex, MutexGuard},
};

/// State at the instant containment was applied.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FenceSnapshot {
    /// Distinct sends admitted before containment that have not finished.
    pub in_flight_sends: usize,
    /// Whether any admitted send still needs to finish.
    pub disposition: ContainmentDisposition,
}

const MAX_FENCED_PER_TENANT: usize = 65_536;
const MAX_FENCED_GLOBAL: usize = 262_144;

// Validated task and session IDs share the same hex namespace within a tenant.
// Canonicalizing both makes alias lookup symmetric, including for earlier sends.
type Key = (TenantId, String);
fn keys(tenant: &TenantId, task: Option<&TaskId>, session: Option<&SessionId>) -> BTreeSet<Key> {
    task.map(TaskId::as_str)
        .into_iter()
        .chain(session.map(SessionId::as_str))
        .map(|id| {
            (
                tenant.clone(),
                id.split_once('_').map_or(id, |(_, hex)| hex).to_owned(),
            )
        })
        .collect()
}

#[derive(Debug, Default)]
struct FenceState {
    halted: bool,
    sends_halted: bool,
    next_id: u64,
    fenced: BTreeSet<Key>,
    fenced_counts: BTreeMap<TenantId, usize>,
    active_count: usize,
    active: BTreeMap<Key, BTreeSet<u64>>,
}

impl FenceState {
    fn blocked(&self, keys: &BTreeSet<Key>) -> bool {
        self.halted || self.sends_halted || keys.iter().any(|key| self.fenced.contains(key))
    }

    fn snapshot(&self, keys: &BTreeSet<Key>) -> FenceSnapshot {
        if keys.is_empty() {
            return Self::from_count(self.active_count);
        }
        let in_flight_sends = keys
            .iter()
            .filter_map(|key| self.active.get(key))
            .flatten()
            .collect::<BTreeSet<_>>()
            .len();
        Self::from_count(in_flight_sends)
    }

    fn halt(&mut self) -> FenceSnapshot {
        self.halted = true;
        Self::from_count(self.active_count)
    }

    fn from_count(in_flight_sends: usize) -> FenceSnapshot {
        FenceSnapshot {
            in_flight_sends,
            disposition: if in_flight_sends == 0 {
                ContainmentDisposition::Contained
            } else {
                ContainmentDisposition::Draining
            },
        }
    }
}

/// Shared, irreversible dispatch restrictions and outstanding send counts.
#[derive(Debug, Default)]
pub struct ContainmentFence {
    state: Mutex<FenceState>,
}

impl ContainmentFence {
    /// Start with all dispatch enabled.
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> MutexGuard<'_, FenceState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Block the task and its derived session.
    pub fn fence_task(&self, tenant_id: TenantId, task_id: TaskId) -> FenceSnapshot {
        self.apply(&tenant_id, Some(&task_id), None)
    }

    /// Block the session and the task with the same identifier suffix.
    pub fn fence_session(&self, tenant_id: TenantId, session_id: SessionId) -> FenceSnapshot {
        self.apply(&tenant_id, None, Some(&session_id))
    }

    /// Block both identifiers atomically and count outstanding sends once each.
    /// An empty pair is denied. Exceeding either capacity halts all dispatch
    /// and returns the global snapshot.
    pub fn fence_pair(
        &self,
        tenant_id: TenantId,
        task_id: Option<TaskId>,
        session_id: Option<SessionId>,
    ) -> Result<FenceSnapshot, EgressError> {
        if task_id.is_none() && session_id.is_none() {
            return Err(EgressError::RequestDenied);
        }
        Ok(self.apply(&tenant_id, task_id.as_ref(), session_id.as_ref()))
    }

    fn apply(
        &self,
        tenant: &TenantId,
        task: Option<&TaskId>,
        session: Option<&SessionId>,
    ) -> FenceSnapshot {
        let keys = keys(tenant, task, session);
        let mut state = self.lock();
        if !state.halted {
            let added = keys.difference(&state.fenced).count();
            let count = state.fenced_counts.get(tenant).copied().unwrap_or_default();
            if count + added > MAX_FENCED_PER_TENANT
                || state.fenced.len() + added > MAX_FENCED_GLOBAL
            {
                return state.halt();
            }
            state.fenced.extend(keys.iter().cloned());
            state.fenced_counts.insert(tenant.clone(), count + added);
        }
        state.snapshot(&keys)
    }

    /// Check whether a global halt or either identifier blocks dispatch.
    pub fn is_fenced(
        &self,
        tenant_id: &TenantId,
        task_id: Option<&TaskId>,
        session_id: Option<&SessionId>,
    ) -> bool {
        let keys = keys(tenant_id, task_id, session_id);
        self.lock().blocked(&keys)
    }

    /// Return the current drain state, or None if dispatch is open.
    /// With no identifiers this reports the global halt across all tenants.
    /// Contained means no matching local sends remain in flight. Previously
    /// transmitted requests can still have effects on remote systems.
    pub fn disposition(
        &self,
        tenant_id: &TenantId,
        task_id: Option<&TaskId>,
        session_id: Option<&SessionId>,
    ) -> Option<ContainmentDisposition> {
        let keys = keys(tenant_id, task_id, session_id);
        let state = self.lock();
        state
            .blocked(&keys)
            .then(|| state.snapshot(&keys).disposition)
    }

    /// Count distinct active sends matching either identifier, or all sends if neither is supplied.
    pub fn in_flight_sends(
        &self,
        tenant_id: &TenantId,
        task_id: Option<&TaskId>,
        session_id: Option<&SessionId>,
    ) -> usize {
        let keys = keys(tenant_id, task_id, session_id);
        self.lock().snapshot(&keys).in_flight_sends
    }

    /// Prevent new sends for all tenants.
    pub fn halt_all_dispatch(&self) -> FenceSnapshot {
        self.lock().halt()
    }

    /// Refuse new sends without revoking unrelated session state.
    pub fn halt_new_sends(&self) {
        self.lock().sends_halted = true;
    }

    /// Check the process-wide halt for this fence.
    pub fn is_globally_halted(&self) -> bool {
        let state = self.lock();
        state.halted || state.sends_halted
    }

    /// Admit one identified send and register it under every supplied key.
    /// Keep the guard until the response completes or the operation is cancelled.
    pub fn try_acquire_send_guard(
        self: &Arc<Self>,
        tenant_id: &TenantId,
        task_id: Option<&TaskId>,
        session_id: Option<&SessionId>,
    ) -> Result<SendGuard, EgressError> {
        let keys = keys(tenant_id, task_id, session_id);
        let mut state = self.lock();
        if keys.is_empty() || state.blocked(&keys) {
            return Err(EgressError::RequestDenied);
        }
        let id = state.next_id;
        state.next_id = id.checked_add(1).ok_or(EgressError::RequestDenied)?;
        for key in &keys {
            state.active.entry(key.clone()).or_default().insert(id);
        }
        state.active_count += 1;
        Ok(SendGuard {
            fence: Arc::clone(self),
            keys,
            id,
        })
    }
}

/// Registration for one active send. It holds no lock during network I/O.
#[must_use]
#[derive(Debug)]
pub struct SendGuard {
    fence: Arc<ContainmentFence>,
    keys: BTreeSet<Key>,
    id: u64,
}

impl Drop for SendGuard {
    fn drop(&mut self) {
        let mut state = self.fence.lock();
        state.active_count -= 1;
        for key in &self.keys {
            if let Some(ids) = state.active.get_mut(key) {
                ids.remove(&self.id);
                if ids.is_empty() {
                    state.active.remove(key);
                }
            }
        }
    }
}
