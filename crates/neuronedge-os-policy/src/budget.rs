use crate::PolicyError::{self, *};
use alloc::collections::BTreeMap;
use neuronedge_os_types::{ActionId, BudgetValues};
/// Pricing contract.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BudgetMode {
    /// Hard Cap.
    HardCap,
    /// Estimate.
    Estimate,
}

/// Worst-case quote before dispatch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReservationRequest {
    /// action id.
    pub action_id: ActionId,
    /// mode.
    pub mode: BudgetMode,
    /// worst case.
    pub worst_case: BudgetValues,
    /// enforceable bound.
    pub enforceable_bound: bool,
    /// estimate opted in.
    pub estimate_opted_in: bool,
}

/// Reservation lifecycle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReservationStatus {
    /// Active.
    Active,
    /// Settled.
    Settled,
    /// Unknown Retained.
    UnknownRetained,
}

/// Committed budget hold.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reservation {
    /// Measured usage, present exactly for settled actions.
    pub measured: Option<BudgetValues>,
    /// action id.
    pub action_id: ActionId,
    /// reserved.
    pub reserved: BudgetValues,
    /// status.
    pub status: ReservationStatus,
}

/// Observed cost or unresolved outcome.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Settlement {
    /// Measured cost.
    Known(BudgetValues),
    /// Keep the hold until reconciliation.
    Unknown,
}

/// Durable state. Authenticate the snapshot before restoring it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BudgetLedgerSnapshot {
    /// Total settled usage.
    pub settled: BudgetValues,
    /// Outstanding usage, including ambiguous writes.
    pub held: BudgetValues,
    /// All action records, including terminal actions for replay checks.
    pub reservations: BTreeMap<ActionId, Reservation>,
}
/// Single-owner ledger. Persist each successful transition atomically before dispatch.
#[derive(Debug)]
pub struct BudgetLedger {
    limits: BudgetValues,
    settled: BudgetValues,
    held: BudgetValues,
    reservations: BTreeMap<ActionId, Reservation>,
}
impl BudgetLedger {
    /// Capture one consistent point in the ledger.
    pub fn snapshot(&self) -> BudgetLedgerSnapshot {
        BudgetLedgerSnapshot {
            held: self.held.clone(),
            settled: self.settled.clone(),
            reservations: self.reservations.clone(),
        }
    }
    /// Rebuild totals from all records. Reduced limits never release a hold.
    pub fn restore(
        snapshot: BudgetLedgerSnapshot,
        current_limits: BudgetValues,
    ) -> Result<Self, PolicyError> {
        let mut ledger = Self::new(current_limits);
        for (id, r) in &snapshot.reservations {
            if id != &r.action_id || !ledger.complete(&r.reserved) {
                return Err(Invalid);
            }
            match (r.status, &r.measured) {
                (ReservationStatus::Settled, Some(v)) if ledger.complete(v) => {
                    ledger.settled = ledger.settled.checked_add(v).map_err(|_| Arithmetic)?;
                }
                (ReservationStatus::Active | ReservationStatus::UnknownRetained, None) => {
                    ledger.held = ledger
                        .held
                        .checked_add(&r.reserved)
                        .map_err(|_| Arithmetic)?;
                }
                _ => return Err(Invalid),
            }
        }
        // Subtracting the last hold leaves explicit zeroes in each dimension.
        if ledger.held.is_empty() && !snapshot.reservations.is_empty() {
            ledger.held = ledger.limits.saturating_sub(&ledger.limits);
        }
        if ledger.settled != snapshot.settled || ledger.held != snapshot.held {
            return Err(Invalid);
        }
        ledger.reservations = snapshot.reservations;
        Ok(ledger)
    }
    /// Start with zero usage.
    pub fn new(limits: BudgetValues) -> Self {
        Self {
            limits,
            settled: BudgetValues::default(),
            held: BudgetValues::default(),
            reservations: BTreeMap::new(),
        }
    }
    /// Total measured cost, including overages.
    pub fn settled(&self) -> &BudgetValues {
        &self.settled
    }
    /// Remaining spendable capacity.
    pub fn available(&self) -> BudgetValues {
        self.limits
            .saturating_sub(&self.settled)
            .saturating_sub(&self.held)
    }
    /// Look up a hold or terminal record.
    pub fn reservation(&self, id: &ActionId) -> Option<&Reservation> {
        self.reservations.get(id)
    }
    fn complete(&self, v: &BudgetValues) -> bool {
        !v.is_empty()
            && self.limits.iter().all(|(k, _)| v.get(k).is_some())
            && v.iter().all(|(k, _)| self.limits.get(k).is_some())
    }
    /// Reserve once. Exclusive access serializes competing callers.
    pub fn reserve(
        &mut self,
        r: ReservationRequest,
        authorization: &crate::ReservationAuthorization,
        now_ms: neuronedge_os_types::TimestampMs,
    ) -> Result<(), PolicyError> {
        if now_ms >= authorization.expires_at() {
            return Err(Expired);
        }
        if authorization.action_id() != &r.action_id
            || authorization
                .cost_ceiling()
                .checked_sub(&r.worst_case)
                .is_err()
        {
            return Err(ExceedsApprovedCeiling);
        }
        if self.reservations.contains_key(&r.action_id) {
            return Err(DuplicateReservation);
        }
        if !r.enforceable_bound
            || r.mode == BudgetMode::Estimate && !r.estimate_opted_in
            || !self.complete(&r.worst_case)
        {
            return Err(PriceUnknown);
        }
        if self.available().checked_sub(&r.worst_case).is_err() {
            return Err(BudgetUnavailable);
        }
        let held = self
            .held
            .checked_add(&r.worst_case)
            .map_err(|_| Arithmetic)?;
        self.reservations.insert(
            r.action_id.clone(),
            Reservation {
                measured: None,
                action_id: r.action_id,
                reserved: r.worst_case,
                status: ReservationStatus::Active,
            },
        );
        self.held = held;
        Ok(())
    }
    /// Record the first result. Unknown outcomes retain all units.
    pub fn settle(&mut self, id: &ActionId, s: Settlement) -> Result<(), PolicyError> {
        self.finish(id, s, ReservationStatus::Active)
    }
    /// Resolve an unknown result exactly once.
    pub fn reconcile(&mut self, id: &ActionId, v: BudgetValues) -> Result<(), PolicyError> {
        self.finish(id, Settlement::Known(v), ReservationStatus::UnknownRetained)
    }
    fn finish(
        &mut self,
        id: &ActionId,
        s: Settlement,
        expected: ReservationStatus,
    ) -> Result<(), PolicyError> {
        if let Settlement::Known(v) = &s {
            if !self.complete(v) {
                return Err(PriceUnknown);
            }
        }
        let r = self
            .reservations
            .get_mut(id)
            .filter(|r| r.status == expected)
            .ok_or(InvalidTransition)?;
        match s {
            Settlement::Unknown => r.status = ReservationStatus::UnknownRetained,
            Settlement::Known(v) => {
                let next = self.settled.checked_add(&v).map_err(|_| Arithmetic)?;
                let held = self.held.checked_sub(&r.reserved).map_err(|_| Arithmetic)?;
                r.measured = Some(v);
                self.settled = next;
                r.status = ReservationStatus::Settled;
                self.held = held;
            }
        }
        Ok(())
    }
}
