#![no_std]
#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![doc = "NeuronEdge OS policy core."]
extern crate alloc;
pub mod advisory;
/// Inspect canonical action bytes with the same inspector used during replay.
pub use neuronedge_os_types::inspect_action;
/// action record.
pub mod action_record;
pub use action_record::*;
/// approval binding.
pub mod approval_binding;
pub use approval_binding::*;
/// budget.
pub mod budget;
pub use crate::budget::*;
/// evaluator.
pub mod evaluator;
pub use evaluator::*;
/// hardware auth.
pub mod hardware_auth;
pub use hardware_auth::*;
/// state.
pub mod state;
pub use state::*;
/// Rejected transition or invalid authority.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicyError {
    /// Invalid.
    Invalid,
    /// Price Unknown.
    PriceUnknown,
    /// Budget Unavailable.
    BudgetUnavailable,
    /// Duplicate Reservation.
    DuplicateReservation,
    /// Invalid Transition.
    InvalidTransition,
    /// Invalid Assertion.
    InvalidAssertion,
    /// Replay.
    Replay,
    /// Expired.
    Expired,
    /// Tenant Mismatch.
    TenantMismatch,
    /// Role Conflict.
    RoleConflict,
    /// The approval does not cover the action or all requested units.
    ExceedsApprovedCeiling,
    /// An unresolved action prevents task completion.
    AmbiguousActionOpen,
    /// Arithmetic.
    Arithmetic,
}

impl From<neuronedge_os_types::Error> for PolicyError {
    fn from(_: neuronedge_os_types::Error) -> Self {
        Self::Invalid
    }
}
fn valid(s: &str) -> bool {
    !s.trim().is_empty() && s.len() <= 1024
}

#[cfg(test)]
#[path = "../../test_sha256.rs"]
mod test_sha256;

/// Offline replay of authenticated evidence.
pub mod replay;
#[cfg(test)]
mod tests;
pub use replay::*;
