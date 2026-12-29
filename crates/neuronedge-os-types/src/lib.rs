#![no_std]
#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![warn(missing_debug_implementations)]
#![doc = "NeuronEdge OS types core."]
extern crate alloc;
/// id.
pub mod id;
pub use id::*;
/// digest.
pub mod digest;
pub use digest::*;
/// data class.
pub mod data_class;
pub use data_class::*;
/// secret ref.
pub mod secret_ref;
pub use secret_ref::*;
/// budget.
pub mod budget;
pub use budget::*;
/// timestamp.
pub mod timestamp;
pub use timestamp::*;
/// canonical.
pub mod canonical;
pub use canonical::*;
/// capability.
pub mod capability;
pub use capability::*;
/// Defense events and operator state types.
pub mod defense;
pub use defense::*;
/// Deterministic pre-approval inspection.
pub mod inspection;
pub use inspection::*;
/// Validation failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// Malformed value.
    Invalid,
    /// Value outside supported bounds.
    Limit,
    /// Repeated key or unit.
    Duplicate,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{self:?}")
    }
}
fn lower_hex(s: &str) -> bool {
    s.bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Bounded observation evidence and offline replay records.
pub mod replay;
#[cfg(test)]
mod tests;
pub use replay::*;
