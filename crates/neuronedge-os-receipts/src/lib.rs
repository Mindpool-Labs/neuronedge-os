#![no_std]
#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![doc = "NeuronEdge OS receipts core."]
extern crate alloc;
/// entry.
pub mod entry;
pub use entry::*;
/// checkpoint.
pub mod checkpoint;
pub use checkpoint::*;
/// manifest.
pub mod manifest;
pub use manifest::*;
/// verifier.
pub mod verifier;
pub use verifier::*;
/// Versioned ledger receipts and signed export heads.
pub mod v2;
pub use v2::*;
/// Evidence validation failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReceiptError {
    /// Invalid.
    Invalid,
    /// Signature.
    Signature,
    /// Key Separation.
    KeySeparation,
    /// Missing Checkpoint.
    MissingCheckpoint,
    /// Rollback.
    Rollback,
    /// The signed rollover differs from the trusted epoch history.
    EpochLinkMismatch,
    /// Root Mismatch.
    RootMismatch,
    /// A prior dispatch may already have taken effect.
    ReconciliationRequired,
    /// Not Covered.
    NotCovered,
    /// Invalid Sequence.
    InvalidSequence,
    /// The export head differs from the supplied evidence or trusted identity.
    ExportHeadMismatch,
    /// The auditor nonce is malformed or differs from the expected value.
    NonceMismatch,
}

impl From<neuronedge_os_types::Error> for ReceiptError {
    fn from(_: neuronedge_os_types::Error) -> Self {
        Self::Invalid
    }
}
impl From<neuronedge_os_crypto_traits::CryptoError> for ReceiptError {
    fn from(_: neuronedge_os_crypto_traits::CryptoError) -> Self {
        Self::Signature
    }
}
fn key_valid(id: &str) -> bool {
    !id.trim().is_empty() && id.len() <= 128
}

#[cfg(test)]
#[path = "../../test_sha256.rs"]
mod test_sha256;

#[cfg(test)]
mod tests;
