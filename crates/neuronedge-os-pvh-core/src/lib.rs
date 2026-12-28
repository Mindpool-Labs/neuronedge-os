//! Portable Path 1 control appliance.
//!
//! The PVH hardware backend keeps the three Ed25519 signing seeds in
//! `__vault_page` under the vault CR3. Only the private 16 KiB stack holds
//! temporary signing material. Ephemeral TLS traffic keys remain in rustls
//! connection state. The in-memory checkpoint is local to this appliance.
//! There is no external anti-rollback sink, so side effects stay disabled.
//!
//! Clients sign the compact, sorted JSON payload as specified by
//! [net::request_message]. For grants, [grant_message] encodes the grant ID,
//! tenant, subject, resource count and ordered resources, cost ceiling, expiry,
//! and allowed action kind, in that order. The issuer signature is excluded
//! from the grant message and included in the client payload.
#![no_std]
#![forbid(unsafe_code)]
#![deny(missing_docs)]
extern crate alloc;
mod appliance;
mod vault;
pub use vault::{VaultKeyBackend, VaultKeySlot};
mod infer_hook;
/// Ethernet and TLS control plane.
pub mod net;
mod policy_gate;
pub use appliance::*;
pub use policy_gate::{grant_message, PvhGrantRequest};

/// Failures never authorize dispatch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PvhError {
    /// Missing or stale boot inputs.
    Binding,
    /// Key or certificate failure.
    Crypto,
    /// Invalid protocol data.
    Request,
    /// Invalid ledger state.
    Receipt,
    /// Transport failure.
    Network,
}
impl From<neuronedge_os_types::Error> for PvhError {
    fn from(_: neuronedge_os_types::Error) -> Self {
        Self::Request
    }
}
impl From<neuronedge_os_crypto_traits::CryptoError> for PvhError {
    fn from(_: neuronedge_os_crypto_traits::CryptoError) -> Self {
        Self::Crypto
    }
}
impl From<neuronedge_os_receipts::ReceiptError> for PvhError {
    fn from(_: neuronedge_os_receipts::ReceiptError) -> Self {
        Self::Receipt
    }
}

#[cfg(test)]
extern crate std;
#[cfg(test)]
mod tests;
