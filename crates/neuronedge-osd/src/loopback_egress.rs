#![cfg(test)]
//! Combined test crate. Only the broker's own test build exposes its loopback
//! resolver. Compile the original modules together without a production override.
#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![allow(clippy::unwrap_used)]
pub use egress_support::ContainmentFence;
pub use egress_support::EgressError;
#[path = "../../neuronedge-os-egress/src/scrubber.rs"]
mod scrubber;
#[allow(dead_code,reason="Private detector inspection helpers are tested in the egress suite.")]
#[path = "../../neuronedge-os-egress/src/tripwire.rs"]
mod tripwire;
#[path = "../../neuronedge-os-egress/src/inference_relay.rs"]
mod inference_relay;
pub use scrubber::*;
pub use tripwire::*;
pub use inference_relay::*;
#[path = "../../neuronedge-os-egress/src/broker.rs"]
mod broker;
#[path = "../../neuronedge-os-egress/src/connector.rs"]
mod connector;
#[allow(
    dead_code,
    reason = "Other vault test helpers are used only by the egress suite."
)]
#[path = "../../neuronedge-os-egress/src/vault.rs"]
mod vault;
pub use broker::*;
pub use connector::*;
pub use vault::*;
#[path = "../../neuronedge-os-egress/src/http.rs"]
mod http;

/// Test-only transport injection, never built by Cargo as a production dependency.
pub fn loopback(broker: &mut EgressBroker, addr: std::net::SocketAddr) {
    broker.test_addr = Some(addr)
}
/// Align the broker with the deterministic runtime fixture.
pub fn set_clock(vault: &mut SecretVault, clock: std::sync::Arc<dyn BrokerClock>) {
    vault.clock = clock
}
/// Install a test credential without enabling live preview credentials.
pub fn issue(
    vault: &SecretVault,
    meta: SecretBindingMeta,
    bytes: neuronedge_os_crypto_traits::SecretBytes,
) -> neuronedge_os_types::SecretRef {
    vault
        .issue_fixture(meta, bytes, &neuronedge_os_crypto_fips::FipsCsprng)
        .unwrap()
}

/// Count resident placeholders in the loopback vault.
pub fn resident_placeholders(vault: &SecretVault) -> usize {
    vault.counts().unwrap().0
}
