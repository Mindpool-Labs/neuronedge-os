//! NeuronEdge OS hardened local daemon library.
#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod inference;
/// Frozen Unix-socket JSON IPC protocol shared with `neuronedge-os-cli`.
pub mod ipc;
pub use inference::*;

pub mod adapter;
pub mod capability;
mod config;
mod coordinator;
pub mod daemon;
mod export;
pub mod lanes;
pub mod socket;

pub use adapter::EgressActionAdapter;
pub use capability::{capability_enable_hardware_challenge, CapabilityHost};
pub use config::open_trust_anchor;
pub use daemon::{DaemonError, NeuronEdgeOsDaemon, NeuronEdgeOsDaemonConfig};
pub use socket::UnixSocketServer;

#[cfg(test)]
const STANDALONE_FIXTURE: bool = false;
#[cfg(test)]
mod tests;
