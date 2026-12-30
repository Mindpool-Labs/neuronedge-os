//! Local sensor classification and fixed-schema observation export.
//!
//! The Linux supervisor accepts local Class 0 frames without recording an
//! intent. Task Runtime checks both audit stores before every receipted
//! dispatch, including stationary observations and Class 1–3 actions. The
//! motion watchdog reads the same cached capacity and stops active envelopes
//! on exhaustion or if sampling stalls for more than 250 ms.
#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![warn(missing_debug_implementations)]
mod protocol;
mod storage;
mod supervisor;
pub use protocol::*;
pub use storage::*;
pub use supervisor::*;
