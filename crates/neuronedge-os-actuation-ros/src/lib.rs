//! Isolated simulation transport for bounded motion.
#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod bridge;
mod control;
pub use control::*;
mod receiver;
mod router;
pub use bridge::*;
pub use receiver::*;
pub use router::*;

use task_runtime_core::{
    motion::{SafeStopAckV1, SignedEnvelope},
    reason::ReasonCode,
};
type Result<T> = std::result::Result<T, ReasonCode>;
type Response = Option<SignedEnvelope<SafeStopAckV1>>;
const DENIED: ReasonCode = ReasonCode::AuthorityDenied;
const DOWN: ReasonCode = ReasonCode::DependencyUnavailable;
