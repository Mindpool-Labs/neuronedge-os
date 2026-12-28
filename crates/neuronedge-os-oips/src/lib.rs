#![no_std]
#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![doc = "NeuronEdge OS oips core."]
extern crate alloc;
/// types.
pub mod types;
pub use types::*;
/// custody.
pub mod custody;
pub use custody::*;

#[cfg(test)]
#[path = "../../test_sha256.rs"]
mod test_sha256;

#[cfg(test)]
mod tests;
