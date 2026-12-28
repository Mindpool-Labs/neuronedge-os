//! Sealed GGUF weights and CPU Llama inference.
//!
//! Start with [SealedWeights::from_owned_bytes] and [LlamaModel::load].
//! Create a separate arena with [LlamaModel::new_session] for each owner.
//! Pass the authenticated tenant and session to each inference call.
//! Phase 1 supports Llama SentencePiece vocabularies. GPT-2 BPE is rejected.
//!
//! The default build needs only an allocator. Feature `std` adds hosted
//! Unix file snapshots and timing. Feature `simd` selects block kernels.
#![no_std]
#![forbid(unsafe_code)]
#![deny(missing_docs)]
extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

#[cfg(feature = "std")]
pub mod bench;
pub mod error;
pub mod gguf;
pub mod kv_cache;
pub mod model;
pub mod quant;
pub mod sealed;
pub mod tokenizer;
#[cfg(any(test, feature = "test-fixtures"))]
pub mod writer;

pub use error::InferError;
pub use gguf::{GgmlType, GgufFile};
pub use kv_cache::SessionKvCache;
pub use model::{InferMetrics, LlamaModel, RopeType};
pub use neuronedge_os_types::{SessionId, Sha256Digest, TenantId};
pub use sealed::SealedWeights;
pub use tokenizer::Tokenizer;
