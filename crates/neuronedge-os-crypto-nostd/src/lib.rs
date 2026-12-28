#![no_std]
#![forbid(unsafe_code)]
#![deny(missing_docs)]
//! Pure-Rust no_std cryptographic provider for Paths 1 & 3 (non-FIPS; not CMVP-validated)
//!
//! The HAL must supply fresh entropy after restore and a trusted wall clock.
//! Run [`startup_self_test`] before serving connections. Reuse one TLS provider.
//!
//! Owned seeds, private keys, retained TLS key buffers and primitive plaintext
//! buffers are erased on drop. Callers own their input slices and application
//! buffers. The selected HMAC, SHA-2 and GCM libraries do not guarantee erasure
//! of every transient internal digest or GHASH state.
//!
//! # Bare-metal code generation
//!
//! For `x86_64-unknown-none`, include the following target flags in the
//! appliance workspace. The dependencies select SIMD on x86 by default,
//! which can fail during LLVM code generation even when `cargo check` passes.
//! Cargo reads these settings from the invoking workspace.
//!
//! ```toml
//! [target.x86_64-unknown-none]
//! rustflags = [
//!     "--cfg", "aes_force_soft",
//!     "--cfg", "polyval_force_soft",
//!     "--cfg", 'curve25519_dalek_backend="serial"',
//! ]
//! ```
extern crate alloc;

mod primitives;
mod self_test;
pub mod tls;
pub use primitives::*;
pub use self_test::startup_self_test;

/// Provider operations use the shared, non-sensitive errors.
pub type NoStdCryptoError = neuronedge_os_crypto_traits::CryptoError;

/// Cryptographic assurance claim for this build.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NoStdCryptoPosture;
impl NoStdCryptoPosture {
    /// Exact posture for logs and operator displays.
    pub const fn label(self) -> &'static str {
        "Pure-Rust no_std cryptographic provider for Paths 1 & 3 (non-FIPS; not CMVP-validated)"
    }
}
/// Returned only after all startup checks pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NoStdCryptoStatus {
    /// Assurance claim for this build.
    pub posture: NoStdCryptoPosture,
}
