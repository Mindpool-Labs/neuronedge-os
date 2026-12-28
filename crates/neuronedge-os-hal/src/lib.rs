//! Phase 2 PVH guest hardware and portable trust boundaries.
#![no_std]
#![deny(unsafe_code)]
#![deny(missing_docs)]
extern crate alloc;

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub mod arch_x86_64;
pub mod clock;
pub mod entropy;
pub mod paging;
pub mod pvh_info;
pub mod simd;
pub mod virtio;

/// Failures reported without guest secrets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HalError {
    /// Invalid boot data or arguments.
    InvalidBootInfo,
    /// Invalid address, length, or alignment.
    Bounds,
    /// Writable executable mapping.
    WriteExecute,
    /// Conflicting regions or domain ownership.
    AddressSpaceIsolationViolation,
    /// Missing stack guard.
    MissingGuard,
    /// Interrupt context cannot use vector state.
    SimdForbiddenInIsr,
    /// Missing or unhealthy random source.
    EntropyUnavailable,
    /// No calibrated time or trusted epoch.
    ClockUnavailable,
    /// Wall time requires a new trusted epoch after restore.
    ClockStaleAfterRestore,
    /// Backward or stalled clock.
    ClockRegression,
    /// Invalid device, negotiation, or completion.
    Device,
    /// Malformed or aliased descriptors.
    Descriptor,
    /// Poll budget exhausted.
    Timeout,
}

#[cfg(test)]
mod tests;
