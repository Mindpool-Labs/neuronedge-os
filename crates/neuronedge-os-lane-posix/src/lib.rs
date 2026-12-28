//! Disposable, networkless Lane B guests. The daemon owns policy, keys and the vault.
#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod apple_vz;
pub mod bridge;
pub mod browser;
pub mod firecracker;
mod input;
pub mod protocol;
pub mod supervisor;
pub use input::*;
pub use protocol::*;
pub use supervisor::*;

/// Errors deliberately omit guest payloads and credentials.
#[derive(Debug, thiserror::Error)]
pub enum PosixLaneError {
    /// No accepted isolation mechanism.
    #[error("{0}")]
    UnsupportedOrRejectedBackend(&'static str),
    /// Required capability unavailable.
    #[error("disabled capability {0}")]
    CapabilityPackDisabled(&'static str),
    /// Policy, authentication or integrity check failed.
    #[error("lane B request denied")]
    Denied,
    /// Outbound transmission started but completion could not be verified; keep reservation and reconcile.
    #[error("lane B egress outcome unknown after send")]
    OutcomeUnknownAfterSend,
    /// Invalid wire data.
    #[error("invalid lane B frame")]
    Protocol,
    /// Deadline elapsed or session revoked.
    #[error("execution stopped")]
    Stopped,
    /// Host operation failed.
    #[error("host I/O failure")]
    Io(#[from] std::io::Error),
}
pub(crate) use PosixLaneError::{Denied, Protocol, Stopped};
/// Lane result.
pub type Result<T> = std::result::Result<T, PosixLaneError>;

/// Explicit VM selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PosixVmBackendKind {
    /// Upstream Linux VMM.
    FirecrackerLinux,
    /// Apple silicon Linux guest.
    AppleVirtualizationMacOs,
    /// Local process harness only.
    #[cfg(any(test, feature = "test-driver"))]
    TestDriver,
    /// Always rejected.
    WasmKernel,
    /// Unknown configuration.
    Unsupported,
}
impl std::str::FromStr for PosixVmBackendKind {
    type Err = PosixLaneError;
    fn from_str(s: &str) -> Result<Self> {
        let kind = match s {
            "firecracker" => Self::FirecrackerLinux,
            "apple-virtualization" => Self::AppleVirtualizationMacOs,
            "wasmkernel" => Self::WasmKernel,
            _ => Self::Unsupported,
        };
        validate_backend(kind)?;
        Ok(kind)
    }
}
/// Reject unknown boundaries and mismatched hosts without fallback.
pub fn validate_backend(kind: PosixVmBackendKind) -> Result<()> {
    use PosixVmBackendKind::*;
    match kind {
        #[cfg(any(test, feature = "test-driver"))]
        TestDriver => Ok(()),
        WasmKernel => Err(PosixLaneError::UnsupportedOrRejectedBackend(
            "wasmkernel is not an accepted security boundary",
        )),
        FirecrackerLinux if cfg!(all(target_os = "linux", target_arch = "x86_64")) => Ok(()),
        AppleVirtualizationMacOs if cfg!(all(target_os = "macos", target_arch = "aarch64")) => {
            Ok(())
        }
        _ => Err(PosixLaneError::UnsupportedOrRejectedBackend(
            "unsupported host or backend",
        )),
    }
}

/// Guest resource limits.
#[derive(Debug, Clone, Copy)]
pub struct VmLimits {
    /// Virtual processors.
    pub vcpus: u8,
    /// RAM in MiB.
    pub memory_mib: u32,
    /// Optional disposable disk in MiB. Zero disables it.
    pub scratch_mib: u32,
    /// Guest to host port.
    pub vsock_port: u32,
}
impl VmLimits {
    pub(crate) fn check(self) -> Result<()> {
        if !(1..=4).contains(&self.vcpus)
            || !(64..=2048).contains(&self.memory_mib)
            || self.scratch_mib > 256
            || matches!(self.vsock_port, 0 | u32::MAX)
        {
            return Err(Denied);
        }
        Ok(())
    }
}
