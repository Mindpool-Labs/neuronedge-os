//! Signed native artifacts for Lane A. Only pin keys held by a trusted
//! precompiler. A module signer has native code execution authority.
#![forbid(unsafe_code)]
#![deny(missing_docs)]

#[cfg(target_os = "linux")]
pub mod launcher;
mod supervisor;
pub use supervisor::*;
/// Private pipe protocol shared with the isolated worker.
pub mod wire;

use neuronedge_os_crypto_fips::{FipsEd25519Verifier, FipsHasher};
use neuronedge_os_crypto_traits::{Ed25519Verifier, Hasher};
use neuronedge_os_types::{object, CanonicalValue, Sha256Digest};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, io::Read, path::Path};
use WasmLaneError::*;

/// Maximum artifact size. Input shares this budget in the Init frame.
pub const MAX_ARTIFACT_BYTES: usize = wire::MAX_PAYLOAD_BYTES;
/// Pinned public keys indexed by compiler key ID.
pub type TrustRoots = BTreeMap<String, [u8; 32]>;

/// Failure codes contain no guest or operating system diagnostics.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
#[error("{self:?}")]
pub enum WasmLaneError {
    /// Invalid metadata or signature.
    InvalidManifest,
    /// No matching compiler key.
    UntrustedSigner,
    /// File rejected or hash mismatch.
    InvalidArtifact,
    /// Wrong target or compiler settings.
    IncompatibleEngine,
    /// Excessive or invalid request.
    LimitExceeded,
    /// No available slot.
    Saturated,
    /// Handle or session canceled.
    Revoked,
    /// Duplicate active identifier.
    DuplicateHandle,
    /// Parent or worker deadline expired.
    DeadlineExceeded,
    /// Guest used all fuel.
    FuelExhausted,
    /// Guest exceeded its memory allowance.
    MemoryExceeded,
    /// Guest exceeded its output allowance.
    OutputExceeded,
    /// Callback denied.
    HostDenied,
    /// Invalid or incomplete frame.
    Protocol,
    /// Worker or OS failure.
    WorkerFailed,
    /// Guest trap or link failure.
    GuestFailed,
}
/// Resource ceilings for a single invocation.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionLimits {
    /// Instruction budget.
    pub fuel: u64,
    /// Maximum linear memory.
    pub memory_bytes: usize,
    /// Combined stdout, stderr and structured output.
    pub output_bytes: usize,
    /// Elapsed milliseconds.
    pub wall_ms: u64,
}
impl ExecutionLimits {
    fn check(self, cap: Self) -> Result<(), WasmLaneError> {
        if self.fuel == 0
            || self.wall_ms == 0
            || self.fuel > cap.fuel
            || self.memory_bytes > cap.memory_bytes
            || self.output_bytes > cap.output_bytes
            || self.wall_ms > cap.wall_ms
        {
            return Err(LimitExceeded);
        }
        Ok(())
    }
}
/// Compiler attestation over the artifact and its maximum privileges.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WasmModuleManifest {
    /// Stable tool identifier.
    pub module_id: String,
    /// Tool release.
    pub version: String,
    /// Exact compiler target.
    pub target_triple: String,
    /// Engine compatibility fingerprint.
    #[serde(with = "digest")]
    pub engine_config_digest: Sha256Digest,
    /// Hash of serialized machine code.
    #[serde(with = "digest")]
    pub cwasm_sha256: Sha256Digest,
    /// Sorted unique broker operations.
    pub allowed_host_imports: Vec<String>,
    /// Signed instruction ceiling.
    pub max_fuel: u64,
    /// Signed linear memory ceiling.
    pub max_memory_bytes: usize,
    /// Signed combined output ceiling.
    pub max_output_bytes: usize,
    /// Signed duration ceiling.
    pub max_wall_ms: u64,
    /// Pinned compiler key identifier.
    pub signer_key_id: String,
    /// Lowercase hexadecimal signature.
    pub ed25519_sig_hex: String,
}
mod digest {
    use super::*;
    pub fn serialize<S: serde::Serializer>(v: &Sha256Digest, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&v.to_oags_string())
    }
    pub fn deserialize<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Sha256Digest, D::Error> {
        Sha256Digest::parse_oags(&String::deserialize(d)?).map_err(serde::de::Error::custom)
    }
}
/// Target of this build.
pub fn current_target_triple() -> &'static str {
    ENGINE_POLICY.target_triple
}
/// Hash exact bytes with the configured provider.
pub fn sha256(data: &[u8]) -> Sha256Digest {
    Sha256Digest::from_bytes(FipsHasher.sha256(data))
}
/// Native code compatibility contract shared by the signer and worker.
#[derive(Clone, Copy, Debug)]
pub struct WasmEnginePolicy {
    /// Pinned compiler and runtime version.
    pub wasmtime_version: &'static str,
    /// Native compilation target.
    pub target_triple: &'static str,
    /// Meter instructions.
    pub consume_fuel: bool,
    /// Enable watchdog interruption.
    pub epoch_interruption: bool,
    /// Canonicalize NaNs during compilation.
    pub cranelift_nan_canonicalization: bool,
    /// Protect heap accesses.
    pub heap_access_spectre_mitigation: bool,
    /// Protect table accesses.
    pub table_access_spectre_mitigation: bool,
    /// Guest stack ceiling in bytes.
    pub max_wasm_stack: usize,
    /// Virtual address reservation in bytes.
    pub memory_reservation: u64,
    /// Guard region in bytes.
    pub memory_guard_size: u64,
}
/// All settings that determine the engine fingerprint.
pub const ENGINE_POLICY: WasmEnginePolicy = WasmEnginePolicy {
    wasmtime_version: "52.0.1",
    target_triple: env!("LANE_TARGET"),
    consume_fuel: true,
    epoch_interruption: true,
    cranelift_nan_canonicalization: true,
    heap_access_spectre_mitigation: true,
    table_access_spectre_mitigation: true,
    max_wasm_stack: 512 * 1024,
    memory_reservation: 1 << 32,
    memory_guard_size: 32 << 20,
};
impl WasmEnginePolicy {
    fn digest(self) -> Sha256Digest {
        let Self {
            wasmtime_version,
            target_triple,
            consume_fuel,
            epoch_interruption,
            cranelift_nan_canonicalization,
            heap_access_spectre_mitigation,
            table_access_spectre_mitigation,
            max_wasm_stack,
            memory_reservation,
            memory_guard_size,
        } = self;
        sha256(
            format!(
                "neuronedge-os-wasmtime-engine/v2;\
            wasmtime_version={wasmtime_version};\
            target_triple={target_triple};\
            consume_fuel={consume_fuel};\
            epoch_interruption={epoch_interruption};\
            cranelift_nan_canonicalization={cranelift_nan_canonicalization};\
            heap_access_spectre_mitigation={heap_access_spectre_mitigation};\
            table_access_spectre_mitigation={table_access_spectre_mitigation};\
            max_wasm_stack={max_wasm_stack};\
            memory_reservation={memory_reservation};\
            memory_guard_size={memory_guard_size}"
            )
            .as_bytes(),
        )
    }
}
/// Fingerprint of the exact native code policy.
pub fn expected_engine_config_digest() -> Sha256Digest {
    ENGINE_POLICY.digest()
}

#[test]
fn every_engine_setting_is_authenticated() {
    let original = ENGINE_POLICY;
    for variant in [
        WasmEnginePolicy {
            wasmtime_version: "different",
            ..original
        },
        WasmEnginePolicy {
            target_triple: "different",
            ..original
        },
        WasmEnginePolicy {
            consume_fuel: false,
            ..original
        },
        WasmEnginePolicy {
            epoch_interruption: false,
            ..original
        },
        WasmEnginePolicy {
            cranelift_nan_canonicalization: false,
            ..original
        },
        WasmEnginePolicy {
            heap_access_spectre_mitigation: false,
            ..original
        },
        WasmEnginePolicy {
            table_access_spectre_mitigation: false,
            ..original
        },
        WasmEnginePolicy {
            max_wasm_stack: original.max_wasm_stack + 1,
            ..original
        },
        WasmEnginePolicy {
            memory_reservation: original.memory_reservation + 1,
            ..original
        },
        WasmEnginePolicy {
            memory_guard_size: original.memory_guard_size + 1,
            ..original
        },
    ] {
        assert_ne!(variant.digest(), original.digest());
    }
}
fn identifier(s: &str) -> bool {
    (1..=128).contains(&s.len())
        && s.as_bytes()[0].is_ascii_alphanumeric()
        && !s.contains("..")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}
impl WasmModuleManifest {
    /// RFC 8785 message excluding only the signature.
    pub fn signing_bytes(&self) -> Result<Vec<u8>, WasmLaneError> {
        let ops = &self.allowed_host_imports;
        if !identifier(&self.module_id)
            || !identifier(&self.signer_key_id)
            || !identifier(&self.target_triple)
            || self.version.is_empty()
            || self.version.len() > 128
            || self
                .version
                .chars()
                .any(|c| c.is_control() || c.is_whitespace())
            || ops.len() > 64
            || !ops.iter().all(|s| identifier(s))
            || !ops.windows(2).all(|w| w[0] < w[1])
        {
            return Err(InvalidManifest);
        }
        object([
            ("domain", "neuronedge-os.wasm-module-manifest.v1".into()),
            ("module_id", (&self.module_id).into()),
            ("version", (&self.version).into()),
            ("target_triple", (&self.target_triple).into()),
            ("engine_config_digest", self.engine_config_digest.into()),
            ("cwasm_sha256", self.cwasm_sha256.into()),
            (
                "allowed_host_imports",
                CanonicalValue::Array(ops.iter().map(Into::into).collect()),
            ),
            ("max_fuel", self.max_fuel.into()),
            ("max_memory_bytes", (self.max_memory_bytes as u64).into()),
            ("max_output_bytes", (self.max_output_bytes as u64).into()),
            ("max_wall_ms", self.max_wall_ms.into()),
            ("signer_key_id", (&self.signer_key_id).into()),
        ])
        .canonical_bytes()
        .map_err(|_| InvalidManifest)
    }
    /// Verify the exact buffer that will cross the native code boundary.
    pub fn verify(
        &self,
        roots: &TrustRoots,
        bytes: &[u8],
        limits: ExecutionLimits,
        policy: ExecutionLimits,
    ) -> Result<(), WasmLaneError> {
        let key = roots.get(&self.signer_key_id).ok_or(UntrustedSigner)?;
        let mut sig = [0; 64];
        hex::decode_to_slice(&self.ed25519_sig_hex, &mut sig).map_err(|_| InvalidManifest)?;
        if self.ed25519_sig_hex != hex::encode(sig) {
            return Err(InvalidManifest);
        }
        FipsEd25519Verifier
            .verify(key, &self.signing_bytes()?, &sig)
            .map_err(|_| InvalidManifest)?;
        if self.target_triple != current_target_triple()
            || self.engine_config_digest != expected_engine_config_digest()
        {
            return Err(IncompatibleEngine);
        }
        if bytes.len() > MAX_ARTIFACT_BYTES
            || !bytes.starts_with(b"\x7fELF")
            || sha256(bytes) != self.cwasm_sha256
        {
            return Err(InvalidArtifact);
        }
        limits.check(policy)?;
        limits.check(ExecutionLimits {
            fuel: self.max_fuel,
            memory_bytes: self.max_memory_bytes,
            output_bytes: self.max_output_bytes,
            wall_ms: self.max_wall_ms,
        })
    }
}
fn artifact(root: &Path, path: &Path) -> Result<Vec<u8>, WasmLaneError> {
    use rustix::fs::{open, Mode, OFlags};
    if path.extension().is_none_or(|s| s != "cwasm") {
        return Err(InvalidArtifact);
    }
    use rustix::fs::{fstat, openat};
    use std::path::Component;
    if !root.is_absolute()
        || !path.starts_with(root)
        || path == root
        || path.components().any(|p| matches!(p, Component::ParentDir))
    {
        return Err(InvalidArtifact);
    }
    #[cfg(target_os = "linux")]
    let access = OFlags::PATH;
    #[cfg(not(target_os = "linux"))]
    let access = OFlags::RDONLY;
    let flags = access | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mut dir = open("/", flags, Mode::empty()).map_err(|_| InvalidArtifact)?;
    let mut prefix = std::path::PathBuf::from("/");
    let uid = rustix::process::geteuid().as_raw();
    for part in path.parent().ok_or(InvalidArtifact)?.components().skip(1) {
        let Component::Normal(name) = part else {
            return Err(InvalidArtifact);
        };
        prefix.push(name);
        dir = openat(&dir, name, flags, Mode::empty()).map_err(|_| InvalidArtifact)?;
        let m = fstat(&dir).map_err(|_| InvalidArtifact)?;
        // Only a sticky system ancestor above the protected root (e.g. /tmp) may be shared.
        if !(m.st_uid == 0 || m.st_uid == uid)
            || (m.st_mode & 0o022 != 0
                && (prefix.starts_with(root) || m.st_uid != 0 || m.st_mode & 0o1000 == 0))
        {
            return Err(InvalidArtifact);
        }
    }
    let fd = openat(
        &dir,
        path.file_name().ok_or(InvalidArtifact)?,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
    )
    .map_err(|_| InvalidArtifact)?;
    let file = std::fs::File::from(fd);
    let meta = file.metadata().map_err(|_| InvalidArtifact)?;
    if !meta.is_file() || meta.len() > MAX_ARTIFACT_BYTES as u64 {
        return Err(InvalidArtifact);
    }
    let mut bytes = Vec::new();
    file.take(MAX_ARTIFACT_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| InvalidArtifact)?;
    if bytes.len() > MAX_ARTIFACT_BYTES {
        return Err(InvalidArtifact);
    }
    Ok(bytes)
}
