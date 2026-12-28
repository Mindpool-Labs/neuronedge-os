//! One big-endian u32 length followed by one strict JSON message.
use super::*;
use serde::de::DeserializeOwned;
use std::io::{Read, Write};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::Zeroizing;

/// Serialize pipe creation through spawn on macOS. On this platform,
/// another concurrent spawn can inherit a pipe before close-on-exec is set.
/// Other local launchers can share this lock. Never wait for exit inside it.
pub fn with_spawn_lock<T>(spawn: impl FnOnce() -> T) -> T {
    #[cfg(target_os = "macos")]
    static SPAWN: parking_lot::Mutex<()> = parking_lot::Mutex::new(());
    #[cfg(target_os = "macos")]
    let _guard = SPAWN.lock();
    spawn()
}
/// Maximum JSON bytes per direction per frame.
pub const MAX_WORKER_FRAME_BYTES: usize = 4 * 1024 * 1024;
/// Combined binary budget after base64 expansion. Reserve 32 KiB for
/// manifest metadata, JSON framing and independent base64 padding.
pub const MAX_PAYLOAD_BYTES: usize = (MAX_WORKER_FRAME_BYTES - 32 * 1024) / 4 * 3;
/// Maximum captured diagnostic bytes.
pub const MAX_STDERR: usize = 16 * 1024;
/// Initialization and synchronous callback replies.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum BrokerToWorker {
    /// One verified artifact per process.
    Init {
        /// Compiler attestation.
        manifest: Box<WasmModuleManifest>,
        /// Pinned key name, independent of the claimed manifest signer.
        trusted_signer_key_id: String,
        /// Broker-selected public key for this signer.
        trusted_root_hex: String,
        /// Serialized native artifact.
        cwasm_bytes_b64: Zeroizing<String>,
        /// Guest input.
        input_bytes_b64: Zeroizing<String>,
        /// Requested resources.
        effective_limits: ExecutionLimits,
        /// Independent local ceilings.
        policy_limits: ExecutionLimits,
        /// Per-call byte ceiling.
        max_host_call_bytes: usize,
    },
    /// Base64 response.
    HostCallResult {
        /// Bytes returned by the handler.
        payload: Zeroizing<String>,
    },
}
/// Confinement installed before the worker receives any guest data.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum ConfinementLevel {
    /// All requested Landlock rights and both seccomp filters.
    LinuxLandlockSeccomp,
    /// Developer preview without Linux sandboxing.
    MacOsDevPreview,
    /// Seccomp with partial or unavailable Landlock.
    LinuxDevNoLandlock,
}
/// Worker events. The broker treats all fields as untrusted.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum WorkerToBroker {
    /// Startup handshake before Init.
    Ready {
        /// Provider status from the startup self-test.
        fips_active: bool,
        /// Actual protection level.
        confinement_level: ConfinementLevel,
    },
    /// Request one authorized operation.
    HostCall {
        /// Operation name.
        op: String,
        /// Base64 request.
        payload: Zeroizing<String>,
    },
    /// Successful return or explicit exit.
    Completed {
        /// Guest status.
        exit_code: i32,
        /// Metered Wasmtime instructions.
        fuel_consumed: u64,
        /// Total bytes including discarded diagnostics.
        output_bytes: usize,
        /// Base64 stdout and structured writes in order.
        stdout: Zeroizing<String>,
        /// Base64 guest diagnostics.
        stderr: Zeroizing<String>,
    },
    /// Closed failure code.
    Failed(WasmLaneError),
}
impl std::fmt::Debug for BrokerToWorker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("BrokerToWorker([REDACTED])")
    }
}
impl std::fmt::Debug for WorkerToBroker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("WorkerToBroker([REDACTED])")
    }
}
fn size(header: [u8; 4]) -> Result<usize, WasmLaneError> {
    let n = u32::from_be_bytes(header) as usize;
    if !(1..=MAX_WORKER_FRAME_BYTES).contains(&n) {
        return Err(Protocol);
    }
    Ok(n)
}
struct CountingWriter(usize);
impl Write for CountingWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0 = self
            .0
            .checked_add(buf.len())
            .ok_or_else(|| std::io::Error::other("length overflow"))?;
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
pub(crate) fn encode(value: &impl Serialize) -> Result<Zeroizing<Vec<u8>>, WasmLaneError> {
    let mut counter = CountingWriter(0);
    serde_json::to_writer(&mut counter, value).map_err(|_| Protocol)?;
    let n = counter.0;
    if n > MAX_WORKER_FRAME_BYTES {
        return Err(LimitExceeded);
    }
    let mut buf = Zeroizing::new(Vec::with_capacity(4 + n));
    buf.extend_from_slice(&(n as u32).to_be_bytes());
    serde_json::to_writer(&mut *buf, value).map_err(|_| Protocol)?;
    if buf.len() != 4 + n {
        return Err(Protocol);
    }
    Ok(buf)
}
/// Read one bounded message without reading ahead.
pub fn read_frame<T: DeserializeOwned>(mut reader: impl Read) -> Result<T, WasmLaneError> {
    let mut header = [0; 4];
    reader.read_exact(&mut header).map_err(|_| Protocol)?;
    let mut buf = Zeroizing::new(vec![0; size(header)?]);
    reader.read_exact(&mut buf).map_err(|_| Protocol)?;
    serde_json::from_slice(&buf).map_err(|_| Protocol)
}
/// Flush a complete message to the private pipe.
pub fn write_frame(mut writer: impl Write, value: &impl Serialize) -> Result<(), WasmLaneError> {
    writer
        .write_all(&encode(value)?)
        .and_then(|_| writer.flush())
        .map_err(|_| Protocol)
}
pub(crate) async fn receive(
    mut reader: impl AsyncRead + Unpin,
) -> Result<WorkerToBroker, WasmLaneError> {
    let mut header = [0; 4];
    reader.read_exact(&mut header).await.map_err(|_| Protocol)?;
    let mut buf = Zeroizing::new(vec![0; size(header)?]);
    reader.read_exact(&mut buf).await.map_err(|_| Protocol)?;
    serde_json::from_slice(&buf).map_err(|_| Protocol)
}
pub(crate) async fn send(
    mut writer: impl AsyncWrite + Unpin,
    buf: &[u8],
) -> Result<(), WasmLaneError> {
    writer.write_all(buf).await.map_err(|_| Protocol)
}
#[cfg(test)]
mod tests {
    #[test]
    fn rejects_oversized_and_truncated_frames() {
        use super::*;
        for n in [0, 5, MAX_WORKER_FRAME_BYTES + 1] {
            assert!(matches!(
                read_frame::<WorkerToBroker>(&((n as u32).to_be_bytes())[..]),
                Err(Protocol)
            ));
        }
    }
}
