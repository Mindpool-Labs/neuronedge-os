//! Big-endian u32 length followed by strict JSON.
use crate::*;
use neuronedge_os_types::SecretRef;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    io::{Read, Write},
};
use task_runtime_core::{
    browser_guard_v1::*,
    digest::Digest,
    strict_json::{self, StrictMode},
};

/// Maximum encoded payload in either direction.
pub const MAX_LANE_B_FRAME_BYTES: usize = 1 << 20;
/// Guest agent dispatch table.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PosixToolCommand {
    /// Version control.
    #[default]
    Git,
    /// Shell.
    Bash,
    /// Python interpreter.
    Python,
    /// Separate guard process.
    BrowserGuard,
}

/// Host messages. The guest must materialize files in a fresh directory
/// with exclusive, no-follow opens for each component.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum GuestCommand {
    /// Execute a bounded command.
    Exec {
        /// Tool identifier.
        tool: PosixToolCommand,
        /// Arguments.
        args: Vec<String>,
        /// Environment.
        env: BTreeMap<String, String>,
        /// Regular files.
        files: BTreeMap<String, Vec<u8>>,
        /// Combined stream limit.
        max_output_bytes: usize,
        /// Remaining wall time.
        timeout_ms: u64,
    },
    /// Start the isolated guard.
    BrowserSession {
        /// Session deadline relative to launch.
        timeout_ms: u64,
    },
    /// Authenticated guard authority.
    BrowserGrant(Box<BrowserGrantV1>),
    /// Hardware-approved intent, still requiring a checkpoint.
    BrowserApproval(Box<BrowserApprovalV1>),
    /// Durable intent acknowledgment.
    Checkpoint(IntentCheckpointRecord),
    /// Only projected fields from the broker.
    EgressResponse(serde_json::Value),
    /// Stop the agent.
    Shutdown,
}
/// Only the semantic header fields defined by oags-browser-v1.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SemanticHeaders {
    /// Body media type.
    #[serde(deserialize_with = "Deserialize::deserialize")]
    pub content_type: Option<String>,
    /// HTTP method override.
    #[serde(deserialize_with = "Deserialize::deserialize")]
    pub x_http_method_override: Option<String>,
    /// Alternate method override.
    #[serde(deserialize_with = "Deserialize::deserialize")]
    pub x_method_override: Option<String>,
    /// Presence only. Never send credentials.
    pub has_authorization_header: bool,
}
/// Guest requests and terminal result.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum GuestEvent {
    /// No destination host, socket or proxy is accepted.
    EgressRequest {
        /// Registered connector.
        connector_id: String,
        /// Registered operation.
        operation_name: String,
        /// HTTP verb.
        method: String,
        /// Relative resource.
        route: String,
        /// Ordered, restricted headers.
        headers: Vec<(String, String)>,
        /// Request bytes.
        body: Vec<u8>,
        /// Session handle.
        secret_ref: Option<SecretRef>,
        /// Task Runtime action.
        action_id: String,
    },
    /// Guard handshake.
    BrowserHello(BrowserHello),
    /// Paused request.
    BrowserMutationHeld {
        /// Guard-issued handle.
        pause_handle: String,
        /// Committed request.
        action_digest: Digest,
        /// Exact HTTPS origin.
        origin: String,
        /// Mutation verb.
        method: String,
        /// Full target, including the query.
        url: String,
        /// Initiating tool.
        tool_name: String,
        /// Active call.
        tool_call_id: String,
        /// Request semantics.
        headers: SemanticHeaders,
        /// Claimed hash of original bytes.
        body_sha256: Digest,
        /// Original bytes for independent preview and hash verification.
        body: Vec<u8>,
        /// Structured preview.
        body_preview: serde_json::Value,
    },
    /// Signed genesis or receipt.
    BrowserReceipt(serde_json::Value),
    /// Terminal event.
    ExecResult {
        /// Guest exit code.
        exit_code: i32,
        /// Standard output.
        stdout: Vec<u8>,
        /// Diagnostic stream.
        stderr: Vec<u8>,
        /// Elapsed guest time.
        duration_ms: u64,
    },
}
pub(crate) fn encode(value: &impl Serialize) -> Result<Vec<u8>> {
    let bytes = serde_json::to_vec(value).map_err(|_| Protocol)?;
    if bytes.len() > MAX_LANE_B_FRAME_BYTES {
        return Err(Protocol);
    }
    Ok(bytes)
}
/// Write one complete bounded frame.
pub fn write_frame(mut out: impl Write, value: &impl Serialize) -> Result<()> {
    let bytes = encode(value)?;
    out.write_all(&(bytes.len() as u32).to_be_bytes())?;
    out.write_all(&bytes)?;
    Ok(())
}
/// Reject oversized lengths before allocating and duplicate keys before dispatch.
pub fn read_frame<T: DeserializeOwned>(mut input: impl Read) -> Result<T> {
    let mut prefix = [0; 4];
    input.read_exact(&mut prefix)?;
    let n = u32::from_be_bytes(prefix) as usize;
    if !(1..=MAX_LANE_B_FRAME_BYTES).contains(&n) {
        return Err(Protocol);
    }
    let mut bytes = vec![0; n];
    input.read_exact(&mut bytes)?;
    if let Ok(value) = strict_json::from_slice(&bytes, StrictMode::NoFloats) {
        return Ok(value);
    }
    // Only structured body previews can contain fractions. The host verifies
    // their exact representation against the original request bytes.
    let raw: serde_json::Value =
        strict_json::from_slice(&bytes, StrictMode::FloatsAllowed).map_err(|_| Protocol)?;
    if raw.get("BrowserMutationHeld").is_none() {
        return Err(Protocol);
    }
    strict_json::from_slice(&bytes, StrictMode::FloatsAllowed).map_err(|_| Protocol)
}
