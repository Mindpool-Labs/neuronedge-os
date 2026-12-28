//! Frozen newline-delimited JSON IPC protocol between `neuronedge-osd` and `neuronedge-os-cli`.
//!
//! Peer UID credentials (`SO_PEERCRED` / `LOCAL_PEERCRED`) identify and audit callers ONLY;
//! they NEVER authorize approvals, grant issuance, or enabling side-effecting capability packs.

use neuronedge_os_types::{DataClass, EndpointId, SessionId, TenantId};
use serde::{Deserialize, Serialize};
use task_runtime_runtime::HardwareKeySubmission;

/// Maximum single IPC frame size in bytes (256 KiB).
pub const MAX_IPC_FRAME_BYTES: usize = 256 * 1024;

/// Supported Capability Host ABI major/minor version in Phase 0.
pub const CAPABILITY_ABI_MAJOR: u16 = 1;
/// Supported Capability Host ABI minor version in Phase 0.
pub const CAPABILITY_ABI_MINOR: u16 = 0;

/// Prompt text is erased even when authorization fails before dispatch.
#[derive(Clone, Serialize, Deserialize, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
#[serde(transparent)]
pub struct RedactedText(String);
impl From<String> for RedactedText {
    fn from(text: String) -> Self {
        Self(text)
    }
}
impl From<&str> for RedactedText {
    fn from(text: &str) -> Self {
        Self(text.into())
    }
}
impl AsRef<str> for RedactedText {
    fn as_ref(&self) -> &str {
        &self.0
    }
}
impl std::fmt::Debug for RedactedText {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("[redacted]")
    }
}

/// Request sent by `neuronedge-os-cli` over the `neuronedge-osd` Unix domain socket.
#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "method", rename_all = "snake_case", deny_unknown_fields)]
pub enum DaemonRequest {
    /// Query the configured model.
    ModelStatus,
    /// Generate text under the caller's custody policy.
    Infer {
        /// Authenticated organization.
        tenant_id: TenantId,
        /// Session namespace.
        session_id: SessionId,
        /// Effective classification.
        data_class: DataClass,
        /// Sensitive input.
        prompt: RedactedText,
        /// Generation limit.
        max_new_tokens: u32,
        /// Release local state on completion.
        #[serde(default)]
        close_session: bool,
    },
    /// Erase local state for one session.
    WipeSession {
        /// Authenticated organization.
        tenant_id: TenantId,
        /// Session to erase.
        session_id: SessionId,
    },
    /// Query runtime posture, FIPS status, confinement status, and ledger identity.
    Status,
    /// Inspect an authority grant and its current budget ledger usage.
    GrantInspect {
        /// Organization identifier.
        org_id: String,
        /// Grant identifier.
        grant_id: String,
        /// Grant version.
        grant_version: u64,
    },
    /// Submit a WebAuthn hardware-key-verified approval for a pending action attempt.
    Approve {
        /// Pending approval identifier.
        approval_id: String,
        /// Challenge nonce echoed from the pending approval view.
        nonce_echo: String,
        /// Caller idempotency key.
        request_idempotency_key: String,
        /// Approval expiration timestamp in RFC 3339 UTC format.
        expires_at: String,
        /// Verified WebAuthn hardware-key assertion payload (mandatory; never optional).
        hardware_assertion: HardwareKeySubmission,
    },
    /// Export the signed NeuronEdge OS receipt chain and latest external checkpoint for offline verification.
    ExportReceipts {
        /// Exclusive sequence cursor. Omit to start at the first receipt.
        #[serde(default)]
        after_seq: Option<u64>,
        /// Maximum number of entries. The server caps pages at 150.
        #[serde(default)]
        limit: Option<u32>,
    },
    /// List registered Capability Packs and their current enablement state.
    CapabilityList,
    /// Request a fresh hardware assertion challenge.
    CapabilityChallenge {
        /// Registered pack identifier.
        pack_id: String,
    },
    /// Enable a registered Capability Pack (requires hardware-key assertion for side-effecting packs).
    CapabilityEnable {
        /// Pack identifier (e.g. `cap_browser`).
        pack_id: String,
        /// Caller-provided WebAuthn hardware-key assertion (mandatory for side-effecting packs).
        hardware_assertion: Option<HardwareKeySubmission>,
    },
    /// Disable a Capability Pack immediately (disabled = absent, zero running processes).
    CapabilityDisable {
        /// Pack identifier.
        pack_id: String,
    },
    /// Execute a signed, precompiled module in an isolated worker.
    RunWasmTool {
        /// Owning organization.
        tenant_id: TenantId,
        /// Revocation scope.
        session_id: SessionId,
        /// Signed compiler metadata.
        manifest: serde_json::Value,
        /// Absolute artifact path.
        cwasm_path: String,
        /// Standard base64 guest input.
        input_b64: RedactedText,
        /// Requested subset of signed imports.
        allowed_host_imports: Vec<String>,
        /// Instruction ceiling.
        max_fuel: u64,
        /// Linear memory ceiling.
        max_memory_bytes: usize,
        /// Combined output ceiling.
        max_output_bytes: usize,
        /// Wall time ceiling in milliseconds.
        max_wall_ms: u64,
    },
    /// Cancel matching work and prevent future admission.
    RevokeLaneSession {
        /// Owning organization.
        tenant_id: TenantId,
        /// Revocation scope.
        session_id: SessionId,
    },
    /// Attempt to launch an untrusted native tool (always refused fail-closed in Phase 0).
    LaunchUntrustedTool {
        /// Command name.
        command: String,
        /// Command arguments.
        args: Vec<String>,
    },
}

impl std::fmt::Debug for DaemonRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::RunWasmTool { .. } => f.write_str("DaemonRequest::RunWasmTool"),
            Self::RevokeLaneSession { .. } => f.write_str("DaemonRequest::RevokeLaneSession"),
            Self::ModelStatus => f.write_str("DaemonRequest::ModelStatus"),
            Self::Infer { .. } => f.write_str("DaemonRequest::Infer([redacted])"),
            Self::WipeSession { .. } => f.write_str("DaemonRequest::WipeSession"),
            Self::Status => f.write_str("DaemonRequest::Status"),
            Self::GrantInspect {
                org_id,
                grant_id,
                grant_version,
            } => f
                .debug_struct("DaemonRequest::GrantInspect")
                .field("org_id", org_id)
                .field("grant_id", grant_id)
                .field("grant_version", grant_version)
                .finish(),
            Self::Approve {
                approval_id,
                expires_at,
                hardware_assertion,
                ..
            } => f
                .debug_struct("DaemonRequest::Approve")
                .field("approval_id", approval_id)
                .field("expires_at", expires_at)
                .field("credential_id", &hardware_assertion.credential_id)
                .finish_non_exhaustive(),
            Self::ExportReceipts { .. } => f.write_str("DaemonRequest::ExportReceipts"),
            Self::CapabilityList => f.write_str("DaemonRequest::CapabilityList"),
            Self::CapabilityChallenge { .. } => f.write_str("DaemonRequest::CapabilityChallenge"),
            Self::CapabilityEnable {
                pack_id,
                hardware_assertion,
            } => f
                .debug_struct("DaemonRequest::CapabilityEnable")
                .field("pack_id", pack_id)
                .field(
                    "credential_id",
                    &hardware_assertion.as_ref().map(|a| &a.credential_id),
                )
                .finish(),
            Self::CapabilityDisable { pack_id } => f
                .debug_struct("DaemonRequest::CapabilityDisable")
                .field("pack_id", pack_id)
                .finish(),
            Self::LaunchUntrustedTool { command, .. } => f
                .debug_struct("DaemonRequest::LaunchUntrustedTool")
                .field("command", command)
                .finish_non_exhaustive(),
        }
    }
}

/// Response returned by `neuronedge-osd` over the Unix domain socket.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
#[allow(clippy::large_enum_variant)]
pub enum DaemonResponse {
    /// Request succeeded with typed payload.
    Ok {
        /// Typed result payload.
        payload: ResponsePayload,
    },
    /// Request refused fail-closed with bounded stable code and safe diagnostic message.
    Err {
        /// Stable machine-readable error code.
        code: String,
        /// Safe, secret-free human-readable error message.
        message: String,
    },
}

/// Typed success payloads for `DaemonResponse::Ok`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[allow(clippy::large_enum_variant)]
pub enum ResponsePayload {
    /// Metered guest result.
    WasmToolResult(WasmToolResultPayload),
    /// Both configured lanes have completed revocation.
    LaneSessionRevoked {
        /// Owning organization.
        tenant_id: TenantId,
        /// Revoked session.
        session_id: SessionId,
    },
    /// Local model state.
    ModelStatus(ModelStatusPayload),
    /// Inference output.
    Infer(InferPayload),
    /// Session erasure result.
    SessionWiped {
        /// Whether a matching arena was erased and checked.
        wiped: bool,
    },
    /// Daemon posture and health summary.
    Status(StatusPayload),
    /// Inspected grant and budget summary.
    Grant(GrantInspectPayload),
    /// Approved record summary.
    Approved(ApprovedPayload),
    /// Exported signed receipt chain + external checkpoint bundle (JSON-serializable for CLI `verify-receipt`).
    ReceiptExport(ReceiptExportPayload),
    /// Sign the decoded challenge with the enrolled authenticator.
    CapabilityChallenge {
        /// Base64url challenge without padding.
        challenge: String,
        /// Expiry in Unix milliseconds.
        expires_at_ms: u64,
    },
    /// Registered Capability Packs list.
    Capabilities {
        /// Capability Host ABI major version.
        abi_major: u16,
        /// Capability Host ABI minor version.
        abi_minor: u16,
        /// Registered packs.
        packs: Vec<CapabilityPackSummary>,
    },
    /// Updated Capability Pack summary.
    CapabilityUpdated(CapabilityPackSummary),
}

/// Bounded guest output and resource accounting.
#[derive(Clone, Serialize, Deserialize)]
pub struct WasmToolResultPayload {
    /// Supervisor invocation.
    pub handle_id: u64,
    /// Guest exit status.
    pub exit_code: i32,
    /// Fuel charged.
    pub fuel_consumed: u64,
    /// Combined output size.
    pub output_bytes: usize,
    /// Number of host callbacks.
    pub host_calls_used: usize,
    /// Elapsed milliseconds.
    pub wall_ms: u64,
    /// Standard base64 output.
    pub stdout_b64: RedactedText,
    /// Scrubbed guest diagnostics.
    pub stderr_summary: RedactedText,
}
impl std::fmt::Debug for WasmToolResultPayload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("WasmToolResultPayload([REDACTED])")
    }
}

/// Runtime posture reported by `neuronedge-osd` and `neuronedge-os-cli status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusPayload {
    /// Signed Wasm worker configured.
    #[serde(default)]
    pub lane_a_available: bool,
    /// POSIX supervisor configured.
    #[serde(default)]
    pub lane_b_available: bool,
    /// Effective local CPU thread count.
    #[serde(default)]
    pub infer_threads: usize,
    /// Honest FIPS posture label (never overclaims CMVP validation).
    pub fips_label: String,
    /// Whether `mindpool-fips` FIPS mode is active at runtime.
    pub fips_active: bool,
    /// Whether compiled with `--features fips`.
    pub compiled_with_fips_feature: bool,
    /// Platform confinement posture (`linux_hardened_host`, `macos_uncredentialed_preview`, `unsupported_platform`).
    pub platform_posture: String,
    /// Whether live credentials are permitted by the verified confinement report.
    pub live_credentials_permitted: bool,
    /// Whether Landlock filesystem confinement is active.
    pub landlock_active: bool,
    /// Whether seccomp-bpf syscall filtering is active.
    pub seccomp_active: bool,
    /// Daemon UID audited at startup.
    pub daemon_uid: u32,
    /// Authenticated caller UID observed via kernel peer credentials (identification only).
    pub caller_uid: u32,
    /// Active ledger identifier.
    pub ledger_id: String,
    /// Active database epoch identifier.
    pub database_epoch: String,
    /// Latest confirmed external checkpoint sequence (if any).
    pub latest_checkpoint_seq: Option<u64>,
    /// External checkpoint signer key identifier.
    pub checkpoint_key_id: String,
    /// Whether untrusted native tool launch is disabled (always `true` in Phase 0).
    pub untrusted_tool_launch_disabled: bool,
}

/// Inspected grant and budget ledger status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantInspectPayload {
    /// Organization identifier.
    pub org_id: String,
    /// Grant identifier.
    pub grant_id: String,
    /// Grant version.
    pub grant_version: u64,
    /// Task identifier bound to this grant.
    pub task_id: String,
    /// Issuer subject.
    pub issuer_subject: String,
    /// Subject permitted to act under this grant.
    pub subject: String,
    /// Audience.
    pub audience: String,
    /// Allowed action names.
    pub actions: Vec<String>,
    /// Allowed normalized targets.
    pub targets: Vec<String>,
    /// Required approval class.
    pub required_approval_class: String,
    /// Policy digest pinned at issuance.
    pub policy_digest: String,
    /// Valid-from timestamp (RFC 3339).
    pub not_before: String,
    /// Expiry timestamp (RFC 3339).
    pub expires_at: String,
    /// Serialized budget limits.
    pub budget_limits: serde_json::Value,
    /// Serialized ledger usage if present.
    pub budget_usage: Option<serde_json::Value>,
}

/// Summary returned after hardware-key approval submission succeeds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovedPayload {
    /// Approval identifier.
    pub approval_id: String,
    /// Approver actor identifier.
    pub approver: String,
    /// Verified approval binding digest.
    pub binding_digest: String,
    /// Timestamp approved (RFC 3339).
    pub approved_at: String,
}

/// Offline-verifiable exported NeuronEdge OS receipt chain and external checkpoint bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReceiptExportPayload {
    /// Further entries follow the last sequence in this page.
    #[serde(default)]
    pub has_more: bool,
    /// Entry count in the current epoch at read time.
    #[serde(default)]
    pub total_entries: u64,
    /// Schema version string (`"neuronedge-os-receipt-export/v1"`).
    pub schema_version: String,
    /// Expected ledger identifier.
    pub ledger_id: String,
    /// Expected database epoch identifier.
    pub database_epoch: String,
    /// Receipt writer key ID.
    pub writer_key_id: String,
    /// Receipt writer Ed25519 public key (64 lowercase hex chars).
    pub writer_public_key_hex: String,
    /// External checkpoint signer key ID.
    pub checkpoint_key_id: String,
    /// External checkpoint signer Ed25519 public key (64 lowercase hex chars).
    pub checkpoint_public_key_hex: String,
    /// Signed receipt entries in ascending sequence order.
    pub entries: Vec<SerializedReceiptEntry>,
    /// Latest confirmed external checkpoint (if present).
    pub checkpoint: Option<SerializedExternalCheckpoint>,
    /// Optional previous confirmed anchor.
    pub expected_previous_confirmed: Option<SerializedCheckpointAnchor>,
    /// Optional expected epoch link for post-restore chains.
    pub expected_epoch_link: Option<SerializedEpochLink>,
}

/// JSON wire form of `neuronedge_os_receipts::ReceiptEntry`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SerializedReceiptEntry {
    /// Sequence number (1-based).
    pub seq: u64,
    /// Ledger ID.
    pub ledger_id: String,
    /// Database epoch ID.
    pub database_epoch: String,
    /// Action ID.
    pub action_id: String,
    /// Receipt kind (`grant_issued`, `intent_recorded`, `budget_reserved`, `approval_consumed`,
    /// `dispatch_started`, `dispatch_outcome_known`, `dispatch_outcome_unknown`, `reconciled`, `revoked`).
    pub kind: String,
    /// Timestamp in milliseconds since Unix epoch.
    pub timestamp_ms: u64,
    /// Payload SHA-256 digest (`sha-256:<64hex>`).
    pub payload_digest: String,
    /// Optional consumed nonce.
    pub consumed_nonce: Option<String>,
    /// Previous entry hash (`sha-256:<64hex>`).
    pub prev_hash: String,
    /// This entry's hash (`sha-256:<64hex>`).
    pub entry_hash: String,
    /// Signer key identifier.
    pub signer_key_id: String,
    /// Ed25519 signature (128 lowercase hex chars).
    pub signature_hex: String,
}

/// JSON wire form of `neuronedge_os_receipts::CheckpointAnchor`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SerializedCheckpointAnchor {
    /// Confirmed sequence number.
    pub seq: u64,
    /// Confirmed head hash (`sha-256:<64hex>`).
    pub head_hash: String,
}

/// JSON wire form of `neuronedge_os_receipts::EpochLink`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SerializedEpochLink {
    /// Previous database epoch ID.
    pub previous_epoch: String,
    /// Previous confirmed sequence number.
    pub previous_confirmed_seq: u64,
    /// Previous confirmed head hash (`sha-256:<64hex>`).
    pub previous_head_hash: String,
}

/// JSON wire form of `neuronedge_os_receipts::ExternalCheckpoint`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SerializedExternalCheckpoint {
    /// Ledger ID.
    pub ledger_id: String,
    /// Database epoch ID.
    pub database_epoch: String,
    /// Confirmed receipt sequence number.
    pub confirmed_seq: u64,
    /// Confirmed head hash (`sha-256:<64hex>`).
    pub head_hash: String,
    /// Previous confirmed anchor.
    pub previous_confirmed: Option<SerializedCheckpointAnchor>,
    /// Digest of consumed approvals set (`sha-256:<64hex>`).
    pub consumed_approvals_digest: String,
    /// Digest of active reservations set (`sha-256:<64hex>`).
    pub active_reservations_digest: String,
    /// Timestamp checkpointed (ms since Unix epoch).
    pub checkpointed_at: u64,
    /// External checkpoint signer key ID.
    pub checkpoint_key_id: String,
    /// Sink challenge (64 lowercase hex chars).
    pub sink_challenge_hex: String,
    /// Optional epoch rollover link.
    pub epoch_link: Option<SerializedEpochLink>,
    /// Ed25519 signature (128 lowercase hex chars).
    pub signature_hex: String,
}

/// Public summary of a registered out-of-process Capability Pack.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityPackSummary {
    /// Pack identifier.
    pub pack_id: String,
    /// Pack semantic version.
    pub version: String,
    /// Declared Capability Host ABI major version.
    pub abi_major: u16,
    /// Declared Capability Host ABI minor version.
    pub abi_minor: u16,
    /// Risk class (`read_only_advisory` or `side_effecting`).
    pub risk_class: String,
    /// SHA-256 digest of the signed pack artifact (`sha-256:<64hex>`).
    pub binary_sha256: String,
    /// Trusted signer key identifier.
    pub signer_key_id: String,
    /// Whether policy entitlement permits this pack.
    pub entitled: bool,
    /// Whether management console toggle permits this pack.
    pub console_enabled: bool,
    /// Whether local node allowlist permits this pack.
    pub local_allowed: bool,
    /// Whether the pack is currently active (always `false` unless intersection holds and,
    /// for side-effecting packs, hardware-key authorization succeeded).
    pub enabled: bool,
}
/// Local model and session inventory.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ModelStatusPayload {
    /// Whether a model is loaded.
    pub loaded: bool,
    /// Whether the model digest was pinned at load.
    pub pinned: bool,
    /// Hexadecimal SHA-256 of the sealed bytes.
    pub model_sha256: Option<String>,
    /// Current session count.
    pub active_sessions: usize,
    /// Maximum live sessions.
    pub max_sessions: usize,
    /// Scope of memory erasure.
    pub memory_scrub_scope: String,
}
/// Generated text and optional local timing measurements.
#[derive(Clone, Serialize, Deserialize)]
pub struct InferPayload {
    /// Sensitive model output.
    pub output_text: String,
    /// Generated token count.
    pub tokens_generated: u32,
    /// Time to first token in milliseconds.
    pub ttft_ms: Option<f64>,
    /// Subsequent tokens per second.
    pub decode_tok_per_sec: Option<f64>,
    /// Remote endpoint, absent for local execution.
    pub endpoint_id: Option<EndpointId>,
}
impl Drop for InferPayload {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.output_text);
    }
}
impl std::fmt::Debug for InferPayload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("InferPayload([redacted])")
    }
}
