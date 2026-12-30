//! Frozen newline-delimited JSON IPC protocol between `neuronedge-osd` and `neuronedge-os-cli`.
//!
//! Peer UID credentials (`SO_PEERCRED` / `LOCAL_PEERCRED`) identify and audit callers ONLY;
//! they NEVER authorize approvals, grant issuance, or enabling side-effecting capability packs.

use neuronedge_os_types::{
    BootSessionEpoch, ContainmentDisposition, DataClass, DefensePolicyV1, EndpointId, SessionId,
    TaintClass, TaskId, TenantId,
};
use neuronedge_os_types::{
    ContainmentMode, SinkholeBoundsV1, SinkholeCaptureBundleV1, SinkholeCloseReason,
};
use serde::{Deserialize, Serialize};
use task_runtime_runtime::HardwareKeySubmission;

/// Client ceiling for the maximum coordinator timeout of 120 seconds.
pub const ANCHOR_DEADLINE: std::time::Duration = anchor_deadline(120_000);

pub(crate) const fn anchor_deadline(timeout_ms: u64) -> std::time::Duration {
    // Two challenge/submission pairs and time for local signing and storage.
    std::time::Duration::from_millis(timeout_ms.saturating_mul(4).saturating_add(10_000))
}

/// Maximum single IPC frame size in bytes (256 KiB).
pub const MAX_IPC_FRAME_BYTES: usize = 256 * 1024;

/// Upper bound for full operator inspection replies only.
pub const MAX_INSPECTION_REPLY_BYTES: usize = 4 * 1024 * 1024;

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
    /// Apply a locally supplied signed directive.
    ApplyRevocationDirective {
        /// Caller-selected tenant.
        tenant_id: TenantId,
        /// Signed customer instruction.
        directive: neuronedge_os_types::RevocationDirectiveV1,
    },
    /// Poll the configured relay for this tenant.
    SyncRevocations {
        /// Caller-selected tenant.
        tenant_id: TenantId,
    },
    /// Request a local advisory on a pending approval.
    ApprovalAdvisorySummarize {
        /// Pending request identifier.
        approval_id: String,
        /// Optional inspection commitment.
        expected_inspection_digest: Option<neuronedge_os_types::InspectionDigestV1>,
    },
    /// Publish the signed receipt head for the configured tenant.
    AnchorReceiptHead {
        /// Tenant authorized to publish.
        tenant_id: TenantId,
    },
    /// EngageSinkhole operator request.
    EngageSinkhole {
        /// Tenant id.
        tenant_id: TenantId,
        /// Task id.
        task_id: TaskId,
        /// Session id.
        session_id: SessionId,
        /// Reason.
        reason: String,
        /// Bounds.
        #[serde(default, deserialize_with = "requested_bounds")]
        bounds: Option<SinkholeBoundsV1>,
        /// Fallback hard kill.
        #[serde(default)]
        fallback_hard_kill: Option<bool>,
    },
    /// SinkholeStatus operator request.
    SinkholeStatus {
        /// Tenant id.
        tenant_id: TenantId,
        /// Session id.
        #[serde(default)]
        session_id: Option<SessionId>,
    },
    /// EscalateSinkhole operator request.
    EscalateSinkhole {
        /// Tenant id.
        tenant_id: TenantId,
        /// Task id.
        task_id: TaskId,
        /// Session id.
        session_id: SessionId,
        /// Reason.
        reason: String,
    },
    /// ExportSinkholeCapture operator request.
    ExportSinkholeCapture {
        /// Tenant id.
        tenant_id: TenantId,
        /// Session id.
        session_id: SessionId,
    },

    /// Operator request for DefenseStatus.
    DefenseStatus {
        /// Tenant id.
        tenant_id: TenantId,
        /// Task id.
        #[serde(default)]
        task_id: Option<TaskId>,
    },
    /// Operator request for DefensePolicyTighten.
    DefensePolicyTighten {
        /// Tenant id.
        tenant_id: TenantId,
        /// Policy.
        policy: DefensePolicyV1,
    },
    /// Operator request for DefensePolicyChallenge.
    DefensePolicyChallenge {
        /// Tenant id.
        tenant_id: TenantId,
        /// Policy.
        policy: DefensePolicyV1,
        /// Ttl ms.
        #[serde(default)]
        ttl_ms: Option<u64>,
    },
    /// Operator request for RelaxDefensePolicy.
    RelaxDefensePolicy {
        /// Tenant id.
        tenant_id: TenantId,
        /// Challenge id.
        challenge_id: String,
        /// Policy.
        policy: DefensePolicyV1,
        /// Hardware assertion.
        hardware_assertion: HardwareKeySubmission,
    },

    /// Open session.
    OpenSession {
        /// Tenant id.
        tenant_id: TenantId,
        /// Task id.
        task_id: TaskId,
    },
    /// Close session.
    CloseSession {
        /// Tenant id.
        tenant_id: TenantId,
        /// Session id.
        session_id: SessionId,
    },
    /// Contain session.
    ContainSession {
        /// Tenant id.
        tenant_id: TenantId,
        /// Task id.
        task_id: TaskId,
        /// Session id.
        session_id: SessionId,
        /// Reason.
        reason: String,
    },
    /// Approval list.
    ApprovalList {
        /// Org id.
        org_id: String,
    },
    /// Approval inspect.
    ApprovalInspect {
        /// Approval id.
        approval_id: String,
    },
    /// Approval deny.
    ApprovalDeny {
        /// Approval id.
        approval_id: String,
        /// Nonce echo.
        nonce_echo: String,
        /// Reason.
        #[serde(default)]
        reason: Option<String>,
    },
    /// Task create.
    TaskCreate {
        /// Task id.
        task_id: String,
        /// Org id.
        org_id: String,
        /// Workflow id.
        workflow_id: String,
        /// Workflow version.
        workflow_version: u64,
        /// Input.
        input: serde_json::Value,
        /// Context refs.
        #[serde(default)]
        context_refs: Vec<serde_json::Value>,
        /// Trigger kind.
        trigger_kind: String,
        /// Trigger ref.
        trigger_ref: String,
        /// Retention class.
        retention_class: String,
    },
    /// Task start.
    TaskStart {
        /// Task id.
        task_id: String,
    },

    /// Query the configured model.
    ModelStatus {},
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
    Status {},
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
        /// Inspector commitment checked before the hardware assertion.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_inspection_digest: Option<neuronedge_os_types::InspectionDigestV1>,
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
        /// Auditor nonce hex.
        #[serde(default)]
        auditor_nonce_hex: Option<String>,
        /// Snapshot head seq.
        #[serde(default)]
        snapshot_head_seq: Option<u64>,
    },
    /// List registered Capability Packs and their current enablement state.
    CapabilityList {},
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

impl DaemonRequest {
    pub(crate) fn method(&self) -> &'static str {
        match self {
            Self::OpenSession { .. } => "OpenSession",
            Self::CloseSession { .. } => "CloseSession",
            Self::AnchorReceiptHead { .. } => "AnchorReceiptHead",
            Self::EngageSinkhole { .. } => "EngageSinkhole",
            Self::SinkholeStatus { .. } => "SinkholeStatus",
            Self::EscalateSinkhole { .. } => "EscalateSinkhole",
            Self::ExportSinkholeCapture { .. } => "ExportSinkholeCapture",
            Self::ContainSession { .. } => "ContainSession",
            Self::ApprovalList { .. } => "ApprovalList",
            Self::DefenseStatus { .. } => "DefenseStatus",
            Self::DefensePolicyTighten { .. } => "DefensePolicyTighten",
            Self::DefensePolicyChallenge { .. } => "DefensePolicyChallenge",
            Self::RelaxDefensePolicy { .. } => "RelaxDefensePolicy",
            Self::ApplyRevocationDirective { .. } => "ApplyRevocationDirective",
            Self::SyncRevocations { .. } => "SyncRevocations",
            Self::ApprovalAdvisorySummarize { .. } => "ApprovalAdvisorySummarize",
            Self::ApprovalInspect { .. } => "ApprovalInspect",
            Self::ApprovalDeny { .. } => "ApprovalDeny",
            Self::TaskCreate { .. } => "TaskCreate",
            Self::TaskStart { .. } => "TaskStart",
            Self::ModelStatus { .. } => "ModelStatus",
            Self::Infer { .. } => "Infer",
            Self::WipeSession { .. } => "WipeSession",
            Self::Status { .. } => "Status",
            Self::GrantInspect { .. } => "GrantInspect",
            Self::Approve { .. } => "Approve",
            Self::ExportReceipts { .. } => "ExportReceipts",
            Self::CapabilityList { .. } => "CapabilityList",
            Self::CapabilityChallenge { .. } => "CapabilityChallenge",
            Self::CapabilityEnable { .. } => "CapabilityEnable",
            Self::CapabilityDisable { .. } => "CapabilityDisable",
            Self::RunWasmTool { .. } => "RunWasmTool",
            Self::RevokeLaneSession { .. } => "RevokeLaneSession",
            Self::LaunchUntrustedTool { .. } => "LaunchUntrustedTool",
        }
    }
}

impl std::fmt::Debug for DaemonRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DaemonRequest::{}([redacted])", self.method())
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

/// Local outcome for one authenticated directive.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RevocationApplyStatus {
    /// Completed and recorded.
    Applied,
    /// Already completed on this host.
    AlreadyApplied,
    /// Another installation was addressed.
    IgnoredTargetMismatch,
    /// Still fenced and waiting for drain.
    Draining,
}
/// Typed success payloads for `DaemonResponse::Ok`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[allow(clippy::large_enum_variant)]
pub enum ResponsePayload {
    /// Offline containment result.
    Revocation {
        /// Durable completion state.
        status: RevocationApplyStatus,
    },
    /// Relay sweep result.
    RevocationsSynced {
        /// Local relay health.
        status: String,
    },
    /// Local advisory with no approval authority.
    ApprovalAdvisorySummary(neuronedge_os_types::ApprovalAdvisorySummaryV1),
    /// Observation or fallback outcome.
    SinkholeEngaged(SinkholeEngagedPayload),
    /// Tenant observations.
    SinkholeStatus {
        /// Active and closed observations.
        sessions: Vec<SinkholeStatusPayload>,
    },
    /// Verified closed capture.
    SinkholeCaptureExport(SinkholeCaptureBundleV1),
    /// Operator response for DefenseStatus.
    DefenseStatus(DefenseStatusPayload),
    /// Operator response for DefensePolicyApplied.
    DefensePolicyApplied(DefensePolicyAppliedPayload),
    /// Operator response for DefensePolicyChallenge.
    DefensePolicyChallenge(DefensePolicyChallengePayload),

    /// Session opened.
    SessionOpened {
        /// Tenant id.
        tenant_id: TenantId,
        /// Task id.
        task_id: TaskId,
        /// Session id.
        session_id: SessionId,
        /// Boot session epoch.
        boot_session_epoch: BootSessionEpoch,
    },
    /// Session closed.
    SessionClosed {
        /// Tenant id.
        tenant_id: TenantId,
        /// Session id.
        session_id: SessionId,
    },
    /// Session contained.
    SessionContained(ContainmentPayload),
    /// Approval list.
    ApprovalList {
        /// Approvals.
        approvals: Vec<PendingApprovalSummary>,
    },
    /// Approval inspect.
    ApprovalInspect(ApprovalInspectPayload),
    /// Approval denied.
    ApprovalDenied {
        /// Approval id.
        approval_id: String,
        /// State.
        state: String,
    },
    /// Task created.
    TaskCreated {
        /// Task id.
        task_id: String,
        /// Org id.
        org_id: String,
        /// State.
        state: String,
    },
    /// Task started.
    TaskStarted {
        /// Task id.
        task_id: String,
        /// State.
        state: String,
    },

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
    /// Coordinator verdict for the signed receipt head.
    ReceiptHeadAnchored(ReceiptHeadAnchorPayload),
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
    /// Local relay health.
    #[serde(default)]
    pub revocation_relay_status: String,
    /// Ledger signing identity.
    pub receipt_writer_key_id: String,
    /// Hex encoded Ed25519 verification key.
    pub receipt_writer_public_key_hex: String,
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
    /// Export head.
    #[serde(default)]
    pub export_head: Option<SerializedExportHeadV1>,
    /// Snapshot head seq.
    #[serde(default)]
    pub snapshot_head_seq: Option<u64>,
    /// Snapshot head hash.
    #[serde(default)]
    pub snapshot_head_hash: Option<String>,

    /// Further entries follow the last sequence in this page.
    pub has_more: bool,
    /// Entry count in the current epoch at read time.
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
    /// Schema version.
    #[serde(default)]
    pub schema_version: Option<u32>,
    /// Subject.
    #[serde(default)]
    pub subject: Option<SerializedSubject>,
    /// Defense.
    #[serde(default)]
    pub defense: Option<SerializedDefense>,

    /// Sequence number (1-based).
    pub seq: u64,
    /// Ledger ID.
    pub ledger_id: String,
    /// Database epoch ID.
    pub database_epoch: String,
    /// Action ID.
    #[serde(default)]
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
/// PendingApprovalSummary on the local socket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PendingApprovalSummary {
    /// Approval id.
    pub approval_id: String,
    /// Org id.
    pub org_id: String,
    /// Task id.
    pub task_id: String,
    /// Action id.
    pub action_id: String,
    /// Attempt id.
    pub attempt_id: String,
    /// Method.
    pub method: String,
    /// Normalized target.
    pub normalized_target: String,
    /// Expires at.
    pub expires_at: String,
}
/// Operator evidence for DefenseStatus.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DefenseStatusPayload {
    /// Persistent task score.
    pub friction_score: Option<u64>,
    /// Burst samples discarded due to capacity.
    pub friction_buffer_drops: u64,
    /// Findings discarded by the local emitter.
    pub telemetry_drops: u64,
    /// Startup consent for this tenant.
    pub defense_telemetry_opt_in: bool,
    /// Tenant id.
    pub tenant_id: TenantId,
    /// Policy.
    pub policy: DefensePolicyV1,
    /// Effective policy digest.
    pub effective_policy_digest: String,
    /// Policy revision.
    pub policy_revision: u64,
    /// Task id.
    pub task_id: Option<TaskId>,
    /// Task taint classes.
    pub task_taint_classes: Option<Vec<TaintClass>>,
    /// Task taint set digest.
    pub task_taint_set_digest: Option<String>,
    /// Lane scrub hits.
    pub lane_scrub_hits: Option<u64>,
}
/// Operator evidence for DefensePolicyApplied.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DefensePolicyAppliedPayload {
    /// Tenant id.
    pub tenant_id: TenantId,
    /// Policy.
    pub policy: DefensePolicyV1,
    /// Effective policy digest.
    pub effective_policy_digest: String,
    /// Policy revision.
    pub policy_revision: u64,
}
/// Operator evidence for DefensePolicyChallenge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DefensePolicyChallengePayload {
    /// Challenge id.
    pub challenge_id: String,
    /// Tenant id.
    pub tenant_id: TenantId,
    /// Old policy digest.
    pub old_policy_digest: String,
    /// New policy digest.
    pub new_policy_digest: String,
    /// Policy revision.
    pub policy_revision: u64,
    /// Nonce.
    pub nonce: String,
    /// Expires at ms.
    pub expires_at_ms: i64,
    /// Ledger id.
    pub ledger_id: String,
    /// Database epoch.
    pub database_epoch: String,
    /// Challenge hex.
    pub challenge_hex: String,
}
/// ApprovalInspectPayload on the local socket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalInspectPayload {
    /// Digest of the inspected canonical bytes.
    pub inspection_digest: Option<neuronedge_os_types::InspectionDigestV1>,
    /// Algorithm used to inspect the action.
    pub inspector_version: Option<u32>,
    /// The action exceeded the inspection limit.
    pub payload_truncated: bool,
    /// Warnings in stable order.
    pub inspection_warnings: Vec<neuronedge_os_types::InspectionWarning>,
    /// Entropy of the inspected prefix.
    pub entropy_milli_bits: Option<u32>,
    /// Whether the coordinator can display all decision fields.
    pub cloud_approval_eligible: bool,
    /// Expiration bound to the hardware challenge.
    pub challenge_expires_at: String,
    /// Base64url WebAuthn challenge for a complete current inspection.
    pub challenge_v4: Option<String>,
    /// Taint classes.
    pub taint_classes: Vec<TaintClass>,
    /// Taint set digest.
    pub taint_set_digest: String,
    /// Defense policy digest.
    pub defense_policy_digest: String,
    /// Stale inspection.
    pub stale_inspection: bool,

    /// Approval id.
    pub approval_id: String,
    /// Org id.
    pub org_id: String,
    /// Task id.
    pub task_id: String,
    /// Action id.
    pub action_id: String,
    /// Attempt id.
    pub attempt_id: String,
    /// Method.
    pub method: String,
    /// Normalized target.
    pub normalized_target: String,
    /// Expires at.
    pub expires_at: String,
    /// Nonce.
    pub nonce: String,
    /// Canonical digest.
    pub canonical_digest: String,
    /// Canonical action.
    pub canonical_action: serde_json::Value,
}
/// SubsystemContainmentStatus on the local socket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubsystemContainmentStatus {
    /// Whether this daemon has the subsystem enabled.
    pub configured: bool,
    /// Subsystem.
    pub subsystem: String,
    /// Success.
    pub success: bool,
}
/// ContainmentPayload on the local socket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContainmentPayload {
    /// Tenant id.
    pub tenant_id: TenantId,
    /// Task id.
    pub task_id: TaskId,
    /// Session id.
    pub session_id: SessionId,
    /// Disposition.
    pub disposition: ContainmentDisposition,
    /// In flight sends.
    pub in_flight_sends: usize,
    /// Tombstone committed.
    pub tombstone_committed: bool,
    /// Checkpoint confirmed.
    pub checkpoint_confirmed: bool,
    /// Subsystems.
    pub subsystems: Vec<SubsystemContainmentStatus>,
}
/// SerializedDefense on the local socket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SerializedDefense {
    /// Kind.
    pub kind: neuronedge_os_types::DefenseEventKind,
    /// Severity.
    pub severity: neuronedge_os_types::DefenseSeverity,
    /// Ttp id.
    #[serde(default)]
    pub ttp_id: Option<String>,
    /// Metadata digest.
    pub metadata_digest: String,
}
/// SerializedExportHeadV1 on the local socket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SerializedExportHeadV1 {
    /// Signer key id.
    pub signer_key_id: String,
    /// Ledger id.
    pub ledger_id: String,
    /// Database epoch.
    pub database_epoch: String,
    /// Epoch link.
    #[serde(default)]
    pub epoch_link: Option<SerializedEpochLink>,
    /// First seq.
    pub first_seq: u64,
    /// Last seq.
    pub last_seq: u64,
    /// Head hash.
    pub head_hash: String,
    /// Total entries.
    pub total_entries: u64,
    /// Confirmed seq.
    pub confirmed_seq: u64,
    /// Confirmed head hash.
    #[serde(default)]
    pub confirmed_head_hash: Option<String>,
    /// Checkpoint digest.
    #[serde(default)]
    pub checkpoint_digest: Option<String>,
    /// Exported at ms.
    pub exported_at_ms: u64,
    /// Auditor nonce hex.
    pub auditor_nonce_hex: String,
    /// Signature hex.
    pub signature_hex: String,
}
/// Signed receipt subject.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum SerializedSubject {
    /// Action.
    Action {
        /// Action id.
        action_id: neuronedge_os_types::ActionId,
    },
    /// Session.
    Session {
        /// Session id.
        session_id: SessionId,
        /// Task id.
        task_id: TaskId,
    },
    /// Tenant.
    Tenant {
        /// Tenant id.
        tenant_id: TenantId,
    },
}

/// Operator observation record.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SinkholeEngagedPayload {
    /// Tenant id.
    pub tenant_id: TenantId,
    /// Task id.
    pub task_id: TaskId,
    /// Session id.
    pub session_id: SessionId,
    /// Mode.
    pub mode: ContainmentMode,
    /// Escalated to hard kill.
    pub escalated_to_hard_kill: bool,
    /// Durable fallback outcome, if attempted.
    pub disposition: Option<ContainmentDisposition>,
    /// All revocations and checkpoint confirmation succeeded.
    pub containment_complete: bool,
    /// Session still active.
    pub session_still_active: bool,
}

/// Operator observation record.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SinkholeStatusPayload {
    /// Tenant id.
    pub tenant_id: TenantId,
    /// Task id.
    pub task_id: TaskId,
    /// Session id.
    pub session_id: SessionId,
    /// Engaged at ms.
    pub engaged_at_ms: i64,
    /// Expires at ms.
    pub expires_at_ms: i64,
    /// Close reason.
    #[serde(default)]
    pub close_reason: Option<SinkholeCloseReason>,
    /// Capture manifest digest.
    #[serde(default)]
    pub capture_manifest_digest: Option<String>,
}

// Preserve out-of-range requests until after peer authorization, where the
// operator's fallback choice applies. Stored bounds still use strict decoding.
fn requested_bounds<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<SinkholeBoundsV1>, D::Error> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Requested {
        schema_version: u32,
        max_ttl_ms: u64,
        max_requests: u32,
        max_capture_bytes: u32,
    }
    Ok(
        Option::<Requested>::deserialize(d)?.map(|b| SinkholeBoundsV1 {
            schema_version: b.schema_version,
            max_ttl_ms: b.max_ttl_ms,
            max_requests: b.max_requests,
            max_capture_bytes: b.max_capture_bytes,
        }),
    )
}

/// Result of a receipt head publication attempt.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ReceiptHeadAnchorStatus {
    /// No local consent.
    Disabled,
    /// No compatible coordinator.
    UnsupportedByCoordinator,
    /// The coordinator accepted the signed head.
    Anchored,
    /// The coordinator rejected the ledger history.
    ContinuityViolation,
}

/// Public receipt bounds and coordinator verdict. Never includes challenge material.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReceiptHeadAnchorPayload {
    /// Outcome of the attempt.
    pub status: ReceiptHeadAnchorStatus,
    /// Coordinator integrity verdict on success.
    pub integrity_status: Option<String>,
    /// Local ledger position.
    pub last_seq: Option<u64>,
    /// Position confirmed by the checkpoint.
    pub confirmed_seq: Option<u64>,
    /// Lowercase hexadecimal head digest.
    pub head_hash: Option<String>,
    /// Ledger identifier.
    pub ledger_id: Option<String>,
    /// Database epoch at submission.
    pub database_epoch: Option<String>,
    /// Public identifier of the signing key.
    pub signer_key_id: Option<String>,
    /// Whether the submission included a signed prefix.
    pub used_prefix_anchor: Option<bool>,
}

impl From<task_runtime_runtime::ExportHeadAnchorOutcome> for ReceiptHeadAnchorPayload {
    fn from(outcome: task_runtime_runtime::ExportHeadAnchorOutcome) -> Self {
        use task_runtime_core::coordinator::ExportHeadAnchorIntegrityStatus::*;
        use task_runtime_runtime::ExportHeadAnchorOutcome as Outcome;
        use ReceiptHeadAnchorStatus as Status;
        let empty = Self {
            status: Status::Disabled,
            integrity_status: None,
            last_seq: None,
            confirmed_seq: None,
            head_hash: None,
            ledger_id: None,
            database_epoch: None,
            signer_key_id: None,
            used_prefix_anchor: None,
        };
        match outcome {
            Outcome::Disabled => empty,
            Outcome::UnsupportedByCoordinator => Self {
                status: Status::UnsupportedByCoordinator,
                ..empty
            },
            Outcome::ContinuityViolation {
                last_seq,
                confirmed_seq,
                head_hash,
            } => Self {
                status: Status::ContinuityViolation,
                last_seq: Some(last_seq),
                confirmed_seq: Some(confirmed_seq),
                head_hash: Some(head_hash),
                ..empty
            },
            Outcome::Anchored {
                integrity_status,
                last_seq,
                confirmed_seq,
                head_hash,
                ledger_id,
                database_epoch,
                signer_key_id,
                used_prefix_anchor,
            } => Self {
                status: Status::Anchored,
                integrity_status: Some(
                    match integrity_status {
                        VerifiedBaseline => "verified_baseline",
                        Verified => "verified",
                        EpochLinkedUnprovenGap => "epoch_linked_unproven_gap",
                    }
                    .into(),
                ),
                last_seq: Some(last_seq),
                confirmed_seq: Some(confirmed_seq),
                head_hash: Some(head_hash),
                ledger_id: Some(ledger_id),
                database_epoch: Some(database_epoch),
                signer_key_id: Some(signer_key_id),
                used_prefix_anchor: Some(used_prefix_anchor),
            },
        }
    }
}
