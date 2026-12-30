//! NeuronEdge OS operator and auditor CLI.
//!
//! `compliance`, `replay`, `verify-receipt`, `bench` and `status --local` run without a daemon. Every other command speaks
//! the `neuronedge-osd` Unix socket protocol.
#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod client;
mod compliance;
pub mod input;
mod operator;
mod render;
mod replay;
mod revocation;
use operator::{ApprovalCommand, ReceiptCommand};
pub mod verify;

use clap::{ArgGroup, Args, Parser, Subcommand};
use neuronedge_os_crypto_fips::{startup_self_test, FipsError, FipsPolicy, FipsStatus};
use neuronedge_os_sandbox::{current_platform_posture, launch_untrusted_tool, PlatformPosture};
use neuronedge_os_types::Sha256Digest;
use neuronedge_osd::ipc::{CapabilityPackSummary, DaemonRequest, DaemonResponse, ResponsePayload};
use serde::Serialize;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use task_runtime_core::instant::Instant;
use task_runtime_runtime::HardwareKeySubmission;
use verify::Trust;

/// Local, transport or daemon failure.
pub const EXIT_FAILURE: u8 = 1;
/// Receipt evidence was rejected.
pub const EXIT_EVIDENCE_REJECTED: u8 = 2;
/// `--strict-confirmed` found entries without checkpoint coverage.
pub const EXIT_UNCONFIRMED_SUFFIX: u8 = 3;
/// `--unpinned-consistency-check` passed. The evidence is not authenticated.
pub const EXIT_UNPINNED: u8 = 4;
/// Candidate policy regressed or verification was diagnostic only.
pub const EXIT_POLICY_REGRESSION: u8 = 5;
/// Command line usage error (`EX_USAGE`), distinct from rejected evidence.
pub const EXIT_USAGE: u8 = 64;
/// Largest accepted hardware-key assertion file (64 KiB).
pub const MAX_ASSERTION_BYTES: u64 = 64 * 1024;
/// Largest accepted approval nonce file (4 KiB).
pub const MAX_NONCE_BYTES: u64 = 4 * 1024;

/// Completed command, ready to print.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandOutput {
    /// Text for standard output.
    pub stdout: String,
    /// Text for standard error.
    pub stderr: String,
    /// Process exit code.
    pub exit_code: u8,
}

/// Command failure outside receipt verification.
#[derive(Debug, thiserror::Error)]
pub enum CliError {
    /// Refused a malformed directive or an unsafe key file.
    #[error("invalid revocation parameters or file")]
    Revocation,
    /// Replay could not authenticate its evidence.
    #[error("replay refused: {0}")]
    ReplayEvidence(&'static str),
    /// Replay could not load its configuration.
    #[error("replay failed: {0}")]
    ReplayInput(&'static str),
    /// A bundle could not be saved.
    #[error("cannot save receipt export: {0}")]
    Save(#[from] std::io::Error),
    /// The inspector could not scan the complete action.
    #[error("approval refused because the inspection was truncated")]
    TruncatedInspection,
    /// The approval no longer matches the inspected data.
    #[error("approval inspection is stale or the digest or nonce differs")]
    StaleInspection,
    /// Invalid inference input or model.
    #[error("inference input or model refused")]
    Inference,
    /// Cryptographic startup checks failed.
    #[error("cryptographic startup check failed: {0}")]
    SelfTest(#[from] FipsError),
    /// Neither a trust anchor nor the explicit unpinned mode was selected.
    #[error("no trust source selected")]
    NoTrustSource,
    /// The trust anchor file was refused.
    #[error("trust anchor refused: {0}")]
    TrustAnchor(input::InputError),
    /// The nonce file was refused.
    #[error("nonce file refused: {0}")]
    NonceFile(input::InputError),
    /// The nonce file does not hold one line of text.
    #[error("nonce file refused: it must contain a single line of text")]
    InvalidNonce,
    /// The assertion file was refused.
    #[error("hardware-key assertion refused: {0}")]
    AssertionFile(input::InputError),
    /// The assertion has an empty field.
    #[error("hardware-key assertion refused: every field must be non-empty")]
    EmptyAssertion,
    /// The defense policy file was refused.
    #[error("defense policy file refused: {0}")]
    PolicyFile(input::InputError),
    /// A defense policy apply must include both relaxation credentials or neither.
    #[error("policy relaxation requires both --challenge-id and --assertion-file")]
    MissingRelaxationCredentials,
    /// The requested policy already matches the effective policy.
    #[error("defense policy is already active")]
    NoPolicyChange,
    /// Transport or framing failure.
    #[error(transparent)]
    Client(#[from] client::ClientError),
    /// The daemon refused the request.
    #[error("daemon refused the request [{code}]: {message}")]
    Daemon {
        /// Recognized daemon error code, or `daemon_refused`.
        code: &'static str,
        /// Local description of the code. Peer text is never repeated.
        message: &'static str,
    },
    /// The response does not answer the request.
    #[error("daemon response does not match the request")]
    ResponseMismatch,
    /// The daemon acknowledged the request without reaching the requested state.
    #[error("daemon did not apply the requested capability state")]
    CapabilityStateNotApplied,
    /// Output could not be encoded.
    #[error("cannot encode command output")]
    Encode,
}
impl CliError {
    fn code(&self) -> &str {
        match self {
            Self::Revocation => "invalid_revocation",
            Self::ReplayEvidence(_) => "replay_evidence_rejected",
            Self::ReplayInput(_) => "replay_input_invalid",
            Self::Save(_) => "save_failed",
            Self::TruncatedInspection => "payload_truncated",
            Self::StaleInspection => "stale_inspection",
            Self::SelfTest(_) => "self_test_failed",
            Self::NoTrustSource => "no_trust_source",
            Self::TrustAnchor(_) => "trust_anchor_refused",
            Self::NonceFile(_) | Self::InvalidNonce => "nonce_refused",
            Self::AssertionFile(_) | Self::EmptyAssertion => "assertion_refused",
            Self::PolicyFile(_) => "policy_file_refused",
            Self::MissingRelaxationCredentials => "relaxation_credentials_required",
            Self::NoPolicyChange => "no_policy_change",
            Self::Client(_) => "ipc_failed",
            Self::Daemon { code, .. } => code,
            Self::ResponseMismatch => "response_mismatch",
            Self::CapabilityStateNotApplied => "capability_state_not_applied",
            Self::Inference => "inference_refused",
            Self::Encode => "encode_failed",
        }
    }
}

// Argument types stay private and without Debug because they hold approval nonces.
#[derive(Parser)]
#[command(
    name = "neuronedge-os-cli",
    version,
    about = "NeuronEdge OS operator and auditor CLI"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Export or verify regulatory evidence offline.
    Compliance(compliance::ComplianceArgs),
    /// Replay a confirmed receipt prefix offline against a candidate policy.
    Replay(replay::ReplayArgs),
    /// Stop a task and revoke its session.
    Contain {
        #[command(flatten)]
        daemon: Daemon,
        #[command(flatten)]
        owner: Owner,
        #[arg(long)]
        task: String,
        #[arg(long,value_parser=non_blank)]
        reason: String,
    },
    /// Pending action decisions.
    Approval {
        #[command(subcommand)]
        command: ApprovalCommand,
    },
    /// Export signed evidence or anchor the receipt head.
    Receipt {
        #[command(subcommand)]
        command: ReceiptCommand,
    },
    /// Query the loaded model.
    Model {
        #[command(subcommand)]
        command: ModelCommand,
    },
    /// Erase session state.
    Session {
        #[command(subcommand)]
        command: SessionCommand,
    },
    /// Generate text. Prompt arguments can be visible to local processes.
    Infer {
        #[command(flatten)]
        connection: InferenceConnection,
        #[command(flatten)]
        owner: Owner,
        #[arg(long, value_enum)]
        data_class: Class,
        /// Visible in process arguments. Use --prompt-file for non-public prompts.
        #[arg(
            long,
            required_unless_present = "prompt_file",
            conflicts_with = "prompt_file"
        )]
        prompt: Option<String>,
        /// Read up to 64 KiB of UTF-8. Recommended for LocalOnly and other non-public prompts.
        #[arg(long, value_name = "PATH")]
        prompt_file: Option<PathBuf>,
        #[arg(long,default_value_t=32,value_parser=clap::value_parser!(u32).range(1..=512))]
        max_tokens: u32,
        #[arg(long)]
        close_session: bool,
    },
    /// Benchmark sealed GGUF weights offline.
    Bench {
        /// CPU inference threads.
        #[arg(long, default_value_t=1, value_parser=clap::value_parser!(u8).range(1..=64))]
        threads: u8,
        #[arg(long)]
        model: PathBuf,
        #[arg(long)]
        expected_sha256: Option<String>,
        #[arg(long, default_value = "Hello")]
        prompt: String,
        #[arg(long,default_value_t=32,value_parser=clap::value_parser!(u32).range(1..=512))]
        decode_tokens: u32,
        #[command(flatten)]
        format: Format,
    },
    /// Verify an exported receipt chain offline.
    #[command(
        after_help = "Exit codes: 0 verified against the trust anchor, 2 evidence rejected, \
        3 unconfirmed suffix unless --allow-unconfirmed, 4 self-consistent but NOT authenticated, \
        1 other failure, 64 usage error.",
        group = ArgGroup::new("trust").required(true)
    )]
    VerifyReceipt {
        /// Receipt export JSON file.
        #[arg(long)]
        bundle: PathBuf,
        /// Independently obtained trust anchor JSON file.
        #[arg(long, group = "trust")]
        trust_anchor: Option<PathBuf>,
        /// Check only that the bundle agrees with itself. Success exits 4, never 0.
        #[arg(long, group = "trust")]
        unpinned_consistency_check: bool,
        /// Fail when any entry lacks checkpoint coverage.
        #[arg(long)]
        strict_confirmed: bool,
        #[arg(long)]
        expected_nonce: Option<String>,
        #[arg(long)]
        allow_unverified_nonce: bool,
        #[arg(long, conflicts_with = "strict_confirmed")]
        allow_unconfirmed: bool,
        #[arg(long)]
        allow_stale: bool,
        #[command(flatten)]
        format: Format,
    },
    /// Show daemon posture, or local build posture without a socket.
    Status {
        /// Daemon Unix socket.
        #[arg(long)]
        socket: Option<PathBuf>,
        /// UID the daemon must run as. Defaults to the current effective UID.
        #[arg(long, requires = "socket", conflicts_with = "local")]
        expected_daemon_uid: Option<u32>,
        /// Inspect this binary and platform only.
        #[arg(long, conflicts_with = "socket")]
        local: bool,
        #[command(flatten)]
        format: Format,
    },
    /// Authority grant commands.
    Grant {
        #[command(subcommand)]
        command: GrantCommand,
    },
    /// Submit a hardware-key approval.
    Approve {
        #[command(flatten)]
        daemon: Daemon,
        /// Pending approval identifier.
        #[arg(long, value_parser = non_blank)]
        approval_id: String,
        /// File holding the challenge nonce.
        #[arg(long)]
        nonce_file: PathBuf,
        /// Idempotency key. Reuse it when retrying the same approval.
        #[arg(long, value_parser = non_blank)]
        idempotency_key: String,
        /// Approval expiry in RFC 3339 UTC, such as 2026-01-31T12:00:00Z.
        #[arg(long, value_parser = utc_timestamp)]
        expires_at: String,
        /// Hardware-key assertion JSON file.
        #[arg(long)]
        assertion_file: PathBuf,
    },
    /// Capability Pack commands.
    Capability {
        #[command(subcommand)]
        command: CapabilityCommand,
    },
    /// Inspect and update tenant defense policy.
    Defense {
        #[command(subcommand)]
        command: DefenseCommand,
    },
}

#[derive(Subcommand)]
enum DefenseCommand {
    /// Create a private customer authority key.
    RevocationKey {
        #[command(subcommand)]
        command: revocation::KeyCommand,
    },
    /// Sign an offline directive.
    SignRevocation(revocation::Sign),
    /// Apply a signed directive on this host.
    ApplyRevocation {
        #[command(flatten)]
        daemon: Daemon,
        #[arg(long)]
        tenant_id: String,
        #[arg(long)]
        file: PathBuf,
    },
    /// Poll the relay for a tenant.
    SyncRevocations {
        #[command(flatten)]
        daemon: Daemon,
        #[arg(long)]
        tenant_id: String,
    },
    /// Manage a bounded observation.
    Sinkhole {
        #[command(subcommand)]
        command: SinkholeCommand,
    },
    /// Show tenant defense policy and optional task taint state.
    Status {
        #[command(flatten)]
        daemon: Daemon,
        #[arg(long = "tenant-id")]
        tenant_id: String,
        #[arg(long = "task-id")]
        task_id: Option<String>,
    },
    /// Defense policy operations.
    Policy {
        #[command(subcommand)]
        command: DefensePolicyCommand,
    },
}

#[derive(Subcommand)]
enum SinkholeCommand {
    /// Start bounded observation or contain immediately.
    Engage {
        #[command(flatten)]
        daemon: Daemon,
        #[command(flatten)]
        target: ObservationTarget,
        #[arg(long)]
        ttl_ms: Option<u64>,
        #[arg(long)]
        max_requests: Option<u32>,
        #[arg(long)]
        max_capture_bytes: Option<u32>,
        #[arg(long)]
        no_fallback_hard_kill: bool,
    },
    /// Show active and closed observations.
    Status {
        #[command(flatten)]
        daemon: Daemon,
        #[arg(long)]
        tenant_id: String,
        #[arg(long)]
        session_id: Option<String>,
    },
    /// Permanently contain the session.
    Escalate {
        #[command(flatten)]
        daemon: Daemon,
        #[command(flatten)]
        target: ObservationTarget,
    },
    /// Verify a sealed capture and save it to a new file.
    ExportCapture {
        #[command(flatten)]
        daemon: Daemon,
        #[arg(long)]
        tenant_id: String,
        #[arg(long)]
        session_id: String,
        #[arg(long)]
        out: PathBuf,
    },
}
#[derive(Args)]
struct ObservationTarget {
    #[arg(long)]
    tenant_id: String,
    #[arg(long)]
    task_id: String,
    #[arg(long)]
    session_id: String,
    #[arg(long,value_parser=non_blank)]
    reason: String,
}
#[derive(Subcommand)]
enum DefensePolicyCommand {
    /// Request a hardware challenge to relax a tenant policy.
    Challenge {
        #[command(flatten)]
        daemon: Daemon,
        #[arg(long = "tenant-id")]
        tenant_id: String,
        #[arg(long)]
        policy_file: PathBuf,
        #[arg(long)]
        ttl_ms: Option<u64>,
    },
    /// Apply a stricter policy, or use a challenge and assertion to relax it.
    Apply {
        #[command(flatten)]
        daemon: Daemon,
        #[arg(long = "tenant-id")]
        tenant_id: String,
        #[arg(long)]
        policy_file: PathBuf,
        #[arg(long)]
        challenge_id: Option<String>,
        #[arg(long)]
        assertion_file: Option<PathBuf>,
    },
}

#[derive(Args)]
struct InferenceConnection {
    /// UID of the daemon service. Defaults to the current effective UID.
    #[arg(long)]
    expected_daemon_uid: Option<u32>,
    #[arg(long)]
    socket: Option<PathBuf>,
    #[command(flatten)]
    format: Format,
}
#[derive(Args)]
struct Owner {
    #[arg(long)]
    tenant: String,
    #[arg(long)]
    session: String,
}
impl Owner {
    fn parse(
        &self,
    ) -> Result<
        (
            neuronedge_os_types::TenantId,
            neuronedge_os_types::SessionId,
        ),
        CliError,
    > {
        Ok((
            neuronedge_os_types::TenantId::parse(&self.tenant).map_err(|_| CliError::Inference)?,
            neuronedge_os_types::SessionId::parse(&self.session)
                .map_err(|_| CliError::Inference)?,
        ))
    }
}
#[derive(Clone, clap::ValueEnum)]
enum Class {
    Internal,
    Restricted,
    LocalOnly,
    Confidential,
    Public,
}
#[derive(Subcommand)]
enum ModelCommand {
    Status {
        #[command(flatten)]
        connection: InferenceConnection,
    },
}
#[derive(Subcommand)]
enum SessionCommand {
    /// Stop both execution lanes for this tenant and session.
    Revoke {
        #[command(flatten)]
        connection: InferenceConnection,
        #[command(flatten)]
        owner: Owner,
    },
    Wipe {
        #[command(flatten)]
        connection: InferenceConnection,
        #[command(flatten)]
        owner: Owner,
    },
}

#[derive(Subcommand)]
enum GrantCommand {
    /// Show a grant and its budget usage.
    Inspect {
        #[command(flatten)]
        daemon: Daemon,
        /// Organization identifier.
        #[arg(long, value_parser = non_blank)]
        org_id: String,
        /// Grant identifier.
        #[arg(long, value_parser = non_blank)]
        grant_id: String,
        /// Grant version.
        #[arg(long = "version")]
        grant_version: u64,
    },
}

#[derive(Subcommand)]
enum CapabilityCommand {
    /// Request a hardware challenge.
    Challenge {
        #[command(flatten)]
        daemon: Daemon,
        #[arg(long,value_parser=non_blank)]
        pack_id: String,
    },
    /// List registered packs.
    List {
        #[command(flatten)]
        daemon: Daemon,
    },
    /// Enable a pack. Side-effecting packs require an assertion.
    Enable {
        #[command(flatten)]
        daemon: Daemon,
        /// Pack identifier.
        #[arg(long, value_parser = non_blank)]
        pack_id: String,
        /// Hardware-key assertion JSON file.
        #[arg(long)]
        assertion_file: Option<PathBuf>,
    },
    /// Disable a pack.
    Disable {
        #[command(flatten)]
        daemon: Daemon,
        /// Pack identifier.
        #[arg(long, value_parser = non_blank)]
        pack_id: String,
    },
}

#[derive(Args)]
struct Format {
    /// Print JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
struct Daemon {
    /// Daemon Unix socket.
    #[arg(long,default_value=neuronedge_osd::DEFAULT_OPERATOR_SOCKET_PATH)]
    socket: PathBuf,
    /// UID the daemon must run as. Defaults to the current effective UID.
    #[arg(long)]
    expected_daemon_uid: Option<u32>,
    #[command(flatten)]
    format: Format,
}

fn non_blank(s: &str) -> Result<String, &'static str> {
    if s.trim().is_empty() {
        Err("value must not be blank")
    } else {
        Ok(s.into())
    }
}

/// Validate an RFC 3339 UTC timestamp and return the daemon's wire form.
///
/// The daemon accepts only `YYYY-MM-DDTHH:MM:SS.mmm+00:00`. Digits past milliseconds are
/// dropped, which can only make an expiry earlier.
fn utc_timestamp(s: &str) -> Result<String, &'static str> {
    const EXPECTED: &str = "expected an RFC 3339 UTC timestamp such as 2026-01-31T12:00:00Z";
    let body = s
        .strip_suffix('Z')
        .or_else(|| s.strip_suffix("+00:00"))
        .ok_or(EXPECTED)?;
    let (seconds, fraction) = body.split_once('.').unwrap_or((body, "0"));
    if fraction.is_empty() || fraction.len() > 9 || !fraction.bytes().all(|b| b.is_ascii_digit()) {
        return Err(EXPECTED);
    }
    let millis: String = fraction.chars().chain("00".chars()).take(3).collect();
    let wire = format!("{seconds}.{millis}+00:00");
    // Comparing the round trip also refuses leap seconds, which the parser would adjust.
    match Instant::parse(&wire) {
        Ok(t) if t.to_string() == wire => Ok(wire),
        _ => Err(EXPECTED),
    }
}

impl Command {
    fn json(&self) -> bool {
        match self {
            Self::Replay(args) => args.json,
            Self::Compliance(args) => args.json,
            Self::Model {
                command: ModelCommand::Status { connection },
            }
            | Self::Session {
                command:
                    SessionCommand::Wipe { connection, .. } | SessionCommand::Revoke { connection, .. },
            }
            | Self::Infer { connection, .. } => connection.format.json,
            Self::Bench { format, .. }
            | Self::VerifyReceipt { format, .. }
            | Self::Status { format, .. } => format.json,
            Self::Contain { daemon, .. }
            | Self::Approval {
                command:
                    ApprovalCommand::Summarize { daemon, .. }
                    | ApprovalCommand::List { daemon, .. }
                    | ApprovalCommand::Inspect { daemon, .. }
                    | ApprovalCommand::Approve { daemon, .. }
                    | ApprovalCommand::Deny { daemon, .. },
            }
            | Self::Receipt {
                command:
                    ReceiptCommand::Export { daemon, .. } | ReceiptCommand::Anchor { daemon, .. },
            }
            | Self::Approve { daemon, .. }
            | Self::Grant {
                command: GrantCommand::Inspect { daemon, .. },
            }
            | Self::Capability {
                command:
                    CapabilityCommand::Challenge { daemon, .. }
                    | CapabilityCommand::List { daemon }
                    | CapabilityCommand::Enable { daemon, .. }
                    | CapabilityCommand::Disable { daemon, .. },
            } => daemon.format.json,
            Self::Defense {
                command: DefenseCommand::RevocationKey { .. } | DefenseCommand::SignRevocation(_),
            } => false,
            Self::Defense {
                command:
                    DefenseCommand::ApplyRevocation { daemon, .. }
                    | DefenseCommand::SyncRevocations { daemon, .. },
            }
            | Self::Defense {
                command:
                    DefenseCommand::Sinkhole {
                        command:
                            SinkholeCommand::Engage { daemon, .. }
                            | SinkholeCommand::Status { daemon, .. }
                            | SinkholeCommand::Escalate { daemon, .. }
                            | SinkholeCommand::ExportCapture { daemon, .. },
                    },
            }
            | Self::Defense {
                command: DefenseCommand::Status { daemon, .. },
            }
            | Self::Defense {
                command:
                    DefenseCommand::Policy {
                        command:
                            DefensePolicyCommand::Challenge { daemon, .. }
                            | DefensePolicyCommand::Apply { daemon, .. },
                    },
            } => daemon.format.json,
        }
    }
}

/// Posture of this binary and platform. Nothing here asserts active confinement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LocalStatus {
    /// Always `local`.
    pub source: &'static str,
    /// Honest FIPS posture label.
    pub fips_label: &'static str,
    /// Whether FIPS mode is active in this process.
    pub fips_active: bool,
    /// Whether the crypto module was built with FIPS support.
    pub compiled_with_fips_feature: bool,
    /// Whether the non-FIPS development override was used.
    pub unvalidated_dev_override_used: bool,
    /// Platform backend this binary was compiled for.
    pub platform_posture: &'static str,
    /// Always `false`. Only a running daemon can verify confinement.
    pub confinement_verified: bool,
    /// Always `false`. Only a verified confinement report can permit live credentials.
    pub live_credentials_permitted: bool,
    /// Whether untrusted native tool launch is refused.
    pub untrusted_tool_launch_disabled: bool,
}

fn self_test() -> Result<FipsStatus, FipsError> {
    startup_self_test(if cfg!(feature = "fips") {
        FipsPolicy::Required
    } else {
        FipsPolicy::RequiredOrDevOverride {
            allow_unvalidated_dev: true,
        }
    })
}

/// Run the cryptographic self-test and describe this binary and platform.
pub fn local_status() -> Result<LocalStatus, CliError> {
    let fips = self_test()?;
    Ok(LocalStatus {
        source: "local",
        fips_label: fips.label(),
        fips_active: fips.fips_active,
        compiled_with_fips_feature: fips.compiled_with_fips_feature,
        unvalidated_dev_override_used: fips.unvalidated_dev_override_used,
        platform_posture: match current_platform_posture() {
            PlatformPosture::LinuxHardenedHost => "linux_hardened_host",
            PlatformPosture::MacOsUncredentialedPreview => "macos_uncredentialed_preview",
            PlatformPosture::UnsupportedPlatform => "unsupported_platform",
        },
        confinement_verified: false,
        live_credentials_permitted: false,
        untrusted_tool_launch_disabled: launch_untrusted_tool("", &[]).is_err(),
    })
}

/// Parse arguments (including the program name) and run one command.
pub fn run<I, T>(args: I) -> CommandOutput
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let args: Vec<OsString> = args.into_iter().map(Into::into).collect();
    let json_requested = args
        .iter()
        .skip(1)
        .take_while(|a| *a != "--")
        .any(|a| a == "--json");
    let command = match Cli::try_parse_from(args) {
        Ok(cli) => cli.command,
        Err(e) if e.use_stderr() => {
            return CommandOutput {
                stdout: String::new(),
                stderr: if json_requested {
                    let body =
                        serde_json::json!({"error":{"code":"usage","message":e.to_string()}});
                    format!("{}\n", render::safe_json(&body.to_string()))
                } else {
                    e.to_string()
                        .split_terminator('\n')
                        .map(|line| {
                            let mut escaped = render::safe(line);
                            escaped.push('\n');
                            escaped
                        })
                        .collect()
                },
                exit_code: EXIT_USAGE,
            }
        }
        // --help and --version
        Err(e) => {
            return CommandOutput {
                stdout: e.to_string(),
                stderr: String::new(),
                exit_code: 0,
            }
        }
    };
    let json = command.json();
    let replay = matches!(command, Command::Replay(_));
    match execute(command, json) {
        Ok((stdout, exit_code)) => CommandOutput {
            stdout,
            stderr: String::new(),
            exit_code,
        },
        Err(e) => CommandOutput {
            stdout: if json && !replay {
                let body = serde_json::json!({
                    "error": { "code": e.code(), "message": e.to_string() }
                });
                format!("{}\n", render::safe_json(&body.to_string()))
            } else {
                String::new()
            },
            stderr: format!("error: {}\n", render::safe(&e.to_string())),
            exit_code: if matches!(e, CliError::ReplayEvidence(_)) {
                EXIT_EVIDENCE_REJECTED
            } else {
                EXIT_FAILURE
            },
        },
    }
}

fn emit<T: Serialize>(json: bool, value: &T, human: fn(&T) -> String) -> Result<String, CliError> {
    if json {
        let text = serde_json::to_string_pretty(value).map_err(|_| CliError::Encode)?;
        let mut text = render::safe_json(&text);
        text.push('\n');
        Ok(text)
    } else {
        Ok(human(value))
    }
}

fn assertion(path: &Path) -> Result<HardwareKeySubmission, CliError> {
    let a: HardwareKeySubmission =
        input::read_json(path, MAX_ASSERTION_BYTES).map_err(CliError::AssertionFile)?;
    if a.credential_id.trim().is_empty()
        || a.authenticator_data.is_empty()
        || a.client_data_json.is_empty()
        || a.signature.is_empty()
    {
        return Err(CliError::EmptyAssertion);
    }
    Ok(a)
}

fn read_nonce(path: &Path) -> Result<String, CliError> {
    let bytes = input::read_bounded(path, MAX_NONCE_BYTES).map_err(CliError::NonceFile)?;
    let nonce = std::str::from_utf8(&bytes)
        .map_err(|_| CliError::InvalidNonce)?
        .trim();
    if nonce.is_empty() || nonce.chars().any(char::is_control) {
        return Err(CliError::InvalidNonce);
    }
    Ok(nonce.into())
}

/// Describe a daemon error code. The peer's own text could carry submitted secrets.
fn refusal(code: &str) -> CliError {
    let (code, message) = match code {
        "revocation_expired" => ("revocation_expired", "directive expired"),
        "revocation_future_clock_skew" => (
            "revocation_future_clock_skew",
            "directive issue time is in the future",
        ),
        "advisory_unavailable" => ("advisory_unavailable", "local advisory unavailable"),
        "session_contained" => ("session_contained", "session contained"),
        "checkpoint_unavailable" => ("checkpoint_unavailable", "checkpoint unavailable"),
        "stale_inspection" => ("stale_inspection", "inspect the action again"),
        "unsupported_capability" => ("unsupported_capability", "unsupported capability"),
        "outcome_unknown_after_send" => (
            "outcome_unknown_after_send",
            "remote inference may have run. Check the outcome before retrying",
        ),
        "anchor_busy" => (
            "anchor_busy",
            "a manual receipt head anchor is already in progress",
        ),
        "anchor_unavailable" => (
            "anchor_unavailable",
            "the receipt head coordinator is unavailable",
        ),
        "anchor_timeout" => (
            "anchor_timeout",
            "receipt head anchor timed out. The outcome is unknown",
        ),
        "request_denied" => (
            "request_denied",
            "the request is not permitted or not valid in the current state",
        ),
        "invalid_request" => ("invalid_request", "the request is not valid protocol JSON"),
        "incomplete_frame" => ("incomplete_frame", "the request frame was incomplete"),
        "frame_too_large" => (
            "frame_too_large",
            "the request or its response is too large",
        ),
        "untrusted_tool_launch_disabled_in_phase0" => (
            "untrusted_tool_launch_disabled_in_phase0",
            "untrusted tool launch is disabled",
        ),
        _ => ("daemon_refused", "daemon refused request"),
    };
    CliError::Daemon { code, message }
}

fn call(
    socket: &Path,
    expected_uid: Option<u32>,
    request: &DaemonRequest,
) -> Result<ResponsePayload, CliError> {
    // Allow the relay's 60-second exchange deadline plus IPC overhead.
    let timeout = match request {
        DaemonRequest::ApprovalAdvisorySummarize { .. } => std::time::Duration::from_secs(20),
        DaemonRequest::ApplyRevocationDirective { .. } | DaemonRequest::SyncRevocations { .. } => {
            std::time::Duration::from_secs(610)
        }
        DaemonRequest::Infer { .. } => std::time::Duration::from_secs(65),
        DaemonRequest::AnchorReceiptHead { .. } => client::ANCHOR_TIMEOUT,
        _ => client::DEFAULT_TIMEOUT,
    };
    match client::send(socket, request, expected_uid, timeout)? {
        DaemonResponse::Ok { payload } => Ok(payload),
        DaemonResponse::Err { code, .. } => Err(refusal(&code)),
    }
}
fn call_daemon(daemon: &Daemon, request: &DaemonRequest) -> Result<ResponsePayload, CliError> {
    call(&daemon.socket, daemon.expected_daemon_uid, request)
}

/// Whether displayed text repeats a secret. Very short secrets match only exactly, because
/// they could occur in an honest value by chance.
fn echoes(text: &str, secret: &str) -> bool {
    text == secret || (secret.len() >= 8 && text.contains(secret))
}
fn is_digest(s: &str) -> bool {
    Sha256Digest::parse_oags(s).is_ok()
}
fn pack_is_well_formed(p: &CapabilityPackSummary) -> bool {
    non_blank(&p.pack_id).is_ok()
        && non_blank(&p.signer_key_id).is_ok()
        && is_digest(&p.binary_sha256)
        && matches!(
            p.risk_class.as_str(),
            "read_only_advisory" | "side_effecting"
        )
}

fn canonical_pack(id: &str) -> &str {
    if id == "cap-browser" {
        "cap_browser"
    } else {
        id
    }
}

fn set_capability(
    daemon: &Daemon,
    request: &DaemonRequest,
    requested_pack: &str,
    enabled: bool,
) -> Result<String, CliError> {
    match call_daemon(daemon, request)? {
        ResponsePayload::CapabilityUpdated(p)
            if canonical_pack(&p.pack_id) == canonical_pack(requested_pack)
                && pack_is_well_formed(&p) =>
        {
            if p.enabled != enabled {
                return Err(CliError::CapabilityStateNotApplied);
            }
            emit(daemon.format.json, &p, render::pack)
        }
        _ => Err(CliError::ResponseMismatch),
    }
}

fn execute(command: Command, json: bool) -> Result<(String, u8), CliError> {
    let text = match command {
        Command::Replay(args) => return replay::run(args),
        Command::Compliance(args) => return Ok(compliance::run(args)),
        Command::Contain {
            daemon,
            owner,
            task,
            reason,
        } => return operator::contain(daemon, owner, task, reason, json),
        Command::Approval { command } => return operator::approval(command, json),
        Command::Receipt { command } => return operator::receipt(command, json),
        Command::Model {
            command: ModelCommand::Status { connection },
        } => match call(
            connection
                .socket
                .as_deref()
                .unwrap_or_else(|| Path::new(neuronedge_osd::DEFAULT_OPERATOR_SOCKET_PATH)),
            connection.expected_daemon_uid,
            &DaemonRequest::ModelStatus {},
        )? {
            ResponsePayload::ModelStatus(m) => emit(json, &m, render::model)?,
            _ => return Err(CliError::ResponseMismatch),
        },
        Command::Session {
            command: SessionCommand::Revoke { connection, owner },
        } => {
            let (tenant_id, session_id) = owner.parse()?;
            let response = call(
                connection
                    .socket
                    .as_deref()
                    .unwrap_or_else(|| Path::new(neuronedge_osd::DEFAULT_OPERATOR_SOCKET_PATH)),
                connection.expected_daemon_uid,
                &DaemonRequest::RevokeLaneSession {
                    tenant_id: tenant_id.clone(),
                    session_id: session_id.clone(),
                },
            )?;
            match &response {
                ResponsePayload::LaneSessionRevoked {
                    tenant_id: t,
                    session_id: s,
                } if t == &tenant_id && s == &session_id => {
                    emit(json, &response, |_| "Lane session revoked\n".into())?
                }
                _ => return Err(CliError::ResponseMismatch),
            }
        }
        Command::Session {
            command: SessionCommand::Wipe { connection, owner },
        } => {
            let (tenant_id, session_id) = owner.parse()?;
            match call(
                connection
                    .socket
                    .as_deref()
                    .unwrap_or_else(|| Path::new(neuronedge_osd::DEFAULT_OPERATOR_SOCKET_PATH)),
                connection.expected_daemon_uid,
                &DaemonRequest::WipeSession {
                    tenant_id,
                    session_id,
                },
            )? {
                ResponsePayload::SessionWiped { wiped } => {
                    let output = emit(json, &serde_json::json!({"wiped":wiped}), |v| {
                        format!("Wiped: {}\n", v["wiped"])
                    })?;
                    return Ok((output, if wiped { 0 } else { EXIT_FAILURE }));
                }
                _ => return Err(CliError::ResponseMismatch),
            }
        }
        Command::Infer {
            connection,
            owner,
            data_class,
            prompt,
            prompt_file,
            max_tokens,
            close_session,
        } => {
            let prompt = match (prompt, prompt_file) {
                (Some(value), None) => value,
                (None, Some(path)) => String::from_utf8(
                    input::read_bounded(&path, neuronedge_osd::MAX_INFER_PROMPT_BYTES as u64)
                        .map_err(|_| CliError::Inference)?,
                )
                .map_err(|_| CliError::Inference)?,
                _ => return Err(CliError::Inference),
            };
            check_prompt(&prompt)?;
            let (tenant_id, session_id) = owner.parse()?;
            use neuronedge_os_types::DataClass;
            let data_class = match data_class {
                Class::Internal => DataClass::Internal,
                Class::Restricted => DataClass::Restricted,
                Class::Public => DataClass::Public,
                Class::Confidential => DataClass::Confidential,
                Class::LocalOnly => DataClass::LocalOnly,
            };
            match call(
                connection
                    .socket
                    .as_deref()
                    .unwrap_or_else(|| Path::new(neuronedge_osd::DEFAULT_AGENT_SOCKET_PATH)),
                connection.expected_daemon_uid,
                &DaemonRequest::Infer {
                    tenant_id,
                    session_id,
                    data_class,
                    prompt: prompt.into(),
                    max_new_tokens: max_tokens,
                    close_session,
                },
            )? {
                ResponsePayload::Infer(r)
                    if r.tokens_generated <= max_tokens
                        && (data_class != DataClass::LocalOnly || r.endpoint_id.is_none()) =>
                {
                    emit(json, &r, |r| {
                        let endpoint = r.endpoint_id.as_ref().map_or("local", |id| id.as_str());
                        format!(
                            "endpoint_id: {}\n{}\n",
                            render::safe(endpoint),
                            render::safe(&r.output_text)
                        )
                    })?
                }
                _ => return Err(CliError::ResponseMismatch),
            }
        }
        Command::Bench {
            model,
            expected_sha256,
            prompt,
            decode_tokens,
            threads,
            ..
        } => {
            let report = benchmark(
                &model,
                expected_sha256,
                &prompt,
                decode_tokens,
                usize::from(threads),
            )?;
            emit(json, &report, render::bench)?
        }
        Command::VerifyReceipt {
            bundle,
            trust_anchor,
            unpinned_consistency_check,
            strict_confirmed,
            expected_nonce,
            allow_unverified_nonce,
            allow_unconfirmed,
            allow_stale,
            ..
        } => {
            use neuronedge_os_crypto_traits::Hasher;
            let bytes = trust_anchor
                .as_deref()
                .map(|p| input::anchor_bytes(p, verify::MAX_TRUST_ANCHOR_BYTES))
                .transpose()
                .map_err(CliError::TrustAnchor)?;
            let anchor: Option<verify::TrustAnchorFile> = bytes
                .as_deref()
                .map(input::decode)
                .transpose()
                .map_err(CliError::TrustAnchor)?;
            let trust = match &anchor {
                Some(a) => Trust::Pinned(a),
                None if unpinned_consistency_check => Trust::UnpinnedConsistencyCheck,
                None => return Err(CliError::NoTrustSource),
            };
            let mut report = verify::verify_file(
                &bundle,
                trust,
                expected_nonce.as_deref(),
                allow_unverified_nonce,
            )?;
            report.trust_anchor_sha256 =
                bytes.map(|b| hex::encode(neuronedge_os_crypto_fips::FipsHasher.sha256(&b)));
            if !allow_stale
                && anchor.is_some()
                && !report.freshness_checked
                && matches!(
                    report.status,
                    verify::Outcome::Verified | verify::Outcome::VerifiedWithUnconfirmedSuffix
                )
            {
                report.status = verify::Outcome::Invalid;
                report.reason =
                    Some("trust anchor needs a freshness bound or --allow-stale".into());
            }
            let exit = report.exit_code(strict_confirmed || !allow_unconfirmed);
            return Ok((emit(json, &report, render::receipt)?, exit));
        }
        Command::Status {
            socket: Some(socket),
            expected_daemon_uid,
            ..
        } => match call(&socket, expected_daemon_uid, &DaemonRequest::Status {})? {
            ResponsePayload::Status(s) => emit(json, &s, render::status)?,
            _ => return Err(CliError::ResponseMismatch),
        },
        Command::Status { socket: None, .. } => emit(json, &local_status()?, render::local)?,
        Command::Grant {
            command:
                GrantCommand::Inspect {
                    daemon,
                    org_id,
                    grant_id,
                    grant_version,
                },
        } => {
            let request = DaemonRequest::GrantInspect {
                org_id: org_id.clone(),
                grant_id: grant_id.clone(),
                grant_version,
            };
            match call_daemon(&daemon, &request)? {
                ResponsePayload::Grant(g)
                    if g.org_id == org_id
                        && g.grant_id == grant_id
                        && g.grant_version == grant_version
                        && is_digest(&g.policy_digest) =>
                {
                    emit(json, &g, render::grant)?
                }
                _ => return Err(CliError::ResponseMismatch),
            }
        }
        Command::Approve {
            daemon,
            approval_id,
            nonce_file,
            idempotency_key,
            expires_at,
            assertion_file,
        } => submit_approval(
            daemon,
            (approval_id, None),
            read_nonce(&nonce_file)?,
            idempotency_key,
            expires_at,
            assertion_file,
            json,
        )?,
        Command::Capability { command } => match command {
            CapabilityCommand::Challenge { daemon, pack_id } => {
                let response =
                    call_daemon(&daemon, &DaemonRequest::CapabilityChallenge { pack_id })?;
                if !matches!(&response,ResponsePayload::CapabilityChallenge{challenge,..} if !challenge.is_empty())
                {
                    return Err(CliError::ResponseMismatch);
                }
                emit(json, &response, render::operator)?
            }
            CapabilityCommand::List { daemon } => {
                match call_daemon(&daemon, &DaemonRequest::CapabilityList {})? {
                    ResponsePayload::Capabilities {
                        abi_major,
                        abi_minor,
                        packs,
                    } if packs.iter().all(pack_is_well_formed) => emit(
                        json,
                        &render::PackList {
                            abi_major,
                            abi_minor,
                            packs,
                        },
                        render::packs,
                    )?,
                    _ => return Err(CliError::ResponseMismatch),
                }
            }
            CapabilityCommand::Enable {
                daemon,
                pack_id,
                assertion_file,
            } => {
                let request = DaemonRequest::CapabilityEnable {
                    pack_id: pack_id.clone(),
                    hardware_assertion: assertion_file.as_deref().map(assertion).transpose()?,
                };
                set_capability(&daemon, &request, &pack_id, true)?
            }
            CapabilityCommand::Disable { daemon, pack_id } => {
                let request = DaemonRequest::CapabilityDisable {
                    pack_id: pack_id.clone(),
                };
                set_capability(&daemon, &request, &pack_id, false)?
            }
        },
        Command::Defense { command } => return operator::defense(command, json),
    };
    Ok((text, 0))
}

#[cfg(test)]
mod tests;

fn check_prompt(prompt: &str) -> Result<(), CliError> {
    if (1..=neuronedge_osd::MAX_INFER_PROMPT_BYTES).contains(&prompt.len()) {
        Ok(())
    } else {
        Err(CliError::Inference)
    }
}
#[derive(Serialize)]
struct Benchmark {
    backend: &'static str,
    quant: String,
    model_sha256: String,
    pinned: bool,
    ttft_ms: f64,
    decode_tokens: usize,
    decode_tok_per_sec: f64,
}
fn benchmark(
    path: &Path,
    pin: Option<String>,
    prompt: &str,
    count: u32,
    threads: usize,
) -> Result<Benchmark, CliError> {
    use neuronedge_os_infer::{
        bench::run_cpu_benchmark, LlamaModel, SealedWeights, SessionId, TenantId,
    };
    use CliError::Inference;
    check_prompt(prompt)?;
    self_test()?;
    let pin = pin
        .map(|s| {
            let mut digest = [0; 32];
            hex::decode_to_slice(s, &mut digest).map_err(|_| Inference)?;
            Ok::<_, CliError>(Sha256Digest::from_bytes(digest))
        })
        .transpose()?;
    let weights = SealedWeights::load_from_file(
        path,
        16usize.saturating_mul(1 << 30),
        &neuronedge_os_crypto_fips::FipsHasher,
        pin,
    )
    .map_err(|_| Inference)?;
    let model = LlamaModel::load(std::sync::Arc::new(weights))
        .map_err(|_| Inference)?
        .with_threads(threads);
    let tokens = model
        .tokenizer()
        .encode(prompt, true)
        .map_err(|_| Inference)?;
    let report = run_cpu_benchmark(
        &model,
        TenantId::parse("ten_00000000000000000000000000000001").map_err(|_| Inference)?,
        SessionId::parse("sess_00000000000000000000000000000001").map_err(|_| Inference)?,
        &tokens,
        count as usize,
    )
    .map_err(|_| Inference)?;
    Ok(Benchmark {
        backend: report.backend,
        quant: format!("{:?}", report.quant),
        model_sha256: hex::encode(report.model_sha256.as_bytes()),
        pinned: pin.is_some(),
        ttft_ms: report.ttft_ms,
        decode_tokens: report.decode_tokens,
        decode_tok_per_sec: report.decode_tok_per_sec,
    })
}

fn submit_approval(
    daemon: Daemon,
    (approval_id, expected_inspection_digest): (
        String,
        Option<neuronedge_os_types::InspectionDigestV1>,
    ),
    nonce: String,
    idempotency_key: String,
    expires_at: String,
    assertion_file: PathBuf,
    json: bool,
) -> Result<String, CliError> {
    let request = DaemonRequest::Approve {
        expected_inspection_digest,
        approval_id: approval_id.clone(),
        nonce_echo: nonce.clone(),
        request_idempotency_key: idempotency_key,
        expires_at,
        hardware_assertion: assertion(&assertion_file)?,
    };
    match call_daemon(&daemon, &request)? {
        ResponsePayload::Approved(a)
            if a.approval_id == approval_id
                && is_digest(&a.binding_digest)
                && utc_timestamp(&a.approved_at).is_ok()
                && non_blank(&a.approver).is_ok()
                && !echoes(&a.approver, &nonce) =>
        {
            emit(json, &a, render::approved)
        }
        _ => Err(CliError::ResponseMismatch),
    }
}
