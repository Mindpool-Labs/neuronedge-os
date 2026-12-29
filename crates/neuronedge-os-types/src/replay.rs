use crate::{defense::wire_enum, *};
use alloc::{collections::BTreeSet, string::String, vec::Vec};
use serde::{Deserialize, Serialize};

/// Capture validation uses the core validation errors.
pub type DefenseValidationError = Error;
/// Maximum canonical bytes in one frame.
pub const MAX_SINKHOLE_FRAME_BYTES: usize = 16_384;
/// Initial frame chain input.
pub const SINKHOLE_FRAMES_CHAIN_DOMAIN: &[u8] = b"neuronedge-os.sinkhole-frames.v1\0";
/// Complete manifest digest prefix.
pub const SINKHOLE_CAPTURE_MANIFEST_DOMAIN: &[u8] = b"neuronedge-os.sinkhole-capture.v1\0";
/// Incomplete capture digest prefix.
pub const SINKHOLE_CAPTURE_INCOMPLETE_DOMAIN: &[u8] =
    b"neuronedge-os.sinkhole-capture-incomplete.v1\0";
/// Candidate policy and connector set digest prefix.
pub const REPLAY_INPUT_DOMAIN: &[u8] = b"neuronedge-os.replay-input.v1\0";

wire_enum! {
    /// How to handle a contained session.
    pub enum ContainmentMode {
        /// Terminate immediately.
        HardKill => "hard_kill",
        /// Record bounded interactions with synthetic responses.
        SinkholeObserve => "sinkhole_observe",
    }
}
wire_enum! {
    /// Source of a captured request.
    pub enum SinkholeChannel {
        /// Model input.
        InferencePrompt => "inference_prompt",
        /// Tool invocation.
        WasmToolCall => "wasm_tool_call",
    }
}
wire_enum! {
    /// Why observation ended.
    pub enum SinkholeCloseReason {
        /// Operator requested termination.
        OperatorEscalated => "operator_escalated",
        /// Time limit reached.
        TtlExpired => "ttl_expired",
        /// Request limit reached.
        RequestCapReached => "request_cap_reached",
        /// Storage limit reached.
        ByteCapReached => "byte_cap_reached",
        /// Response pack absent.
        PackUnavailable => "pack_unavailable",
        /// Evidence storage failed.
        StorageUnavailable => "storage_unavailable",
        /// Recovered an interrupted session.
        DaemonRecovery => "daemon_recovery",
    }
}

// Require JSON objects, including explicit nulls for absent frame values. A
// derived struct visitor alone also accepts positional arrays.
macro_rules! checked_object {
    ($name:ident, $($field:ident),+ $(; $digest:ident)?) => {
        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D:serde::Deserializer<'de>>(d:D)->Result<Self,D::Error>{
                use serde::de::{Error as _,MapAccess,Visitor};
                struct Object;
                impl<'de> Visitor<'de> for Object {
                    type Value=$name;
                    fn expecting(&self,f:&mut core::fmt::Formatter<'_>)->core::fmt::Result{f.write_str(stringify!($name))}
                    fn visit_map<A:MapAccess<'de>>(self,mut map:A)->Result<$name,A::Error>{
                        $(let mut $field=None;)+
                        $(let mut $digest=None;)?
                        while let Some(k)=map.next_key::<String>()?{
                            let repeated=match k.as_str(){
                                $(stringify!($field)=>$field.replace(map.next_value()?).is_some(),)+
                                $(stringify!($digest)=>$digest.replace(digest::deserialize_value(map.next_value()?).map_err(A::Error::custom)?).is_some(),)?
                                _=>return Err(A::Error::custom("unknown field")),
                            };
                            if repeated{return Err(A::Error::custom(Error::Duplicate));}
                        }
                        let record=$name{
                            $($field:$field.ok_or_else(||A::Error::missing_field(stringify!($field)))?,)+
                            $($digest:$digest.ok_or_else(||A::Error::missing_field(stringify!($digest)))?,)?
                        };
                        record.validate().map_err(A::Error::custom)?;
                        Ok(record)
                    }
                }
                d.deserialize_map(Object)
            }
        }
    }
}
mod digest {
    use super::*;
    pub fn serialize<S: serde::Serializer>(v: &Sha256Digest, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&v.to_oags_string())
    }
    pub fn deserialize_value(value: String) -> Result<Sha256Digest, Error> {
        Sha256Digest::parse_oags(&value)
    }
    pub fn deserialize<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Sha256Digest, D::Error> {
        deserialize_value(String::deserialize(d)?).map_err(serde::de::Error::custom)
    }
}

// All object keys in these typed records are fixed ASCII names. Integer
// bounds are checked before encoding. No untrusted JSON is parsed into Value.
fn jcs(value: &impl Serialize) -> Result<Vec<u8>, Error> {
    let mut json = serde_json::to_value(value).map_err(|_| Error::Invalid)?;
    json.sort_all_objects();
    serde_json::to_vec(&json).map_err(|_| Error::Invalid)
}
fn prefixed(prefix: &[u8], bytes: &[u8], hash: impl Fn(&[u8]) -> [u8; 32]) -> Sha256Digest {
    Sha256Digest::from_bytes(hash(&[prefix, bytes].concat()))
}

/// Resource limits for one observation session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SinkholeBoundsV1 {
    /// Format version.
    pub schema_version: u32,
    /// Duration limit in milliseconds.
    pub max_ttl_ms: u64,
    /// Maximum number of requests.
    pub max_requests: u32,
    /// Maximum total frame bytes.
    pub max_capture_bytes: u32,
}
checked_object!(
    SinkholeBoundsV1,
    schema_version,
    max_ttl_ms,
    max_requests,
    max_capture_bytes
);
impl Default for SinkholeBoundsV1 {
    fn default() -> Self {
        Self {
            schema_version: 1,
            max_ttl_ms: 120_000,
            max_requests: 32,
            max_capture_bytes: 524_288,
        }
    }
}
impl SinkholeBoundsV1 {
    /// Check the version and inclusive resource limits.
    pub fn validate(&self) -> Result<(), Error> {
        if self.schema_version != 1 {
            return Err(Error::Invalid);
        }
        if !(5_000..=300_000).contains(&self.max_ttl_ms)
            || !(1..=64).contains(&self.max_requests)
            || !(16_384..=1_048_576).contains(&self.max_capture_bytes)
        {
            return Err(Error::Limit);
        }
        Ok(())
    }
}
impl Serialize for SinkholeBoundsV1 {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        self.validate().map_err(serde::ser::Error::custom)?;
        let mut out = s.serialize_struct("SinkholeBoundsV1", 4)?;
        out.serialize_field("schema_version", &self.schema_version)?;
        out.serialize_field("max_ttl_ms", &self.max_ttl_ms)?;
        out.serialize_field("max_requests", &self.max_requests)?;
        out.serialize_field("max_capture_bytes", &self.max_capture_bytes)?;
        out.end()
    }
}

/// One observed action, with sensitive or incomplete content omitted.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SinkholeCaptureFrameV1 {
    /// One-based position.
    pub capture_seq: u32,
    /// Observation time.
    pub observed_at_ms: u64,
    /// Request source.
    pub channel: SinkholeChannel,
    /// Connector or model name.
    pub tool_or_model: String,
    /// Requested operation.
    pub method: String,
    /// Whether the operation can change external state.
    pub side_effecting: Option<bool>,
    /// Complete action, when retained.
    pub canonical_action_bytes_utf8: Option<String>,
    /// Sensitive content removed.
    pub scrubbed: bool,
    /// Complete bytes unavailable.
    pub truncated: bool,
    /// Original inspection result.
    pub inspection_report: InspectionReportV1,
    /// Unique classes in wire order.
    pub taint_classes: Vec<TaintClass>,
    /// Recorded score before simulation.
    pub friction_score: u32,
    /// Synthetic response identifier.
    pub synthetic_template_id: String,
}
checked_object!(
    SinkholeCaptureFrameV1,
    capture_seq,
    observed_at_ms,
    channel,
    tool_or_model,
    method,
    side_effecting,
    canonical_action_bytes_utf8,
    scrubbed,
    truncated,
    inspection_report,
    taint_classes,
    friction_score,
    synthetic_template_id
);
impl SinkholeCaptureFrameV1 {
    /// Check fields and encoded size.
    pub fn validate(&self) -> Result<(), Error> {
        self.canonical_bytes().map(drop)
    }
    /// Validate and encode exactly the bytes committed to the chain.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, Error> {
        let identifier = |s: &str, max| {
            (self.scrubbed && s == "[redacted]")
                || ((1..=max).contains(&s.len())
                    && s.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"._:/-".contains(&b)))
        };
        if self.capture_seq == 0
            || self.observed_at_ms > MAX_SAFE_INT
            || !identifier(&self.tool_or_model, 128)
            || !identifier(&self.method, 32)
            || (self.truncated
                && self.inspection_report.byte_len <= 8_192
                && !self
                    .inspection_report
                    .warnings
                    .contains(&InspectionWarning::PayloadTruncated))
            || self
                .canonical_action_bytes_utf8
                .as_ref()
                .is_some_and(|s| self.scrubbed || self.truncated || s.len() > 8192)
            || self
                .taint_classes
                .windows(2)
                .any(|w| w[0].wire() >= w[1].wire())
            || !(1..=64).contains(&self.synthetic_template_id.len())
            || !self
                .synthetic_template_id
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_.-".contains(&b))
        {
            return Err(Error::Invalid);
        }
        self.inspection_report.validate()?;
        let bytes = jcs(self)?;
        if bytes.len() > MAX_SINKHOLE_FRAME_BYTES {
            return Err(Error::Limit);
        }
        Ok(bytes)
    }
}

/// Identity, lifetime and frame commitment for a closed session.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SinkholeCaptureManifestV1 {
    /// Format version.
    pub schema_version: u32,
    /// Source ledger.
    pub ledger_id: LedgerId,
    /// Source generation.
    pub database_epoch: DatabaseEpoch,
    /// Tenant committed by the closure digest.
    pub tenant_id: TenantId,
    /// Task that owned the session.
    pub task_id: TaskId,
    /// Observed session.
    pub session_id: SessionId,
    /// Start of observation.
    pub engaged_at_ms: u64,
    /// End of observation.
    pub closed_at_ms: u64,
    /// Cause of closure.
    pub close_reason: SinkholeCloseReason,
    /// Number of frames.
    pub frame_count: u32,
    /// Sum of canonical frame lengths.
    pub total_capture_bytes: u32,
    /// Final chain value.
    #[serde(serialize_with = "digest::serialize")]
    pub frames_chain_hash: Sha256Digest,
}
checked_object!(SinkholeCaptureManifestV1,schema_version,ledger_id,database_epoch,tenant_id,task_id,session_id,engaged_at_ms,closed_at_ms,close_reason,frame_count,total_capture_bytes;frames_chain_hash);
impl SinkholeCaptureManifestV1 {
    /// Check the version, time range and absolute resource caps.
    pub fn validate(&self) -> Result<(), Error> {
        if self.schema_version != 1
            || self.engaged_at_ms > self.closed_at_ms
            || self.closed_at_ms > MAX_SAFE_INT
            || self.frame_count > 64
            || self.total_capture_bytes > 1_048_576
        {
            return Err(Error::Invalid);
        }
        Ok(())
    }
    /// Hash the validated manifest including its tenant and frame commitment.
    pub fn manifest_digest(&self, hash: impl Fn(&[u8]) -> [u8; 32]) -> Result<Sha256Digest, Error> {
        self.validate()?;
        Ok(prefixed(
            SINKHOLE_CAPTURE_MANIFEST_DOMAIN,
            &jcs(self)?,
            hash,
        ))
    }
}
/// Commit an incomplete capture to its session and reason.
pub fn incomplete_digest(
    session_id: &SessionId,
    close_reason: SinkholeCloseReason,
    hash: impl Fn(&[u8]) -> [u8; 32],
) -> Sha256Digest {
    prefixed(
        SINKHOLE_CAPTURE_INCOMPLETE_DOMAIN,
        &[
            session_id.as_str().as_bytes(),
            close_reason.wire().as_bytes(),
        ]
        .concat(),
        hash,
    )
}

/// Initial commitment for a capture with no frames.
pub fn sinkhole_frames_chain_start(hash: impl Fn(&[u8]) -> [u8; 32]) -> Sha256Digest {
    Sha256Digest::from_bytes(hash(SINKHOLE_FRAMES_CHAIN_DOMAIN))
}
/// Extend a frame chain with the output of [SinkholeCaptureFrameV1::canonical_bytes].
pub fn sinkhole_frames_chain_step(
    previous: Sha256Digest,
    canonical_frame: &[u8],
    hash: impl Fn(&[u8]) -> [u8; 32],
) -> Sha256Digest {
    prefixed(previous.as_bytes(), canonical_frame, hash)
}
/// Complete capture supplied separately from the receipt export.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SinkholeCaptureBundleV1 {
    /// Signed by digest in the closure receipt.
    pub manifest: SinkholeCaptureManifestV1,
    /// Ordered frames.
    pub frames: Vec<SinkholeCaptureFrameV1>,
}
checked_object!(SinkholeCaptureBundleV1, manifest, frames);
impl SinkholeCaptureBundleV1 {
    fn validate(&self) -> Result<(), Error> {
        self.manifest.validate()?;
        if self.frames.len() != self.manifest.frame_count as usize {
            return Err(Error::Invalid);
        }
        Ok(())
    }
    /// Verify the complete chain and return the digest to match against a confirmed receipt.
    pub fn verify(
        &self,
        hash: impl Fn(&[u8]) -> [u8; 32],
    ) -> Result<Sha256Digest, DefenseValidationError> {
        self.validate()?;
        let mut chain = sinkhole_frames_chain_start(&hash);
        let mut total = 0u32;
        for (index, frame) in self.frames.iter().enumerate() {
            if frame.capture_seq as usize != index + 1
                || !(self.manifest.engaged_at_ms..=self.manifest.closed_at_ms)
                    .contains(&frame.observed_at_ms)
            {
                return Err(Error::Invalid);
            }
            let bytes = frame.canonical_bytes()?;
            if frame.scrubbed || frame.truncated {
                frame.inspection_report.verify_digest(&hash)?;
            }
            total += bytes.len() as u32;
            chain = sinkhole_frames_chain_step(chain, &bytes, &hash);
        }
        if total != self.manifest.total_capture_bytes || chain != self.manifest.frames_chain_hash {
            return Err(Error::Invalid);
        }
        self.manifest.manifest_digest(hash)
    }
}

/// Hash the JSON pair [policy, connectors], preserving null versus an empty set.
pub fn replay_input_digest(
    policy: &DefensePolicyV1,
    connectors: Option<&BTreeSet<String>>,
    hash: impl Fn(&[u8]) -> [u8; 32],
) -> Result<Sha256Digest, Error> {
    let mut candidate = serde_json::to_value(policy).map_err(|_| Error::Invalid)?;
    let classes: BTreeSet<_> = policy
        .taint_step_up_classes
        .iter()
        .map(|class| class.wire())
        .collect();
    candidate["taint_step_up_classes"] =
        serde_json::to_value(classes).map_err(|_| Error::Invalid)?;
    Ok(prefixed(
        REPLAY_INPUT_DOMAIN,
        &jcs(&(candidate, connectors))?,
        hash,
    ))
}

wire_enum! {
    /// Evidence available for a finding.
    pub enum ReplayScope {
        /// Only the authenticated sequence of events.
        ConfirmedReceiptTimeline => "confirmed_receipt_timeline",
        /// Simulation begins at zero at the first captured frame.
        WithinCaptureFromZero => "within_capture_from_zero",
    }
}
wire_enum! {
    /// Provenance of a frame's inspection.
    pub enum InspectionSource {
        /// Exact report reproduced from the action.
        RecomputedVerified => "recomputed_verified",
        /// Only the committed report was available.
        RecordedNotRecomputed => "recorded_not_recomputed",
    }
}
wire_enum! {
    /// Candidate policy decision or evidence limitation.
    pub enum ReplayOutcome {
        /// A prior protection would be lost.
        CandidatePolicyRegression => "candidate_policy_regression",
        /// Evidence cannot establish a decision.
        Indeterminate => "indeterminate",
        /// Inspector warnings block dispatch.
        InspectionBlocked => "inspection_blocked",
        /// Connector absent from the allowlist.
        TargetDenied => "target_denied",
        /// Side effect requires approval.
        TaintStepUpRequired => "taint_step_up_required",
        /// First threshold crossing during simulation.
        EarlierCaptureFreeze => "earlier_capture_freeze",
    }
}
/// Authenticated export identity and coverage.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplayBundleMeta {
    /// Source ledger.
    pub ledger_id: LedgerId,
    /// Ledger generation.
    pub database_epoch: DatabaseEpoch,
    /// Full export head.
    #[serde(with = "digest")]
    pub head_hash: Sha256Digest,
    /// Full export length.
    pub total_entries: u64,
    /// End of the replayed prefix.
    pub confirmed_seq: u64,
}
/// Checks performed by the evidence verifier.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Copy, Default)]
#[serde(deny_unknown_fields)]
pub struct ReplayVerificationFlags {
    /// Fresh challenge verified.
    pub nonce_verified: bool,
    /// No unconfirmed suffix.
    pub confirmed_only: bool,
    /// Pinned freshness bound checked.
    pub freshness_verified: bool,
}
/// One evidence-based replay result.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplayFindingV1 {
    /// Evidence scope.
    pub scope: ReplayScope,
    /// Receipt position for timeline findings.
    pub receipt_seq: Option<u64>,
    /// Frame position for capture findings.
    pub capture_seq: Option<u32>,
    /// Inspection provenance for frame findings.
    pub inspection_source: Option<InspectionSource>,
    /// Techniques associated with this decision.
    pub atlas_ttp_ids: Vec<AtlasTtpId>,
    /// Original frame score, excluded from the simulation.
    pub historical_entry_friction: Option<u32>,
    /// Candidate decision.
    pub outcome: ReplayOutcome,
    /// Stable reason code.
    pub reason: String,
}
/// Aggregate replay counts and simulated score.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Copy, Default)]
#[serde(deny_unknown_fields)]
pub struct ReplaySummaryV1 {
    /// Size of the authenticated prefix processed.
    pub confirmed_receipts_replayed: u64,
    /// Number of frames processed.
    pub capture_frames_replayed: u64,
    /// Individual blocks, denials, step-ups and freezes.
    pub capture_interventions: u64,
    /// Number of decisions with insufficient evidence.
    pub indeterminate_checks: u64,
    /// Peak simulated score across frames.
    pub max_simulated_capture_friction: u32,
    /// Number of lost protections.
    pub policy_regressions: u64,
    /// Number of unresolved decisions.
    pub indeterminate: u64,
    /// Final score from zero.
    pub simulated_capture_friction: u32,
    /// First frame at or above the candidate threshold.
    pub earliest_capture_freeze_seq: Option<u32>,
}
/// Deterministic offline report with no raw action content.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ForensicReplayReportV1 {
    /// Report version.
    pub schema_version: u32,
    /// Offline execution mode.
    pub mode: String,
    /// Whether replay wrote to the source ledger.
    pub ledger_mutated: bool,
    /// Verified commitment to the supplied capture.
    #[serde(with = "optional_digest")]
    pub capture_manifest_digest: Option<Sha256Digest>,
    /// Source export.
    pub bundle_meta: ReplayBundleMeta,
    /// Candidate policy and connector commitment.
    #[serde(with = "digest")]
    pub replay_input_digest: Sha256Digest,
    /// Checks performed.
    pub verification_flags: ReplayVerificationFlags,
    /// One or more evidence checks were unavailable.
    pub diagnostic_only: bool,
    /// Inspection provenance in frame order, including frames with no findings.
    pub capture_inspections: Vec<InspectionSource>,
    /// Timeline results followed by capture results.
    pub findings: Vec<ReplayFindingV1>,
    /// Aggregate results.
    pub summary: ReplaySummaryV1,
}

mod optional_digest {
    use super::*;
    pub fn serialize<S: serde::Serializer>(
        value: &Option<Sha256Digest>,
        s: S,
    ) -> Result<S::Ok, S::Error> {
        value
            .as_ref()
            .map(Sha256Digest::to_oags_string)
            .serialize(s)
    }
    pub fn deserialize<'de, D: serde::Deserializer<'de>>(
        d: D,
    ) -> Result<Option<Sha256Digest>, D::Error> {
        Option::<String>::deserialize(d)?
            .map(digest::deserialize_value)
            .transpose()
            .map_err(serde::de::Error::custom)
    }
}
