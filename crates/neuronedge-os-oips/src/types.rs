use alloc::{format, string::String, vec::Vec};
use neuronedge_os_types::{
    object, CanonicalValue as V, EndpointId, Error, Sha256Digest, MAX_SAFE_INT,
};
/// OIPS protocol.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Protocol {
    /// Chat Completions.
    ChatCompletions,
    /// Responses.
    Responses,
    /// Embeddings.
    Embeddings,
}
impl Protocol {
    /// OIPS wire value.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ChatCompletions => "chat-completions",
            Self::Responses => "responses",
            Self::Embeddings => "embeddings",
        }
    }
}
/// OIPS taskClass.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TaskClass {
    /// Mechanical.
    Mechanical,
    /// Heavy Lifting.
    HeavyLifting,
    /// Taste Sensitive.
    TasteSensitive,
    /// Judgment.
    Judgment,
    /// Unclassified.
    Unclassified,
}
impl TaskClass {
    /// OIPS wire value.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Mechanical => "mechanical",
            Self::HeavyLifting => "heavy-lifting",
            Self::TasteSensitive => "taste-sensitive",
            Self::Judgment => "judgment",
            Self::Unclassified => "unclassified",
        }
    }
}
/// OIPS unplaceableReason.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum UnplaceableReason {
    /// No Policy Feasible Supply.
    NoPolicyFeasibleSupply,
    /// No Available Supply.
    NoAvailableSupply,
    /// No Supply Clears Floor.
    NoSupplyClearsFloor,
    /// No Modeled Cost.
    NoModeledCost,
}
impl UnplaceableReason {
    /// OIPS wire value.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NoPolicyFeasibleSupply => "no-policy-feasible-supply",
            Self::NoAvailableSupply => "no-available-supply",
            Self::NoSupplyClearsFloor => "no-supply-clears-floor",
            Self::NoModeledCost => "no-modeled-cost",
        }
    }
}
/// OIPS routingSignal.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RoutingSignal {
    /// Exploration.
    Exploration,
    /// Write.
    Write,
    /// Test Passed.
    TestPassed,
    /// Test Failed.
    TestFailed,
    /// Tool Error.
    ToolError,
    /// No Progress.
    NoProgress,
    /// Critical Error.
    CriticalError,
    /// Context Pressure.
    ContextPressure,
}
impl RoutingSignal {
    /// OIPS wire value.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Exploration => "exploration",
            Self::Write => "write",
            Self::TestPassed => "test-passed",
            Self::TestFailed => "test-failed",
            Self::ToolError => "tool-error",
            Self::NoProgress => "no-progress",
            Self::CriticalError => "critical-error",
            Self::ContextPressure => "context-pressure",
        }
    }
}
/// OIPS routingTarget.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RoutingTarget {
    /// Capable.
    Capable,
    /// Efficient.
    Efficient,
}
impl RoutingTarget {
    /// OIPS wire value.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Capable => "capable",
            Self::Efficient => "efficient",
        }
    }
}
/// OIPS routingReason.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RoutingReason {
    /// Current Critical Error.
    CurrentCriticalError,
    /// Current Context Pressure.
    CurrentContextPressure,
    /// Recent No Progress.
    RecentNoProgress,
    /// Recent Errors.
    RecentErrors,
    /// Recent Exploration.
    RecentExploration,
    /// Recent Progress.
    RecentProgress,
    /// Default Capable.
    DefaultCapable,
    /// Switch Budget Exhausted.
    SwitchBudgetExhausted,
    /// Switch Dwell Active.
    SwitchDwellActive,
    /// Switch Context Too Large.
    SwitchContextTooLarge,
}
impl RoutingReason {
    /// OIPS wire value.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::CurrentCriticalError => "current-critical-error",
            Self::CurrentContextPressure => "current-context-pressure",
            Self::RecentNoProgress => "recent-no-progress",
            Self::RecentErrors => "recent-errors",
            Self::RecentExploration => "recent-exploration",
            Self::RecentProgress => "recent-progress",
            Self::DefaultCapable => "default-capable",
            Self::SwitchBudgetExhausted => "switch-budget-exhausted",
            Self::SwitchDwellActive => "switch-dwell-active",
            Self::SwitchContextTooLarge => "switch-context-too-large",
        }
    }
}
/// Advice cannot authorize execution.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AuthorityKind {
    /// Advisory Only.
    AdvisoryOnly,
}

/// Only structural identifiers may cross this boundary.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WorkloadIdentity {
    /// api key digest.
    pub api_key_digest: Option<Sha256Digest>,
    /// route.
    pub route: Option<String>,
    /// app.
    pub app: Option<String>,
    /// team.
    pub team: Option<String>,
    /// environment.
    pub environment: Option<String>,
    /// cost center.
    pub cost_center: Option<String>,
    /// tags.
    pub tags: Vec<String>,
}

fn identifier(s: &str) -> bool {
    (1..=128).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}
impl WorkloadIdentity {
    /// Enforce the OIPS label grammar and tag limit.
    pub fn validate(&self) -> Result<(), Error> {
        if self.tags.len() > 16
            || [&self.app, &self.team, &self.environment, &self.cost_center]
                .into_iter()
                .flatten()
                .chain(&self.tags)
                .any(|s| !identifier(s))
            || self.route.as_ref().is_some_and(|s| {
                !s.starts_with('/')
                    || s.len() > 128
                    || !s
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"/._-".contains(&b))
            })
        {
            return Err(Error::Invalid);
        }
        Ok(())
    }
}
/// Bounded routing history.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlacementStage {
    /// route id.
    pub route_id: String,
    /// task id.
    pub task_id: String,
    /// step id.
    pub step_id: u64,
    /// signals.
    pub signals: Vec<RoutingSignal>,
    /// context tokens.
    pub context_tokens: Option<u64>,
}

/// OIPS request without local policy or transport secrets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlacementRequestV1 {
    /// schema version.
    pub schema_version: u8,
    /// workload.
    pub workload: WorkloadIdentity,
    /// protocol.
    pub protocol: Protocol,
    /// declared task class.
    pub declared_task_class: Option<TaskClass>,
    /// est input tokens.
    pub est_input_tokens: u64,
    /// est output tokens.
    pub est_output_tokens: u64,
    /// stage.
    pub stage: Option<PlacementStage>,
}

impl PlacementRequestV1 {
    /// Validate before placement or transmission.
    pub fn validate(&self) -> Result<(), Error> {
        self.workload.validate()?;
        if self.schema_version != 1
            || self.est_input_tokens > MAX_SAFE_INT
            || self.est_output_tokens > MAX_SAFE_INT
            || self.stage.as_ref().is_some_and(|s| {
                !identifier(&s.route_id)
                    || !identifier(&s.task_id)
                    || !(1..=MAX_SAFE_INT).contains(&s.step_id)
                    || s.signals.len() > 32
                    || s.context_tokens.is_some_and(|n| n > MAX_SAFE_INT)
            })
        {
            return Err(Error::Invalid);
        }
        Ok(())
    }
    /// Encode content-free request JSON.
    pub fn wire_bytes(&self) -> Result<Vec<u8>, Error> {
        self.validate()?;
        let w = &self.workload;
        let label = |s: &Option<String>| s.as_ref().map_or(V::Null, V::from);
        let workload = object([
            (
                "api_key_digest",
                w.api_key_digest
                    .map_or(V::Null, |d| d.to_oips_string().into()),
            ),
            ("route", label(&w.route)),
            ("app", label(&w.app)),
            ("team", label(&w.team)),
            ("environment", label(&w.environment)),
            ("cost_center", label(&w.cost_center)),
            ("tags", V::Array(w.tags.iter().map(V::from).collect())),
        ]);
        let stage = self.stage.as_ref().map_or(V::Null, |s| {
            object([
                ("route_id", (&s.route_id).into()),
                ("task_id", (&s.task_id).into()),
                ("step_id", s.step_id.into()),
                (
                    "signals",
                    V::Array(s.signals.iter().map(|v| v.as_str().into()).collect()),
                ),
                ("context_tokens", s.context_tokens.map_or(V::Null, V::Uint)),
            ])
        });
        object([
            ("schema_version", V::Uint(1)),
            ("workload", workload),
            ("protocol", self.protocol.as_str().into()),
            (
                "declared_task_class",
                self.declared_task_class
                    .map_or(V::Null, |t| t.as_str().into()),
            ),
            ("est_input_tokens", self.est_input_tokens.into()),
            ("est_output_tokens", self.est_output_tokens.into()),
            ("stage", stage),
        ])
        .canonical_bytes()
    }
}
/// Routing decision with a validated target and reason.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StageDecision {
    target: RoutingTarget,
    reason: RoutingReason,
    /// Supply selected by the stage.
    pub selected_supply_id: EndpointId,
    /// Local policy result.
    pub policy_feasible: bool,
    /// Routing state hash.
    pub state_digest: Sha256Digest,
    /// HMAC-SHA256 output for the opaque task reference.
    pub task_ref: [u8; 32],
}
impl StageDecision {
    /// Only recent progress permits efficient routing.
    pub fn new(
        target: RoutingTarget,
        reason: RoutingReason,
        selected_supply_id: EndpointId,
        policy_feasible: bool,
        state_digest: Sha256Digest,
        task_ref: [u8; 32],
    ) -> Result<Self, Error> {
        if (target == RoutingTarget::Efficient) != (reason == RoutingReason::RecentProgress) {
            return Err(Error::Invalid);
        }
        Ok(Self {
            target,
            reason,
            selected_supply_id,
            policy_feasible,
            state_digest,
            task_ref,
        })
    }
    /// Selected target.
    pub fn target(&self) -> RoutingTarget {
        self.target
    }
    /// Decision basis.
    pub fn reason(&self) -> RoutingReason {
        self.reason
    }
    fn value(&self) -> V {
        object([
            ("target", self.target.as_str().into()),
            ("reason", self.reason.as_str().into()),
            (
                "selected_supply_id",
                self.selected_supply_id.as_str().into(),
            ),
            ("policy_feasible", self.policy_feasible.into()),
            ("state_digest", self.state_digest.to_oips_string().into()),
            (
                "task_ref",
                format!(
                    "hmac-{}",
                    Sha256Digest::from_bytes(self.task_ref).to_oips_string()
                )
                .into(),
            ),
        ])
    }
}
/// OIPS response with integer basis points and millionths of a dollar.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlacementResponseV1 {
    /// Local transport metadata. Kept outside the OIPS v1 wire representation.
    pub selected_attestation: Option<AttestationChannelSummary>,
    /// schema version.
    pub schema_version: u8,
    /// decision id.
    pub decision_id: Sha256Digest,
    /// policy digest.
    pub policy_digest: Sha256Digest,
    /// registry digest.
    pub registry_digest: Sha256Digest,
    /// task class.
    pub task_class: TaskClass,
    /// floor bps.
    pub floor_bps: u16,
    /// feasible supply ids.
    pub feasible_supply_ids: Vec<EndpointId>,
    /// recommended supply id.
    pub recommended_supply_id: Option<EndpointId>,
    /// recommended est cost micro usd.
    pub recommended_est_cost_micro_usd: Option<u64>,
    /// unplaceable reason.
    pub unplaceable_reason: Option<UnplaceableReason>,
    /// stage decision.
    pub stage_decision: Option<StageDecision>,
    /// authority.
    pub authority: AuthorityKind,
}

impl PlacementResponseV1 {
    /// Serialize exact decimal numbers without floating-point operations.
    pub fn wire_bytes(&self) -> Result<Vec<u8>, Error> {
        let mut ids = alloc::collections::BTreeSet::new();
        if self.schema_version != 1
            || self.floor_bps > 10000
            || self.feasible_supply_ids.len() > 4096
            || self.feasible_supply_ids.iter().any(|id| !ids.insert(id))
            || self
                .recommended_supply_id
                .as_ref()
                .is_some_and(|id| !ids.contains(id))
            || self
                .stage_decision
                .as_ref()
                .is_some_and(|s| s.policy_feasible && !ids.contains(&s.selected_supply_id))
            || self
                .selected_attestation
                .as_ref()
                .is_some_and(|a| Some(&a.endpoint_id) != self.recommended_supply_id.as_ref())
            || self.recommended_supply_id.is_some() == self.unplaceable_reason.is_some()
            || self.recommended_supply_id.is_none() && self.recommended_est_cost_micro_usd.is_some()
            || self
                .recommended_est_cost_micro_usd
                .is_some_and(|n| n > MAX_SAFE_INT)
        {
            return Err(Error::Invalid);
        }
        let mut bytes = object([
            ("schema_version", V::Uint(1)),
            ("decision_id", self.decision_id.to_oips_string().into()),
            ("policy_digest", self.policy_digest.to_oips_string().into()),
            (
                "registry_digest",
                self.registry_digest.to_oips_string().into(),
            ),
            ("task_class", self.task_class.as_str().into()),
            (
                "feasible_supply_ids",
                V::Array(
                    self.feasible_supply_ids
                        .iter()
                        .map(|id| id.as_str().into())
                        .collect(),
                ),
            ),
            (
                "recommended_supply_id",
                self.recommended_supply_id
                    .as_ref()
                    .map_or(V::Null, |id| id.as_str().into()),
            ),
            (
                "unplaceable_reason",
                self.unplaceable_reason
                    .map_or(V::Null, |v| v.as_str().into()),
            ),
            (
                "stage_decision",
                self.stage_decision
                    .as_ref()
                    .map_or(V::Null, StageDecision::value),
            ),
            ("authority", "advisory-only".into()),
        ])
        .canonical_bytes()?;
        let cost = self.recommended_est_cost_micro_usd.map_or_else(
            || String::from("null"),
            |c| format!("{}.{:06}", c / 1000000, c % 1000000),
        );
        bytes.pop();
        bytes.extend_from_slice(
            format!(
                ",\"floor\":{}.{:04},\"recommended_est_cost_usd\":{cost}}}",
                self.floor_bps / 10000,
                self.floor_bps % 10000
            )
            .as_bytes(),
        );
        Ok(bytes)
    }
}

/// Transport claims checked during advisory placement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttestationChannelSummary {
    /// Recommended endpoint.
    pub endpoint_id: EndpointId,
    /// Channel key observed at planning time.
    pub bound_channel_key_digest: Sha256Digest,
    /// Challenge verified by the evidence provider.
    pub fresh_nonce: Sha256Digest,
    /// Exclusive expiry.
    pub expires_at_ms: neuronedge_os_types::TimestampMs,
}
