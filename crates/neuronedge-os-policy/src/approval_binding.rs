use crate::{BudgetMode, PolicyError};
use alloc::{string::String, vec::Vec};
use neuronedge_os_crypto_traits::Hasher;
use neuronedge_os_types::*;
/// OAGS Scope fields.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Scope {
    /// org id.
    pub org_id: TenantId,
    /// task id.
    pub task_id: TaskId,
    /// operation id.
    pub operation_id: OperationId,
    /// action id.
    pub action_id: ActionId,
    /// run epoch.
    pub run_epoch: u64,
}

/// OAGS ExecutionProfile fields.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExecutionProfile {
    /// id.
    pub id: ProfileId,
    /// version.
    pub version: String,
    /// execution profile acceptance ref.
    pub execution_profile_acceptance_ref: String,
    /// digest.
    pub digest: Sha256Digest,
}

/// OAGS Actor fields.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Actor {
    /// audience.
    pub audience: String,
    /// effective subject.
    pub effective_subject: String,
}

/// OAGS Context fields.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Context {
    /// version.
    pub version: u64,
    /// digest.
    pub digest: Sha256Digest,
}

/// OAGS Adapter fields.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Adapter {
    /// id.
    pub id: String,
    /// version.
    pub version: String,
}

/// OAGS Action fields.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Action {
    /// method.
    pub method: String,
    /// normalized target.
    pub normalized_target: String,
    /// schema version.
    pub schema_version: String,
    /// parameters.
    pub parameters: CanonicalValue,
}

/// OAGS GrantBinding fields.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrantBinding {
    /// id.
    pub id: GrantId,
    /// version.
    pub version: u64,
    /// digest.
    pub digest: Sha256Digest,
}

/// OAGS PolicyBinding fields.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyBinding {
    /// id.
    pub id: PolicyId,
    /// version.
    pub version: u64,
    /// digest.
    pub digest: Sha256Digest,
}

/// OAGS BudgetBinding fields.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BudgetBinding {
    /// mode.
    pub mode: BudgetMode,
    /// values.
    pub values: BudgetValues,
}

/// Tagged approval evidence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ApprovalEvidence {
    /// Operator authorization.
    Required {
        /// Approval identifier.
        id: ApprovalId,
        /// Unique challenge.
        nonce: String,
        /// Time of approval.
        approved_at: TimestampMs,
        /// Exclusive deadline.
        expires_at: TimestampMs,
        /// Evidence pointer.
        assertion_ref: String,
        /// Identity provider.
        identity_source: String,
        /// Independent operator.
        approver_subject: String,
    },
    /// Local rule waiving approval.
    NotRequired {
        /// Rule identifier.
        policy_rule_ref: String,
    },
}
/// OAGS v1 with fixed domain and version.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApprovalBindingV1 {
    /// scope.
    pub scope: Scope,
    /// execution profile.
    pub execution_profile: ExecutionProfile,
    /// actor.
    pub actor: Actor,
    /// context.
    pub context: Context,
    /// adapter.
    pub adapter: Adapter,
    /// action.
    pub action: Action,
    /// grant.
    pub grant: GrantBinding,
    /// policy.
    pub policy: PolicyBinding,
    /// budget.
    pub budget: BudgetBinding,
    /// approval.
    pub approval: ApprovalEvidence,
}

fn bounded(s: &str, max: usize) -> bool {
    !s.is_empty() && s.chars().count() <= max
}
impl ApprovalBindingV1 {
    /// Serialize the precise signed representation.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, PolicyError> {
        if !matches!(self.action.parameters, CanonicalValue::Object(_))
            || !bounded(&self.execution_profile.version, 64)
            || !bounded(
                &self.execution_profile.execution_profile_acceptance_ref,
                512,
            )
            || !bounded(&self.actor.audience, 512)
            || !bounded(&self.actor.effective_subject, 512)
            || self.context.version != 1
            || !bounded(&self.adapter.id, 128)
            || !bounded(&self.adapter.version, 64)
            || !bounded(&self.action.method, 128)
            || !bounded(&self.action.normalized_target, 2048)
            || !bounded(&self.action.schema_version, 32)
            || self.grant.version == 0
            || self.policy.version == 0
        {
            return Err(PolicyError::Invalid);
        }
        self.action.parameters.canonical_bytes()?;
        let approval = match &self.approval {
            ApprovalEvidence::Required {
                id,
                nonce,
                approved_at,
                expires_at,
                assertion_ref,
                identity_source,
                approver_subject,
            } => {
                if approved_at >= expires_at
                    || approver_subject == &self.actor.effective_subject
                    || !bounded(nonce, 256)
                    || !bounded(assertion_ref, 512)
                    || !bounded(identity_source, 128)
                    || !bounded(approver_subject, 512)
                {
                    return Err(PolicyError::Invalid);
                }
                object([
                    ("required", true.into()),
                    ("id", id.as_str().into()),
                    ("nonce", nonce.into()),
                    ("approved_at", approved_at.to_rfc3339()?.into()),
                    ("expires_at", expires_at.to_rfc3339()?.into()),
                    ("assertion_ref", assertion_ref.into()),
                    ("identity_source", identity_source.into()),
                    ("approver_subject", approver_subject.into()),
                ])
            }
            ApprovalEvidence::NotRequired { policy_rule_ref }
                if bounded(policy_rule_ref, 512)
                    && policy_rule_ref
                        .strip_prefix(&alloc::format!(
                            "{}@{}#",
                            self.policy.id.as_str(),
                            self.policy.version
                        ))
                        .is_some_and(|rule| !rule.trim().is_empty() && !rule.contains('#')) =>
            {
                object([
                    ("required", false.into()),
                    ("policy_rule_ref", policy_rule_ref.into()),
                ])
            }
            _ => return Err(PolicyError::Invalid),
        };
        Ok(object([
            ("domain", "task-runtime.approval-binding".into()),
            ("version", CanonicalValue::Uint(1)),
            (
                "scope",
                object([
                    ("org_id", self.scope.org_id.as_str().into()),
                    ("task_id", self.scope.task_id.as_str().into()),
                    ("operation_id", self.scope.operation_id.as_str().into()),
                    ("action_id", self.scope.action_id.as_str().into()),
                    ("run_epoch", self.scope.run_epoch.into()),
                ]),
            ),
            (
                "execution_profile",
                object([
                    ("id", self.execution_profile.id.as_str().into()),
                    ("version", self.execution_profile.version.as_str().into()),
                    (
                        "execution_profile_acceptance_ref",
                        self.execution_profile
                            .execution_profile_acceptance_ref
                            .as_str()
                            .into(),
                    ),
                    ("digest", self.execution_profile.digest.into()),
                ]),
            ),
            (
                "actor",
                object([
                    ("audience", self.actor.audience.as_str().into()),
                    (
                        "effective_subject",
                        self.actor.effective_subject.as_str().into(),
                    ),
                ]),
            ),
            (
                "context",
                object([
                    ("version", self.context.version.into()),
                    ("digest", self.context.digest.into()),
                ]),
            ),
            (
                "adapter",
                object([
                    ("id", self.adapter.id.as_str().into()),
                    ("version", self.adapter.version.as_str().into()),
                ]),
            ),
            (
                "action",
                object([
                    ("method", self.action.method.as_str().into()),
                    (
                        "normalized_target",
                        self.action.normalized_target.as_str().into(),
                    ),
                    ("schema_version", self.action.schema_version.as_str().into()),
                    ("parameters", self.action.parameters.clone()),
                ]),
            ),
            (
                "grant",
                object([
                    ("id", self.grant.id.as_str().into()),
                    ("version", self.grant.version.into()),
                    ("digest", self.grant.digest.into()),
                ]),
            ),
            (
                "policy",
                object([
                    ("id", self.policy.id.as_str().into()),
                    ("version", self.policy.version.into()),
                    ("digest", self.policy.digest.into()),
                ]),
            ),
            (
                "budget",
                object([
                    (
                        "mode",
                        match self.budget.mode {
                            BudgetMode::HardCap => "hard_cap",
                            BudgetMode::Estimate => "estimate",
                        }
                        .into(),
                    ),
                    ("values", self.budget.values.canonical_value()),
                ]),
            ),
            ("approval", approval),
        ])
        .canonical_bytes()?)
    }
    /// Digest the canonical bytes.
    pub fn digest(&self, h: &dyn Hasher) -> Result<Sha256Digest, PolicyError> {
        Ok(Sha256Digest::from_bytes(h.sha256(&self.canonical_bytes()?)))
    }
}
