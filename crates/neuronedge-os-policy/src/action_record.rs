use crate::{valid, PolicyError};
use alloc::{string::String, vec::Vec};
use neuronedge_os_crypto_traits::Hasher;
use neuronedge_os_types::*;
/// Exact action snapshot covered by approval.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImmutableActionRecord {
    /// tenant id.
    pub tenant_id: TenantId,
    /// operator role.
    pub operator_role: String,
    /// session id.
    pub session_id: SessionId,
    /// caller subject.
    pub caller_subject: String,
    /// grant id.
    pub grant_id: GrantId,
    /// grant version.
    pub grant_version: u64,
    /// grant digest.
    pub grant_digest: Sha256Digest,
    /// policy version.
    pub policy_version: u64,
    /// policy digest.
    pub policy_digest: Sha256Digest,
    /// expires at.
    pub expires_at: TimestampMs,
    /// single use nonce.
    pub single_use_nonce: String,
    /// cost ceiling.
    pub cost_ceiling: BudgetValues,
    /// action id.
    pub action_id: ActionId,
    /// destination.
    pub destination: EndpointId,
    /// method.
    pub method: String,
    /// route.
    pub route: String,
    /// payload digest.
    pub payload_digest: Sha256Digest,
    /// Digest of the resolved credential reference.
    pub credential_ref_digest: Option<Sha256Digest>,
    /// Maximum reuse permitted for the credential.
    pub credential_scope: crate::CredentialScope,
    /// Classification of the outbound content.
    pub data_class: DataClass,
    /// credential version.
    pub credential_version: u64,
}

impl ImmutableActionRecord {
    /// Encode the complete authorization scope.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, PolicyError> {
        if !valid(&self.operator_role)
            || !valid(&self.caller_subject)
            || self.grant_version == 0
            || self.policy_version == 0
            || !valid(&self.single_use_nonce)
            || self.cost_ceiling.is_empty()
            || !valid(&self.method)
            || !valid(&self.route)
            || self.credential_version == 0
            || (self.credential_scope == crate::CredentialScope::None)
                != self.credential_ref_digest.is_none()
        {
            return Err(PolicyError::Invalid);
        }
        Ok(object([
            ("domain", "neuronedge-os.immutable-action-record.v2".into()),
            ("tenant_id", self.tenant_id.as_str().into()),
            ("operator_role", self.operator_role.as_str().into()),
            ("session_id", self.session_id.as_str().into()),
            ("caller_subject", self.caller_subject.as_str().into()),
            ("grant_id", self.grant_id.as_str().into()),
            ("grant_version", self.grant_version.into()),
            ("grant_digest", self.grant_digest.into()),
            ("policy_version", self.policy_version.into()),
            ("policy_digest", self.policy_digest.into()),
            ("expires_at", self.expires_at.get().into()),
            ("single_use_nonce", self.single_use_nonce.as_str().into()),
            ("cost_ceiling", self.cost_ceiling.canonical_value()),
            ("action_id", self.action_id.as_str().into()),
            ("destination", self.destination.as_str().into()),
            ("method", self.method.as_str().into()),
            ("route", self.route.as_str().into()),
            ("payload_digest", self.payload_digest.into()),
            (
                "credential_ref_digest",
                self.credential_ref_digest
                    .map_or(CanonicalValue::Null, Into::into),
            ),
            (
                "credential_scope",
                match self.credential_scope {
                    crate::CredentialScope::None => "none",
                    crate::CredentialScope::Reusable => "reusable",
                    crate::CredentialScope::SingleUseOperationScoped => {
                        "single_use_operation_scoped"
                    }
                }
                .into(),
            ),
            (
                "data_class",
                match self.data_class {
                    DataClass::Public => "public",
                    DataClass::Internal => "internal",
                    DataClass::Confidential => "confidential",
                    DataClass::Restricted => "restricted",
                    DataClass::LocalOnly => "local_only",
                }
                .into(),
            ),
            ("credential_version", self.credential_version.into()),
        ])
        .canonical_bytes()?)
    }
    /// Hash the canonical authorization.
    pub fn digest(&self, h: &dyn Hasher) -> Result<Sha256Digest, PolicyError> {
        Ok(Sha256Digest::from_bytes(h.sha256(&self.canonical_bytes()?)))
    }
}

/// Exact scope and intended recipient of a new grant.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrantIssuanceRecord {
    /// tenant id.
    pub tenant_id: TenantId,
    /// operator role.
    pub operator_role: String,
    /// session id.
    pub session_id: SessionId,
    /// caller subject.
    pub caller_subject: String,
    /// grant id.
    pub grant_id: GrantId,
    /// grant version.
    pub grant_version: u64,
    /// grant digest.
    pub grant_digest: Sha256Digest,
    /// policy version.
    pub policy_version: u64,
    /// policy digest.
    pub policy_digest: Sha256Digest,
    /// expires at.
    pub expires_at: TimestampMs,
    /// single use nonce.
    pub single_use_nonce: String,
    /// cost ceiling.
    pub cost_ceiling: BudgetValues,
    /// grantee subject.
    pub grantee_subject: String,
}

impl GrantIssuanceRecord {
    /// Encode the complete authorization scope.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, PolicyError> {
        if !valid(&self.operator_role)
            || !valid(&self.caller_subject)
            || self.grant_version == 0
            || self.policy_version == 0
            || !valid(&self.single_use_nonce)
            || self.cost_ceiling.is_empty()
            || !valid(&self.grantee_subject)
        {
            return Err(PolicyError::Invalid);
        }
        Ok(object([
            ("domain", "neuronedge-os.grant-issuance.v1".into()),
            ("tenant_id", self.tenant_id.as_str().into()),
            ("operator_role", self.operator_role.as_str().into()),
            ("session_id", self.session_id.as_str().into()),
            ("caller_subject", self.caller_subject.as_str().into()),
            ("grant_id", self.grant_id.as_str().into()),
            ("grant_version", self.grant_version.into()),
            ("grant_digest", self.grant_digest.into()),
            ("policy_version", self.policy_version.into()),
            ("policy_digest", self.policy_digest.into()),
            ("expires_at", self.expires_at.get().into()),
            ("single_use_nonce", self.single_use_nonce.as_str().into()),
            ("cost_ceiling", self.cost_ceiling.canonical_value()),
            ("grantee_subject", self.grantee_subject.as_str().into()),
        ])
        .canonical_bytes()?)
    }
    /// Hash the canonical authorization.
    pub fn digest(&self, h: &dyn Hasher) -> Result<Sha256Digest, PolicyError> {
        Ok(Sha256Digest::from_bytes(h.sha256(&self.canonical_bytes()?)))
    }
}
