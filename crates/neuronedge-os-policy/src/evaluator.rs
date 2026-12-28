use alloc::{collections::BTreeSet, string::String, vec::Vec};
use neuronedge_os_types::*;
/// Origin of the grant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthoritySource {
    /// Local.
    Local,
    /// Imported Control Plane.
    ImportedControlPlane,
}

/// Recipient custody status.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecipientTrust {
    /// Trusted.
    Trusted,
    /// Untrusted.
    Untrusted,
}

/// Maximum credential reuse.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CredentialScope {
    /// None.
    None,
    /// Single Use Operation.
    SingleUseOperationScoped,
    /// Reusable.
    Reusable,
}

/// One allowed combination of destination, method and route.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AllowedOperation {
    /// Custody from the verified grant.
    pub recipient_trust: RecipientTrust,
    /// destination.
    pub destination: EndpointId,
    /// method.
    pub method: String,
    /// route.
    pub route: String,
    /// remote.
    pub remote: bool,
}

/// Locally validated authority.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Grant {
    /// Issued version.
    pub version: u64,
    /// Digest of the authenticated grant.
    pub digest: Sha256Digest,
    /// id.
    pub id: GrantId,
    /// tenant id.
    pub tenant_id: TenantId,
    /// subject.
    pub subject: String,
    /// expires at.
    pub expires_at: TimestampMs,
    /// operations.
    pub operations: Vec<AllowedOperation>,
    /// authority source.
    pub authority_source: AuthoritySource,
    /// requires hardware approval.
    pub requires_hardware_approval: bool,
}

/// Authenticated online decision for a single imported action.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportedOnlineAllow {
    /// Canonical action digest authenticated by the online authority.
    pub record_digest: Sha256Digest,
    /// Confirmed grant.
    pub grant_id: GrantId,
    /// Confirmed action.
    pub action_id: ActionId,
    /// Action nonce.
    pub nonce: String,
    /// Time of confirmation.
    pub confirmed_at_ms: TimestampMs,
    /// Exclusive expiry.
    pub expires_at_ms: TimestampMs,
}
/// Trusted local session and transport inputs, separate from the signed action.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActionRequest<'a> {
    /// Authenticated session tenant.
    pub session_tenant: TenantId,
    /// Tenant of any presented approval.
    pub approval_tenant: Option<TenantId>,
    /// Authenticated principal.
    pub caller_subject: String,
    /// Current independent price quote.
    pub worst_case: Option<BudgetValues>,
    /// Local policy decision.
    pub local_policy_allows: bool,
    /// Authenticated confirmation for imported grants.
    pub imported_online_allow: Option<ImportedOnlineAllow>,
    /// Trusted clock.
    pub now_ms: TimestampMs,
    /// Authenticated claims from the evidence verifier.
    pub attestation: Option<&'a AttestationBinding>,
    /// Key measured on the actual connection.
    pub active_channel_key_digest: Option<Sha256Digest>,
    /// Owner pinned by local policy.
    pub expected_owner: Option<&'a str>,
    /// Workload pinned by local custody policy.
    pub expected_workload_digest: Option<Sha256Digest>,
    /// Fresh challenge issued for this connection.
    pub expected_fresh_nonce: Option<Sha256Digest>,
}
/// Locally revoked grant IDs.
pub type RevocationSet = BTreeSet<GrantId>;
/// Decisive local rejection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DenyReason {
    /// The record does not bind the current authority.
    InvalidRecord,
    /// Remote transport is not bound to current attestation.
    AttestationMismatchOrMissing,
    /// Revoked.
    Revoked,
    /// Local Policy.
    LocalPolicy,
    /// Tenant Mismatch.
    TenantMismatch,
    /// Expired.
    Expired,
    /// Operation.
    Operation,
    /// Credential.
    Credential,
    /// Egress.
    Egress,
    /// Price Unknown.
    PriceUnknown,
    /// Stale Authority.
    StaleAuthority,
    /// Subject.
    Subject,
}

/// Evaluated limits for one action. Only the evaluator or a verified approval can authorize a hold.
#[derive(Debug, PartialEq, Eq)]
pub struct ReservationAuthorization {
    action_id: ActionId,
    record_digest: Sha256Digest,
    cost_ceiling: BudgetValues,
    expires_at: TimestampMs,
}
impl ReservationAuthorization {
    /// Action covered by this decision.
    pub fn action_id(&self) -> &ActionId {
        &self.action_id
    }
    /// Digest of the evaluated immutable record.
    pub fn record_digest(&self) -> Sha256Digest {
        self.record_digest
    }
    /// Maximum cost in each authorized unit.
    pub fn cost_ceiling(&self) -> &BudgetValues {
        &self.cost_ceiling
    }
    /// Exclusive deadline for reservation.
    pub fn expires_at(&self) -> TimestampMs {
        self.expires_at
    }
}
/// Evaluated limits that still require hardware approval.
#[derive(Debug, PartialEq, Eq)]
pub struct PendingApproval(ReservationAuthorization);
impl PendingApproval {
    /// Consume this decision only with approval for the same unexpired record.
    pub fn authorize(
        self,
        approval: &crate::VerifiedApproval,
        now_ms: TimestampMs,
    ) -> Result<ReservationAuthorization, crate::PolicyError> {
        let mut auth = self.0;
        if approval.action_id() != auth.action_id()
            || approval.record_digest() != auth.record_digest()
            || approval.cost_ceiling() != auth.cost_ceiling()
        {
            return Err(crate::PolicyError::InvalidAssertion);
        }
        auth.expires_at = auth.expires_at.min(approval.expires_at());
        if now_ms >= auth.expires_at {
            return Err(crate::PolicyError::Expired);
        }
        Ok(auth)
    }
}
/// Grant decision before budget and checkpoint checks.
#[derive(Debug, PartialEq, Eq)]
pub enum EvaluationOutcome {
    /// Allow.
    Allow(ReservationAuthorization),
    /// Require Hardware Approval.
    RequireHardwareApproval(PendingApproval),
    /// Refused by local checks.
    Deny(DenyReason),
}

/// Evaluate against trusted local policy, before dispatch.
pub fn evaluate_action(
    g: &Grant,
    r: &crate::ImmutableActionRecord,
    c: &ActionRequest<'_>,
    revoked: &RevocationSet,
    hasher: &dyn neuronedge_os_crypto_traits::Hasher,
) -> EvaluationOutcome {
    use DenyReason::*;
    use EvaluationOutcome::*;
    if revoked.contains(&g.id) {
        return Deny(Revoked);
    }
    if !c.local_policy_allows {
        return Deny(LocalPolicy);
    }
    if g.tenant_id != r.tenant_id
        || c.session_tenant != r.tenant_id
        || c.approval_tenant
            .as_ref()
            .is_some_and(|t| t != &r.tenant_id)
    {
        return Deny(TenantMismatch);
    }
    if g.subject != r.caller_subject || c.caller_subject != r.caller_subject {
        return Deny(Subject);
    }
    if c.now_ms >= g.expires_at || c.now_ms >= r.expires_at {
        return Deny(Expired);
    }
    if g.id != r.grant_id || g.version != r.grant_version || g.digest != r.grant_digest {
        return Deny(InvalidRecord);
    }
    let Ok(digest) = r.digest(hasher) else {
        return Deny(InvalidRecord);
    };
    if g.operations.len() > 4096 {
        return Deny(Operation);
    }
    let mut matches = g.operations.iter().filter(|op| {
        op.destination == r.destination && op.method == r.method && op.route == r.route
    });
    let Some(op) = matches.next() else {
        return Deny(Operation);
    };
    if matches.next().is_some() {
        return Deny(Operation);
    }
    if op.recipient_trust == RecipientTrust::Untrusted
        && r.credential_scope == CredentialScope::Reusable
    {
        return Deny(Credential);
    }
    if op.remote && !r.data_class.allows_remote_egress() {
        return Deny(Egress);
    }
    let mut expires_at = r.expires_at.min(g.expires_at);
    if op.remote && r.data_class.requires_attested_channel() {
        let Some(attestation) = c.attestation.filter(|a| {
            a.endpoint_id == r.destination
                && a.attested_at_ms <= c.now_ms
                && c.now_ms < a.expires_at_ms
                && crate::valid(&a.deployment_owner)
                && c.expected_workload_digest == Some(a.workload_digest)
                && c.expected_fresh_nonce == Some(a.fresh_nonce)
                && c.expected_owner == Some(a.deployment_owner.as_str())
                && c.active_channel_key_digest == Some(a.bound_channel_key_digest)
        }) else {
            return Deny(AttestationMismatchOrMissing);
        };
        expires_at = expires_at.min(attestation.expires_at_ms);
    }
    if g.authority_source == AuthoritySource::ImportedControlPlane {
        let Some(online) = c.imported_online_allow.as_ref().filter(|a| {
            a.record_digest == digest
                && a.grant_id == g.id
                && a.action_id == r.action_id
                && a.nonce == r.single_use_nonce
                && a.confirmed_at_ms <= c.now_ms
                && c.now_ms < a.expires_at_ms
        }) else {
            return Deny(StaleAuthority);
        };
        expires_at = expires_at.min(online.expires_at_ms);
    }
    if c.worst_case
        .as_ref()
        .is_none_or(|w| w.is_empty() || r.cost_ceiling.checked_sub(w).is_err())
    {
        return Deny(PriceUnknown);
    }
    let auth = ReservationAuthorization {
        action_id: r.action_id.clone(),
        record_digest: digest,
        cost_ceiling: r.cost_ceiling.clone(),
        expires_at,
    };
    if g.requires_hardware_approval {
        RequireHardwareApproval(PendingApproval(auth))
    } else {
        Allow(auth)
    }
}
/// Metadata authenticated by a pinned pack signer.
#[derive(Debug)]
pub struct VerifiedCapabilityPack(CapabilityPackManifest);
impl VerifiedCapabilityPack {
    /// Borrow the authenticated manifest.
    pub fn manifest(&self) -> &CapabilityPackManifest {
        &self.0
    }
}
/// Verify the entire canonical manifest against the configured signer.
pub fn verify_capability_pack(
    m: CapabilityPackManifest,
    key_id: &str,
    public_key: &[u8; 32],
    v: &dyn neuronedge_os_crypto_traits::Ed25519Verifier,
) -> Result<VerifiedCapabilityPack, crate::PolicyError> {
    use crate::PolicyError::InvalidAssertion;
    let bytes = m.signing_bytes()?;
    if m.signer_key_id() != key_id {
        return Err(InvalidAssertion);
    }
    let mut sig = [0; 64];
    for (byte, pair) in sig
        .iter_mut()
        .zip(m.ed25519_sig_hex().as_bytes().as_chunks::<2>().0)
    {
        *byte = u8::from_str_radix(
            core::str::from_utf8(pair).map_err(|_| InvalidAssertion)?,
            16,
        )
        .map_err(|_| InvalidAssertion)?;
    }
    v.verify(public_key, &bytes, &sig)
        .map_err(|_| InvalidAssertion)?;
    Ok(VerifiedCapabilityPack(m))
}
