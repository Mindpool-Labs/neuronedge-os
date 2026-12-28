use crate::{
    valid, GrantIssuanceRecord, ImmutableActionRecord,
    PolicyError::{self, *},
};
use alloc::{
    collections::{BTreeMap, BTreeSet},
    string::String,
};
use neuronedge_os_crypto_traits::*;
use neuronedge_os_types::{ActionId, BudgetValues, SessionId, Sha256Digest, TenantId, TimestampMs};
/// Trusted enrollment and persisted counter for a credential.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OperatorKey {
    /// Public key pinned at enrollment.
    pub enrolled_public_key: alloc::vec::Vec<u8>,
    /// subject.
    pub subject: String,
    /// role.
    pub role: String,
    /// policy.
    pub policy: HardwareKeyPolicy,
}

/// Trusted tenant session and operator enrollment state. Persist changes atomically with approval consumption.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApprovalContext {
    /// tenant id.
    pub tenant_id: TenantId,
    /// session id.
    pub session_id: SessionId,
    /// caller subject.
    pub caller_subject: String,
    /// approver subject.
    pub approver_subject: String,
    /// keys.
    pub keys: BTreeMap<String, OperatorKey>,
    /// consumed nonces.
    pub consumed_nonces: BTreeSet<String>,
    /// now ms.
    pub now_ms: TimestampMs,
}

struct Scope<'a> {
    tenant: &'a TenantId,
    session: &'a SessionId,
    caller: &'a str,
    role: &'a str,
    nonce: &'a str,
    expires: TimestampMs,
    digest: Sha256Digest,
}
/// Authenticated scope of an already consumed assertion.
#[derive(Debug, PartialEq, Eq)]
pub struct VerifiedApproval {
    action_id: ActionId,
    record_digest: Sha256Digest,
    cost_ceiling: BudgetValues,
    expires_at: TimestampMs,
}
impl VerifiedApproval {
    /// Authorized action.
    pub fn action_id(&self) -> &ActionId {
        &self.action_id
    }
    /// Signed immutable record.
    pub fn record_digest(&self) -> Sha256Digest {
        self.record_digest
    }
    /// Approved maximum per unit.
    pub fn cost_ceiling(&self) -> &BudgetValues {
        &self.cost_ceiling
    }
    /// Exclusive expiry.
    pub fn expires_at(&self) -> TimestampMs {
        self.expires_at
    }
}
/// Verify and consume the signed action approval once.
pub fn verify_action_approval(
    r: &ImmutableActionRecord,
    a: &HardwareKeyAssertion,
    c: &mut ApprovalContext,
    h: &dyn Hasher,
    v: &dyn HardwareKeyVerifier,
) -> Result<VerifiedApproval, PolicyError> {
    let digest = r.digest(h)?;
    verify(
        Scope {
            tenant: &r.tenant_id,
            session: &r.session_id,
            caller: &r.caller_subject,
            role: &r.operator_role,
            nonce: &r.single_use_nonce,
            expires: r.expires_at,
            digest,
        },
        a,
        c,
        v,
    )?;
    Ok(VerifiedApproval {
        action_id: r.action_id.clone(),
        record_digest: digest,
        cost_ceiling: r.cost_ceiling.clone(),
        expires_at: r.expires_at,
    })
}
/// Verify and consume the signed grant issuance once.
pub fn verify_grant_issuance(
    r: &GrantIssuanceRecord,
    a: &HardwareKeyAssertion,
    c: &mut ApprovalContext,
    h: &dyn Hasher,
    v: &dyn HardwareKeyVerifier,
) -> Result<(), PolicyError> {
    if r.grantee_subject == c.approver_subject {
        return Err(RoleConflict);
    }
    verify(
        Scope {
            tenant: &r.tenant_id,
            session: &r.session_id,
            caller: &r.caller_subject,
            role: &r.operator_role,
            nonce: &r.single_use_nonce,
            expires: r.expires_at,
            digest: r.digest(h)?,
        },
        a,
        c,
        v,
    )
}
fn verify(
    s: Scope<'_>,
    a: &HardwareKeyAssertion,
    c: &mut ApprovalContext,
    v: &dyn HardwareKeyVerifier,
) -> Result<(), PolicyError> {
    if s.tenant != &c.tenant_id || s.session != &c.session_id {
        return Err(TenantMismatch);
    }
    if c.now_ms >= s.expires {
        return Err(Expired);
    }
    if !valid(&c.approver_subject) || s.caller != c.caller_subject || c.approver_subject == s.caller
    {
        return Err(RoleConflict);
    }
    if c.consumed_nonces.contains(s.nonce) {
        return Err(Replay);
    }
    let key = c.keys.get_mut(&a.credential_id).ok_or(InvalidAssertion)?;
    let flags = WEBAUTHN_FLAG_UP | WEBAUTHN_FLAG_UV;
    let header = a
        .authenticator_data
        .first_chunk::<37>()
        .ok_or(InvalidAssertion)?;
    let count = u32::from_be_bytes([header[33], header[34], header[35], header[36]]);
    let previous = key.policy.min_sign_count_exclusive;
    let counterless = key.policy.allow_zero_counter && previous == 0 && count == 0;
    if !valid(&a.credential_id)
        || key.enrolled_public_key.is_empty()
        || header[..32] != a.rp_id_hash
        || header[32] != a.flags
        || count != a.sign_count
        || key.subject != c.approver_subject
        || key.role != s.role
        || a.flags & flags != flags
        || a.rp_id_hash != key.policy.expected_rp_id_hash
        || &a.challenge != s.digest.as_bytes()
        || (!counterless && count <= previous)
        || [&a.authenticator_data, &a.client_data_json, &a.signature]
            .iter()
            .any(|b| b.is_empty() || b.len() > 65536)
    {
        return Err(InvalidAssertion);
    }
    let mut p = key.policy.clone();
    p.require_user_verified = true;
    v.verify_assertion(a, s.digest.as_bytes(), &p, &key.enrolled_public_key)
        .map_err(|_| InvalidAssertion)?;
    key.policy.min_sign_count_exclusive = a.sign_count;
    c.consumed_nonces.insert(s.nonce.into());
    Ok(())
}
