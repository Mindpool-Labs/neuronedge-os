use crate::*;
use alloc::{string::String, vec::Vec};
use neuronedge_os_crypto_traits::Hasher;
use neuronedge_os_types::*;
/// Physical custody of the execution environment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SupplyLocation {
    /// On-device execution.
    Local,
    /// Named deployment under a specific owner.
    Remote {
        /// Account controlling the deployment.
        owner: String,
        /// Deployment within this account.
        deployment_id: String,
    },
}
pub use neuronedge_os_types::AttestationBinding;
/// A trusted provider must authenticate the evidence and all claims against
/// configured attestation roots, including the deployment identifier.
pub trait AttestationVerifier {
    /// Verify the canonical claims digest against the signed evidence.
    fn verify(&self, digest: &[u8; 32], evidence: &[u8]) -> bool;
}
/// Inventory from the trusted transport and capacity monitor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SupplyEndpoint {
    /// id.
    pub id: EndpointId,
    /// location.
    pub location: SupplyLocation,
    /// protocol.
    pub protocol: Protocol,
    /// available.
    pub available: bool,
    /// quality bps.
    pub quality_bps: u16,
    /// cost micro usd.
    pub cost_micro_usd: Option<u64>,
    /// active channel key digest.
    pub active_channel_key_digest: Option<Sha256Digest>,
    /// attestation.
    pub attestation: Option<AttestationBinding>,
    /// evidence.
    pub evidence: Vec<u8>,
}

/// Exact remote allowance with a pinned workload measurement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemoteRule {
    /// owner.
    pub owner: String,
    /// deployment id.
    pub deployment_id: String,
    /// data class.
    pub data_class: DataClass,
    /// workload digest.
    pub workload_digest: Sha256Digest,
}

/// Local policy. An empty rule set denies all remote endpoints.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CustodyPolicy {
    /// remote rules.
    pub remote_rules: Vec<RemoteRule>,
}

/// Trusted local context and a validated protocol request.
#[derive(Clone, Debug)]
pub struct PlacementInput {
    /// Content-free request.
    pub request: PlacementRequestV1,
    /// Classification from local policy.
    pub data_class: DataClass,
    /// Minimum quality in basis points.
    pub floor_bps: u16,
    /// Trusted evaluation time.
    pub now_ms: TimestampMs,
    /// Fresh transport challenge.
    pub fresh_nonce: Sha256Digest,
    /// Identifiers supplied by the decision journal.
    pub decision_id: Sha256Digest,
    /// Digest of effective policy.
    pub policy_digest: Sha256Digest,
    /// Digest of the supply registry.
    pub registry_digest: Sha256Digest,
}
/// Stateless advisory placement.
#[derive(Debug)]
pub struct PlacementEngine;
fn allowed(
    e: &SupplyEndpoint,
    r: &PlacementInput,
    p: &CustodyPolicy,
    h: &dyn Hasher,
    v: &dyn AttestationVerifier,
) -> bool {
    let SupplyLocation::Remote {
        owner,
        deployment_id,
    } = &e.location
    else {
        return true;
    };
    if !r.data_class.allows_remote_egress()
        || [owner, deployment_id]
            .iter()
            .any(|s| s.trim().is_empty() || s.len() > 128)
    {
        return false;
    }
    let Some(rule) = p.remote_rules.iter().find(|a| {
        &a.owner == owner && &a.deployment_id == deployment_id && a.data_class == r.data_class
    }) else {
        return false;
    };
    if !r.data_class.requires_attested_channel() {
        return true;
    }
    let Some(a) = &e.attestation else {
        return false;
    };
    a.endpoint_id == e.id
        && &a.deployment_owner == owner
        && a.workload_digest == rule.workload_digest
        && a.fresh_nonce == r.fresh_nonce
        && a.attested_at_ms <= r.now_ms
        && r.now_ms < a.expires_at_ms
        && Some(a.bound_channel_key_digest) == e.active_channel_key_digest
        && !e.evidence.is_empty()
        && e.evidence.len() <= 65536
        && a.canonical_bytes(deployment_id)
            .is_ok_and(|d| v.verify(&h.sha256(&d), &e.evidence))
}
impl PlacementEngine {
    /// Filter by custody before capacity, quality and cost. Reject ambiguous inventory.
    pub fn evaluate(
        r: &PlacementInput,
        supply: &[SupplyEndpoint],
        p: &CustodyPolicy,
        h: &dyn Hasher,
        v: &dyn AttestationVerifier,
    ) -> PlacementResponseV1 {
        use UnplaceableReason::*;
        let mut feasible = Vec::new();
        let mut select = || {
            let mut ids = alloc::collections::BTreeSet::new();
            if r.request.validate().is_err()
                || r.floor_bps > 10000
                || supply.len() > 4096
                || p.remote_rules.len() > 4096
                || supply.iter().any(|e| !ids.insert(&e.id))
            {
                return Err(NoPolicyFeasibleSupply);
            }
            let mut reason = NoPolicyFeasibleSupply;
            let mut best = None;
            for e in supply {
                if !allowed(e, r, p, h, v) || e.protocol != r.request.protocol {
                    continue;
                }
                feasible.push(e.id.clone());
                if reason == NoPolicyFeasibleSupply {
                    reason = NoAvailableSupply
                }
                if !e.available {
                    continue;
                }
                if reason == NoAvailableSupply {
                    reason = NoSupplyClearsFloor
                }
                if e.quality_bps > 10000 || e.quality_bps < r.floor_bps {
                    continue;
                }
                reason = NoModeledCost;
                if let Some(cost) = e.cost_micro_usd.filter(|c| *c <= MAX_SAFE_INT) {
                    let candidate = (cost, &e.id);
                    if best.is_none_or(|b| candidate < b) {
                        best = Some(candidate)
                    }
                }
            }
            best.map(|(cost, id)| (cost, id.clone())).ok_or(reason)
        };
        let choice = select();
        feasible.sort();
        let selected_attestation = choice
            .as_ref()
            .ok()
            .and_then(|(_, id)| supply.iter().find(|e| &e.id == id))
            .filter(|e| {
                matches!(e.location, SupplyLocation::Remote { .. })
                    && r.data_class.requires_attested_channel()
            })
            .and_then(|e| e.attestation.as_ref())
            .map(|a| AttestationChannelSummary {
                endpoint_id: a.endpoint_id.clone(),
                bound_channel_key_digest: a.bound_channel_key_digest,
                fresh_nonce: a.fresh_nonce,
                expires_at_ms: a.expires_at_ms,
            });
        PlacementResponseV1 {
            selected_attestation,
            schema_version: 1,
            decision_id: r.decision_id,
            policy_digest: r.policy_digest,
            registry_digest: r.registry_digest,
            task_class: r
                .request
                .declared_task_class
                .unwrap_or(TaskClass::Unclassified),
            floor_bps: r.floor_bps,
            feasible_supply_ids: feasible,
            recommended_supply_id: choice.as_ref().ok().map(|(_, id)| id.clone()),
            recommended_est_cost_micro_usd: choice.as_ref().ok().map(|(cost, _)| *cost),
            unplaceable_reason: choice.err(),
            stage_decision: None,
            authority: AuthorityKind::AdvisoryOnly,
        }
    }
}
