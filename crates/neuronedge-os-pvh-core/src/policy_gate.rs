//! Evaluation only. Client-supplied grants confer no dispatch authority.
use crate::vault::Handle;
use crate::{infer_hook, Live, PvhError};
use alloc::{format, string::String, vec, vec::Vec};
use neuronedge_os_crypto_nostd::{NoStdEd25519Verifier, NoStdHasher};
use neuronedge_os_crypto_traits::{Csprng, Ed25519Verifier, Hasher};
use neuronedge_os_policy::*;
use neuronedge_os_receipts::*;
use neuronedge_os_types::*;
use serde::Deserialize;
use serde_json::{json, Value};

// A local checkpoint cannot prevent rollback. Never enable side effects here.
pub(crate) const SCOPE: &str = "local_appliance_only_no_anti_rollback";
const MAX_STORED_RECEIPTS: usize = 256;
/// Authenticated payload, separate from its client envelope.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PvhGrantRequest {
    signed_grant: SignedGrant,
    action_request: Action,
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedGrant {
    grant_id: String,
    tenant_id: String,
    subject: String,
    allowed_resources: Vec<String>,
    max_cost_micro_units: u64,
    expires_at_unix: u64,
    allowed_action_kind: String,
    #[serde(default)]
    issuer_sig_hex: String,
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Action {
    action_id: String,
    tenant_id: String,
    subject: String,
    action_kind: String,
    resource: String,
    requested_cost_micro_units: u64,
    data_class: String,
}
/// Lengths and resource count are u32 BE. Numeric fields are length-prefixed u64 BE.
pub fn grant_message(value: Value) -> Result<Vec<u8>, PvhError> {
    let g: SignedGrant = serde_json::from_value(value).map_err(|_| PvhError::Request)?;
    Ok(g.message())
}
impl SignedGrant {
    fn message(&self) -> Vec<u8> {
        fn field(out: &mut Vec<u8>, bytes: &[u8]) {
            out.extend((bytes.len() as u32).to_be_bytes());
            out.extend(bytes);
        }
        let mut out = b"neuronedge-os:pvh:grant:v1\0".to_vec();
        for v in [&self.grant_id, &self.tenant_id, &self.subject] {
            field(&mut out, v.as_bytes())
        }
        out.extend((self.allowed_resources.len() as u32).to_be_bytes());
        for v in &self.allowed_resources {
            field(&mut out, v.as_bytes())
        }
        field(&mut out, &self.max_cost_micro_units.to_be_bytes());
        field(&mut out, &self.expires_at_unix.to_be_bytes());
        field(&mut out, self.allowed_action_kind.as_bytes());
        out
    }
}
fn hash(data: &[u8]) -> Sha256Digest {
    Sha256Digest::from_bytes(NoStdHasher.sha256(data))
}
pub(crate) fn timestamp(seconds: u64) -> Result<TimestampMs, PvhError> {
    Ok(TimestampMs::new(
        seconds.checked_mul(1000).ok_or(PvhError::Request)?,
    )?)
}
impl Action {
    fn read(
        &self,
        grant: &SignedGrant,
        now: TimestampMs,
        digest: Sha256Digest,
    ) -> Result<bool, PvhError> {
        let class = match self.data_class.as_str() {
            "public" => DataClass::Public,
            "internal" => DataClass::Internal,
            "confidential" => DataClass::Confidential,
            "restricted" => DataClass::Restricted,
            "local_only" => DataClass::LocalOnly,
            _ => return Err(PvhError::Request),
        };
        let cost = |v| BudgetValues::new([(BudgetUnit::MICRO_UNITS, v)]);
        // The wire expiry is inclusive in whole seconds. Policy expiry is exclusive.
        let expires_at = timestamp(
            grant
                .expires_at_unix
                .checked_add(1)
                .ok_or(PvhError::Request)?,
        )?;
        let r = ImmutableActionRecord {
            tenant_id: TenantId::parse(&self.tenant_id)?,
            operator_role: "reader".into(),
            session_id: SessionId::parse(&format!(
                "sess_{}",
                hex::encode(&digest.as_bytes()[..16])
            ))?,
            caller_subject: self.subject.clone(),
            grant_id: GrantId::parse(&grant.grant_id)?,
            grant_version: 1,
            grant_digest: hash(&grant.message()),
            policy_version: 1,
            policy_digest: hash(b"pvh-v0.3:local-read"),
            expires_at,
            single_use_nonce: self.action_id.clone(),
            cost_ceiling: cost(grant.max_cost_micro_units)?,
            action_id: ActionId::parse(&self.action_id)?,
            destination: EndpointId::parse("pvh")?,
            method: "read".into(),
            route: self.resource.clone(),
            payload_digest: digest,
            credential_version: 1,
            credential_ref_digest: None,
            credential_scope: CredentialScope::None,
            data_class: class,
        };
        let g = Grant {
            version: 1,
            digest: r.grant_digest,
            id: r.grant_id.clone(),
            tenant_id: TenantId::parse(&grant.tenant_id)?,
            subject: grant.subject.clone(),
            expires_at,
            operations: vec![AllowedOperation {
                recipient_trust: RecipientTrust::Trusted,
                destination: r.destination.clone(),
                method: r.method.clone(),
                route: self.resource.clone(),
                remote: false,
            }],
            authority_source: AuthoritySource::Local,
            requires_hardware_approval: false,
        };
        let context = ActionRequest {
            session_tenant: r.tenant_id.clone(),
            approval_tenant: None,
            caller_subject: self.subject.clone(),
            worst_case: Some(cost(self.requested_cost_micro_units)?),
            local_policy_allows: true,
            imported_online_allow: None,
            now_ms: now,
            attestation: None,
            active_channel_key_digest: None,
            expected_owner: None,
            expected_workload_digest: None,
            expected_fresh_nonce: None,
        };
        infer_hook::local(class, now, 1)?;
        Ok(matches!(
            evaluate_action(&g, &r, &context, &Default::default(), &NoStdHasher),
            EvaluationOutcome::Allow(_)
        ))
    }

    fn reason(&self, g: &SignedGrant, now: TimestampMs, digest: Sha256Digest) -> &'static str {
        if self.action_kind != "read" || g.allowed_action_kind != "read" {
            "denied_no_durable_ledger"
        } else if self.tenant_id != g.tenant_id {
            "TenantMismatch"
        } else if self.subject != g.subject || self.subject.is_empty() {
            "SubjectMismatch"
        } else if now.get() / 1000 > g.expires_at_unix {
            "Expired"
        } else if self.resource.is_empty() || !g.allowed_resources.contains(&self.resource) {
            "ResourceNotAllowed"
        } else if self.requested_cost_micro_units > g.max_cost_micro_units {
            "ExceedsApprovedCeiling"
        } else if self.read(g, now, digest) == Ok(true) {
            "allowed"
        } else {
            "policy_denied"
        }
    }
}
pub(crate) struct Ledger {
    node: Handle,
    checkpoint: Handle,
    ledger: LedgerId,
    epoch: DatabaseEpoch,
    head: Option<CheckpointAnchor>,
    entries: Vec<Value>,
    latest: Value,
}
impl Ledger {
    pub(crate) fn new(node: Handle, checkpoint: Handle, nonce: &str) -> Result<Self, PvhError> {
        Ok(Self {
            node,
            checkpoint,
            ledger: LedgerId::parse(&format!("ldg_{nonce}"))?,
            epoch: DatabaseEpoch::parse(&format!("ep_{nonce}"))?,
            head: None,
            entries: Vec::new(),
            latest: Value::Null,
        })
    }
    pub(crate) fn count(&self) -> u64 {
        self.head.map_or(0, |h| h.seq)
    }
}
impl Live {
    pub(crate) fn export(&self) -> Value {
        json!({"entries":self.ledger.entries,"checkpoint":self.ledger.latest,"checkpoint_scope":SCOPE,
        "node_pubkey_hex":self.summary["node_pubkey_hex"],"checkpoint_pubkey_hex":self.summary["checkpoint_pubkey_hex"]})
    }
    pub(crate) fn evaluate(
        &mut self,
        r: PvhGrantRequest,
        request: Sha256Digest,
        now: TimestampMs,
    ) -> Result<Value, PvhError> {
        if self.ledger.entries.len() >= MAX_STORED_RECEIPTS {
            return Ok(
                json!({"decision":"deny","reason":"receipt_log_full","request_digest_hex":hex::encode(request.as_bytes())}),
            );
        }
        let g = r.signed_grant;
        let r = r.action_request;
        let mut sig = [0; 64];
        let reason = if hex::decode_to_slice(&g.issuer_sig_hex, &mut sig).is_err()
            || NoStdEd25519Verifier
                .verify(&self.pins.issuer, &g.message(), &sig)
                .is_err()
        {
            "invalid_grant_signature"
        } else {
            r.reason(&g, now, request)
        };
        let decision = if reason == "allowed" { "allow" } else { "deny" };
        let payload_digest = hash(
            &object([
                ("domain", "pvh.grant.v1".into()),
                ("request", request.into()),
                ("decision", decision.into()),
                ("reason", reason.into()),
            ])
            .canonical_bytes()?,
        );
        // Invalid action IDs cannot appear in a typed receipt. Bind a rejection ID
        // to the exact malformed request, and retain the original in its digest.
        let action_id = match ActionId::parse(&r.action_id) {
            Ok(id) => id,
            Err(_) => ActionId::parse(&format!("act_{}", hex::encode(&request.as_bytes()[..16])))?,
        };
        let l = &mut self.ledger;
        let zero = Sha256Digest::from_bytes([0; 32]);
        let seq = l.count().checked_add(1).ok_or(PvhError::Receipt)?;
        let e = ReceiptEntry {
            seq,
            ledger_id: l.ledger.clone(),
            database_epoch: l.epoch.clone(),
            action_id,
            kind: ReceiptKind::IntentRecorded,
            timestamp_ms: now,
            payload_digest,
            consumed_nonce: None,
            prev_hash: l.head.map_or(zero, |h| h.head_hash),
            entry_hash: zero,
            signer_key_id: String::new(),
            signature: [0; 64],
        }
        .sign(&NoStdHasher, &l.node)?;
        // Intent-only entries never change live nonce or reservation sets.
        let (a, b) = state_roots(&[], None, &NoStdHasher);
        let mut challenge = [0; 32];
        self.gate.fill_bytes(&mut challenge)?;
        let c = ExternalCheckpoint {
            ledger_id: l.ledger.clone(),
            database_epoch: l.epoch.clone(),
            confirmed_seq: seq,
            head_hash: e.entry_hash,
            previous_confirmed: None,
            consumed_approvals_digest: a,
            active_reservations_digest: b,
            checkpointed_at: now,
            checkpoint_key_id: String::new(),
            sink_challenge: challenge,
            epoch_link: None,
            signature: [0; 64],
        }
        .sign(l.head, &NoStdHasher, &l.checkpoint)?;
        let hex_digest = |d: Sha256Digest| hex::encode(d.as_bytes());
        let previous = l
            .head
            .map(|h| json!({"seq":h.seq,"head_hash":hex_digest(h.head_hash)}));
        l.head = Some(CheckpointAnchor {
            seq,
            head_hash: e.entry_hash,
        });
        let response = json!({
            "decision": decision,
            "reason": reason,
            "node_pubkey_hex": self.summary["node_pubkey_hex"],
            "checkpoint_pubkey_hex": self.summary["checkpoint_pubkey_hex"],
            "checkpoint_scope": SCOPE,"tenant_id":r.tenant_id,"request_digest_hex":hex_digest(request),
            "receipt_entry": {
                "seq": seq,
                "ledger_id": e.ledger_id,
                "database_epoch": e.database_epoch,
                "action_id": e.action_id,
                "kind": "intent_recorded",
                "timestamp_ms": now.get(),
                "payload_digest": hex_digest(payload_digest),
                "consumed_nonce": null,
                "prev_hash": hex_digest(e.prev_hash),
                "entry_hash": hex_digest(e.entry_hash),
                "signer_key_id": e.signer_key_id,
                "signature": hex::encode(e.signature)
            },
            "checkpoint": {
                "ledger_id": c.ledger_id,
                "database_epoch": c.database_epoch,
                "confirmed_seq": seq,
                "head_hash": hex_digest(c.head_hash),
                "previous_confirmed": previous,
                "consumed_approvals_digest": hex_digest(a),
                "active_reservations_digest": hex_digest(b),
                "checkpointed_at": now.get(),
                "checkpoint_key_id": c.checkpoint_key_id,
                "sink_challenge": hex::encode(challenge),
                "epoch_link": null,
                "signature": hex::encode(c.signature)
            }
        });
        l.entries.push(response["receipt_entry"].clone());
        l.latest = response["checkpoint"].clone();
        Ok(response)
    }
}
