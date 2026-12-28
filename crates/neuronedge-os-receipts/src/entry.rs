use crate::*;
use alloc::string::String;
use neuronedge_os_crypto_traits::{Ed25519Signer, Ed25519Verifier, Hasher};
use neuronedge_os_types::*;
/// Append-only event type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReceiptKind {
    /// Consumption of a grant issuance nonce under its own issuance action ID.
    GrantIssued,
    /// Intent Recorded.
    IntentRecorded,
    /// Budget Reserved.
    BudgetReserved,
    /// Approval Consumed.
    ApprovalConsumed,
    /// Dispatch Started.
    DispatchStarted,
    /// Measured settlement releases the hold.
    DispatchOutcomeKnown,
    /// Ambiguous outcome retains the hold until reconciliation.
    DispatchOutcomeUnknown,
    /// Reconciled.
    Reconciled,
    /// Revoked.
    Revoked,
}

impl ReceiptKind {
    pub(crate) fn wire(self) -> &'static str {
        match self {
            Self::GrantIssued => "grant_issued",
            Self::IntentRecorded => "intent_recorded",
            Self::BudgetReserved => "budget_reserved",
            Self::ApprovalConsumed => "approval_consumed",
            Self::DispatchStarted => "dispatch_started",
            Self::DispatchOutcomeKnown => "dispatch_outcome_known",
            Self::DispatchOutcomeUnknown => "dispatch_outcome_unknown",
            Self::Reconciled => "reconciled",
            Self::Revoked => "revoked",
        }
    }
}
/// Signed ledger event.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReceiptEntry {
    /// seq.
    pub seq: u64,
    /// ledger id.
    pub ledger_id: LedgerId,
    /// database epoch.
    pub database_epoch: DatabaseEpoch,
    /// action id.
    pub action_id: ActionId,
    /// kind.
    pub kind: ReceiptKind,
    /// timestamp ms.
    pub timestamp_ms: TimestampMs,
    /// payload digest.
    pub payload_digest: Sha256Digest,
    /// Exact policy nonce, required only for grant issuance and approval consumption.
    pub consumed_nonce: Option<String>,
    /// prev hash.
    pub prev_hash: Sha256Digest,
    /// entry hash.
    pub entry_hash: Sha256Digest,
    /// signer key id.
    pub signer_key_id: String,
    /// signature.
    pub signature: [u8; 64],
}

impl ReceiptEntry {
    /// Recompute the hash without the derived hash and signature.
    pub fn compute_hash(&self, h: &dyn Hasher) -> Result<Sha256Digest, ReceiptError> {
        if self.seq == 0 || !key_valid(&self.signer_key_id) {
            return Err(ReceiptError::Invalid);
        }
        let nonce = canonical_nonce(Some(self.kind), self.consumed_nonce.as_deref())?;
        let b = object([
            ("domain", "neuronedge-os.receipt-entry.v1".into()),
            ("seq", self.seq.into()),
            ("ledger_id", self.ledger_id.as_str().into()),
            ("database_epoch", self.database_epoch.as_str().into()),
            ("action_id", self.action_id.as_str().into()),
            ("kind", self.kind.wire().into()),
            ("timestamp_ms", self.timestamp_ms.get().into()),
            ("payload_digest", self.payload_digest.into()),
            ("consumed_nonce", nonce),
            ("prev_hash", self.prev_hash.into()),
            ("signer_key_id", self.signer_key_id.as_str().into()),
        ])
        .canonical_bytes()?;
        Ok(Sha256Digest::from_bytes(h.sha256(&b)))
    }
    /// Bind the signer and sign the raw entry hash.
    pub fn sign(mut self, h: &dyn Hasher, s: &dyn Ed25519Signer) -> Result<Self, ReceiptError> {
        self.signer_key_id = s.key_id().into();
        self.entry_hash = self.compute_hash(h)?;
        self.signature = s.sign(self.entry_hash.as_bytes())?;
        Ok(self)
    }
    /// Verify hash and signature with the trusted writer key.
    pub fn verify(
        &self,
        pk: &[u8; 32],
        h: &dyn Hasher,
        v: &dyn Ed25519Verifier,
    ) -> Result<(), ReceiptError> {
        if self.compute_hash(h)? != self.entry_hash {
            return Err(ReceiptError::Invalid);
        }
        Ok(v.verify(pk, self.entry_hash.as_bytes(), &self.signature)?)
    }
}

pub(crate) fn canonical_nonce(
    kind: Option<ReceiptKind>,
    nonce: Option<&str>,
) -> Result<CanonicalValue, ReceiptError> {
    Ok(match (kind, nonce) {
        (Some(ReceiptKind::GrantIssued | ReceiptKind::ApprovalConsumed), Some(n))
            if !n.trim().is_empty() && n.len() <= 1024 =>
        {
            n.into()
        }
        (Some(ReceiptKind::GrantIssued | ReceiptKind::ApprovalConsumed), _) | (_, Some(_)) => {
            return Err(ReceiptError::Invalid)
        }
        (_, None) => CanonicalValue::Null,
    })
}
