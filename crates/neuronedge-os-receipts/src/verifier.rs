use crate::*;
use neuronedge_os_crypto_traits::{Ed25519Verifier, Hasher};
use neuronedge_os_types::*;
/// Offline verification outcome.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerificationStatus {
    /// Verified.
    Verified,
    /// Verified With Unconfirmed Suffix.
    VerifiedWithUnconfirmedSuffix,
    /// Rollback Detected.
    RollbackDetected,
    /// Broken chain structure, hash or writer signature.
    Tampered,
    /// Rejected evidence.
    Invalid(ReceiptError),
}

/// Offline chain coverage.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerificationReport {
    /// status.
    pub status: VerificationStatus,
    /// Confirmed sequence after full checkpoint validation.
    pub confirmed_checkpoint_seq: Option<u64>,
    /// Authenticated rollover link, present only after successful verification.
    pub epoch_link: Option<EpochLink>,
    /// Pinned key for the confirmed prefix.
    pub checkpoint_key_id: Option<alloc::string::String>,
    /// Length of the authenticated chain, zero on chain failure.
    pub verified_head_seq: u64,
    /// unconfirmed suffix count.
    pub unconfirmed_suffix_count: u64,
}

pub(crate) fn validate_chain(
    entries: &[impl Record],
    ledger: &LedgerId,
    epoch: &DatabaseEpoch,
    keys: TrustKeys<'_>,
    h: &dyn Hasher,
    v: &dyn Ed25519Verifier,
) -> Result<u64, ReceiptError> {
    let mut prev = Sha256Digest::from_bytes([0; 32]);
    let mut seq = 0u64;
    let mut version = 1;
    for record in entries {
        let e = record.view();
        seq = seq.checked_add(1).ok_or(ReceiptError::InvalidSequence)?;
        if e.version < version
            || e.seq != seq
            || e.prev_hash != prev
            || e.ledger_id != ledger
            || e.database_epoch != epoch
            || e.signer_key_id != keys.writer.id
        {
            return Err(ReceiptError::InvalidSequence);
        }
        version = e.version;
        record.authenticate(keys.writer.public_key, h, v)?;
        prev = e.entry_hash;
    }
    Ok(seq)
}
#[allow(clippy::too_many_arguments)]
pub(crate) fn validate_checkpoint(
    entries: &[impl Record],
    cp: &ExternalCheckpoint,
    expected_previous_confirmed: Option<&CheckpointAnchor>,
    expected_epoch_link: Option<&EpochLink>,
    carry_over_state: Option<&LiveStateIndex>,
    ledger: &LedgerId,
    epoch: &DatabaseEpoch,
    keys: TrustKeys<'_>,
    h: &dyn Hasher,
    v: &dyn Ed25519Verifier,
) -> Result<(), ReceiptError> {
    cp.verify_checkpoint(keys.checkpoint, keys.writer, h, v)?;
    if cp.epoch_link.as_ref() != expected_epoch_link {
        return Err(ReceiptError::EpochLinkMismatch);
    }
    let current = CheckpointAnchor {
        seq: cp.confirmed_seq,
        head_hash: cp.head_hash,
    };
    if expected_previous_confirmed
        .is_some_and(|a| Some(a) != cp.previous_confirmed.as_ref() && *a != current)
    {
        return Err(ReceiptError::Rollback);
    }
    for anchor in [expected_previous_confirmed, cp.previous_confirmed.as_ref()]
        .into_iter()
        .flatten()
    {
        let entry = usize::try_from(anchor.seq)
            .ok()
            .and_then(|n| n.checked_sub(1))
            .and_then(|i| entries.get(i));
        if entry.map(|e| e.view().entry_hash) != Some(anchor.head_hash) {
            return Err(ReceiptError::Rollback);
        }
    }
    let n = usize::try_from(cp.confirmed_seq).map_err(|_| ReceiptError::Rollback)?;
    let prefix = entries.get(..n).ok_or(ReceiptError::Rollback)?;
    let last = prefix.last().ok_or(ReceiptError::Rollback)?;
    if cp.head_hash != last.view().entry_hash
        || cp.ledger_id != *ledger
        || cp.database_epoch != *epoch
    {
        return Err(ReceiptError::Rollback);
    }
    if checkpoint::record_roots(prefix, carry_over_state, h)
        != (cp.consumed_approvals_digest, cp.active_reservations_digest)
    {
        return Err(ReceiptError::RootMismatch);
    }
    Ok(())
}
/// Without a checkpoint the entire valid chain is unconfirmed.
/// Supply trusted anchors and rollover state independently of the presented chain.
#[allow(clippy::too_many_arguments)]
pub fn verify_receipt_chain(
    entries: &[ReceiptEntry],
    checkpoint: Option<&ExternalCheckpoint>,
    expected_ledger_id: &LedgerId,
    expected_database_epoch: &DatabaseEpoch,
    expected_previous_confirmed: Option<&CheckpointAnchor>,
    expected_epoch_link: Option<&EpochLink>,
    carry_over_state: Option<&LiveStateIndex>,
    keys: TrustKeys<'_>,
    h: &dyn Hasher,
    v: &dyn Ed25519Verifier,
) -> VerificationReport {
    verifier::verify_records(
        entries,
        checkpoint,
        expected_ledger_id,
        expected_database_epoch,
        expected_previous_confirmed,
        expected_epoch_link,
        carry_over_state,
        keys,
        h,
        v,
    )
}
#[allow(clippy::too_many_arguments)]
pub(crate) fn verify_records<E: verifier::Record>(
    entries: &[E],
    checkpoint: Option<&ExternalCheckpoint>,
    expected_ledger_id: &LedgerId,
    expected_database_epoch: &DatabaseEpoch,
    expected_previous_confirmed: Option<&CheckpointAnchor>,
    expected_epoch_link: Option<&EpochLink>,
    carry_over_state: Option<&LiveStateIndex>,
    keys: TrustKeys<'_>,
    h: &dyn Hasher,
    v: &dyn Ed25519Verifier,
) -> VerificationReport {
    use VerificationStatus::*;
    let mut report = VerificationReport {
        status: Tampered,
        confirmed_checkpoint_seq: None,
        epoch_link: None,
        checkpoint_key_id: None,
        verified_head_seq: 0,
        unconfirmed_suffix_count: 0,
    };
    let Ok(head) = validate_chain(
        entries,
        expected_ledger_id,
        expected_database_epoch,
        keys,
        h,
        v,
    ) else {
        if entries
            .windows(2)
            .any(|pair| pair[0].view().version > pair[1].view().version)
        {
            report.status = Invalid(ReceiptError::InvalidSequence);
        }
        return report;
    };
    report.verified_head_seq = head;
    report.unconfirmed_suffix_count = head;
    report.status = match checkpoint {
        None if expected_previous_confirmed.is_some() => RollbackDetected,
        None if expected_epoch_link.is_some() => Invalid(ReceiptError::EpochLinkMismatch),
        None if head == 0 => Invalid(ReceiptError::InvalidSequence),
        None => VerifiedWithUnconfirmedSuffix,
        Some(cp) => match validate_checkpoint(
            entries,
            cp,
            expected_previous_confirmed,
            expected_epoch_link,
            carry_over_state,
            expected_ledger_id,
            expected_database_epoch,
            keys,
            h,
            v,
        ) {
            Err(ReceiptError::Rollback) => RollbackDetected,
            Err(e) => Invalid(e),
            Ok(()) => {
                report.epoch_link = cp.epoch_link.clone();
                report.confirmed_checkpoint_seq = Some(cp.confirmed_seq);
                report.checkpoint_key_id = Some(cp.checkpoint_key_id.clone());
                report.unconfirmed_suffix_count = head - cp.confirmed_seq;
                if head == cp.confirmed_seq {
                    Verified
                } else {
                    VerifiedWithUnconfirmedSuffix
                }
            }
        },
    };
    report
}

// Borrow signed fields without copying the ledger or changing the signed representation.
pub(crate) struct RecordView<'a> {
    pub seq: u64,
    pub ledger_id: &'a LedgerId,
    pub database_epoch: &'a DatabaseEpoch,
    pub prev_hash: Sha256Digest,
    pub entry_hash: Sha256Digest,
    pub signer_key_id: &'a str,
    pub action: Option<ActionView<'a>>,
    pub version: u32,
}
pub(crate) struct ActionView<'a> {
    pub seq: u64,
    pub action_id: &'a ActionId,
    pub kind: ReceiptKind,
    pub payload_digest: Sha256Digest,
    pub consumed_nonce: Option<&'a str>,
}
pub(crate) trait Record {
    fn view(&self) -> RecordView<'_>;
    fn authenticate(
        &self,
        pk: &[u8; 32],
        h: &dyn Hasher,
        v: &dyn Ed25519Verifier,
    ) -> Result<(), ReceiptError>;
}
impl Record for ReceiptEntry {
    fn view(&self) -> RecordView<'_> {
        RecordView {
            seq: self.seq,
            ledger_id: &self.ledger_id,
            database_epoch: &self.database_epoch,
            prev_hash: self.prev_hash,
            entry_hash: self.entry_hash,
            signer_key_id: &self.signer_key_id,
            version: 1,
            action: Some(ActionView {
                seq: self.seq,
                action_id: &self.action_id,
                kind: self.kind,
                payload_digest: self.payload_digest,
                consumed_nonce: self.consumed_nonce.as_deref(),
            }),
        }
    }
    fn authenticate(
        &self,
        pk: &[u8; 32],
        h: &dyn Hasher,
        v: &dyn Ed25519Verifier,
    ) -> Result<(), ReceiptError> {
        self.verify(pk, h, v)
    }
}
impl Record for LedgerReceiptEntry {
    fn view(&self) -> RecordView<'_> {
        match self {
            Self::V1(e) => e.view(),
            Self::V2(e) => RecordView {
                seq: e.seq,
                ledger_id: &e.ledger_id,
                database_epoch: &e.database_epoch,
                prev_hash: e.prev_hash,
                entry_hash: e.entry_hash,
                signer_key_id: &e.signer_key_id,
                version: 2,
                action: match (&e.subject, e.kind.action_kind()) {
                    (ReceiptSubject::Action { action_id }, Some(kind)) => Some(ActionView {
                        seq: e.seq,
                        action_id,
                        kind,
                        payload_digest: e.payload_digest,
                        consumed_nonce: e.consumed_nonce.as_deref(),
                    }),
                    _ => None,
                },
            },
        }
    }
    fn authenticate(
        &self,
        pk: &[u8; 32],
        h: &dyn Hasher,
        v: &dyn Ed25519Verifier,
    ) -> Result<(), ReceiptError> {
        self.verify(pk, h, v)
    }
}
