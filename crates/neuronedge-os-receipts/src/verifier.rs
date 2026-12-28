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
    entries: &[ReceiptEntry],
    ledger: &LedgerId,
    epoch: &DatabaseEpoch,
    keys: TrustKeys<'_>,
    h: &dyn Hasher,
    v: &dyn Ed25519Verifier,
) -> Result<u64, ReceiptError> {
    let mut prev = Sha256Digest::from_bytes([0; 32]);
    let mut seq = 0u64;
    for e in entries {
        seq = seq.checked_add(1).ok_or(ReceiptError::InvalidSequence)?;
        if e.seq != seq
            || e.prev_hash != prev
            || e.ledger_id != *ledger
            || e.database_epoch != *epoch
            || e.signer_key_id != keys.writer.id
        {
            return Err(ReceiptError::InvalidSequence);
        }
        e.verify(keys.writer.public_key, h, v)?;
        prev = e.entry_hash;
    }
    Ok(seq)
}
#[allow(clippy::too_many_arguments)]
pub(crate) fn validate_checkpoint(
    entries: &[ReceiptEntry],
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
        if entry.map(|e| e.entry_hash) != Some(anchor.head_hash) {
            return Err(ReceiptError::Rollback);
        }
    }
    let n = usize::try_from(cp.confirmed_seq).map_err(|_| ReceiptError::Rollback)?;
    let prefix = entries.get(..n).ok_or(ReceiptError::Rollback)?;
    let last = prefix.last().ok_or(ReceiptError::Rollback)?;
    if cp.head_hash != last.entry_hash || cp.ledger_id != *ledger || cp.database_epoch != *epoch {
        return Err(ReceiptError::Rollback);
    }
    if state_roots(prefix, carry_over_state, h)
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
