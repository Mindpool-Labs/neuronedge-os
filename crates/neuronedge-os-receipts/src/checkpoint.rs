use crate::*;
use alloc::string::String;
use alloc::{
    collections::{BTreeMap, BTreeSet},
    vec::Vec,
};
use neuronedge_os_crypto_traits::{Ed25519Signer, Ed25519Verifier, Hasher};
use neuronedge_os_types::*;
/// Independently retained head of a confirmed prefix in this epoch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CheckpointAnchor {
    /// One-based sequence number.
    pub seq: u64,
    /// Entry hash at this sequence.
    pub head_hash: Sha256Digest,
}
/// Independent signed snapshot of a ledger prefix.
///
/// The external sink MUST extend its confirmed history monotonically. It MUST
/// reject any head that does not extend its previous confirmed (seq, head_hash).
/// It may reaffirm the identical head for a fresh challenge.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExternalCheckpoint {
    /// ledger id.
    pub ledger_id: LedgerId,
    /// database epoch.
    pub database_epoch: DatabaseEpoch,
    /// confirmed seq.
    pub confirmed_seq: u64,
    /// head hash.
    pub head_hash: Sha256Digest,
    /// Last confirmation in the same epoch, supplied by the sink.
    pub previous_confirmed: Option<CheckpointAnchor>,
    /// consumed approvals digest.
    pub consumed_approvals_digest: Sha256Digest,
    /// active reservations digest.
    pub active_reservations_digest: Sha256Digest,
    /// checkpointed at.
    pub checkpointed_at: TimestampMs,
    /// checkpoint key id.
    pub checkpoint_key_id: String,
    /// Single-use challenge issued by the independent sink.
    pub sink_challenge: [u8; 32],
    /// Last confirmed checkpoint before a rollover.
    pub epoch_link: Option<EpochLink>,
    /// signature.
    pub signature: [u8; 64],
}

/// Trusted key identity and bytes supplied out of band.
#[derive(Clone, Copy, Debug)]
pub struct TrustedKey<'a> {
    /// Configured identity.
    pub id: &'a str,
    /// Pinned public key.
    pub public_key: &'a [u8; 32],
}
/// Independent trust anchors.
#[derive(Clone, Copy, Debug)]
pub struct TrustKeys<'a> {
    /// Ledger writer.
    pub writer: TrustedKey<'a>,
    /// Checkpoint authority.
    pub checkpoint: TrustedKey<'a>,
}

/// Reference to a separately verified prior epoch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EpochLink {
    /// Previous database generation.
    pub previous_epoch: DatabaseEpoch,
    /// Confirmed prefix length.
    pub previous_confirmed_seq: u64,
    /// Confirmed prefix head.
    pub previous_head_hash: Sha256Digest,
}
/// Persist each consumed nonce with its action and signed record digest.
pub type NonceSet = BTreeSet<(ActionId, [u8; 32], String)>;

/// Authenticated indexes retained across an epoch boundary.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LiveStateIndex {
    /// Consumed action approvals.
    pub approvals: NonceSet,
    /// Consumed grant issuance nonces.
    pub grants: NonceSet,
    /// Unsettled reservations keyed by action.
    pub holds: BTreeMap<ActionId, Sha256Digest>,
}
/// Derive roots from independent live indexes. Each leaf binds its category,
/// fixed-width action identifier and corresponding receipt payload digest.
/// Read nonce strings from the live policy index. Reconstructing them from
/// receipts here would conceal a lost replay-protection index.
pub fn live_state_roots(
    approvals: &NonceSet,
    grants: &NonceSet,
    holds: &BTreeMap<ActionId, Sha256Digest>,
    h: &dyn Hasher,
) -> (Sha256Digest, Sha256Digest) {
    let mut nonces = Vec::new();
    for (tag, set) in [(0, approvals), (1, grants)] {
        for (id, digest, nonce) in set {
            nonces.push(tag);
            nonces.extend_from_slice(id.as_str().as_bytes());
            nonces.extend_from_slice(digest);
            nonces.extend_from_slice(&(nonce.len() as u64).to_be_bytes());
            nonces.extend_from_slice(nonce.as_bytes());
        }
    }
    let mut active = Vec::new();
    for (id, digest) in holds {
        active.push(2);
        active.extend_from_slice(id.as_str().as_bytes());
        active.extend_from_slice(digest.as_bytes());
    }
    (
        Sha256Digest::from_bytes(h.sha256(&nonces)),
        Sha256Digest::from_bytes(h.sha256(&active)),
    )
}
/// Rebuild the nonce and reservation indexes from signed records.
/// Supply the independently verified closing indexes of the preceding epoch, if any.
pub fn state_roots(
    entries: &[ReceiptEntry],
    carry_over_state: Option<&LiveStateIndex>,
    h: &dyn Hasher,
) -> (Sha256Digest, Sha256Digest) {
    checkpoint::record_roots(entries, carry_over_state, h)
}
pub(crate) fn record_roots<E: verifier::Record>(
    entries: &[E],
    carry_over_state: Option<&LiveStateIndex>,
    h: &dyn Hasher,
) -> (Sha256Digest, Sha256Digest) {
    let LiveStateIndex {
        mut approvals,
        mut grants,
        mut holds,
    } = carry_over_state.cloned().unwrap_or_default();
    for e in entries.iter().filter_map(|e| e.view().action) {
        match e.kind {
            ReceiptKind::GrantIssued | ReceiptKind::ApprovalConsumed => {
                let set = if e.kind == ReceiptKind::GrantIssued {
                    &mut grants
                } else {
                    &mut approvals
                };
                if let Some(nonce) = e.consumed_nonce {
                    set.insert((
                        e.action_id.clone(),
                        *e.payload_digest.as_bytes(),
                        nonce.into(),
                    ));
                }
            }
            ReceiptKind::BudgetReserved => {
                holds.insert(e.action_id.clone(), e.payload_digest);
            }
            ReceiptKind::DispatchOutcomeKnown | ReceiptKind::Reconciled => {
                holds.remove(e.action_id);
            }
            _ => {}
        }
    }
    live_state_roots(&approvals, &grants, &holds, h)
}
impl ExternalCheckpoint {
    /// Return the canonical digest covered by the checkpoint signature.
    pub fn canonical_digest(&self, h: &dyn Hasher) -> Result<Sha256Digest, ReceiptError> {
        self.digest(h).map(Sha256Digest::from_bytes)
    }
    fn digest(&self, h: &dyn Hasher) -> Result<[u8; 32], ReceiptError> {
        if self.confirmed_seq == 0 || !key_valid(&self.checkpoint_key_id) {
            return Err(ReceiptError::Invalid);
        }
        let previous = match self.previous_confirmed {
            None => CanonicalValue::Null,
            Some(prev) => {
                if prev.seq == 0
                    || self.confirmed_seq < prev.seq
                    || (self.confirmed_seq == prev.seq && self.head_hash != prev.head_hash)
                {
                    return Err(ReceiptError::Rollback);
                }
                object([
                    ("seq", prev.seq.into()),
                    ("head_hash", prev.head_hash.into()),
                ])
            }
        };
        let link = canonical_link(self.epoch_link.as_ref(), &self.database_epoch)?;
        Ok(h.sha256(
            &object([
                ("domain", "neuronedge-os.external-checkpoint.v1".into()),
                (
                    "sink_challenge",
                    Sha256Digest::from_bytes(self.sink_challenge).into(),
                ),
                ("epoch_link", link),
                ("previous_confirmed", previous),
                ("ledger_id", self.ledger_id.as_str().into()),
                ("database_epoch", self.database_epoch.as_str().into()),
                ("confirmed_seq", self.confirmed_seq.into()),
                ("head_hash", self.head_hash.into()),
                (
                    "consumed_approvals_digest",
                    self.consumed_approvals_digest.into(),
                ),
                (
                    "active_reservations_digest",
                    self.active_reservations_digest.into(),
                ),
                ("checkpointed_at", self.checkpointed_at.get().into()),
                ("checkpoint_key_id", self.checkpoint_key_id.as_str().into()),
            ])
            .canonical_bytes()?,
        ))
    }
    /// Sign a snapshot with the independent checkpoint authority.
    /// The sink MUST supply its durable prior anchor and check prefix membership
    /// before signing a longer chain. Sequence numbers alone cannot prove ancestry.
    pub fn sign(
        mut self,
        previous_confirmed: Option<CheckpointAnchor>,
        h: &dyn Hasher,
        s: &dyn Ed25519Signer,
    ) -> Result<Self, ReceiptError> {
        self.previous_confirmed = previous_confirmed;
        self.checkpoint_key_id = s.key_id().into();
        self.signature = s.sign(&self.digest(h)?)?;
        Ok(self)
    }
    /// Verify both key identities, key separation and the signed digest.
    pub fn verify_checkpoint(
        &self,
        checkpoint_pk: TrustedKey<'_>,
        ledger_writer_pk: TrustedKey<'_>,
        h: &dyn Hasher,
        v: &dyn Ed25519Verifier,
    ) -> Result<(), ReceiptError> {
        if !key_valid(ledger_writer_pk.id)
            || checkpoint_pk.id != self.checkpoint_key_id
            || checkpoint_pk.id == ledger_writer_pk.id
            || checkpoint_pk.public_key == ledger_writer_pk.public_key
        {
            return Err(ReceiptError::KeySeparation);
        }
        Ok(v.verify(checkpoint_pk.public_key, &self.digest(h)?, &self.signature)?)
    }
}

/// The origin must come from the local writer, never from restored evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DispatchOrigin {
    /// The writer just durably appended the marker, before any external I/O.
    FreshLocalWriter,
    /// The writer cannot rule out a previous dispatch.
    Recovery,
}
/// Independent sink with durable single-use challenge state.
pub trait ChallengeSink {
    /// Atomically retire an outstanding challenge. Return false on reuse or error.
    fn consume(&mut self, challenge: &[u8; 32]) -> bool;
}
/// Trusted local inputs, read under the same lock as the ledger.
#[derive(Debug)]
pub struct DispatchRequirements {
    /// Highest independently confirmed sequence known to this writer.
    pub min_confirmed_seq: u64,
    /// Current trusted time.
    pub now_ms: TimestampMs,
    /// Maximum time since confirmation.
    pub max_checkpoint_age_ms: u64,
    /// Root of live action and grant nonce records.
    pub live_consumed_approvals_digest: Sha256Digest,
    /// Root of all live holds.
    pub live_active_reservations_digest: Sha256Digest,
}
/// Pass by value to the dispatcher for one external write.
#[derive(Debug)]
#[must_use]
pub struct DispatchPermit {
    ledger_id: LedgerId,
    database_epoch: DatabaseEpoch,
    action_id: ActionId,
    approval_digest: Sha256Digest,
    reservation_digest: Sha256Digest,
    dispatch_digest: Sha256Digest,
    dispatch_seq: u64,
    confirmed_seq: u64,
}
impl DispatchPermit {
    /// Confirmed ledger id.
    pub fn ledger_id(&self) -> &LedgerId {
        &self.ledger_id
    }
    /// Confirmed database epoch.
    pub fn database_epoch(&self) -> &DatabaseEpoch {
        &self.database_epoch
    }
    /// Confirmed action id.
    pub fn action_id(&self) -> &ActionId {
        &self.action_id
    }
    /// Confirmed approval digest.
    pub fn approval_digest(&self) -> &Sha256Digest {
        &self.approval_digest
    }
    /// Confirmed reservation digest.
    pub fn reservation_digest(&self) -> &Sha256Digest {
        &self.reservation_digest
    }
    /// Confirmed dispatch digest.
    pub fn dispatch_digest(&self) -> &Sha256Digest {
        &self.dispatch_digest
    }
    /// Sequence of the dispatch marker.
    pub fn dispatch_seq(&self) -> u64 {
        self.dispatch_seq
    }
    /// Last sequence confirmed by the sink.
    pub fn confirmed_seq(&self) -> u64 {
        self.confirmed_seq
    }
}
/// Authenticate the latest sink response before I/O and retire its challenge last.
/// Serialize this operation with receipt and live index updates.
/// Obtain the prior anchor, epoch link and closing indexes independently
/// of the restored ledger. Use None only for history that does not exist.
#[allow(clippy::too_many_arguments)]
pub fn verify_pre_dispatch_checkpoint(
    checkpoint: Option<&ExternalCheckpoint>,
    entries: &[ReceiptEntry],
    expected_ledger_id: &LedgerId,
    expected_database_epoch: &DatabaseEpoch,
    expected_previous_confirmed: Option<&CheckpointAnchor>,
    expected_epoch_link: Option<&EpochLink>,
    carry_over_state: Option<&LiveStateIndex>,
    expected_action_id: &ActionId,
    expected_approval_digest: &Sha256Digest,
    expected_reservation_digest: &Sha256Digest,
    expected_dispatch_digest: &Sha256Digest,
    expected_sink_challenge: &[u8; 32],
    r: &DispatchRequirements,
    origin: DispatchOrigin,
    sink: &mut dyn ChallengeSink,
    keys: TrustKeys<'_>,
    h: &dyn Hasher,
    v: &dyn Ed25519Verifier,
) -> Result<DispatchPermit, ReceiptError> {
    checkpoint::dispatch_records(
        checkpoint,
        entries,
        expected_ledger_id,
        expected_database_epoch,
        expected_previous_confirmed,
        expected_epoch_link,
        carry_over_state,
        expected_action_id,
        expected_approval_digest,
        expected_reservation_digest,
        expected_dispatch_digest,
        expected_sink_challenge,
        r,
        origin,
        sink,
        keys,
        h,
        v,
    )
}
#[allow(clippy::too_many_arguments)]
pub(crate) fn dispatch_records<E: verifier::Record>(
    checkpoint: Option<&ExternalCheckpoint>,
    entries: &[E],
    expected_ledger_id: &LedgerId,
    expected_database_epoch: &DatabaseEpoch,
    expected_previous_confirmed: Option<&CheckpointAnchor>,
    expected_epoch_link: Option<&EpochLink>,
    carry_over_state: Option<&LiveStateIndex>,
    expected_action_id: &ActionId,
    expected_approval_digest: &Sha256Digest,
    expected_reservation_digest: &Sha256Digest,
    expected_dispatch_digest: &Sha256Digest,
    expected_sink_challenge: &[u8; 32],
    r: &DispatchRequirements,
    origin: DispatchOrigin,
    sink: &mut dyn ChallengeSink,
    keys: TrustKeys<'_>,
    h: &dyn Hasher,
    v: &dyn Ed25519Verifier,
) -> Result<DispatchPermit, ReceiptError> {
    use ReceiptKind::*;
    let cp = checkpoint.ok_or(ReceiptError::MissingCheckpoint)?;
    crate::verifier::validate_chain(
        entries,
        expected_ledger_id,
        expected_database_epoch,
        keys,
        h,
        v,
    )?;
    crate::verifier::validate_checkpoint(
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
    )?;
    if carry_over_state.is_some_and(|carry| {
        carry.holds.contains_key(expected_action_id)
            || carry
                .approvals
                .iter()
                .any(|(id, _, _)| id == expected_action_id)
    }) {
        return Err(ReceiptError::ReconciliationRequired);
    }
    let mut events = entries
        .iter()
        .filter_map(|e| e.view().action)
        .filter(|e| e.action_id == expected_action_id);
    if origin == DispatchOrigin::Recovery && events.clone().any(|e| e.kind == DispatchStarted) {
        return Err(ReceiptError::ReconciliationRequired);
    }
    let mut dispatch_seq = 0;
    for (kind, digest) in [
        (IntentRecorded, None),
        (BudgetReserved, Some(expected_reservation_digest)),
        (ApprovalConsumed, Some(expected_approval_digest)),
        (DispatchStarted, Some(expected_dispatch_digest)),
    ] {
        let e = events.next().ok_or(ReceiptError::NotCovered)?;
        if e.kind != kind || digest.is_some_and(|d| d != &e.payload_digest) {
            return Err(ReceiptError::NotCovered);
        }
        dispatch_seq = e.seq;
    }
    if events.next().is_some() {
        return Err(ReceiptError::NotCovered);
    }
    confirm_live(
        cp,
        entries,
        carry_over_state,
        dispatch_seq,
        expected_sink_challenge,
        r,
        sink,
        h,
    )?;
    Ok(DispatchPermit {
        ledger_id: expected_ledger_id.clone(),
        database_epoch: expected_database_epoch.clone(),
        action_id: expected_action_id.clone(),
        approval_digest: *expected_approval_digest,
        reservation_digest: *expected_reservation_digest,
        dispatch_digest: *expected_dispatch_digest,
        dispatch_seq,
        confirmed_seq: cp.confirmed_seq,
    })
}

pub(crate) fn canonical_link(
    link: Option<&EpochLink>,
    epoch: &DatabaseEpoch,
) -> Result<CanonicalValue, ReceiptError> {
    Ok(match link {
        None => CanonicalValue::Null,
        Some(l) if &l.previous_epoch != epoch && l.previous_confirmed_seq > 0 => object([
            ("previous_epoch", l.previous_epoch.as_str().into()),
            ("previous_confirmed_seq", l.previous_confirmed_seq.into()),
            ("previous_head_hash", l.previous_head_hash.into()),
        ]),
        _ => return Err(ReceiptError::Invalid),
    })
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn confirm_live(
    cp: &ExternalCheckpoint,
    entries: &[impl verifier::Record],
    carry_over_state: Option<&LiveStateIndex>,
    required_seq: u64,
    expected_sink_challenge: &[u8; 32],
    r: &DispatchRequirements,
    sink: &mut dyn ChallengeSink,
    h: &dyn Hasher,
) -> Result<(), ReceiptError> {
    if cp.confirmed_seq < required_seq
        || cp.confirmed_seq < r.min_confirmed_seq
        || cp.checkpointed_at > r.now_ms
        || r.now_ms.get().saturating_sub(cp.checkpointed_at.get()) > r.max_checkpoint_age_ms
        || &cp.sink_challenge != expected_sink_challenge
        || cp.sink_challenge == [0; 32]
    {
        return Err(ReceiptError::NotCovered);
    }
    // A restored index can agree with an older prefix while omitting later events.
    let live = (
        r.live_consumed_approvals_digest,
        r.live_active_reservations_digest,
    );
    if (entries
        .last()
        .is_some_and(|e| e.view().seq > cp.confirmed_seq)
        && record_roots(entries, carry_over_state, h) != live)
        || cp.consumed_approvals_digest != r.live_consumed_approvals_digest
        || cp.active_reservations_digest != r.live_active_reservations_digest
    {
        return Err(ReceiptError::RootMismatch);
    }
    if !sink.consume(expected_sink_challenge) {
        return Err(ReceiptError::NotCovered);
    }
    Ok(())
}
