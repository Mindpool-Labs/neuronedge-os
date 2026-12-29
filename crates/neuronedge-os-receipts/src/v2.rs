use crate::*;
use alloc::string::String;
use neuronedge_os_crypto_traits::{Ed25519Signer, Ed25519Verifier, Hasher};
use neuronedge_os_types::*;

/// Entity described by a signed receipt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReceiptSubject {
    /// One action.
    Action {
        /// Action identifier.
        action_id: ActionId,
    },
    /// A session and its task.
    Session {
        /// Session identifier.
        session_id: SessionId,
        /// Task identifier.
        task_id: TaskId,
    },
    /// A tenant for tenant-scoped defense policy events.
    Tenant {
        /// Tenant identifier.
        tenant_id: TenantId,
    },
}

/// Action transition or defense observation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReceiptKindV2 {
    /// Grant issuance consumed a nonce.
    GrantIssued,
    /// Action intent recorded.
    IntentRecorded,
    /// Budget held for an action.
    BudgetReserved,
    /// Action approval consumed.
    ApprovalConsumed,
    /// Dispatch marker recorded before external I/O.
    DispatchStarted,
    /// Settlement released the hold.
    DispatchOutcomeKnown,
    /// Outcome unknown, hold retained.
    DispatchOutcomeUnknown,
    /// Reconciliation released the hold.
    Reconciled,
    /// Revocation recorded.
    Revoked,
    /// A defense event does not change the action state.
    DefenseEvent {
        /// Event category.
        kind: DefenseEventKind,
        /// Event severity.
        severity: DefenseSeverity,
        /// Optional technique identifier.
        ttp_id: Option<String>,
        /// Digest of separately stored event metadata.
        metadata_digest: Sha256Digest,
    },
}

impl From<ReceiptKind> for ReceiptKindV2 {
    fn from(kind: ReceiptKind) -> Self {
        match kind {
            ReceiptKind::GrantIssued => Self::GrantIssued,
            ReceiptKind::IntentRecorded => Self::IntentRecorded,
            ReceiptKind::BudgetReserved => Self::BudgetReserved,
            ReceiptKind::ApprovalConsumed => Self::ApprovalConsumed,
            ReceiptKind::DispatchStarted => Self::DispatchStarted,
            ReceiptKind::DispatchOutcomeKnown => Self::DispatchOutcomeKnown,
            ReceiptKind::DispatchOutcomeUnknown => Self::DispatchOutcomeUnknown,
            ReceiptKind::Reconciled => Self::Reconciled,
            ReceiptKind::Revoked => Self::Revoked,
        }
    }
}

impl ReceiptKindV2 {
    pub(crate) fn action_kind(&self) -> Option<ReceiptKind> {
        Some(match self {
            Self::GrantIssued => ReceiptKind::GrantIssued,
            Self::IntentRecorded => ReceiptKind::IntentRecorded,
            Self::BudgetReserved => ReceiptKind::BudgetReserved,
            Self::ApprovalConsumed => ReceiptKind::ApprovalConsumed,
            Self::DispatchStarted => ReceiptKind::DispatchStarted,
            Self::DispatchOutcomeKnown => ReceiptKind::DispatchOutcomeKnown,
            Self::DispatchOutcomeUnknown => ReceiptKind::DispatchOutcomeUnknown,
            Self::Reconciled => ReceiptKind::Reconciled,
            Self::Revoked => ReceiptKind::Revoked,
            Self::DefenseEvent { .. } => return None,
        })
    }
    /// Canonical kind name in the signed receipt.
    pub fn wire_kind(&self) -> &'static str {
        self.action_kind()
            .map_or("defense_event", ReceiptKind::wire)
    }
}

/// Version two signed ledger event.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReceiptEntryV2 {
    /// Must be two.
    pub schema_version: u32,
    /// One-based position in the epoch.
    pub seq: u64,
    /// Ledger identity.
    pub ledger_id: LedgerId,
    /// Ledger generation.
    pub database_epoch: DatabaseEpoch,
    /// Action or session described by this entry.
    pub subject: ReceiptSubject,
    /// Event details.
    pub kind: ReceiptKindV2,
    /// Event time in milliseconds.
    pub timestamp_ms: TimestampMs,
    /// Digest of the event payload.
    pub payload_digest: Sha256Digest,
    /// Required only for grant issuance or approval consumption.
    pub consumed_nonce: Option<String>,
    /// Preceding entry hash, or zero for the first entry.
    pub prev_hash: Sha256Digest,
    /// Hash of the signed fields.
    pub entry_hash: Sha256Digest,
    /// Writer identity.
    pub signer_key_id: String,
    /// Writer signature over the raw hash.
    pub signature: [u8; 64],
}

impl ReceiptEntryV2 {
    /// Validate the signed fields and compute their canonical hash.
    pub fn compute_hash(&self, h: &dyn Hasher) -> Result<Sha256Digest, ReceiptError> {
        if self.schema_version != 2 || self.seq == 0 || !key_valid(&self.signer_key_id) {
            return Err(ReceiptError::Invalid);
        }
        if matches!(
            self.kind,
            ReceiptKindV2::DefenseEvent {
                kind: DefenseEventKind::FleetRevocationApplied
                    | DefenseEventKind::RevocationEquivocation,
                ..
            }
        ) && !matches!(self.subject, ReceiptSubject::Tenant { .. })
        {
            return Err(ReceiptError::Invalid);
        }
        let action_kind = self.kind.action_kind();
        let subject = match &self.subject {
            ReceiptSubject::Action { action_id } => object([
                ("type", "action".into()),
                ("action_id", action_id.as_str().into()),
            ]),
            ReceiptSubject::Session {
                session_id,
                task_id,
            } if action_kind.is_none() => object([
                ("type", "session".into()),
                ("session_id", session_id.as_str().into()),
                ("task_id", task_id.as_str().into()),
            ]),
            ReceiptSubject::Tenant { tenant_id } if action_kind.is_none() => object([
                ("type", "tenant".into()),
                ("tenant_id", tenant_id.as_str().into()),
            ]),
            _ => return Err(ReceiptError::Invalid),
        };
        let defense = match &self.kind {
            ReceiptKindV2::DefenseEvent {
                kind,
                severity,
                ttp_id,
                metadata_digest,
            } => {
                if ttp_id.as_ref().is_some_and(|t| {
                    !(1..=64).contains(&t.len())
                        || !t
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b".-_".contains(&b))
                }) {
                    return Err(ReceiptError::Invalid);
                }
                object([
                    ("kind", kind.wire().into()),
                    ("severity", severity.wire().into()),
                    (
                        "ttp_id",
                        ttp_id.as_deref().map_or(CanonicalValue::Null, Into::into),
                    ),
                    ("metadata_digest", (*metadata_digest).into()),
                ])
            }
            _ => CanonicalValue::Null,
        };
        let nonce = entry::canonical_nonce(action_kind, self.consumed_nonce.as_deref())?;
        let bytes = object([
            ("domain", "neuronedge-os.receipt.v2".into()),
            ("schema_version", 2u64.into()),
            ("seq", self.seq.into()),
            ("ledger_id", self.ledger_id.as_str().into()),
            ("database_epoch", self.database_epoch.as_str().into()),
            ("subject", subject),
            ("kind", self.kind.wire_kind().into()),
            ("defense", defense),
            ("timestamp_ms", self.timestamp_ms.get().into()),
            ("payload_digest", self.payload_digest.into()),
            ("consumed_nonce", nonce),
            ("prev_hash", self.prev_hash.into()),
            ("signer_key_id", self.signer_key_id.as_str().into()),
        ])
        .canonical_bytes()?;
        Ok(Sha256Digest::from_bytes(h.sha256(&bytes)))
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

/// A signed entry in a ledger that can upgrade once from v1 to v2.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LedgerReceiptEntry {
    /// Original action receipt.
    V1(ReceiptEntry),
    /// Action or defense event receipt.
    V2(ReceiptEntryV2),
}

impl LedgerReceiptEntry {
    /// Position of the ledger entry.
    pub fn seq(&self) -> u64 {
        match self {
            Self::V1(e) => e.seq,
            Self::V2(e) => e.seq,
        }
    }
    /// Ledger of the ledger entry.
    pub fn ledger_id(&self) -> &LedgerId {
        match self {
            Self::V1(e) => &e.ledger_id,
            Self::V2(e) => &e.ledger_id,
        }
    }
    /// Generation of the ledger entry.
    pub fn database_epoch(&self) -> &DatabaseEpoch {
        match self {
            Self::V1(e) => &e.database_epoch,
            Self::V2(e) => &e.database_epoch,
        }
    }
    /// Predecessor of the ledger entry.
    pub fn prev_hash(&self) -> Sha256Digest {
        match self {
            Self::V1(e) => e.prev_hash,
            Self::V2(e) => e.prev_hash,
        }
    }
    /// Hash of the ledger entry.
    pub fn entry_hash(&self) -> Sha256Digest {
        match self {
            Self::V1(e) => e.entry_hash,
            Self::V2(e) => e.entry_hash,
        }
    }
    /// Writer of the ledger entry.
    pub fn signer_key_id(&self) -> &str {
        match self {
            Self::V1(e) => &e.signer_key_id,
            Self::V2(e) => &e.signer_key_id,
        }
    }
    /// Verify the original signed representation.
    pub fn verify(
        &self,
        pk: &[u8; 32],
        h: &dyn Hasher,
        v: &dyn Ed25519Verifier,
    ) -> Result<(), ReceiptError> {
        match self {
            Self::V1(e) => e.verify(pk, h, v),
            Self::V2(e) => e.verify(pk, h, v),
        }
    }
}

/// Without a checkpoint the entire valid chain is unconfirmed.
/// Supply trusted anchors and rollover state independently of the presented chain.
#[allow(clippy::too_many_arguments)]
pub fn verify_receipt_chain_ledger(
    entries: &[LedgerReceiptEntry],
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

/// Rebuild the nonce and reservation indexes from signed records.
/// Supply the independently verified closing indexes of the preceding epoch, if any.
pub fn state_roots_ledger(
    entries: &[LedgerReceiptEntry],
    carry_over_state: Option<&LiveStateIndex>,
    h: &dyn Hasher,
) -> (Sha256Digest, Sha256Digest) {
    checkpoint::record_roots(entries, carry_over_state, h)
}

/// Authenticate the latest sink response before I/O and retire its challenge last.
/// A [DispatchPermit] confirms the ledger evidence only. Callers must separately
/// check live containment before dispatch to ensure the session is uncontained.
/// Serialize this operation with receipt and live index updates.
/// Obtain the prior anchor, epoch link and closing indexes independently
/// of the restored ledger. Use None only for history that does not exist.
#[allow(clippy::too_many_arguments)]
pub fn verify_pre_dispatch_checkpoint_ledger(
    checkpoint: Option<&ExternalCheckpoint>,
    entries: &[LedgerReceiptEntry],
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

/// Identity of a defense event covered by a live checkpoint.
#[must_use]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DefenseEventReceiptConfirmation {
    ledger_id: LedgerId,
    database_epoch: DatabaseEpoch,
    event_seq: u64,
    entry_hash: Sha256Digest,
    kind: DefenseEventKind,
    subject: ReceiptSubject,
    metadata_digest: Sha256Digest,
    confirmed_seq: u64,
}

impl DefenseEventReceiptConfirmation {
    /// Ledger that contains the event.
    pub fn ledger_id(&self) -> &LedgerId {
        &self.ledger_id
    }
    /// Generation that contains the event.
    pub fn database_epoch(&self) -> &DatabaseEpoch {
        &self.database_epoch
    }
    /// Position of the event.
    pub fn event_seq(&self) -> u64 {
        self.event_seq
    }
    /// Signed entry hash.
    pub fn entry_hash(&self) -> &Sha256Digest {
        &self.entry_hash
    }
    /// Confirmed event kind.
    pub fn kind(&self) -> DefenseEventKind {
        self.kind
    }
    /// Confirmed action or session.
    pub fn subject(&self) -> &ReceiptSubject {
        &self.subject
    }
    /// Digest of the event metadata.
    pub fn metadata_digest(&self) -> &Sha256Digest {
        &self.metadata_digest
    }
    /// Last position covered by the checkpoint.
    pub fn confirmed_seq(&self) -> u64 {
        self.confirmed_seq
    }
}

fn entry_at(entries: &[LedgerReceiptEntry], seq: u64) -> Option<&LedgerReceiptEntry> {
    entries.get(usize::try_from(seq.checked_sub(1)?).ok()?)
}

/// Authenticate a confirmed defense event and retire the sink challenge last.
/// The caller supplies trusted time, live indexes and history under the ledger lock.
#[allow(clippy::too_many_arguments)]
pub fn verify_defense_event_checkpoint(
    checkpoint: Option<&ExternalCheckpoint>,
    entries: &[LedgerReceiptEntry],
    expected_ledger_id: &LedgerId,
    expected_database_epoch: &DatabaseEpoch,
    expected_previous_confirmed: Option<&CheckpointAnchor>,
    expected_epoch_link: Option<&EpochLink>,
    carry_over_state: Option<&LiveStateIndex>,
    expected_event_seq: u64,
    expected_event_kind: DefenseEventKind,
    expected_entry_hash: &Sha256Digest,
    expected_subject: &ReceiptSubject,
    expected_metadata_digest: &Sha256Digest,
    expected_sink_challenge: &[u8; 32],
    r: &DispatchRequirements,
    sink: &mut dyn ChallengeSink,
    keys: TrustKeys<'_>,
    h: &dyn Hasher,
    v: &dyn Ed25519Verifier,
) -> Result<DefenseEventReceiptConfirmation, ReceiptError> {
    let cp = checkpoint.ok_or(ReceiptError::MissingCheckpoint)?;
    verifier::validate_chain(
        entries,
        expected_ledger_id,
        expected_database_epoch,
        keys,
        h,
        v,
    )?;
    verifier::validate_checkpoint(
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
    let Some(LedgerReceiptEntry::V2(event)) = entry_at(entries, expected_event_seq) else {
        return Err(ReceiptError::NotCovered);
    };
    let ReceiptKindV2::DefenseEvent {
        kind,
        metadata_digest,
        ..
    } = &event.kind
    else {
        return Err(ReceiptError::NotCovered);
    };
    if *kind != expected_event_kind
        || &event.entry_hash != expected_entry_hash
        || &event.subject != expected_subject
        || metadata_digest != expected_metadata_digest
    {
        return Err(ReceiptError::NotCovered);
    }
    checkpoint::confirm_live(
        cp,
        entries,
        carry_over_state,
        expected_event_seq,
        expected_sink_challenge,
        r,
        sink,
        h,
    )?;
    Ok(DefenseEventReceiptConfirmation {
        ledger_id: event.ledger_id.clone(),
        database_epoch: event.database_epoch.clone(),
        event_seq: event.seq,
        entry_hash: event.entry_hash,
        kind: *kind,
        subject: event.subject.clone(),
        metadata_digest: *metadata_digest,
        confirmed_seq: cp.confirmed_seq,
    })
}

/// Writer-signed bounds and checkpoint binding for one receipt export.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExportHeadV1 {
    /// Ledger writer identity.
    pub signer_key_id: String,
    /// Exported ledger.
    pub ledger_id: LedgerId,
    /// Exported generation.
    pub database_epoch: DatabaseEpoch,
    /// Prior generation anchor, if any.
    pub epoch_link: Option<EpochLink>,
    /// First exported position, or zero for an empty export.
    pub first_seq: u64,
    /// Last exported position, or zero for an empty export.
    pub last_seq: u64,
    /// Last entry hash, or zero for an empty export.
    pub head_hash: Sha256Digest,
    /// Number of exported entries.
    pub total_entries: u64,
    /// Last checkpoint position, or zero without a checkpoint.
    pub confirmed_seq: u64,
    /// Hash at the checkpoint position.
    pub confirmed_head_hash: Option<Sha256Digest>,
    /// Canonical digest signed by the checkpoint authority.
    pub checkpoint_digest: Option<Sha256Digest>,
    /// Export time in milliseconds.
    pub exported_at_ms: TimestampMs,
    /// Auditor challenge encoded as 64 lowercase hexadecimal digits.
    pub auditor_nonce_hex: String,
    /// Writer signature over the raw export digest.
    pub signature: [u8; 64],
}

fn valid_nonce(nonce: &str) -> bool {
    nonce.len() == 64
        && nonce
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl ExportHeadV1 {
    /// Validate the export fields and hash the canonical signed object.
    pub fn compute_digest(&self, h: &dyn Hasher) -> Result<Sha256Digest, ReceiptError> {
        if !key_valid(&self.signer_key_id) {
            return Err(ReceiptError::Invalid);
        }
        if !valid_nonce(&self.auditor_nonce_hex) {
            return Err(ReceiptError::NonceMismatch);
        }
        let valid_range = if self.total_entries == 0 {
            self.first_seq == 0
                && self.last_seq == 0
                && self.head_hash == Sha256Digest::from_bytes([0; 32])
        } else {
            self.first_seq == 1 && self.last_seq == self.total_entries
        };
        let confirmed = self.confirmed_seq != 0;
        if !valid_range
            || self.confirmed_seq > self.last_seq
            || (confirmed
                && self.confirmed_seq == self.last_seq
                && self.confirmed_head_hash != Some(self.head_hash))
            || confirmed != self.confirmed_head_hash.is_some()
            || confirmed != self.checkpoint_digest.is_some()
        {
            return Err(ReceiptError::Invalid);
        }
        let link = checkpoint::canonical_link(self.epoch_link.as_ref(), &self.database_epoch)?;
        let bytes = object([
            ("domain", "neuronedge-os.export-head.v1".into()),
            ("signer_key_id", self.signer_key_id.as_str().into()),
            ("ledger_id", self.ledger_id.as_str().into()),
            ("database_epoch", self.database_epoch.as_str().into()),
            ("epoch_link", link),
            ("first_seq", self.first_seq.into()),
            ("last_seq", self.last_seq.into()),
            ("head_hash", self.head_hash.into()),
            ("total_entries", self.total_entries.into()),
            ("confirmed_seq", self.confirmed_seq.into()),
            (
                "confirmed_head_hash",
                self.confirmed_head_hash
                    .map_or(CanonicalValue::Null, Into::into),
            ),
            (
                "checkpoint_digest",
                self.checkpoint_digest
                    .map_or(CanonicalValue::Null, Into::into),
            ),
            ("exported_at_ms", self.exported_at_ms.get().into()),
            ("auditor_nonce_hex", self.auditor_nonce_hex.as_str().into()),
        ])
        .canonical_bytes()?;
        Ok(Sha256Digest::from_bytes(h.sha256(&bytes)))
    }
    /// Bind the writer identity and sign the raw export digest.
    pub fn sign(mut self, h: &dyn Hasher, s: &dyn Ed25519Signer) -> Result<Self, ReceiptError> {
        self.signer_key_id = s.key_id().into();
        self.signature = s.sign(self.compute_digest(h)?.as_bytes())?;
        Ok(self)
    }

    /// Verify the writer signature, trusted identity, export bounds and checkpoint digest.
    /// Returns true if the expected nonce was supplied and verified.
    /// Use [verify_receipt_export] to authenticate each entry
    /// and the independent checkpoint signature. Supply a fresh nonce to detect replay.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_head_binding(
        &self,
        writer_pk: TrustedKey<'_>,
        expected_nonce_hex: Option<&str>,
        entries: &[LedgerReceiptEntry],
        checkpoint: Option<&ExternalCheckpoint>,
        expected_ledger_id: &LedgerId,
        expected_database_epoch: &DatabaseEpoch,
        expected_epoch_link: Option<&EpochLink>,
        h: &dyn Hasher,
        v: &dyn Ed25519Verifier,
    ) -> Result<bool, ReceiptError> {
        if !key_valid(writer_pk.id) || self.signer_key_id != writer_pk.id {
            return Err(ReceiptError::ExportHeadMismatch);
        }
        v.verify(
            writer_pk.public_key,
            self.compute_digest(h)?.as_bytes(),
            &self.signature,
        )?;
        if expected_nonce_hex.is_some_and(|n| !valid_nonce(n) || n != self.auditor_nonce_hex) {
            return Err(ReceiptError::NonceMismatch);
        }
        if &self.ledger_id != expected_ledger_id
            || &self.database_epoch != expected_database_epoch
            || self.epoch_link.as_ref() != expected_epoch_link
            || entries.len() as u64 != self.total_entries
            || entries.first().is_some_and(|e| e.seq() != self.first_seq)
            || entries
                .last()
                .is_some_and(|e| e.seq() != self.last_seq || e.entry_hash() != self.head_hash)
        {
            return Err(ReceiptError::ExportHeadMismatch);
        }
        let bound = match checkpoint {
            None => self.confirmed_seq == 0,
            Some(cp) => {
                cp.ledger_id == self.ledger_id
                    && cp.database_epoch == self.database_epoch
                    && cp.epoch_link == self.epoch_link
                    && self.confirmed_seq == cp.confirmed_seq
                    && entry_at(entries, cp.confirmed_seq)
                        .is_some_and(|e| e.entry_hash() == cp.head_hash)
                    && self.confirmed_head_hash == Some(cp.head_hash)
                    && self.checkpoint_digest == Some(cp.canonical_digest(h)?)
            }
        };
        if !bound {
            return Err(ReceiptError::ExportHeadMismatch);
        }
        Ok(expected_nonce_hex.is_some())
    }
}

/// Authenticated export and checkpoint coverage.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExportVerificationReport {
    /// Chain verification and size of any unconfirmed suffix.
    pub chain: VerificationReport,
    /// True only when the verifier supplied a matching nonce.
    pub nonce_verified: bool,
    /// Writer-asserted time. Apply the verifier's freshness policy if required.
    pub exported_at_ms: TimestampMs,
}

/// Authenticate the export head, all entries and any independent checkpoint.
/// Supply a fresh expected nonce to detect replay. The writer asserts the export
/// time. Check it against the verifier's freshness policy if required.
#[allow(clippy::too_many_arguments)]
pub fn verify_receipt_export(
    head: &ExportHeadV1,
    entries: &[LedgerReceiptEntry],
    checkpoint: Option<&ExternalCheckpoint>,
    expected_nonce_hex: Option<&str>,
    expected_ledger_id: &LedgerId,
    expected_database_epoch: &DatabaseEpoch,
    expected_previous_confirmed: Option<&CheckpointAnchor>,
    expected_epoch_link: Option<&EpochLink>,
    carry_over_state: Option<&LiveStateIndex>,
    keys: TrustKeys<'_>,
    h: &dyn Hasher,
    v: &dyn Ed25519Verifier,
) -> Result<ExportVerificationReport, ReceiptError> {
    let nonce_verified = head.verify_head_binding(
        keys.writer,
        expected_nonce_hex,
        entries,
        checkpoint,
        expected_ledger_id,
        expected_database_epoch,
        expected_epoch_link,
        h,
        v,
    )?;
    let mut chain = verify_receipt_chain_ledger(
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
    );
    match chain.status {
        VerificationStatus::Verified | VerificationStatus::VerifiedWithUnconfirmedSuffix => {}
        // Only a signed empty export can establish an empty ledger without history.
        VerificationStatus::Invalid(ReceiptError::InvalidSequence)
            if entries.is_empty()
                && head.total_entries == 0
                && checkpoint.is_none()
                && expected_previous_confirmed.is_none()
                && expected_epoch_link.is_none() =>
        {
            chain.status = VerificationStatus::Verified;
        }
        VerificationStatus::Invalid(error) => return Err(error),
        VerificationStatus::RollbackDetected => return Err(ReceiptError::Rollback),
        VerificationStatus::Tampered => return Err(ReceiptError::Invalid),
    }
    Ok(ExportVerificationReport {
        chain,
        nonce_verified,
        exported_at_ms: head.exported_at_ms,
    })
}

/// Separates prefix challenges from full export challenges.
pub const PREFIX_ANCHOR_NONCE_DOMAIN: &[u8] = b"neuronedge-os.prefix-anchor.v1\0";

/// Derive a challenge for one exact prefix of the audited export.
pub fn derive_prefix_anchor_nonce_hex(
    auditor_nonce_hex: &str,
    required_prefix_seq: u64,
    h: &dyn Hasher,
) -> Result<String, ReceiptError> {
    if !valid_nonce(auditor_nonce_hex) {
        return Err(ReceiptError::NonceMismatch);
    }
    if !(1..=MAX_SAFE_INT).contains(&required_prefix_seq) {
        return Err(ReceiptError::Invalid);
    }
    let mut input = PREFIX_ANCHOR_NONCE_DOMAIN.to_vec();
    input.extend_from_slice(alloc::format!("{auditor_nonce_hex}:{required_prefix_seq}").as_bytes());
    let mut hex = String::with_capacity(64);
    use core::fmt::Write;
    for byte in h.sha256(&input) {
        write!(hex, "{byte:02x}").map_err(|_| ReceiptError::Invalid)?;
    }
    Ok(hex)
}
