//! Offline verification of exported receipt chains.
//!
//! A bundle carries its own keys, so its signatures alone prove only self-consistency.
//! Authentication requires a [`TrustAnchorFile`] obtained independently of the bundle.

use crate::input;
use neuronedge_os_crypto_fips::{FipsEd25519Verifier, FipsError, FipsHasher, FipsStatus};
use neuronedge_os_receipts::{
    verify_receipt_chain_ledger, CheckpointAnchor, EpochLink, ExportHeadV1, ExternalCheckpoint,
    LedgerReceiptEntry, ReceiptEntry, ReceiptEntryV2, ReceiptError, ReceiptKind, ReceiptKindV2,
    ReceiptSubject, TrustKeys, TrustedKey, VerificationStatus,
};
use neuronedge_os_types::{ActionId, DatabaseEpoch, LedgerId, Sha256Digest, TimestampMs};
use neuronedge_osd::ipc::{
    ReceiptExportPayload, SerializedCheckpointAnchor, SerializedEpochLink, SerializedExportHeadV1,
    SerializedExternalCheckpoint, SerializedReceiptEntry, SerializedSubject,
};
use serde::{Deserialize, Serialize};
use std::path::Path;

/// Largest accepted receipt bundle (16 MiB).
pub const MAX_BUNDLE_BYTES: u64 = 16 * 1024 * 1024;
/// Supported receipt bundle schema.
pub const BUNDLE_SCHEMA: &str = "neuronedge-os-receipt-export/v1";

/// Largest accepted trust anchor file (64 KiB).
pub const MAX_TRUST_ANCHOR_BYTES: u64 = 64 * 1024;

/// Externally pinned identity and freshness expectations for one ledger epoch.
///
/// Unknown fields are refused so that a misspelled freshness bound cannot be ignored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustAnchorFile {
    /// Ledger identifier.
    pub ledger_id: String,
    /// Database epoch identifier.
    pub database_epoch: String,
    /// Receipt writer key identifier.
    pub writer_key_id: String,
    /// Receipt writer Ed25519 public key (64 lowercase hex characters).
    pub writer_public_key_hex: String,
    /// Checkpoint signer key identifier.
    pub checkpoint_key_id: String,
    /// Checkpoint signer Ed25519 public key (64 lowercase hex characters).
    pub checkpoint_public_key_hex: String,
    /// Retained checkpoint head. The bundle's checkpoint must equal it or directly extend it.
    #[serde(default)]
    pub expected_previous_confirmed: Option<SerializedCheckpointAnchor>,
    /// Epoch link that the checkpoint must carry. Absent means it must carry none.
    #[serde(default)]
    pub expected_epoch_link: Option<SerializedEpochLink>,
    /// Lowest acceptable confirmed checkpoint sequence.
    #[serde(default)]
    pub min_confirmed_seq: Option<u64>,
}

/// Where verification keys and expected anchors come from.
#[derive(Debug, Clone, Copy)]
pub enum Trust<'a> {
    /// Authenticate the bundle against an independent record.
    Pinned(&'a TrustAnchorFile),
    /// Check only that the bundle agrees with itself. Never yields a verified outcome.
    UnpinnedConsistencyCheck,
}
impl Trust<'_> {
    fn source(self) -> &'static str {
        match self {
            Self::Pinned(_) => "pinned_trust_anchor",
            Self::UnpinnedConsistencyCheck => "bundle_supplied",
        }
    }
}

/// Verification outcome in wire form.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// Every entry is covered by the external checkpoint.
    Verified,
    /// The chain is authentic but some entries follow the last checkpoint.
    VerifiedWithUnconfirmedSuffix,
    /// The bundle agrees with itself, but nothing authenticates its keys.
    UnpinnedSelfConsistent,
    /// The chain or its checkpoint is older than an expected confirmation.
    RollbackDetected,
    /// An entry hash, link or writer signature is wrong.
    Tampered,
    /// The bundle, keys or checkpoint were rejected.
    Invalid,
}
impl Outcome {
    /// Stable wire label.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::VerifiedWithUnconfirmedSuffix => "verified_with_unconfirmed_suffix",
            Self::UnpinnedSelfConsistent => "unpinned_self_consistent",
            Self::RollbackDetected => "rollback_detected",
            Self::Tampered => "tampered",
            Self::Invalid => "invalid",
        }
    }
}

/// A valid entry that no external checkpoint covers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UnconfirmedEntry {
    /// Sequence number.
    pub seq: u64,
    /// Action identifier.
    pub action_id: String,
    /// Receipt kind.
    pub kind: String,
    /// Always `UNCONFIRMED`.
    pub confirmation: &'static str,
}

/// Auditor-facing verification report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VerifyReport {
    /// A signed export head matched the supplied auditor nonce.
    pub nonce_checked: bool,
    /// SHA-256 of the exact trust anchor bytes read from disk.
    pub trust_anchor_sha256: Option<String>,
    /// Overall outcome.
    pub status: Outcome,
    /// Why the evidence was rejected.
    pub reason: Option<String>,
    /// Length of the authenticated chain.
    pub verified_head_seq: u64,
    /// Last sequence covered by the external checkpoint.
    pub confirmed_checkpoint_seq: Option<u64>,
    /// Signer of the accepted checkpoint.
    pub checkpoint_key_id: Option<String>,
    /// Authenticated epoch rollover link.
    pub epoch_link: Option<SerializedEpochLink>,
    /// Number of valid entries without checkpoint coverage.
    pub unconfirmed_suffix_count: u64,
    /// The entries after the checkpoint of an otherwise accepted chain.
    pub unconfirmed_entries: Vec<UnconfirmedEntry>,
    /// Origin of the keys and anchors: `pinned_trust_anchor` or `bundle_supplied`.
    pub trust_anchor_source: &'static str,
    /// Whether a pinned freshness bound was enforced.
    pub freshness_checked: bool,
    /// Writer key identifier claimed by the bundle.
    pub writer_key_id: Option<String>,
    /// Writer public key claimed by the bundle.
    pub writer_public_key_hex: Option<String>,
    /// Checkpoint public key claimed by the bundle.
    pub checkpoint_public_key_hex: Option<String>,
    /// Honest FIPS posture label of the verifying process.
    pub fips_label: &'static str,
    /// Whether FIPS mode was active during verification.
    pub fips_active: bool,
    /// Whether the crypto module was built with FIPS support.
    pub compiled_with_fips_feature: bool,
}

impl VerifyReport {
    fn new(fips: FipsStatus, trust: Trust<'_>, status: Outcome, reason: Option<String>) -> Self {
        Self {
            nonce_checked: false,
            trust_anchor_sha256: None,
            status,
            reason,
            verified_head_seq: 0,
            confirmed_checkpoint_seq: None,
            checkpoint_key_id: None,
            epoch_link: None,
            unconfirmed_suffix_count: 0,
            unconfirmed_entries: Vec::new(),
            trust_anchor_source: trust.source(),
            freshness_checked: false,
            writer_key_id: None,
            writer_public_key_hex: None,
            checkpoint_public_key_hex: None,
            fips_label: fips.label(),
            fips_active: fips.fips_active,
            compiled_with_fips_feature: fips.compiled_with_fips_feature,
        }
    }
    /// Process exit code for this outcome.
    pub fn exit_code(&self, strict_confirmed: bool) -> u8 {
        match self.status {
            Outcome::Verified => 0,
            Outcome::VerifiedWithUnconfirmedSuffix if strict_confirmed => {
                crate::EXIT_UNCONFIRMED_SUFFIX
            }
            Outcome::VerifiedWithUnconfirmedSuffix => 0,
            Outcome::UnpinnedSelfConsistent => crate::EXIT_UNPINNED,
            Outcome::RollbackDetected | Outcome::Tampered | Outcome::Invalid => {
                crate::EXIT_EVIDENCE_REJECTED
            }
        }
    }
}

pub(super) struct Bundle {
    pub(super) ledger: LedgerId,
    pub(super) epoch: DatabaseEpoch,
    writer_key: [u8; 32],
    checkpoint_key: [u8; 32],
    pub(super) entries: Vec<LedgerReceiptEntry>,
    checkpoint: Option<ExternalCheckpoint>,
    previous: Option<CheckpointAnchor>,
    epoch_link: Option<EpochLink>,
}

/// Name of the malformed field.
type Malformed = &'static str;

fn hex_bytes<const N: usize>(s: &str, field: Malformed) -> Result<[u8; N], Malformed> {
    let mut out = [0; N];
    if s.bytes().any(|b| b.is_ascii_uppercase()) {
        return Err(field);
    }
    hex::decode_to_slice(s, &mut out).map_err(|_| field)?;
    Ok(out)
}
fn digest(s: &str, field: Malformed) -> Result<Sha256Digest, Malformed> {
    Sha256Digest::parse_oags(s).map_err(|_| field)
}
fn ledger(s: &str) -> Result<LedgerId, Malformed> {
    LedgerId::parse(s).map_err(|_| "ledger_id")
}
fn epoch(s: &str, field: Malformed) -> Result<DatabaseEpoch, Malformed> {
    DatabaseEpoch::parse(s).map_err(|_| field)
}
fn timestamp(ms: u64, field: Malformed) -> Result<TimestampMs, Malformed> {
    TimestampMs::new(ms).map_err(|_| field)
}
fn kind(s: &str) -> Result<ReceiptKind, Malformed> {
    Ok(match s {
        "grant_issued" => ReceiptKind::GrantIssued,
        "intent_recorded" => ReceiptKind::IntentRecorded,
        "budget_reserved" => ReceiptKind::BudgetReserved,
        "approval_consumed" => ReceiptKind::ApprovalConsumed,
        "dispatch_started" => ReceiptKind::DispatchStarted,
        "dispatch_outcome_known" => ReceiptKind::DispatchOutcomeKnown,
        "dispatch_outcome_unknown" => ReceiptKind::DispatchOutcomeUnknown,
        "reconciled" => ReceiptKind::Reconciled,
        "revoked" => ReceiptKind::Revoked,
        _ => return Err("kind"),
    })
}
fn anchor(a: &SerializedCheckpointAnchor) -> Result<CheckpointAnchor, Malformed> {
    Ok(CheckpointAnchor {
        seq: a.seq,
        head_hash: digest(&a.head_hash, "previous_confirmed.head_hash")?,
    })
}
fn link(l: &SerializedEpochLink) -> Result<EpochLink, Malformed> {
    Ok(EpochLink {
        previous_epoch: epoch(&l.previous_epoch, "epoch_link.previous_epoch")?,
        previous_confirmed_seq: l.previous_confirmed_seq,
        previous_head_hash: digest(&l.previous_head_hash, "epoch_link.previous_head_hash")?,
    })
}
fn entry(e: &SerializedReceiptEntry) -> Result<LedgerReceiptEntry, Malformed> {
    if e.schema_version == Some(2) {
        if !e.action_id.is_empty() {
            return Err("action_id");
        }
        let subject = match e.subject.clone().ok_or("subject")? {
            SerializedSubject::Action { action_id } => ReceiptSubject::Action { action_id },
            SerializedSubject::Session {
                session_id,
                task_id,
            } => ReceiptSubject::Session {
                session_id,
                task_id,
            },
            SerializedSubject::Tenant { tenant_id } => ReceiptSubject::Tenant { tenant_id },
        };
        let kind = match (&e.defense, e.kind.as_str()) {
            (Some(d), "defense_event") => ReceiptKindV2::DefenseEvent {
                kind: d.kind,
                severity: d.severity,
                ttp_id: d.ttp_id.clone(),
                metadata_digest: digest(&d.metadata_digest, "metadata_digest")?,
            },
            (None, k) => kind(k)?.into(),
            _ => return Err("defense"),
        };
        return Ok(LedgerReceiptEntry::V2(ReceiptEntryV2 {
            schema_version: 2,
            seq: e.seq,
            ledger_id: ledger(&e.ledger_id)?,
            database_epoch: epoch(&e.database_epoch, "database_epoch")?,
            subject,
            kind,
            timestamp_ms: timestamp(e.timestamp_ms, "timestamp_ms")?,
            payload_digest: digest(&e.payload_digest, "payload_digest")?,
            consumed_nonce: e.consumed_nonce.clone(),
            prev_hash: digest(&e.prev_hash, "prev_hash")?,
            entry_hash: digest(&e.entry_hash, "entry_hash")?,
            signer_key_id: e.signer_key_id.clone(),
            signature: hex_bytes(&e.signature_hex, "signature_hex")?,
        }));
    }
    if e.schema_version.unwrap_or(1) != 1 || e.subject.is_some() || e.defense.is_some() {
        return Err("schema_version");
    }
    Ok(LedgerReceiptEntry::V1(ReceiptEntry {
        seq: e.seq,
        ledger_id: ledger(&e.ledger_id)?,
        database_epoch: epoch(&e.database_epoch, "database_epoch")?,
        action_id: ActionId::parse(&e.action_id).map_err(|_| "action_id")?,
        kind: kind(&e.kind)?,
        timestamp_ms: timestamp(e.timestamp_ms, "timestamp_ms")?,
        payload_digest: digest(&e.payload_digest, "payload_digest")?,
        consumed_nonce: e.consumed_nonce.clone(),
        prev_hash: digest(&e.prev_hash, "prev_hash")?,
        entry_hash: digest(&e.entry_hash, "entry_hash")?,
        signer_key_id: e.signer_key_id.clone(),
        signature: hex_bytes(&e.signature_hex, "signature_hex")?,
    }))
}
fn head(h: &SerializedExportHeadV1) -> Result<ExportHeadV1, Malformed> {
    Ok(ExportHeadV1 {
        ledger_id: ledger(&h.ledger_id)?,
        database_epoch: epoch(&h.database_epoch, "database_epoch")?,
        signer_key_id: h.signer_key_id.clone(),
        epoch_link: h.epoch_link.as_ref().map(link).transpose()?,
        first_seq: h.first_seq,
        last_seq: h.last_seq,
        total_entries: h.total_entries,
        head_hash: digest(&h.head_hash, "head_hash")?,
        confirmed_seq: h.confirmed_seq,
        confirmed_head_hash: h
            .confirmed_head_hash
            .as_deref()
            .map(|v| digest(v, "confirmed_head_hash"))
            .transpose()?,
        checkpoint_digest: h
            .checkpoint_digest
            .as_deref()
            .map(|v| digest(v, "checkpoint_digest"))
            .transpose()?,
        exported_at_ms: timestamp(h.exported_at_ms, "exported_at_ms")?,
        auditor_nonce_hex: h.auditor_nonce_hex.clone(),
        signature: hex_bytes(&h.signature_hex, "signature_hex")?,
    })
}
fn checkpoint(c: &SerializedExternalCheckpoint) -> Result<ExternalCheckpoint, Malformed> {
    Ok(ExternalCheckpoint {
        ledger_id: ledger(&c.ledger_id)?,
        database_epoch: epoch(&c.database_epoch, "database_epoch")?,
        confirmed_seq: c.confirmed_seq,
        head_hash: digest(&c.head_hash, "head_hash")?,
        previous_confirmed: c.previous_confirmed.as_ref().map(anchor).transpose()?,
        consumed_approvals_digest: digest(
            &c.consumed_approvals_digest,
            "consumed_approvals_digest",
        )?,
        active_reservations_digest: digest(
            &c.active_reservations_digest,
            "active_reservations_digest",
        )?,
        checkpointed_at: timestamp(c.checkpointed_at, "checkpointed_at")?,
        checkpoint_key_id: c.checkpoint_key_id.clone(),
        sink_challenge: hex_bytes(&c.sink_challenge_hex, "sink_challenge_hex")?,
        epoch_link: c.epoch_link.as_ref().map(link).transpose()?,
        signature: hex_bytes(&c.signature_hex, "signature_hex")?,
    })
}
fn decode(p: &ReceiptExportPayload) -> Result<Bundle, String> {
    if p.schema_version == BUNDLE_SCHEMA {
        if p.export_head.is_some()
            || p.snapshot_head_seq.is_some()
            || p.snapshot_head_hash.is_some()
            || p.entries.iter().any(|e| e.schema_version == Some(2))
        {
            return Err("unexpected version two evidence".into());
        }
    } else if p.schema_version != "neuronedge-os-receipt-export/v2" || p.export_head.is_none() {
        return Err("unsupported schema_version".into());
    }
    let top = |field: Malformed| format!("malformed {field}");
    let mut entries = Vec::with_capacity(p.entries.len());
    for (i, e) in p.entries.iter().enumerate() {
        entries.push(entry(e).map_err(|field| format!("malformed entries[{i}].{field}"))?);
    }
    Ok(Bundle {
        ledger: ledger(&p.ledger_id).map_err(top)?,
        epoch: epoch(&p.database_epoch, "database_epoch").map_err(top)?,
        writer_key: hex_bytes(&p.writer_public_key_hex, "writer_public_key_hex").map_err(top)?,
        checkpoint_key: hex_bytes(&p.checkpoint_public_key_hex, "checkpoint_public_key_hex")
            .map_err(top)?,
        entries,
        checkpoint: p
            .checkpoint
            .as_ref()
            .map(checkpoint)
            .transpose()
            .map_err(|field| format!("malformed checkpoint.{field}"))?,
        previous: p
            .expected_previous_confirmed
            .as_ref()
            .map(anchor)
            .transpose()
            .map_err(top)?,
        epoch_link: p
            .expected_epoch_link
            .as_ref()
            .map(link)
            .transpose()
            .map_err(top)?,
    })
}

fn reason(e: ReceiptError) -> &'static str {
    match e {
        ReceiptError::Invalid => "malformed evidence",
        ReceiptError::Signature => "checkpoint signature rejected",
        ReceiptError::KeySeparation => KEY_SEPARATION,
        ReceiptError::MissingCheckpoint => "missing checkpoint",
        ReceiptError::Rollback => "rollback",
        ReceiptError::EpochLinkMismatch => "epoch link differs from the expected link",
        ReceiptError::RootMismatch => {
            "checkpoint state roots differ from the chain (an epoch with carried-over state \
             cannot be verified from this bundle format)"
        }
        ReceiptError::ReconciliationRequired => "reconciliation required",
        ReceiptError::NotCovered => "not covered by the checkpoint",
        ReceiptError::ExportHeadMismatch => "export head mismatch",
        ReceiptError::NonceMismatch => "auditor nonce mismatch",
        ReceiptError::InvalidSequence => "invalid receipt sequence or version downgrade",
    }
}
const KEY_SEPARATION: &str =
    "key separation violated: the checkpoint key must match its configured identity and differ \
     from the writer key";

/// The first identity field in which the bundle differs from the pinned record.
fn identity_mismatch(p: &ReceiptExportPayload, a: &TrustAnchorFile) -> Option<Malformed> {
    [
        ("ledger_id", &p.ledger_id, &a.ledger_id),
        ("database_epoch", &p.database_epoch, &a.database_epoch),
        ("writer_key_id", &p.writer_key_id, &a.writer_key_id),
        (
            "writer_public_key_hex",
            &p.writer_public_key_hex,
            &a.writer_public_key_hex,
        ),
        (
            "checkpoint_key_id",
            &p.checkpoint_key_id,
            &a.checkpoint_key_id,
        ),
        (
            "checkpoint_public_key_hex",
            &p.checkpoint_public_key_hex,
            &a.checkpoint_public_key_hex,
        ),
    ]
    .into_iter()
    .find_map(|(field, bundle, pinned)| (bundle != pinned).then_some(field))
}

/// Fail closed when no auditor nonce or explicit opt-out has been supplied.
/// Use [verify_receipt_bundle_with_nonce] to provide the verification policy.
///
/// `Err` means the cryptographic module is unusable, so the evidence was not examined.
pub fn verify_receipt_bundle(
    p: &ReceiptExportPayload,
    trust: Trust<'_>,
) -> Result<VerifyReport, FipsError> {
    verify_receipt_bundle_with_nonce(p, trust, None, false)
}

/// Verify a decoded bundle with an expected nonce or an explicit freshness opt-out.
pub fn verify_receipt_bundle_with_nonce(
    p: &ReceiptExportPayload,
    trust: Trust<'_>,
    expected_nonce: Option<&str>,
    allow_unverified_nonce: bool,
) -> Result<VerifyReport, FipsError> {
    Ok(verify_with(
        crate::self_test()?,
        p,
        trust,
        expected_nonce,
        allow_unverified_nonce,
    ))
}

fn verify_with(
    fips: FipsStatus,
    p: &ReceiptExportPayload,
    trust: Trust<'_>,
    nonce: Option<&str>,
    allow_unverified: bool,
) -> VerifyReport {
    verify_and_retain(fips, p, trust, nonce, allow_unverified, &mut None)
}

// Keep exactly the decoded entries that passed authentication for offline replay.
pub(super) fn verify_and_retain(
    fips: FipsStatus,
    p: &ReceiptExportPayload,
    trust: Trust<'_>,
    nonce: Option<&str>,
    allow_unverified: bool,
    verified: &mut Option<Bundle>,
) -> VerifyReport {
    *verified = None;
    let invalid = |why: String| VerifyReport::new(fips, trust, Outcome::Invalid, Some(why));
    if p.has_more {
        return invalid(
            "receipt export is truncated (has_more=true); assemble all pages before verification"
                .into(),
        );
    }
    if p.entries.len() as u64 != p.total_entries {
        return VerifyReport::new(
            fips,
            trust,
            Outcome::Tampered,
            Some("receipt count does not match total_entries".into()),
        );
    }
    let mut b = match decode(p) {
        Ok(b) => b,
        Err(why) => return invalid(why),
    };
    let mut min_confirmed = None;
    if let Trust::Pinned(a) = trust {
        // Equality here makes the decoded bundle identity and keys the pinned ones.
        if let Some(field) = identity_mismatch(p, a) {
            return invalid(format!("bundle {field} does not match the trust anchor"));
        }
        let anchors = (
            a.expected_previous_confirmed
                .as_ref()
                .map(anchor)
                .transpose(),
            a.expected_epoch_link.as_ref().map(link).transpose(),
        );
        // The bundle's own expectations are untrusted and must not be used.
        (b.previous, b.epoch_link) = match anchors {
            (Ok(previous), Ok(epoch_link)) => (previous, epoch_link),
            (Err(field), _) | (_, Err(field)) => {
                return invalid(format!("malformed trust anchor {field}"))
            }
        };
        if a.min_confirmed_seq == Some(0) {
            return invalid("trust anchor min_confirmed_seq must be >= 1".into());
        }
        min_confirmed = a.min_confirmed_seq;
        if b.checkpoint.is_none()
            && (b.epoch_link.is_some() || b.previous.is_some() || min_confirmed.is_some())
        {
            return VerifyReport::new(
                fips,
                trust,
                Outcome::RollbackDetected,
                Some("trust anchor requires a confirmed checkpoint, but bundle omits one".into()),
            );
        }
    }
    // The core verifier checks separation only when a checkpoint is present.
    if p.writer_key_id == p.checkpoint_key_id || b.writer_key == b.checkpoint_key {
        return invalid(KEY_SEPARATION.into());
    }
    let keys = TrustKeys {
        writer: TrustedKey {
            id: &p.writer_key_id,
            public_key: &b.writer_key,
        },
        checkpoint: TrustedKey {
            id: &p.checkpoint_key_id,
            public_key: &b.checkpoint_key,
        },
    };
    let mut core = if let Some(h) = &p.export_head {
        if nonce.is_none() && !allow_unverified {
            return invalid("missing --expected-nonce".into());
        }
        if p.snapshot_head_seq != Some(h.last_seq)
            || p.snapshot_head_hash.as_ref() != Some(&h.head_hash)
        {
            return invalid("snapshot head mismatch".into());
        }
        let Ok(h) = head(h) else {
            return invalid("invalid export head".into());
        };
        match neuronedge_os_receipts::verify_receipt_export(
            &h,
            &b.entries,
            b.checkpoint.as_ref(),
            nonce,
            &b.ledger,
            &b.epoch,
            b.previous.as_ref(),
            b.epoch_link.as_ref(),
            None,
            keys,
            &FipsHasher,
            &FipsEd25519Verifier,
        ) {
            Ok(report) => report.chain,
            Err(e) => return invalid(reason(e).into()),
        }
    } else {
        if !allow_unverified || nonce.is_some() {
            return invalid("expected a signed export head; legacy bundles require --allow-unverified-nonce without --expected-nonce".into());
        }
        verify_receipt_chain_ledger(
            &b.entries,
            b.checkpoint.as_ref(),
            &b.ledger,
            &b.epoch,
            b.previous.as_ref(),
            b.epoch_link.as_ref(),
            None,
            keys,
            &FipsHasher,
            &FipsEd25519Verifier,
        )
    };
    let accepted = matches!(
        core.status,
        VerificationStatus::Verified | VerificationStatus::VerifiedWithUnconfirmedSuffix
    );
    let confirmed = core.confirmed_checkpoint_seq.unwrap_or(0);
    let stale = min_confirmed.filter(|min| accepted && confirmed < *min);
    let (mut status, why) = match core.status {
        _ if stale.is_some() => {
            // As with any other rollback, report nothing as confirmed.
            core.confirmed_checkpoint_seq = None;
            core.checkpoint_key_id = None;
            core.epoch_link = None;
            core.unconfirmed_suffix_count = core.verified_head_seq;
            (
                Outcome::RollbackDetected,
                Some("the confirmed checkpoint is older than the pinned min_confirmed_seq"),
            )
        }
        VerificationStatus::Verified => (Outcome::Verified, None),
        VerificationStatus::VerifiedWithUnconfirmedSuffix => {
            (Outcome::VerifiedWithUnconfirmedSuffix, None)
        }
        VerificationStatus::RollbackDetected => (
            Outcome::RollbackDetected,
            Some("the chain or its checkpoint does not extend an expected confirmed head"),
        ),
        VerificationStatus::Tampered => (
            Outcome::Tampered,
            Some("an entry hash, chain link, identity or writer signature is wrong"),
        ),
        VerificationStatus::Invalid(e) => (Outcome::Invalid, Some(reason(e))),
    };
    let unconfirmed_entries = if status == Outcome::VerifiedWithUnconfirmedSuffix {
        p.entries
            .iter()
            .filter(|e| e.seq > confirmed)
            .map(|e| UnconfirmedEntry {
                seq: e.seq,
                action_id: e.action_id.clone(),
                kind: e.kind.clone(),
                confirmation: "UNCONFIRMED",
            })
            .collect()
    } else {
        Vec::new()
    };
    if accepted && matches!(trust, Trust::UnpinnedConsistencyCheck) {
        status = Outcome::UnpinnedSelfConsistent;
    }
    let report = VerifyReport {
        nonce_checked: p.export_head.is_some() && nonce.is_some(),
        verified_head_seq: core.verified_head_seq,
        confirmed_checkpoint_seq: core.confirmed_checkpoint_seq,
        checkpoint_key_id: core.checkpoint_key_id,
        epoch_link: core.epoch_link.map(|l| SerializedEpochLink {
            previous_epoch: l.previous_epoch.as_str().into(),
            previous_confirmed_seq: l.previous_confirmed_seq,
            previous_head_hash: l.previous_head_hash.to_oags_string(),
        }),
        unconfirmed_suffix_count: core.unconfirmed_suffix_count,
        unconfirmed_entries,
        freshness_checked: accepted
            && stale.is_none()
            && matches!(trust, Trust::Pinned(_))
            && (min_confirmed.is_some() || b.previous.is_some()),
        writer_key_id: Some(p.writer_key_id.clone()),
        writer_public_key_hex: Some(p.writer_public_key_hex.clone()),
        checkpoint_public_key_hex: Some(p.checkpoint_public_key_hex.clone()),
        ..VerifyReport::new(fips, trust, status, why.map(Into::into))
    };
    if matches!(
        status,
        Outcome::Verified | Outcome::VerifiedWithUnconfirmedSuffix
    ) {
        *verified = Some(b);
    }
    report
}

/// Load a trust anchor file.
pub fn read_trust_anchor(path: &Path) -> Result<TrustAnchorFile, input::InputError> {
    input::read_anchor_json(path, MAX_TRUST_ANCHOR_BYTES)
}

/// Load a bundle with no nonce or opt-out. Use [verify_file] to provide a nonce.
pub fn verify_receipt_bundle_file(
    path: &Path,
    trust: Trust<'_>,
) -> Result<VerifyReport, FipsError> {
    verify_file(path, trust, None, false)
}
/// Verify a bundle file with an expected nonce or an explicit freshness opt-out.
pub fn verify_file(
    path: &Path,
    trust: Trust<'_>,
    nonce: Option<&str>,
    allow_unverified: bool,
) -> Result<VerifyReport, FipsError> {
    let fips = crate::self_test()?;
    Ok(
        match input::read_json::<ReceiptExportPayload>(path, MAX_BUNDLE_BYTES) {
            Ok(p) => verify_with(fips, &p, trust, nonce, allow_unverified),
            Err(e) => VerifyReport::new(fips, trust, Outcome::Invalid, Some(e.to_string())),
        },
    )
}

pub(crate) fn export_consistent(p: &ReceiptExportPayload, nonce: &str) -> Result<bool, FipsError> {
    Ok(verify_with(
        crate::self_test()?,
        p,
        Trust::UnpinnedConsistencyCheck,
        Some(nonce),
        false,
    )
    .status
        == Outcome::UnpinnedSelfConsistent)
}
