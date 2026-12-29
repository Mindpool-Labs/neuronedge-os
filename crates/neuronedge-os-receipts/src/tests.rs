use super::*;
use crate::test_sha256::Hash;
use alloc::{format, vec, vec::Vec};
use neuronedge_os_crypto_traits::*;
use neuronedge_os_types::*;
struct Key(u8);
impl Ed25519Signer for Key {
    fn key_id(&self) -> &str {
        if self.0 == 1 {
            "writer"
        } else {
            "external"
        }
    }
    fn public_key(&self) -> [u8; 32] {
        [self.0; 32]
    }
    fn sign(&self, m: &[u8]) -> Result<[u8; 64], CryptoError> {
        let mut s = [0; 64];
        s[..32].copy_from_slice(&self.public_key());
        s[32..].copy_from_slice(&Hash.sha256(m));
        Ok(s)
    }
}
impl Ed25519Verifier for Key {
    fn verify(&self, k: &[u8; 32], m: &[u8], s: &[u8; 64]) -> Result<(), CryptoError> {
        if &s[..32] == k && s[32..] == Hash.sha256(m) {
            Ok(())
        } else {
            Err(CryptoError::InvalidSignature)
        }
    }
}
const KEYS: TrustKeys<'static> = TrustKeys {
    writer: TrustedKey {
        id: "writer",
        public_key: &[1; 32],
    },
    checkpoint: TrustedKey {
        id: "external",
        public_key: &[2; 32],
    },
};
const ZERO: Sha256Digest = Sha256Digest::from_bytes([0; 32]);
type Test = Result<(), ReceiptError>;
fn chain() -> Result<Vec<ReceiptEntry>, ReceiptError> {
    let mut entries = Vec::new();
    let mut prev = ZERO;
    for (i, kind) in [
        ReceiptKind::IntentRecorded,
        ReceiptKind::BudgetReserved,
        ReceiptKind::ApprovalConsumed,
        ReceiptKind::DispatchStarted,
    ]
    .into_iter()
    .enumerate()
    {
        let e = ReceiptEntry {
            seq: i as u64 + 1,
            ledger_id: LedgerId::parse(&format!("ldg_{:032x}", 1))?,
            database_epoch: DatabaseEpoch::parse(&format!("ep_{:032x}", 1))?,
            action_id: ActionId::parse(&format!("act_{:032x}", 1))?,
            kind,
            consumed_nonce: (kind == ReceiptKind::ApprovalConsumed).then(|| "approval".into()),
            timestamp_ms: TimestampMs::new(42)?,
            payload_digest: ZERO,
            prev_hash: prev,
            entry_hash: ZERO,
            signer_key_id: "".into(),
            signature: [0; 64],
        }
        .sign(&Hash, &Key(1))?;
        prev = e.entry_hash;
        entries.push(e)
    }
    Ok(entries)
}
fn cp(entries: &[ReceiptEntry]) -> Result<ExternalCheckpoint, ReceiptError> {
    let e = entries.last().ok_or(ReceiptError::Invalid)?;
    let (a, b) = state_roots(entries, None, &Hash);
    ExternalCheckpoint {
        ledger_id: e.ledger_id.clone(),
        database_epoch: e.database_epoch.clone(),
        confirmed_seq: e.seq,
        head_hash: e.entry_hash,
        consumed_approvals_digest: a,
        active_reservations_digest: b,
        checkpointed_at: e.timestamp_ms,
        checkpoint_key_id: "".into(),
        sink_challenge: [7; 32],
        epoch_link: None,
        previous_confirmed: None,
        signature: [0; 64],
    }
    .sign(None, &Hash, &Key(2))
}
fn dispatch(e: &[ReceiptEntry], c: Option<&ExternalCheckpoint>) -> Test {
    gate(
        e,
        c,
        &expected(e)?,
        DispatchOrigin::FreshLocalWriter,
        &mut Sink(true),
    )
    .map(drop)
}
struct Sink(bool);
impl ChallengeSink for Sink {
    fn consume(&mut self, challenge: &[u8; 32]) -> bool {
        challenge == &[7; 32] && core::mem::take(&mut self.0)
    }
}
fn expected(e: &[ReceiptEntry]) -> Result<DispatchRequirements, ReceiptError> {
    let (a, b) = state_roots(e, None, &Hash);
    Ok(DispatchRequirements {
        min_confirmed_seq: 0,
        now_ms: TimestampMs::new(42)?,
        max_checkpoint_age_ms: 5,
        live_consumed_approvals_digest: a,
        live_active_reservations_digest: b,
    })
}
fn gate(
    e: &[ReceiptEntry],
    c: Option<&ExternalCheckpoint>,
    r: &DispatchRequirements,
    origin: DispatchOrigin,
    sink: &mut Sink,
) -> Result<DispatchPermit, ReceiptError> {
    verify_pre_dispatch_checkpoint(
        c,
        e,
        &e[0].ledger_id,
        &e[0].database_epoch,
        None,
        None,
        None,
        &ActionId::parse(&format!("act_{:032x}", 1))?,
        &ZERO,
        &ZERO,
        &ZERO,
        &[7; 32],
        r,
        origin,
        sink,
        KEYS,
        &Hash,
        &Key(0),
    )
}
fn report(e: &[ReceiptEntry], c: Option<&ExternalCheckpoint>) -> VerificationReport {
    verify_receipt_chain(
        e,
        c,
        &e[0].ledger_id,
        &e[0].database_epoch,
        None,
        None,
        None,
        KEYS,
        &Hash,
        &Key(0),
    )
}
#[test]
fn coverage_and_suffix() -> Test {
    let e = chain()?;
    let c = cp(&e[..3])?;
    assert!(dispatch(&e[..3], Some(&c)).is_err());
    assert_eq!(
        report(&e[..3], Some(&c)).status,
        VerificationStatus::Verified
    );
    assert_eq!(
        report(&e, Some(&c)),
        VerificationReport {
            epoch_link: None,
            status: VerificationStatus::VerifiedWithUnconfirmedSuffix,
            confirmed_checkpoint_seq: Some(3),
            checkpoint_key_id: Some("external".into()),
            verified_head_seq: 4,
            unconfirmed_suffix_count: 1
        }
    );
    assert_eq!(report(&e, None).unconfirmed_suffix_count, 4);
    assert!(dispatch(&e, Some(&c)).is_err());
    assert_eq!(dispatch(&e, None), Err(ReceiptError::MissingCheckpoint));
    assert!(dispatch(&e[..3], Some(&cp(&e[..2])?)).is_err());
    Ok(())
}
#[test]
fn rollback_and_roots() -> Test {
    let e = chain()?;
    let e = &e[..3];
    let c = cp(e)?;
    assert_eq!(
        report(&e[..2], Some(&c)).status,
        VerificationStatus::RollbackDetected
    );
    assert_eq!(dispatch(&e[..2], Some(&c)), Err(ReceiptError::Rollback));
    {
        let mut bad = c.clone();
        bad.head_hash = ZERO;
        let signed = bad.sign(None, &Hash, &Key(2))?;
        assert_eq!(dispatch(e, Some(&signed)), Err(ReceiptError::Rollback));
    }
    {
        let mut bad = c.clone();
        bad.ledger_id = LedgerId::parse(&format!("ldg_{:032x}", 2))?;
        let signed = bad.sign(None, &Hash, &Key(2))?;
        assert_eq!(dispatch(e, Some(&signed)), Err(ReceiptError::Rollback));
    }
    {
        let mut bad = c.clone();
        bad.database_epoch = DatabaseEpoch::parse(&format!("ep_{:032x}", 2))?;
        let signed = bad.sign(None, &Hash, &Key(2))?;
        assert_eq!(dispatch(e, Some(&signed)), Err(ReceiptError::Rollback));
    }
    {
        let mut bad = c.clone();
        bad.consumed_approvals_digest = ZERO;
        let signed = bad.sign(None, &Hash, &Key(2))?;
        assert_eq!(dispatch(e, Some(&signed)), Err(ReceiptError::RootMismatch));
    }
    {
        let mut bad = c.clone();
        bad.active_reservations_digest = ZERO;
        let signed = bad.sign(None, &Hash, &Key(2))?;
        assert_eq!(dispatch(e, Some(&signed)), Err(ReceiptError::RootMismatch));
    }
    Ok(())
}
#[test]
fn independent_keys_and_signature() -> Test {
    let e = chain()?;
    let mut c = cp(&e[..3])?;
    for writer in [
        TrustedKey {
            id: "external",
            public_key: &[1; 32],
        },
        TrustedKey {
            id: "writer",
            public_key: &[2; 32],
        },
    ] {
        assert_eq!(
            c.verify_checkpoint(KEYS.checkpoint, writer, &Hash, &Key(0)),
            Err(ReceiptError::KeySeparation)
        )
    }
    c.signature[0] ^= 1;
    assert_eq!(dispatch(&e[..3], Some(&c)), Err(ReceiptError::Signature));
    Ok(())
}
#[test]
fn chain_integrity() -> Test {
    let e = chain()?;
    {
        let mut bad = e.clone();
        bad[0].prev_hash = e[0].entry_hash;
        assert!(matches!(
            report(&bad, None).status,
            VerificationStatus::Tampered
        ));
    }
    {
        let mut bad = e.clone();
        bad[1].prev_hash = ZERO;
        assert!(matches!(
            report(&bad, None).status,
            VerificationStatus::Tampered
        ));
    }
    {
        let mut bad = e.clone();
        bad[2].seq = 4;
        assert!(matches!(
            report(&bad, None).status,
            VerificationStatus::Tampered
        ));
    }
    {
        let mut bad = e.clone();
        bad[2].signature[35] ^= 1;
        assert!(matches!(
            report(&bad, None).status,
            VerificationStatus::Tampered
        ));
    }
    {
        let mut bad = e.clone();
        bad[0].payload_digest = e[0].entry_hash;
        assert!(matches!(
            report(&bad, None).status,
            VerificationStatus::Tampered
        ));
    }
    {
        let mut bad = e.clone();
        bad[1].entry_hash = ZERO;
        assert!(matches!(
            report(&bad, None).status,
            VerificationStatus::Tampered
        ));
    }
    {
        let mut bad = e.clone();
        bad[1].signer_key_id = "external".into();
        assert!(matches!(
            report(&bad, None).status,
            VerificationStatus::Tampered
        ));
    }
    {
        let mut bad = e.clone();
        bad[1].database_epoch = DatabaseEpoch::parse(&format!("ep_{:032x}", 3))?;
        assert!(matches!(
            report(&bad, None).status,
            VerificationStatus::Tampered
        ));
    }
    {
        let mut bad = e.clone();
        bad[1].ledger_id = LedgerId::parse(&format!("ldg_{:032x}", 3))?;
        assert!(matches!(
            report(&bad, None).status,
            VerificationStatus::Tampered
        ));
    }
    Ok(())
}
#[test]
fn unrelated_approval() -> Test {
    let mut e = chain()?;
    e[2].action_id = ActionId::parse(&format!("act_{:032x}", 2))?;
    e[2] = e[2].clone().sign(&Hash, &Key(1))?;
    let c = cp(&e[..3])?;
    assert_eq!(dispatch(&e[..3], Some(&c)), Err(ReceiptError::NotCovered));
    Ok(())
}
fn manifest_fixture() -> Result<EvidenceBundleManifestV1, ReceiptError> {
    Ok(EvidenceBundleManifestV1 {
        bundle_id: BundleId::parse(&format!("bun_{:032x}", 1))?,
        schema_version: "1.0".into(),
        task_id: TaskId::parse(&format!("task_{:032x}", 1))?,
        database_epoch: DatabaseEpoch::parse(&format!("ep_{:032x}", 1))?,
        exported_at: TimestampMs::new(0)?,
        software_version: "1".into(),
        redaction: vec![Redaction {
            path: "records/task/000001.json".into(),
            members: vec!["/name".into()],
        }],
        records: vec![EvidenceRecord {
            path: "records/task/000001.json".into(),
            kind: "task".into(),
            key: vec![KeyPart::Number(1)],
            object_version: 1,
            sha256: ZERO,
            bytes: 1,
            entry_seq: None,
        }],
        chain: None,
        manifest_digest: ZERO,
        signature: None,
    })
}
#[test]
fn manifest_coverage() -> Test {
    let mut m = manifest_fixture()?.sign(&Hash, &Key(1))?;
    m.verify(KEYS.writer, &Hash, &Key(0))?;
    let file = m.file_bytes()?;
    assert_eq!(file, include_bytes!("manifest.json").as_slice());
    assert!(!file.windows(8).any(|w| w == br#""domain""#));
    let bytes = m.canonical_bytes()?;
    m.signature = None;
    m.manifest_digest = ZERO;
    assert_eq!(bytes, m.canonical_bytes()?);
    assert!(m.verify(KEYS.writer, &Hash, &Key(0)).is_err());
    m.records.push(m.records[0].clone());
    assert!(m.canonical_bytes().is_err());
    Ok(())
}
#[test]
fn stale_checkpoint_cannot_reenable_dispatch() -> Test {
    let mut entries = chain()?;
    let c = cp(&entries[..3])?;
    for kind in [
        ReceiptKind::Reconciled,
        ReceiptKind::Revoked,
        ReceiptKind::DispatchOutcomeKnown,
        ReceiptKind::DispatchOutcomeUnknown,
        ReceiptKind::BudgetReserved,
        ReceiptKind::ApprovalConsumed,
    ] {
        entries[3].kind = kind;
        entries[3].consumed_nonce =
            (kind == ReceiptKind::ApprovalConsumed).then(|| "second".into());
        entries[3] = entries[3].clone().sign(&Hash, &Key(1))?;
        assert_eq!(dispatch(&entries, Some(&c)), Err(ReceiptError::NotCovered));
    }
    Ok(())
}

#[test]
fn c1_marker_must_be_confirmed() -> Test {
    let e = chain()?;
    assert!(dispatch(&e[..3], Some(&cp(&e[..3])?)).is_err());
    Ok(())
}
#[test]
fn l1_missing_intent() -> Test {
    let mut e = chain()?;
    e[0].kind = ReceiptKind::Revoked;
    e[0].action_id = ActionId::parse(&format!("act_{:032x}", 2))?;
    resign(&mut e)?;
    assert!(dispatch(&e, Some(&cp(&e)?)).is_err());
    Ok(())
}
fn resign(entries: &mut [ReceiptEntry]) -> Test {
    let mut prev = ZERO;
    for (i, e) in entries.iter_mut().enumerate() {
        e.seq = i as u64 + 1;
        e.prev_hash = prev;
        *e = e.clone().sign(&Hash, &Key(1))?;
        prev = e.entry_hash;
    }
    Ok(())
}
#[test]
fn l2_tamper_precedes_rollback() -> Test {
    let mut e = chain()?;
    let c = cp(&e)?;
    e[3].entry_hash = ZERO;
    assert_eq!(report(&e, Some(&c)).status, VerificationStatus::Tampered);
    Ok(())
}

#[test]
fn c1_restore_and_single_use() -> Test {
    let e = chain()?;
    let c = cp(&e)?;
    let mut r = expected(&e)?;
    let mut sink = Sink(true);
    let fresh = DispatchOrigin::FreshLocalWriter;
    assert_eq!(
        gate(&e[..3], Some(&c), &r, fresh, &mut sink).err(),
        Some(ReceiptError::Rollback)
    );
    assert_eq!(
        gate(&e, Some(&c), &r, DispatchOrigin::Recovery, &mut sink).err(),
        Some(ReceiptError::ReconciliationRequired)
    );
    r.min_confirmed_seq = 5;
    assert!(gate(&e, Some(&c), &r, fresh, &mut sink).is_err());
    r.min_confirmed_seq = 4;
    for now in [41, 48] {
        r.now_ms = TimestampMs::new(now)?;
        assert!(gate(&e, Some(&c), &r, fresh, &mut sink).is_err());
    }
    r.now_ms = TimestampMs::new(47)?;
    let permit = gate(&e, Some(&c), &r, fresh, &mut sink)?;
    assert_eq!((permit.dispatch_seq(), permit.confirmed_seq()), (4, 4));
    assert_eq!(permit.action_id(), &e[0].action_id);
    assert!(gate(&e, Some(&c), &r, fresh, &mut sink).is_err());
    let mut bad = c.clone();
    bad.sink_challenge = [8; 32];
    assert!(bad
        .verify_checkpoint(KEYS.checkpoint, KEYS.writer, &Hash, &Key(0))
        .is_err());
    assert!(dispatch(&e, Some(&bad.sign(None, &Hash, &Key(2))?)).is_err());
    Ok(())
}
#[test]
fn h1_action_and_payload_substitution() -> Test {
    let mut e = chain()?;
    let c = cp(&e)?;
    let other = ActionId::parse(&format!("act_{:032x}", 2))?;
    assert!(verify_pre_dispatch_checkpoint(
        Some(&c),
        &e,
        &c.ledger_id,
        &c.database_epoch,
        None,
        None,
        None,
        &other,
        &ZERO,
        &ZERO,
        &ZERO,
        &[7; 32],
        &expected(&e)?,
        DispatchOrigin::FreshLocalWriter,
        &mut Sink(true),
        KEYS,
        &Hash,
        &Key(0)
    )
    .is_err());
    for i in 1..4 {
        e[i].payload_digest = c.head_hash;
        resign(&mut e)?;
        assert!(dispatch(&e, Some(&cp(&e)?)).is_err());
        e[i].payload_digest = ZERO;
    }
    Ok(())
}
#[test]
fn l1_exact_order_and_no_terminal_events() -> Test {
    let mut e = chain()?;
    e.swap(1, 2);
    resign(&mut e)?;
    assert!(dispatch(&e, Some(&cp(&e)?)).is_err());
    for kind in [
        ReceiptKind::IntentRecorded,
        ReceiptKind::BudgetReserved,
        ReceiptKind::ApprovalConsumed,
        ReceiptKind::DispatchStarted,
        ReceiptKind::DispatchOutcomeKnown,
        ReceiptKind::DispatchOutcomeUnknown,
        ReceiptKind::Revoked,
        ReceiptKind::Reconciled,
    ] {
        let mut e = chain()?;
        e.push(e[0].clone());
        e[4].kind = kind;
        e[4].consumed_nonce = (kind == ReceiptKind::ApprovalConsumed).then(|| "second".into());
        resign(&mut e)?;
        assert!(dispatch(&e, Some(&cp(&e)?)).is_err());
    }
    Ok(())
}
#[test]
fn m3_partial_live_restore_and_grant_nonce() -> Test {
    let mut e = chain()?;
    let before = state_roots(&e, None, &Hash);
    let mut grant = e[0].clone();
    grant.kind = ReceiptKind::GrantIssued;
    grant.consumed_nonce = Some("grant".into());
    grant.action_id = ActionId::parse(&format!("act_{:032x}", 2))?;
    e.insert(0, grant);
    resign(&mut e)?;
    let c = cp(&e)?;
    let mut r = expected(&e)?;
    let live = live_state_roots(
        &[(e[3].action_id.clone(), [0; 32], "approval".into())].into(),
        &[(e[0].action_id.clone(), [0; 32], "grant".into())].into(),
        &[(e[2].action_id.clone(), ZERO)].into(),
        &Hash,
    );
    assert_eq!(live, state_roots(&e, None, &Hash));
    assert_ne!(before.0, live.0);
    dispatch(&e, Some(&c))?;
    r.live_consumed_approvals_digest = before.0;
    assert_eq!(
        gate(
            &e,
            Some(&c),
            &r,
            DispatchOrigin::FreshLocalWriter,
            &mut Sink(true)
        )
        .err(),
        Some(ReceiptError::RootMismatch)
    );
    r.live_consumed_approvals_digest = live.0;
    r.live_active_reservations_digest = ZERO;
    assert_eq!(
        gate(
            &e,
            Some(&c),
            &r,
            DispatchOrigin::FreshLocalWriter,
            &mut Sink(true)
        )
        .err(),
        Some(ReceiptError::RootMismatch)
    );
    Ok(())
}
#[test]
fn m4_pinned_history_and_epoch_link() -> Test {
    let e = chain()?;
    let mut c = cp(&e)?;
    let prior = DatabaseEpoch::parse(&format!("db_{:032x}", 2))?;
    let other = LedgerId::parse(&format!("ldg_{:032x}", 2))?;
    for (l, d) in [(&other, &c.database_epoch), (&c.ledger_id, &prior)] {
        assert_ne!(
            verify_receipt_chain(&e, Some(&c), l, d, None, None, None, KEYS, &Hash, &Key(0)).status,
            VerificationStatus::Verified
        );
        assert!(verify_pre_dispatch_checkpoint(
            Some(&c),
            &e,
            l,
            d,
            None,
            None,
            None,
            &e[0].action_id,
            &ZERO,
            &ZERO,
            &ZERO,
            &[7; 32],
            &expected(&e)?,
            DispatchOrigin::FreshLocalWriter,
            &mut Sink(true),
            KEYS,
            &Hash,
            &Key(0)
        )
        .is_err());
    }
    c.epoch_link = Some(EpochLink {
        previous_epoch: prior,
        previous_confirmed_seq: 9,
        previous_head_hash: c.head_hash,
    });
    let mut signed = c.sign(None, &Hash, &Key(2))?;
    assert_eq!(
        dispatch(&e, Some(&signed)),
        Err(ReceiptError::EpochLinkMismatch)
    );
    assert_eq!(
        report(&e, Some(&signed)).status,
        VerificationStatus::Invalid(ReceiptError::EpochLinkMismatch)
    );
    let mut link = signed.epoch_link.clone().ok_or(ReceiptError::Invalid)?;
    let (gate, offline) = verify_both(&e, &signed, None, Some(&link), None)?;
    gate?;
    assert_eq!(offline.status, VerificationStatus::Verified);
    assert_eq!(offline.epoch_link, Some(link.clone()));
    link.previous_head_hash = ZERO;
    let (gate, offline) = verify_both(&e, &signed, None, Some(&link), None)?;
    assert_eq!(gate, Err(ReceiptError::EpochLinkMismatch));
    assert_eq!(
        offline.status,
        VerificationStatus::Invalid(ReceiptError::EpochLinkMismatch)
    );
    assert_eq!(offline.epoch_link, None);
    signed.epoch_link = None;
    assert!(dispatch(&e, Some(&signed)).is_err());
    Ok(())
}

#[test]
fn m10_parse_and_digest_oags_manifest() -> Test {
    let mut m = manifest_fixture()?;
    let json = include_str!("manifest.json")
        .replace("bun_", "bundle_")
        .replace("ep_", "db_");
    let mut wire: serde_json::Value =
        serde_json::from_str(&json).map_err(|_| ReceiptError::Invalid)?;
    m.bundle_id = BundleId::parse(wire["bundle_id"].as_str().ok_or(ReceiptError::Invalid)?)?;
    m.database_epoch = DatabaseEpoch::parse(
        wire["database_epoch"]
            .as_str()
            .ok_or(ReceiptError::Invalid)?,
    )?;
    m.manifest_digest = m.digest(&Hash)?;
    assert_eq!(
        m.manifest_digest.to_oags_string(),
        "sha-256:3c2f4c5491fccd06447eee84de198a3ddb10ff35e04f8aff1fc91a7b1a25400c"
    );
    wire["signature"] = serde_json::Value::Null;
    wire["manifest_digest"] = m.manifest_digest.to_oags_string().into();
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&m.file_bytes()?)
            .map_err(|_| ReceiptError::Invalid)?,
        wire
    );
    Ok(())
}

#[test]
fn m3_live_restore_cannot_hide_a_later_grant() -> Test {
    let mut e = chain()?;
    let c = cp(&e)?;
    let restored = expected(&e)?;
    let mut grant = e[0].clone();
    grant.action_id = ActionId::parse(&format!("act_{:032x}", 2))?;
    grant.kind = ReceiptKind::GrantIssued;
    grant.consumed_nonce = Some("grant".into());
    e.push(grant);
    resign(&mut e)?;
    assert_eq!(
        gate(
            &e,
            Some(&c),
            &restored,
            DispatchOrigin::FreshLocalWriter,
            &mut Sink(true)
        )
        .err(),
        Some(ReceiptError::RootMismatch)
    );
    Ok(())
}

fn verify_both(
    e: &[ReceiptEntry],
    c: &ExternalCheckpoint,
    anchor: Option<&CheckpointAnchor>,
    link: Option<&EpochLink>,
    carry: Option<&LiveStateIndex>,
) -> Result<(Test, VerificationReport), ReceiptError> {
    let mut r = expected(e)?;
    (
        r.live_consumed_approvals_digest,
        r.live_active_reservations_digest,
    ) = state_roots(e, carry, &Hash);
    let mut sink = Sink(true);
    let result = verify_pre_dispatch_checkpoint(
        Some(c),
        e,
        &c.ledger_id,
        &c.database_epoch,
        anchor,
        link,
        carry,
        &e[0].action_id,
        &ZERO,
        &ZERO,
        &ZERO,
        &[7; 32],
        &r,
        DispatchOrigin::FreshLocalWriter,
        &mut sink,
        KEYS,
        &Hash,
        &Key(0),
    )
    .map(drop);
    assert_eq!(sink.0, result.is_err());
    let offline = verify_receipt_chain(
        e,
        Some(c),
        &c.ledger_id,
        &c.database_epoch,
        anchor,
        link,
        carry,
        KEYS,
        &Hash,
        &Key(0),
    );
    Ok((result, offline))
}

#[test]
fn restored_marker_cannot_replace_confirmed_fourth_entry() -> Test {
    let mut e = chain()?;
    let original = cp(&e)?;
    let anchor = CheckpointAnchor {
        seq: 4,
        head_hash: original.head_hash,
    };
    verify_both(&e, &original, Some(&anchor), None, None)?.0?;
    let mut marker = e.pop().ok_or(ReceiptError::Invalid)?;
    let truncated = cp(&e)?;
    assert_eq!(
        truncated.clone().sign(Some(anchor), &Hash, &Key(2)),
        Err(ReceiptError::Rollback)
    );
    marker.timestamp_ms = TimestampMs::new(41)?;
    e.push(marker.sign(&Hash, &Key(1))?);
    let fork = cp(&e)?;
    assert_ne!(fork.head_hash, anchor.head_hash);
    assert_eq!(
        fork.clone().sign(Some(anchor), &Hash, &Key(2)),
        Err(ReceiptError::Rollback)
    );
    for (entries, c) in [(&e[..3], &truncated), (&e[..], &fork)] {
        let (gate, offline) = verify_both(entries, c, Some(&anchor), None, None)?;
        assert_eq!(gate, Err(ReceiptError::Rollback));
        assert_eq!(offline.status, VerificationStatus::RollbackDetected);
    }
    let mut extra = e[0].clone();
    extra.action_id = ActionId::parse(&format!("act_{:032x}", 2))?;
    e.push(extra);
    resign(&mut e)?;
    let longer = cp(&e)?.sign(Some(anchor), &Hash, &Key(2))?;
    for expected in [None, Some(&anchor)] {
        let (gate, offline) = verify_both(&e, &longer, expected, None, None)?;
        assert_eq!(gate, Err(ReceiptError::Rollback));
        assert_eq!(offline.status, VerificationStatus::RollbackDetected);
    }
    Ok(())
}

#[test]
fn signed_anchor_is_required_for_extension() -> Test {
    let e = chain()?;
    let a = CheckpointAnchor {
        seq: 3,
        head_hash: e[2].entry_hash,
    };
    let mut c = cp(&e)?;
    assert_eq!(
        verify_both(&e, &c, Some(&a), None, None)?.0,
        Err(ReceiptError::Rollback)
    );
    c = c.sign(Some(a), &Hash, &Key(2))?;
    verify_both(&e, &c, Some(&a), None, None)?.0?;
    c.previous_confirmed = None;
    assert_eq!(dispatch(&e, Some(&c)), Err(ReceiptError::Signature));
    Ok(())
}

#[test]
fn rollover_preserves_unresolved_holds_and_nonces() -> Test {
    let e = chain()?;
    let prior = ActionId::parse(&format!("act_{:032x}", 2))?;
    let mut carry = LiveStateIndex::default();
    carry.holds.insert(prior.clone(), ZERO);
    carry
        .approvals
        .insert((prior.clone(), [1; 32], "once".into()));
    carry.grants.insert((prior, [2; 32], "issue".into()));
    let mut c = cp(&e)?;
    c.epoch_link = Some(EpochLink {
        previous_epoch: DatabaseEpoch::parse(&format!("db_{:032x}", 2))?,
        previous_confirmed_seq: 7,
        previous_head_hash: e[2].entry_hash,
    });
    (c.consumed_approvals_digest, c.active_reservations_digest) =
        state_roots(&e, Some(&carry), &Hash);
    c = c.sign(None, &Hash, &Key(2))?;
    let (gate, offline) = verify_both(&e, &c, None, c.epoch_link.as_ref(), Some(&carry))?;
    gate?;
    assert_eq!(offline.epoch_link, c.epoch_link);
    for i in 0..3 {
        let mut missing = carry.clone();
        match i {
            0 => missing.holds.clear(),
            1 => missing.approvals.clear(),
            _ => missing.grants.clear(),
        }
        let (gate, offline) = verify_both(&e, &c, None, c.epoch_link.as_ref(), Some(&missing))?;
        assert_eq!(gate, Err(ReceiptError::RootMismatch));
        assert_eq!(
            offline.status,
            VerificationStatus::Invalid(ReceiptError::RootMismatch)
        );
    }
    Ok(())
}

#[test]
fn live_nonce_loss_or_substitution_is_detected() -> Test {
    let mut e = chain()?;
    let c = cp(&e)?;
    let mut r = expected(&e)?;
    for nonce in ["", "other"] {
        let approvals = [(e[2].action_id.clone(), [0; 32], nonce.into())].into();
        r.live_consumed_approvals_digest =
            live_state_roots(&approvals, &NonceSet::new(), &Default::default(), &Hash).0;
        assert_eq!(
            gate(
                &e,
                Some(&c),
                &r,
                DispatchOrigin::FreshLocalWriter,
                &mut Sink(true)
            )
            .err(),
            Some(ReceiptError::RootMismatch)
        );
    }
    e[2].consumed_nonce = Some("other".into());
    assert_eq!(report(&e, Some(&c)).status, VerificationStatus::Tampered);
    e[2].consumed_nonce = None;
    assert_eq!(
        e[2].clone().sign(&Hash, &Key(1)),
        Err(ReceiptError::Invalid)
    );
    Ok(())
}

#[test]
fn only_known_settlement_or_reconciliation_releases_hold() -> Test {
    let mut e = chain()?;
    let held = state_roots(&e, None, &Hash);
    let empty = state_roots(&[], None, &Hash).1;
    assert_ne!(held.1, empty);
    let mut event = e[0].clone();
    event.kind = ReceiptKind::DispatchOutcomeUnknown;
    e.push(event.clone());
    resign(&mut e)?;
    assert_eq!(state_roots(&e, None, &Hash), held);
    let unknown = cp(&e)?;
    e[4].kind = ReceiptKind::DispatchOutcomeKnown;
    assert_eq!(
        report(&e, Some(&unknown)).status,
        VerificationStatus::Tampered
    );
    resign(&mut e)?;
    assert_eq!(state_roots(&e, None, &Hash), (held.0, empty));
    e[4].kind = ReceiptKind::DispatchOutcomeUnknown;
    event.kind = ReceiptKind::Reconciled;
    e.push(event);
    resign(&mut e)?;
    assert_eq!(state_roots(&e, None, &Hash), (held.0, empty));
    Ok(())
}

#[test]
fn repeat_dispatch_across_epoch_rollover_requires_reconciliation() -> Test {
    let e = chain()?;
    for carry_approval in [false, true] {
        let mut carry = LiveStateIndex::default();
        if carry_approval {
            carry
                .approvals
                .insert((e[0].action_id.clone(), [0; 32], "nonce".into()));
        } else {
            carry.holds.insert(e[0].action_id.clone(), ZERO);
        }
        let mut c = cp(&e)?;
        (c.consumed_approvals_digest, c.active_reservations_digest) =
            state_roots(&e, Some(&carry), &Hash);
        c = c.sign(None, &Hash, &Key(2))?;
        let (gate, _offline) = verify_both(&e, &c, None, None, Some(&carry))?;
        assert_eq!(gate, Err(ReceiptError::ReconciliationRequired));
    }
    Ok(())
}

fn as_v2(e: &ReceiptEntry) -> ReceiptEntryV2 {
    ReceiptEntryV2 {
        schema_version: 2,
        seq: e.seq,
        ledger_id: e.ledger_id.clone(),
        database_epoch: e.database_epoch.clone(),
        subject: ReceiptSubject::Action {
            action_id: e.action_id.clone(),
        },
        kind: e.kind.into(),
        timestamp_ms: e.timestamp_ms,
        payload_digest: e.payload_digest,
        consumed_nonce: e.consumed_nonce.clone(),
        prev_hash: e.prev_hash,
        entry_hash: ZERO,
        signer_key_id: "writer".into(),
        signature: [0; 64],
    }
}

fn defense_entry(e: &ReceiptEntry) -> Result<ReceiptEntryV2, ReceiptError> {
    Ok(ReceiptEntryV2 {
        subject: ReceiptSubject::Session {
            session_id: SessionId::parse(&format!("sess_{:032x}", 1))?,
            task_id: TaskId::parse(&format!("task_{:032x}", 1))?,
        },
        kind: ReceiptKindV2::DefenseEvent {
            kind: DefenseEventKind::SessionContained,
            severity: DefenseSeverity::High,
            ttp_id: Some("T1000.1-a_b".into()),
            metadata_digest: ZERO,
        },
        consumed_nonce: None,
        ..as_v2(e)
    })
}

#[test]
fn v2_subjects_and_validation() -> Test {
    let e = chain()?;
    let action = as_v2(&e[0]);
    let event = defense_entry(&e[0])?;
    for entry in [
        action.clone(),
        event.clone(),
        ReceiptEntryV2 {
            subject: action.subject.clone(),
            ..event.clone()
        },
    ] {
        let mut signed = entry.sign(&Hash, &Key(1))?;
        signed.verify(KEYS.writer.public_key, &Hash, &Key(0))?;
        signed.payload_digest = Sha256Digest::from_bytes([1; 32]);
        assert_eq!(
            signed.verify(KEYS.writer.public_key, &Hash, &Key(0)),
            Err(ReceiptError::Invalid)
        );
    }
    for invalid in [
        ReceiptEntryV2 {
            schema_version: 1,
            ..action.clone()
        },
        ReceiptEntryV2 {
            schema_version: 3,
            ..event.clone()
        },
        ReceiptEntryV2 {
            subject: event.subject.clone(),
            ..action.clone()
        },
        ReceiptEntryV2 {
            consumed_nonce: Some("nonce".into()),
            ..event.clone()
        },
        ReceiptEntryV2 {
            seq: 0,
            ..event.clone()
        },
    ] {
        assert_eq!(invalid.sign(&Hash, &Key(1)), Err(ReceiptError::Invalid));
    }
    for bad in ["", "a b", "a\n", "é", "a/", &"x".repeat(65)] {
        let mut invalid = event.clone();
        if let ReceiptKindV2::DefenseEvent { ttp_id, .. } = &mut invalid.kind {
            *ttp_id = Some(bad.into());
        }
        assert_eq!(invalid.compute_hash(&Hash), Err(ReceiptError::Invalid));
    }
    for kind in [ReceiptKindV2::GrantIssued, ReceiptKindV2::ApprovalConsumed] {
        let mut entry = ReceiptEntryV2 {
            kind,
            ..action.clone()
        };
        for nonce in [None, Some("".into()), Some("n".repeat(1025))] {
            entry.consumed_nonce = nonce;
            assert_eq!(entry.compute_hash(&Hash), Err(ReceiptError::Invalid));
        }
        entry.consumed_nonce = Some("n".repeat(1024));
        entry.compute_hash(&Hash)?;
    }
    Ok(())
}

#[test]
fn ledger_upgrade_preserves_roots_and_rejects_downgrade() -> Test {
    let original = chain()?;
    let mut entries = vec![LedgerReceiptEntry::V1(original[0].clone())];
    for e in &original[1..] {
        let mut next = as_v2(e);
        next.prev_hash = entries.last().ok_or(ReceiptError::Invalid)?.entry_hash();
        entries.push(LedgerReceiptEntry::V2(next.sign(&Hash, &Key(1))?));
    }
    let verify = |entries: &[LedgerReceiptEntry]| {
        verify_receipt_chain_ledger(
            entries,
            None,
            &original[0].ledger_id,
            &original[0].database_epoch,
            None,
            None,
            None,
            KEYS,
            &Hash,
            &Key(0),
        )
        .status
    };
    assert_eq!(
        verify(&entries),
        VerificationStatus::VerifiedWithUnconfirmedSuffix
    );
    assert_eq!(
        state_roots_ledger(&entries, None, &Hash),
        state_roots(&original, None, &Hash)
    );
    let downgrade = ReceiptEntry {
        seq: 5,
        prev_hash: entries[3].entry_hash(),
        ..original[0].clone()
    }
    .sign(&Hash, &Key(1))?;
    entries.push(LedgerReceiptEntry::V1(downgrade));
    assert_eq!(
        verify(&entries),
        VerificationStatus::Invalid(ReceiptError::InvalidSequence)
    );
    Ok(())
}

#[test]
fn sibling_dispatches_and_defense_confirmation() -> Test {
    let mut actions = chain()?;
    let sibling = ActionId::parse(&format!("act_{:032x}", 2))?;
    for mut e in chain()? {
        e.action_id = sibling.clone();
        actions.push(e);
    }
    let mut entries = Vec::new();
    let mut prev = ZERO;
    for i in [0, 1, 2, 4, 5, 6, 3, 7] {
        let mut e = as_v2(&actions[i]);
        if i == 7 {
            let mut event = defense_entry(&actions[0])?;
            event.seq = 8;
            event.prev_hash = prev;
            event.subject = ReceiptSubject::Action {
                action_id: actions[0].action_id.clone(),
            };
            let signed = event.sign(&Hash, &Key(1))?;
            prev = signed.entry_hash;
            entries.push(LedgerReceiptEntry::V2(signed));
        }
        e.seq = entries.len() as u64 + 1;
        e.prev_hash = prev;
        let signed = e.sign(&Hash, &Key(1))?;
        prev = signed.entry_hash;
        entries.push(LedgerReceiptEntry::V2(signed));
    }
    let mut c = cp(&actions)?;
    c.confirmed_seq = 9;
    c.head_hash = prev;
    let c = c.sign(None, &Hash, &Key(2))?;
    let r = expected(&actions)?;
    for (id, seq) in [(&actions[0].action_id, 7), (&sibling, 9)] {
        let mut sink = Sink(true);
        let permit = verify_pre_dispatch_checkpoint_ledger(
            Some(&c),
            &entries,
            &c.ledger_id,
            &c.database_epoch,
            None,
            None,
            None,
            id,
            &ZERO,
            &ZERO,
            &ZERO,
            &[7; 32],
            &r,
            DispatchOrigin::FreshLocalWriter,
            &mut sink,
            KEYS,
            &Hash,
            &Key(0),
        )?;
        assert_eq!(permit.dispatch_seq(), seq);
        assert!(!sink.0);
    }
    let check =
        |seq, kind, challenge: &[u8; 32], requirements: &DispatchRequirements, sink: &mut Sink| {
            verify_defense_event_checkpoint(
                Some(&c),
                &entries,
                &c.ledger_id,
                &c.database_epoch,
                None,
                None,
                None,
                seq,
                kind,
                &entries[7].entry_hash(),
                &ReceiptSubject::Action {
                    action_id: actions[0].action_id.clone(),
                },
                &ZERO,
                challenge,
                requirements,
                sink,
                KEYS,
                &Hash,
                &Key(0),
            )
        };
    let mut sink = Sink(true);
    let kind = DefenseEventKind::SessionContained;
    let challenge = &[7; 32];
    let rejected = Err(ReceiptError::NotCovered);
    assert_eq!(
        check(8, DefenseEventKind::CanaryTripped, challenge, &r, &mut sink),
        rejected
    );
    assert_eq!(check(7, kind, challenge, &r, &mut sink), rejected);
    assert_eq!(check(8, kind, &[0; 32], &r, &mut sink), rejected);
    for now in [41, 48] {
        let stale = DispatchRequirements {
            now_ms: TimestampMs::new(now)?,
            ..expected(&actions)?
        };
        assert_eq!(check(8, kind, challenge, &stale, &mut sink), rejected);
    }
    let behind = DispatchRequirements {
        min_confirmed_seq: 10,
        ..expected(&actions)?
    };
    assert_eq!(check(8, kind, challenge, &behind, &mut sink), rejected);
    let wrong = DispatchRequirements {
        live_active_reservations_digest: ZERO,
        ..expected(&actions)?
    };
    assert_eq!(
        check(8, kind, challenge, &wrong, &mut sink),
        Err(ReceiptError::RootMismatch)
    );
    assert!(sink.0);
    let confirmed = check(8, kind, challenge, &r, &mut sink)?;
    assert_eq!(confirmed.confirmed_seq(), 9);
    assert_eq!(confirmed.event_seq(), 8);
    assert!(!sink.0);
    assert_eq!(check(8, kind, challenge, &r, &mut sink), rejected);
    Ok(())
}

fn export_head(cp: &ExternalCheckpoint) -> Result<ExportHeadV1, ReceiptError> {
    ExportHeadV1 {
        signer_key_id: "".into(),
        ledger_id: cp.ledger_id.clone(),
        database_epoch: cp.database_epoch.clone(),
        epoch_link: None,
        first_seq: 1,
        last_seq: cp.confirmed_seq,
        head_hash: cp.head_hash,
        total_entries: cp.confirmed_seq,
        confirmed_seq: cp.confirmed_seq,
        confirmed_head_hash: Some(cp.head_hash),
        checkpoint_digest: Some(cp.canonical_digest(&Hash)?),
        exported_at_ms: TimestampMs::new(43)?,
        auditor_nonce_hex: "ab".repeat(32),
        signature: [0; 64],
    }
    .sign(&Hash, &Key(1))
}

#[test]
fn export_binds_evidence_nonce_and_writer() -> Test {
    let original = chain()?;
    let c = cp(&original)?;
    let entries: Vec<_> = original
        .iter()
        .cloned()
        .map(LedgerReceiptEntry::V1)
        .collect();
    let head = export_head(&c)?;
    let verify = |head: &ExportHeadV1,
                  key: TrustedKey<'_>,
                  nonce: Option<&str>,
                  entries: &[LedgerReceiptEntry],
                  checkpoint: Option<&ExternalCheckpoint>| {
        head.verify_head_binding(
            key,
            nonce,
            entries,
            checkpoint,
            &c.ledger_id,
            &c.database_epoch,
            None,
            &Hash,
            &Key(0),
        )
    };
    let nonce = Some(head.auditor_nonce_hex.as_str());
    verify(&head, KEYS.writer, nonce, &entries, Some(&c))?;
    let mismatch = Err(ReceiptError::ExportHeadMismatch);
    for slice in [&entries[..3], &entries[1..]] {
        assert_eq!(verify(&head, KEYS.writer, nonce, slice, Some(&c)), mismatch);
    }
    assert_eq!(verify(&head, KEYS.writer, nonce, &entries, None), mismatch);
    let swapped = ExternalCheckpoint {
        sink_challenge: [9; 32],
        ..c.clone()
    }
    .sign(None, &Hash, &Key(2))?;
    assert_eq!(
        verify(&head, KEYS.writer, nonce, &entries, Some(&swapped)),
        mismatch
    );
    for bad in [
        "ff".repeat(32),
        "AB".repeat(32),
        "xx".repeat(32),
        "a".repeat(63),
    ] {
        assert_eq!(
            verify(&head, KEYS.writer, Some(&bad), &entries, Some(&c)),
            Err(ReceiptError::NonceMismatch)
        );
    }
    let mut altered = head.clone();
    altered.signature[0] ^= 1;
    assert_eq!(
        verify(&altered, KEYS.writer, None, &entries, Some(&c)),
        Err(ReceiptError::Signature)
    );
    assert_eq!(
        verify(&head, KEYS.checkpoint, None, &entries, Some(&c)),
        mismatch
    );
    let wrong = TrustedKey {
        id: "writer",
        public_key: &[3; 32],
    };
    assert_eq!(
        verify(&head, wrong, None, &entries, Some(&c)),
        Err(ReceiptError::Signature)
    );
    let empty = ExportHeadV1 {
        first_seq: 0,
        last_seq: 0,
        total_entries: 0,
        head_hash: ZERO,
        confirmed_seq: 0,
        confirmed_head_hash: None,
        checkpoint_digest: None,
        ..head.clone()
    }
    .sign(&Hash, &Key(1))?;
    verify(&empty, KEYS.writer, nonce, &[], None)?;
    assert_eq!(verify(&empty, KEYS.writer, nonce, &[], Some(&c)), mismatch);
    Ok(())
}

#[test]
fn export_rejects_inconsistent_fields_before_signing() -> Test {
    let head = export_head(&cp(&chain()?)?)?;
    for bad in [
        ExportHeadV1 {
            first_seq: 0,
            ..head.clone()
        },
        ExportHeadV1 {
            first_seq: u64::MAX,
            ..head.clone()
        },
        ExportHeadV1 {
            total_entries: 3,
            ..head.clone()
        },
        ExportHeadV1 {
            confirmed_seq: 5,
            ..head.clone()
        },
        ExportHeadV1 {
            confirmed_seq: 0,
            ..head.clone()
        },
        ExportHeadV1 {
            confirmed_head_hash: None,
            ..head.clone()
        },
        ExportHeadV1 {
            checkpoint_digest: None,
            ..head.clone()
        },
        ExportHeadV1 {
            epoch_link: Some(EpochLink {
                previous_epoch: head.database_epoch.clone(),
                previous_confirmed_seq: 1,
                previous_head_hash: ZERO,
            }),
            ..head.clone()
        },
    ] {
        assert_eq!(bad.sign(&Hash, &Key(1)), Err(ReceiptError::Invalid));
    }
    let malformed = ExportHeadV1 {
        auditor_nonce_hex: "A".repeat(64),
        ..head
    };
    assert_eq!(
        malformed.compute_digest(&Hash),
        Err(ReceiptError::NonceMismatch)
    );
    Ok(())
}

#[test]
fn session_checkpoint_requires_a_nonzero_challenge_and_event_coverage() -> Test {
    struct CountingSink(u32);
    impl ChallengeSink for CountingSink {
        fn consume(&mut self, _: &[u8; 32]) -> bool {
            self.0 += 1;
            true
        }
    }
    let original = chain()?;
    let prefix = &original[..1];
    let prior = cp(prefix)?;
    let mut session = defense_entry(&original[1])?;
    session.prev_hash = prior.head_hash;
    let session = session.sign(&Hash, &Key(1))?;
    let confirmed = ExternalCheckpoint {
        confirmed_seq: 2,
        head_hash: session.entry_hash,
        ..prior.clone()
    }
    .sign(None, &Hash, &Key(2))?;
    let missing = ExternalCheckpoint {
        sink_challenge: [0; 32],
        ..confirmed.clone()
    }
    .sign(None, &Hash, &Key(2))?;
    let entries = [
        LedgerReceiptEntry::V1(original[0].clone()),
        LedgerReceiptEntry::V2(session.clone()),
    ];
    let r = expected(prefix)?;
    let mut sink = CountingSink(0);
    let mut check = |cp: &ExternalCheckpoint| {
        verify_defense_event_checkpoint(
            Some(cp),
            &entries,
            &prior.ledger_id,
            &prior.database_epoch,
            None,
            None,
            None,
            2,
            DefenseEventKind::SessionContained,
            &session.entry_hash,
            &session.subject,
            &ZERO,
            &cp.sink_challenge,
            &r,
            &mut sink,
            KEYS,
            &Hash,
            &Key(0),
        )
    };
    assert_eq!(check(&prior), Err(ReceiptError::NotCovered));
    assert_eq!(check(&missing), Err(ReceiptError::NotCovered));
    let proof = check(&confirmed)?;
    assert_eq!(proof.ledger_id(), &session.ledger_id);
    assert_eq!(proof.database_epoch(), &session.database_epoch);
    assert_eq!(proof.kind(), DefenseEventKind::SessionContained);
    assert_eq!(proof.subject(), &session.subject);
    assert_eq!(proof.metadata_digest(), &ZERO);
    assert_eq!(proof.entry_hash(), &session.entry_hash);
    assert_eq!(proof.confirmed_seq(), 2);
    assert_eq!(sink.0, 1);
    Ok(())
}

#[test]
fn export_requires_full_prefix_and_consistent_tip() -> Test {
    let head = export_head(&cp(&chain()?)?)?;
    let shifted = ExportHeadV1 {
        first_seq: 2,
        total_entries: 3,
        ..head.clone()
    };
    let contradictory = ExportHeadV1 {
        confirmed_head_hash: Some(ZERO),
        ..head
    };
    assert_eq!(
        [
            shifted.compute_digest(&Hash),
            contradictory.compute_digest(&Hash)
        ],
        [Err(ReceiptError::Invalid); 2]
    );
    Ok(())
}

#[test]
fn signed_digest_vectors() -> Test {
    let entries = chain()?;
    let action = as_v2(&entries[2]).sign(&Hash, &Key(1))?;
    let session = defense_entry(&entries[0])?.sign(&Hash, &Key(1))?;
    let head = export_head(&cp(&entries)?)?;
    assert_eq!(
        [
            action.entry_hash,
            session.entry_hash,
            head.compute_digest(&Hash)?
        ]
        .map(|d| d.to_oags_string()),
        [
            "sha-256:0f9fc5885dbe6e58052de0004db37d17a5a0a41f47ffb3da990a5244b638ce92",
            "sha-256:de616c1de6f23f2d2b5781d4adf68242a54f9e32bcb34928829e925081ac503b",
            "sha-256:43acdab0c8538a5b055686fdc6ab98ba852d141f5f3b6147732d286771b877d1",
        ]
    );
    Ok(())
}

fn other_link() -> Result<EpochLink, ReceiptError> {
    Ok(EpochLink {
        previous_epoch: DatabaseEpoch::parse(&format!("ep_{:032x}", 3))?,
        previous_confirmed_seq: 1,
        previous_head_hash: ZERO,
    })
}

#[test]
fn rejected_defense_evidence_preserves_challenge() -> Test {
    #[derive(Clone, Copy)]
    struct Evidence<'a> {
        checkpoint: Option<&'a ExternalCheckpoint>,
        entries: &'a [LedgerReceiptEntry],
        ledger: &'a LedgerId,
        epoch: &'a DatabaseEpoch,
        anchor: Option<&'a CheckpointAnchor>,
        link: Option<&'a EpochLink>,
        hash: &'a Sha256Digest,
        subject: &'a ReceiptSubject,
        metadata: &'a Sha256Digest,
        keys: TrustKeys<'a>,
    }
    let original = chain()?;
    let event = defense_entry(&original[1])?.sign(&Hash, &Key(1))?;
    let entries = [
        LedgerReceiptEntry::V1(original[0].clone()),
        LedgerReceiptEntry::V2(event.clone()),
    ];
    let c = ExternalCheckpoint {
        confirmed_seq: 2,
        head_hash: event.entry_hash,
        ..cp(&original[..1])?
    }
    .sign(None, &Hash, &Key(2))?;
    let r = expected(&original[..1])?;
    let valid = Evidence {
        checkpoint: Some(&c),
        entries: &entries,
        ledger: &c.ledger_id,
        epoch: &c.database_epoch,
        anchor: None,
        link: None,
        hash: &event.entry_hash,
        subject: &event.subject,
        metadata: &ZERO,
        keys: KEYS,
    };
    let reject = |e: Evidence<'_>, error| {
        let mut sink = Sink(true);
        let result = verify_defense_event_checkpoint(
            e.checkpoint,
            e.entries,
            e.ledger,
            e.epoch,
            e.anchor,
            e.link,
            None,
            2,
            DefenseEventKind::SessionContained,
            e.hash,
            e.subject,
            e.metadata,
            &[7; 32],
            &r,
            &mut sink,
            e.keys,
            &Hash,
            &Key(0),
        );
        assert_eq!(result, Err(error));
        assert!(sink.0);
    };
    reject(
        Evidence {
            checkpoint: None,
            ..valid
        },
        ReceiptError::MissingCheckpoint,
    );
    let mut tampered = original[0].clone();
    tampered.payload_digest = event.entry_hash;
    reject(
        Evidence {
            entries: &[LedgerReceiptEntry::V1(tampered), entries[1].clone()],
            ..valid
        },
        ReceiptError::Invalid,
    );
    let mut bad = c.clone();
    bad.signature[0] ^= 1;
    reject(
        Evidence {
            checkpoint: Some(&bad),
            ..valid
        },
        ReceiptError::Signature,
    );
    reject(
        Evidence {
            keys: TrustKeys {
                checkpoint: TrustedKey {
                    public_key: KEYS.writer.public_key,
                    ..KEYS.checkpoint
                },
                ..KEYS
            },
            ..valid
        },
        ReceiptError::KeySeparation,
    );
    reject(
        Evidence {
            ledger: &LedgerId::parse(&format!("ldg_{:032x}", 2))?,
            ..valid
        },
        ReceiptError::InvalidSequence,
    );
    reject(
        Evidence {
            epoch: &other_link()?.previous_epoch,
            ..valid
        },
        ReceiptError::InvalidSequence,
    );
    reject(
        Evidence {
            link: Some(&other_link()?),
            ..valid
        },
        ReceiptError::EpochLinkMismatch,
    );
    reject(
        Evidence {
            anchor: Some(&CheckpointAnchor {
                seq: 3,
                head_hash: ZERO,
            }),
            ..valid
        },
        ReceiptError::Rollback,
    );
    let wrong_head = ExternalCheckpoint {
        head_hash: ZERO,
        ..c.clone()
    }
    .sign(None, &Hash, &Key(2))?;
    reject(
        Evidence {
            checkpoint: Some(&wrong_head),
            ..valid
        },
        ReceiptError::Rollback,
    );
    reject(
        Evidence {
            hash: &ZERO,
            ..valid
        },
        ReceiptError::NotCovered,
    );
    reject(
        Evidence {
            subject: &as_v2(&original[0]).subject,
            ..valid
        },
        ReceiptError::NotCovered,
    );
    reject(
        Evidence {
            metadata: &event.entry_hash,
            ..valid
        },
        ReceiptError::NotCovered,
    );
    Ok(())
}

#[test]
fn signed_receipt_fields_reject_individual_changes() -> Test {
    let original = chain()?;
    let action = as_v2(&original[2]).sign(&Hash, &Key(1))?;
    let event = defense_entry(&original[0])?.sign(&Hash, &Key(1))?;
    let reject = |entry: ReceiptEntryV2| {
        assert_eq!(
            entry.verify(KEYS.writer.public_key, &Hash, &Key(0)),
            Err(ReceiptError::Invalid)
        );
    };
    macro_rules! change {
        ($base:ident, $field:ident, $value:expr) => {
            reject(ReceiptEntryV2 {
                $field: $value,
                ..$base.clone()
            })
        };
    }
    for signed in [&action, &event] {
        change!(signed, schema_version, 1);
        change!(signed, seq, 5);
        change!(
            signed,
            ledger_id,
            LedgerId::parse(&format!("ldg_{:032x}", 2))?
        );
        change!(signed, database_epoch, other_link()?.previous_epoch);
        change!(signed, timestamp_ms, TimestampMs::new(43)?);
        change!(signed, payload_digest, signed.entry_hash);
        change!(signed, prev_hash, signed.entry_hash);
        change!(signed, signer_key_id, "other".into());
    }
    change!(
        action,
        subject,
        ReceiptSubject::Action {
            action_id: ActionId::parse(&format!("act_{:032x}", 2))?
        }
    );
    change!(action, kind, ReceiptKindV2::GrantIssued);
    change!(action, consumed_nonce, Some("changed".into()));
    change!(event, subject, action.subject.clone());
    for (session, task) in [(1, 2), (2, 1)] {
        change!(
            event,
            subject,
            ReceiptSubject::Session {
                session_id: SessionId::parse(&format!("sess_{session:032x}"))?,
                task_id: TaskId::parse(&format!("task_{task:032x}"))?,
            }
        );
    }
    for field in ["kind", "severity", "ttp_id", "metadata_digest"] {
        let mut changed = event.clone();
        let ReceiptKindV2::DefenseEvent {
            kind,
            severity,
            ttp_id,
            metadata_digest,
        } = &mut changed.kind
        else {
            return Err(ReceiptError::Invalid);
        };
        match field {
            "kind" => *kind = DefenseEventKind::CanaryTripped,
            "severity" => *severity = DefenseSeverity::Low,
            "ttp_id" => *ttp_id = None,
            _ => *metadata_digest = event.entry_hash,
        }
        reject(changed);
    }
    Ok(())
}

#[test]
fn signed_export_fields_reject_individual_changes() -> Test {
    let original = chain()?;
    let c = cp(&original[..2])?;
    let head = ExportHeadV1 {
        last_seq: 4,
        total_entries: 4,
        head_hash: original[3].entry_hash,
        ..export_head(&c)?
    }
    .sign(&Hash, &Key(1))?;
    let entries: Vec<_> = original.into_iter().map(LedgerReceiptEntry::V1).collect();
    let verify = |candidate: &ExportHeadV1| {
        candidate.verify_head_binding(
            KEYS.writer,
            None,
            &entries,
            Some(&c),
            &head.ledger_id,
            &head.database_epoch,
            None,
            &Hash,
            &Key(0),
        )
    };
    assert_eq!(verify(&head), Ok(false));
    macro_rules! change {
        ($field:ident, $value:expr) => {{
            let changed = ExportHeadV1 {
                $field: $value,
                ..head.clone()
            };
            assert_ne!(
                changed.compute_digest(&Hash),
                head.compute_digest(&Hash),
                stringify!($field)
            );
            assert!(verify(&changed).is_err(), stringify!($field));
        }};
    }
    change!(signer_key_id, "other".into());
    change!(ledger_id, LedgerId::parse(&format!("ldg_{:032x}", 2))?);
    change!(database_epoch, other_link()?.previous_epoch);
    change!(epoch_link, Some(other_link()?));
    change!(first_seq, 2);
    change!(last_seq, 5);
    change!(head_hash, ZERO);
    change!(total_entries, 3);
    change!(confirmed_seq, 1);
    change!(confirmed_head_hash, Some(ZERO));
    change!(checkpoint_digest, Some(ZERO));
    change!(exported_at_ms, TimestampMs::new(44)?);
    change!(auditor_nonce_hex, "cd".repeat(32));
    Ok(())
}

#[test]
fn export_authenticates_the_entire_chain_and_checkpoint() -> Test {
    let original = chain()?;
    let c = cp(&original)?;
    let head = export_head(&c)?;
    let entries: Vec<_> = original
        .iter()
        .cloned()
        .map(LedgerReceiptEntry::V1)
        .collect();
    let binding = |records: &[LedgerReceiptEntry]| {
        head.verify_head_binding(
            KEYS.writer,
            None,
            records,
            Some(&c),
            &c.ledger_id,
            &c.database_epoch,
            None,
            &Hash,
            &Key(0),
        )
    };
    let verify =
        |records: &[LedgerReceiptEntry], checkpoint: &ExternalCheckpoint, nonce: Option<&str>| {
            verify_receipt_export(
                &head,
                records,
                Some(checkpoint),
                nonce,
                &c.ledger_id,
                &c.database_epoch,
                None,
                None,
                None,
                KEYS,
                &Hash,
                &Key(0),
            )
        };
    for nonce in [None, Some(head.auditor_nonce_hex.as_str())] {
        let report = verify(&entries, &c, nonce)?;
        assert_eq!(report.nonce_verified, nonce.is_some());
        assert_eq!(report.exported_at_ms, head.exported_at_ms);
        assert_eq!(report.chain.status, VerificationStatus::Verified);
        assert_eq!(report.chain.confirmed_checkpoint_seq, Some(4));
    }
    assert_eq!(
        verify(&entries, &c, Some(&"ff".repeat(32))),
        Err(ReceiptError::NonceMismatch)
    );
    let mut bad = c.clone();
    bad.signature[0] ^= 1;
    assert_eq!(verify(&entries, &bad, None), Err(ReceiptError::Signature));
    let mut shifted = entries.clone();
    shifted[0] = entries[1].clone();
    assert_eq!(binding(&shifted), Err(ReceiptError::ExportHeadMismatch));
    for i in [0, 1, 3] {
        let mut changed = entries.clone();
        let replacement = ReceiptEntry {
            payload_digest: c.head_hash,
            ..original[i].clone()
        }
        .sign(&Hash, &Key(1))?;
        changed[i] = LedgerReceiptEntry::V1(replacement);
        if i == 3 {
            assert_eq!(binding(&changed), Err(ReceiptError::ExportHeadMismatch));
            assert_eq!(
                verify(&changed, &c, None),
                Err(ReceiptError::ExportHeadMismatch)
            );
        } else {
            assert_eq!(binding(&changed), Ok(false));
            assert_eq!(verify(&changed, &c, None), Err(ReceiptError::Invalid));
        }
    }
    Ok(())
}

#[test]
fn export_binds_trusted_identity_and_checkpoint_position() -> Test {
    let original = chain()?;
    let c = cp(&original[..2])?;
    let head = ExportHeadV1 {
        last_seq: 4,
        total_entries: 4,
        head_hash: original[3].entry_hash,
        ..export_head(&c)?
    }
    .sign(&Hash, &Key(1))?;
    let entries: Vec<_> = original.into_iter().map(LedgerReceiptEntry::V1).collect();
    let ledger = LedgerId::parse(&format!("ldg_{:032x}", 2))?;
    let epoch = DatabaseEpoch::parse(&format!("ep_{:032x}", 2))?;
    let link = other_link()?;
    let mismatch = Err(ReceiptError::ExportHeadMismatch);
    for (id, generation, history) in [
        (&ledger, &c.database_epoch, None),
        (&c.ledger_id, &epoch, None),
        (&c.ledger_id, &c.database_epoch, Some(&link)),
    ] {
        assert_eq!(
            head.verify_head_binding(
                KEYS.writer,
                None,
                &entries,
                Some(&c),
                id,
                generation,
                history,
                &Hash,
                &Key(0)
            ),
            mismatch
        );
        assert_eq!(
            verify_receipt_export(
                &head,
                &entries,
                Some(&c),
                None,
                id,
                generation,
                None,
                history,
                None,
                KEYS,
                &Hash,
                &Key(0)
            ),
            Err(ReceiptError::ExportHeadMismatch)
        );
    }
    let report = verify_receipt_export(
        &head,
        &entries,
        Some(&c),
        None,
        &c.ledger_id,
        &c.database_epoch,
        None,
        None,
        None,
        KEYS,
        &Hash,
        &Key(0),
    )?;
    assert_eq!(
        report.chain.status,
        VerificationStatus::VerifiedWithUnconfirmedSuffix
    );
    assert_eq!(report.chain.unconfirmed_suffix_count, 2);
    // Re-sign both objects so only the checkpoint's identity or position conflicts.
    for changed in [
        ExternalCheckpoint {
            ledger_id: ledger,
            ..c.clone()
        },
        ExternalCheckpoint {
            database_epoch: epoch,
            ..c.clone()
        },
        ExternalCheckpoint {
            epoch_link: Some(link),
            ..c.clone()
        },
        ExternalCheckpoint {
            head_hash: entries[0].entry_hash(),
            ..c.clone()
        },
    ] {
        let changed = changed.sign(None, &Hash, &Key(2))?;
        let signed = ExportHeadV1 {
            checkpoint_digest: Some(changed.canonical_digest(&Hash)?),
            confirmed_head_hash: Some(changed.head_hash),
            ..head.clone()
        }
        .sign(&Hash, &Key(1))?;
        assert_eq!(
            signed.verify_head_binding(
                KEYS.writer,
                None,
                &entries,
                Some(&changed),
                &c.ledger_id,
                &c.database_epoch,
                None,
                &Hash,
                &Key(0)
            ),
            mismatch
        );
    }
    Ok(())
}

#[test]
fn empty_export_requires_empty_evidence_and_no_prior_anchor_or_link() -> Test {
    let original = chain()?;
    let c = cp(&original)?;
    let head = export_head(&c)?;
    let entries: Vec<_> = original.into_iter().map(LedgerReceiptEntry::V1).collect();
    let empty = ExportHeadV1 {
        first_seq: 0,
        last_seq: 0,
        total_entries: 0,
        head_hash: ZERO,
        confirmed_seq: 0,
        confirmed_head_hash: None,
        checkpoint_digest: None,
        ..head.clone()
    }
    .sign(&Hash, &Key(1))?;
    let verify = |candidate: &ExportHeadV1,
                  records: &[LedgerReceiptEntry],
                  checkpoint: Option<&ExternalCheckpoint>,
                  anchor: Option<&CheckpointAnchor>,
                  link: Option<&EpochLink>| {
        verify_receipt_export(
            candidate,
            records,
            checkpoint,
            None,
            &c.ledger_id,
            &c.database_epoch,
            anchor,
            link,
            None,
            KEYS,
            &Hash,
            &Key(0),
        )
    };
    let report = verify(&empty, &[], None, None, None)?;
    assert_eq!(report.chain.status, VerificationStatus::Verified);
    assert_eq!(report.chain.verified_head_seq, 0);
    assert_eq!(report.chain.unconfirmed_suffix_count, 0);
    assert_eq!(report.chain.confirmed_checkpoint_seq, None);
    let mismatch = Err(ReceiptError::ExportHeadMismatch);
    assert_eq!(verify(&head, &[], Some(&c), None, None), mismatch);
    assert_eq!(verify(&empty, &entries, None, None, None), mismatch);
    assert_eq!(verify(&empty, &[], Some(&c), None, None), mismatch);
    let anchor = CheckpointAnchor {
        seq: c.confirmed_seq,
        head_hash: c.head_hash,
    };
    assert_eq!(
        verify(&empty, &[], None, Some(&anchor), None),
        Err(ReceiptError::Rollback)
    );
    let link = other_link()?;
    let linked = ExportHeadV1 {
        epoch_link: Some(link.clone()),
        ..empty
    }
    .sign(&Hash, &Key(1))?;
    assert_eq!(
        verify(&linked, &[], None, None, Some(&link)),
        Err(ReceiptError::EpochLinkMismatch)
    );
    Ok(())
}

#[test]
fn export_head_v1_cross_language_golden_vectors() -> Test {
    use ed25519_dalek::{Signer, SigningKey};
    fn hex_literal<const N: usize>(value: &str) -> Result<[u8; N], ReceiptError> {
        if value.len() != N * 2 || !value.is_ascii() {
            return Err(ReceiptError::Invalid);
        }
        let mut bytes = [0; N];
        for (i, byte) in bytes.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&value[2 * i..2 * i + 2], 16)
                .map_err(|_| ReceiptError::Invalid)?;
        }
        Ok(bytes)
    }
    let key = SigningKey::from_bytes(&[0x42; 32]);
    let public = ed25519_dalek::VerifyingKey::from_bytes(&hex_literal(
        "2152f8d19b791d24453242e15f2eab6cb7cffa7b6a5ed30097960e069881db12",
    )?)
    .map_err(|_| ReceiptError::Invalid)?;
    assert_eq!(key.verifying_key(), public);
    let nonce = "ab".repeat(32);
    assert_eq!(
        derive_prefix_anchor_nonce_hex(&nonce, 12345, &Hash)?,
        "63b69ca50cb51bb2947860fd34896ce73824770c8168007141b66bc8739b07d0"
    );
    for valid in [1, MAX_SAFE_INT] {
        assert_eq!(
            derive_prefix_anchor_nonce_hex(&nonce, valid, &Hash)?.len(),
            64
        );
    }
    for invalid in [0, MAX_SAFE_INT + 1] {
        assert!(derive_prefix_anchor_nonce_hex(&nonce, invalid, &Hash).is_err());
    }
    for invalid in ["ab", &nonce.to_uppercase(), &"g".repeat(64)] {
        assert!(derive_prefix_anchor_nonce_hex(invalid, 1, &Hash).is_err());
    }
    let digest = |byte| Sha256Digest::from_bytes([byte; 32]);
    for (n, c, restored, expected, signature_hex) in [
        (
            0u64,
            0u64,
            false,
            "d83e9f74ebdb027e099a8215b2b2fd53cf50bdb81a588bfe1b777a158e75b68d",
            "922ecfc64ab5858673f4665b17e37e1ca5eb1cd8049c8449117b781bb5ae9a9e692c59d91d138760f6321eca5e19ed2420d82dd1ef0288776e8fb1b1420ce70a",
        ),
        (
            0u64,
            0u64,
            true,
            "e591f2d98f77abfe962b818624ce5d002306f9147e92a71579741bb85b9aaebd",
            "5481bda0d309cd92e81e51f5c8cf3b96194aeafdd8d3c9385c636ad8f201d3e50d346572844a99d93808481055dea2c212cca7c416836d66e36fec7541d3800a",
        ),
        (
            3u64,
            0u64,
            false,
            "75c061b4475e2785f9f306d4495cdc9b72b6efac09e52c25794be1cb5e0ac7c6",
            "28e6de1a954bfe5a723300d84268c9adf9339539cec57b06b5fa0b70ad2e2952edc6d1bbfc9d24638af1f03b91b5621e15c174237ec6f7630786727aae47300a",
        ),
        (
            5u64,
            3u64,
            false,
            "7f5b20d0d8ed387bfa414b0e8088e674a24768d1f51167e8687c3f3ce75ebb1c",
            "c2c3d338715811f6685d77977cb9797023fffd549c0a899b6555468ee37b3e83c064fd4e1d0dca1c88b5a2749d665e03f994fd802b02df90fadbcee3d2522b09",
        ),
        (
            5u64,
            5u64,
            false,
            "0f5c308906ad5b5cc2b01d6b5c730bd8f2307b3f8779cf1b406c7d180acf1916",
            "9e9f75ff1e10616409053ad7bac07beefe3fad7e96f1633df7afb1d600f44349c1bffe9d2ab0322eb6b52c6e4f5ca526cc81d397b253503cb0f8e9dd1a05a50f",
        ),
        (
            9007199254740991u64,
            0u64,
            false,
            "e23195f2b04d6ed43c9e7f600c3a99c75c906b4c71f6bceda194286b417272ee",
            "d66c21471b976305afcc932fea76a1f229d69416a326b2128273ce359591d117280f98b1273b6c54a4b0f2d4287e6ac40814c11792c76cd9d803f034f1b79702",
        ),
    ] {
        let mut head = ExportHeadV1 {
            signer_key_id: "writer".into(),
            ledger_id: LedgerId::parse(&format!("ldg_{}", "1".repeat(32)))?,
            database_epoch: DatabaseEpoch::parse(&format!("ep_{}", "2".repeat(32)))?,
            epoch_link: restored.then_some(EpochLink {
                previous_epoch: DatabaseEpoch::parse(&format!("ep_{}", "1".repeat(32)))?,
                previous_confirmed_seq: 7,
                previous_head_hash: digest(7),
            }),
            first_seq: u64::from(n > 0),
            last_seq: n,
            total_entries: n,
            head_hash: digest(n.min(5) as u8),
            confirmed_seq: c,
            confirmed_head_hash: (c > 0).then(|| digest(c as u8)),
            checkpoint_digest: (c > 0).then(|| digest(9)),
            exported_at_ms: TimestampMs::new(if n == MAX_SAFE_INT { n } else { 42 })?,
            auditor_nonce_hex: nonce.clone(),
            signature: [0; 64],
        };
        let hash = head.compute_digest(&Hash)?;
        assert_eq!(hash.to_oags_string(), format!("sha-256:{expected}"));
        head.signature = key.sign(hash.as_bytes()).to_bytes();
        let signature=hex_literal(signature_hex)?;
        assert_eq!(head.signature, signature);
        public.verify_strict(
                head.compute_digest(&Hash)?.as_bytes(),
                &signature.into(),
            )
            .map_err(|_| ReceiptError::Signature)?;
        if n == MAX_SAFE_INT {
            head.last_seq += 1;
            head.total_entries += 1;
            assert!(head.compute_digest(&Hash).is_err());
            assert!(TimestampMs::new(MAX_SAFE_INT + 1).is_err());
        }
    }
    let db_head = ExportHeadV1 {
        signer_key_id: "writer".into(),
        ledger_id: LedgerId::parse(&format!("ldg_{}", "1".repeat(32)))?,
        database_epoch: DatabaseEpoch::parse(&format!("db_{}", "2".repeat(32)))?,
        epoch_link: Some(EpochLink {
            previous_epoch: DatabaseEpoch::parse(&format!("db_{}", "1".repeat(32)))?,
            previous_confirmed_seq: 7,
            previous_head_hash: digest(7),
        }),
        first_seq: 0,
        last_seq: 0,
        total_entries: 0,
        head_hash: digest(0),
        confirmed_seq: 0,
        confirmed_head_hash: None,
        checkpoint_digest: None,
        exported_at_ms: TimestampMs::new(42)?,
        auditor_nonce_hex: nonce,
        signature: [0; 64],
    };
    let db_hash = db_head.compute_digest(&Hash)?;
    assert_eq!(
        db_hash.to_oags_string(),
        "sha-256:09be9205803f4cd2bcd5eb60036d6bd1147a63dfd52323a5649362ff819c6cff"
    );
    let db_sig = hex_literal::<64>(
        "948c1be71ae3fb3c3cbf89c04c887210d19f9142117b72982d7868653548a1c34c3596a1cddaf81217d276a2916967f3aa375bdf3ffaa7588219a944675bb408",
    )?;
    assert_eq!(key.sign(db_hash.as_bytes()).to_bytes(), db_sig);
    public
        .verify_strict(db_hash.as_bytes(), &db_sig.into())
        .map_err(|_| ReceiptError::Signature)?;
    Ok(())
}

#[test]
fn tenant_revocation_receipts_bind_kind_and_tenant() -> Test {
    let entries = chain()?;
    let mut event = defense_entry(&entries[0])?;
    event.subject = ReceiptSubject::Tenant {
        tenant_id: TenantId::parse("ten_0123456789abcdef0123456789abcdef")?,
    };
    for kind in [
        DefenseEventKind::FleetRevocationApplied,
        DefenseEventKind::RevocationEquivocation,
    ] {
        event.kind = ReceiptKindV2::DefenseEvent {
            kind,
            severity: DefenseSeverity::Critical,
            ttp_id: None,
            metadata_digest: ZERO,
        };
        let mut signed = event.clone().sign(&Hash, &Key(1))?;
        signed.verify(KEYS.writer.public_key, &Hash, &Key(0))?;
        let mut changed = signed.clone();
        for subject in [
            as_v2(&entries[0]).subject,
            defense_entry(&entries[0])?.subject,
        ] {
            changed.subject = subject;
            assert_eq!(changed.compute_hash(&Hash), Err(ReceiptError::Invalid));
            assert_eq!(
                changed.verify(KEYS.writer.public_key, &Hash, &Key(0)),
                Err(ReceiptError::Invalid)
            );
        }
        changed.subject = signed.subject.clone();
        let ReceiptKindV2::DefenseEvent { kind, .. } = &mut changed.kind else {
            return Err(ReceiptError::Invalid);
        };
        *kind = if *kind == DefenseEventKind::FleetRevocationApplied {
            DefenseEventKind::RevocationEquivocation
        } else {
            DefenseEventKind::FleetRevocationApplied
        };
        assert!(changed
            .verify(KEYS.writer.public_key, &Hash, &Key(0))
            .is_err());
        signed.subject = ReceiptSubject::Tenant {
            tenant_id: TenantId::parse("ten_1123456789abcdef0123456789abcdef")?,
        };
        assert!(signed
            .verify(KEYS.writer.public_key, &Hash, &Key(0))
            .is_err());
    }
    Ok(())
}
