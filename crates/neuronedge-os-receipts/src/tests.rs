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
