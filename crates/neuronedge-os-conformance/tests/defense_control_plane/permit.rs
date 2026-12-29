struct Sink;
impl ChallengeSink for Sink {
    fn consume(&mut self, c: &[u8; 32]) -> bool {
        c == &[7; 32]
    }
}
fn permit(record: &ImmutableActionRecord) -> DispatchPermit {
    signed_permit(record, record.digest(&FipsHasher).unwrap())
}
fn signed_permit(record: &ImmutableActionRecord, approval: Sha256Digest) -> DispatchPermit {
    let hash = record.digest(&FipsHasher).unwrap();
    let writer = FipsEd25519Signer::generate("writer").unwrap().0;
    let cp = FipsEd25519Signer::generate("external").unwrap().0;
    let mut entries = vec![];
    let zero = Sha256Digest::from_bytes([0; 32]);
    let mut prev = zero;
    for (i, kind) in [
        ReceiptKind::IntentRecorded,
        ReceiptKind::BudgetReserved,
        ReceiptKind::ApprovalConsumed,
        ReceiptKind::DispatchStarted,
    ]
    .into_iter()
    .enumerate()
    {
        let entry = ReceiptEntry {
            seq: i as u64 + 1,
            ledger_id: LedgerId::parse(&format!("ldg_{:032x}", 1)).unwrap(),
            database_epoch: DatabaseEpoch::parse(&format!("ep_{:032x}", 1)).unwrap(),
            action_id: record.action_id.clone(),
            kind,
            consumed_nonce: (i == 2).then(|| "approved".into()),
            timestamp_ms: ts(42),
            payload_digest: if i == 2 { approval } else { hash },
            prev_hash: prev,
            entry_hash: zero,
            signer_key_id: String::new(),
            signature: [0; 64],
        }
        .sign(&FipsHasher, &writer)
        .unwrap();
        prev = entry.entry_hash;
        entries.push(entry);
    }
    let (a, b) = state_roots(&entries, None, &FipsHasher);
    let first = &entries[0];
    let checkpoint = ExternalCheckpoint {
        ledger_id: first.ledger_id.clone(),
        database_epoch: first.database_epoch.clone(),
        confirmed_seq: 4,
        head_hash: prev,
        consumed_approvals_digest: a,
        active_reservations_digest: b,
        checkpointed_at: ts(42),
        checkpoint_key_id: String::new(),
        sink_challenge: [7; 32],
        epoch_link: None,
        previous_confirmed: None,
        signature: [0; 64],
    }
    .sign(None, &FipsHasher, &cp)
    .unwrap();
    verify_pre_dispatch_checkpoint(
        Some(&checkpoint),
        &entries,
        &first.ledger_id,
        &first.database_epoch,
        None,
        None,
        None,
        &record.action_id,
        &approval,
        &hash,
        &hash,
        &[7; 32],
        &DispatchRequirements {
            min_confirmed_seq: 4,
            now_ms: ts(42),
            max_checkpoint_age_ms: 1,
            live_consumed_approvals_digest: a,
            live_active_reservations_digest: b,
        },
        DispatchOrigin::FreshLocalWriter,
        &mut Sink,
        TrustKeys {
            writer: TrustedKey {
                id: "writer",
                public_key: &writer.public_key(),
            },
            checkpoint: TrustedKey {
                id: "external",
                public_key: &cp.public_key(),
            },
        },
        &FipsHasher,
        &FipsEd25519Verifier,
    )
    .unwrap()
}
