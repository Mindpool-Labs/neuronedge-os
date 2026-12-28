//! Real signed WebAuthn evidence and policy integration.
#![allow(clippy::unwrap_used)]
use aws_lc_rs::{
    rand::SystemRandom,
    signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING},
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use neuronedge_os_crypto_fips::*;
use neuronedge_os_crypto_traits::*;

const ORIGIN: &str = "https://example.org";
enum Key {
    Ed(FipsEd25519Signer),
    Ec(EcdsaKeyPair),
}
impl Key {
    fn ed() -> Self {
        Self::Ed(FipsEd25519Signer::generate("hardware").unwrap().0)
    }
    fn ec() -> Self {
        Self::Ec(EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING).unwrap())
    }
    fn public(&self) -> Vec<u8> {
        match self {
            Self::Ed(k) => HardwarePublicKey::Ed25519(k.public_key()).to_enrolled_bytes(),
            Self::Ec(k) => k.public_key().as_ref().to_vec(),
        }
    }
    fn sign(&self, a: &mut HardwareKeyAssertion) {
        let data = [
            a.authenticator_data.as_slice(),
            &FipsHasher.sha256(&a.client_data_json),
        ]
        .concat();
        a.signature = match self {
            Self::Ed(k) => k.sign(&data).unwrap().to_vec(),
            Self::Ec(k) => k
                .sign(&SystemRandom::new(), &data)
                .unwrap()
                .as_ref()
                .to_vec(),
        };
    }
    fn assertion(&self, challenge: [u8; 32]) -> HardwareKeyAssertion {
        let rp = policy().expected_rp_id_hash;
        let mut a=HardwareKeyAssertion{
 credential_id:"key".into(),flags:5,rp_id_hash:rp,challenge,sign_count:2,
 authenticator_data:[rp.as_slice(),&[5,0,0,0,2]].concat(),
 client_data_json:format!(r#"{{"type":"webauthn.get","origin":"{ORIGIN}","challenge":"{}","crossOrigin":false}}"#,URL_SAFE_NO_PAD.encode(challenge)).into_bytes(),signature:vec![]};
        self.sign(&mut a);
        a
    }
}
fn policy() -> HardwareKeyPolicy {
    HardwareKeyPolicy {
        expected_rp_id_hash: FipsHasher.sha256(b"example.org"),
        require_user_verified: true,
        min_sign_count_exclusive: 1,
        allow_zero_counter: false,
    }
}
fn exercise(key: Key, wrong: Key) {
    let verifier = FipsHardwareKeyVerifier::new(ORIGIN).unwrap();
    let public = key.public();
    assert_eq!(
        HardwarePublicKey::from_enrolled_bytes(&public)
            .unwrap()
            .to_enrolled_bytes(),
        public
    );
    let challenge = [9; 32];
    let valid = key.assertion(challenge);
    let verify =
        |a: &HardwareKeyAssertion| verifier.verify_assertion(a, &challenge, &policy(), &public);
    verify(&valid).unwrap();
    assert!(verifier
        .verify_assertion(&valid, &challenge, &policy(), &wrong.public())
        .is_err());
    let mut flipped = challenge;
    flipped[0] ^= 1;
    let json = String::from_utf8(valid.client_data_json.clone()).unwrap();
    for text in [
        json.replace(ORIGIN, "https://other.example.org"),
        json.replace("false", "true"),
        json.replace("false", "null"),
        json.replace("false", "0"),
        json.replace("webauthn.get", "webauthn.create"),
        json.replace(
            &URL_SAFE_NO_PAD.encode(challenge),
            &URL_SAFE_NO_PAD.encode(flipped),
        ),
        json.replace(
            &URL_SAFE_NO_PAD.encode(challenge),
            &format!("{}=", URL_SAFE_NO_PAD.encode(challenge)),
        ),
        json.replace('{', r#"{"or\u0069gin":"https://example.org","#),
        json.replace('{', r#"{"extra":[{"x":1,"x":2}],"#),
        format!("{json} null"),
        "[]".into(),
        format!("{json}{}", " ".repeat(4096)),
    ] {
        let mut a = valid.clone();
        a.client_data_json = text.into_bytes();
        key.sign(&mut a);
        assert!(verify(&a).is_err());
    }
    let mut a = valid.clone();
    a.client_data_json = json.replace(r#","crossOrigin":false"#, "").into_bytes();
    key.sign(&mut a);
    verify(&a).unwrap();
    for case in 0..10 {
        let mut a = valid.clone();
        match case {
            0 | 1 => {
                a.flags = if case == 0 { 1 } else { 4 };
                a.authenticator_data[32] = a.flags
            }
            2 => {
                a.rp_id_hash[0] ^= 1;
                a.authenticator_data[0] ^= 1
            }
            3 => {
                a.sign_count = 1;
                a.authenticator_data[36] = 1
            }
            4 => a.authenticator_data.truncate(36),
            5 => a.challenge = flipped,
            6 => a.flags ^= 8,
            7 => a.rp_id_hash[0] ^= 1,
            8 => a.sign_count += 1,
            _ => a.client_data_json = vec![0xff],
        }
        key.sign(&mut a);
        assert!(verify(&a).is_err(), "case {case}");
    }
    let mut a = valid.clone();
    a.signature[0] ^= 1;
    assert!(verify(&a).is_err());
    let mut a = valid.clone();
    a.signature.push(0);
    assert!(verify(&a).is_err());
    let deep = [&[0xa1, 0x61, b'x'][..], &[0x81; 20], &[0]].concat();
    for (flags, extra, ok) in [
        (0x15, &[][..], false),
        (0x45, &[], false),
        (5, &[0], false),
        (0x85, &[], false),
        (0x85, &[0x81, 0], false),
        (0x85, &[0xa2, 0x61, b'x', 1, 0x61, b'x', 2], false),
        (0x85, &deep, false),
        (0x85, &[0xa1, 0x61, b'x', 1], true),
        (0x85, &[0xa1, 0x61, b'x', 1, 0], false),
        (0x85, &[0xa1, 0x61, b'x'], false),
        (0x1d, &[], true),
    ] {
        let mut a = valid.clone();
        a.flags = flags;
        a.authenticator_data[32] = flags;
        a.authenticator_data.extend_from_slice(extra);
        key.sign(&mut a);
        assert_eq!(verify(&a).is_ok(), ok, "flags {flags:#x}");
    }
    let mut zero = valid;
    zero.sign_count = 0;
    zero.authenticator_data[36] = 0;
    key.sign(&mut zero);
    for (allow, previous, ok) in [(false, 0, false), (true, 0, true), (true, 1, false)] {
        let p = HardwareKeyPolicy {
            allow_zero_counter: allow,
            min_sign_count_exclusive: previous,
            ..policy()
        };
        assert_eq!(
            verifier
                .verify_assertion(&zero, &challenge, &p, &public)
                .is_ok(),
            ok
        );
    }
}
#[test]
fn ed25519_assertions() {
    exercise(Key::ed(), Key::ed())
}
#[test]
fn es256_assertions() {
    exercise(Key::ec(), Key::ec())
}
#[test]
fn enrollment_bounds() {
    for bytes in [
        vec![],
        vec![1; 32],
        vec![2; 33],
        vec![4; 64],
        vec![4; 66],
        vec![3; 65],
    ] {
        assert!(HardwarePublicKey::from_enrolled_bytes(&bytes).is_err())
    }
    assert!(FipsHardwareKeyVerifier::new("https://*.example.org").is_err());
}

#[test]
fn approval_authorizes_one_checkpointed_dispatch() {
    use neuronedge_os_policy::{
        verify_action_approval, ApprovalContext, CredentialScope, ImmutableActionRecord,
        OperatorKey,
    };
    use neuronedge_os_receipts::*;
    use neuronedge_os_types::*;
    let hardware = Key::ed();
    let verifier = FipsHardwareKeyVerifier::new(ORIGIN).unwrap();
    let digest = |data: &[u8]| Sha256Digest::from_bytes(FipsHasher.sha256(data));
    let now = TimestampMs::new(19).unwrap();
    let record = ImmutableActionRecord {
        tenant_id: TenantId::parse(&format!("org_{:032x}", 1)).unwrap(),
        operator_role: "admin".into(),
        session_id: SessionId::parse(&format!("sess_{:032x}", 1)).unwrap(),
        caller_subject: "agent".into(),
        grant_id: GrantId::parse(&format!("grant_{:032x}", 1)).unwrap(),
        grant_version: 1,
        grant_digest: digest(b"grant"),
        policy_version: 1,
        policy_digest: digest(b"policy"),
        expires_at: TimestampMs::new(20).unwrap(),
        single_use_nonce: "once".into(),
        cost_ceiling: BudgetValues::new([(BudgetUnit::OPERATIONS, 10)]).unwrap(),
        action_id: ActionId::parse(&format!("act_{:032x}", 1)).unwrap(),
        destination: EndpointId::parse("a").unwrap(),
        method: "post".into(),
        route: "/".into(),
        payload_digest: digest(b"payload"),
        credential_version: 1,
        credential_ref_digest: Some(digest(b"ref")),
        credential_scope: CredentialScope::SingleUseOperationScoped,
        data_class: DataClass::Public,
    };
    let mut context = ApprovalContext {
        tenant_id: record.tenant_id.clone(),
        session_id: record.session_id.clone(),
        caller_subject: record.caller_subject.clone(),
        approver_subject: "operator".into(),
        keys: [(
            "key".into(),
            OperatorKey {
                enrolled_public_key: hardware.public(),
                subject: "operator".into(),
                role: "admin".into(),
                policy: policy(),
            },
        )]
        .into(),
        consumed_nonces: Default::default(),
        now_ms: now,
    };
    let evidence = hardware.assertion(*record.digest(&FipsHasher).unwrap().as_bytes());
    let mut bad = evidence.clone();
    bad.signature[0] ^= 1;
    assert!(verify_action_approval(&record, &bad, &mut context, &FipsHasher, &verifier).is_err());
    assert!(context.consumed_nonces.is_empty());
    assert_eq!(context.keys["key"].policy.min_sign_count_exclusive, 1);
    let approval =
        verify_action_approval(&record, &evidence, &mut context, &FipsHasher, &verifier).unwrap();
    assert!(
        verify_action_approval(&record, &evidence, &mut context, &FipsHasher, &verifier).is_err()
    );
    let (writer, _) = FipsEd25519Signer::generate("writer").unwrap();
    let (external, _) = FipsEd25519Signer::generate("external").unwrap();
    let ledger = LedgerId::parse(&format!("ldg_{:032x}", 1)).unwrap();
    let epoch = DatabaseEpoch::parse(&format!("ep_{:032x}", 1)).unwrap();
    let mut entries = vec![];
    let zero = Sha256Digest::from_bytes([0; 32]);
    let mut prev = zero;
    let reservation = digest(b"reservation");
    let dispatch = digest(b"dispatch");
    for (kind, payload_digest) in [
        (ReceiptKind::IntentRecorded, record.payload_digest),
        (ReceiptKind::BudgetReserved, reservation),
        (ReceiptKind::ApprovalConsumed, approval.record_digest()),
        (ReceiptKind::DispatchStarted, dispatch),
    ] {
        let entry = ReceiptEntry {
            seq: entries.len() as u64 + 1,
            ledger_id: ledger.clone(),
            database_epoch: epoch.clone(),
            action_id: approval.action_id().clone(),
            kind,
            consumed_nonce: (kind == ReceiptKind::ApprovalConsumed)
                .then(|| record.single_use_nonce.clone()),
            timestamp_ms: now,
            payload_digest,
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
    let (consumed, active) = state_roots(&entries, None, &FipsHasher);
    let checkpoint = ExternalCheckpoint {
        ledger_id: ledger.clone(),
        database_epoch: epoch.clone(),
        confirmed_seq: 4,
        head_hash: prev,
        consumed_approvals_digest: consumed,
        active_reservations_digest: active,
        checkpointed_at: now,
        checkpoint_key_id: String::new(),
        sink_challenge: [7; 32],
        epoch_link: None,
        previous_confirmed: None,
        signature: [0; 64],
    }
    .sign(None, &FipsHasher, &external)
    .unwrap();
    struct Sink(bool);
    impl ChallengeSink for Sink {
        fn consume(&mut self, c: &[u8; 32]) -> bool {
            c == &[7; 32] && std::mem::take(&mut self.0)
        }
    }
    let mut sink = Sink(true);
    let mut verify = |cp: &ExternalCheckpoint| {
        verify_pre_dispatch_checkpoint(
            Some(cp),
            &entries,
            &ledger,
            &epoch,
            None,
            None,
            None,
            approval.action_id(),
            &approval.record_digest(),
            &reservation,
            &dispatch,
            &[7; 32],
            &DispatchRequirements {
                min_confirmed_seq: 4,
                now_ms: now,
                max_checkpoint_age_ms: 5,
                live_consumed_approvals_digest: consumed,
                live_active_reservations_digest: active,
            },
            DispatchOrigin::FreshLocalWriter,
            &mut sink,
            TrustKeys {
                writer: TrustedKey {
                    id: writer.key_id(),
                    public_key: &writer.public_key(),
                },
                checkpoint: TrustedKey {
                    id: external.key_id(),
                    public_key: &external.public_key(),
                },
            },
            &FipsHasher,
            &FipsEd25519Verifier,
        )
    };
    let mut bad = checkpoint.clone();
    bad.signature[0] ^= 1;
    assert!(verify(&bad).is_err());
    let permit = verify(&checkpoint).unwrap();
    assert_eq!(permit.approval_digest(), &approval.record_digest());
    assert!(verify(&checkpoint).is_err());
}

#[test]
fn origin_must_be_canonical_https_and_top_origin_is_rejected() {
    for bad in [
        "http://example.org",
        "https://example.org/",
        "https://example.org/path",
        "https://example.org ",
        " https://example.org",
        "https://*.example.org",
        "https://example.org:0",
        "https://example.org:0443",
        "null",
    ] {
        assert_eq!(
            FipsHardwareKeyVerifier::new(bad).err(),
            Some(CryptoError::InvalidInput),
            "expected rejection for origin {bad}"
        );
    }
    assert!(FipsHardwareKeyVerifier::new("https://example.org:8443").is_ok());

    let key = Key::ed();
    let verifier = FipsHardwareKeyVerifier::new(ORIGIN).unwrap();
    let challenge = [11; 32];
    let mut a = key.assertion(challenge);
    a.client_data_json = format!(
        r#"{{"type":"webauthn.get","origin":"{ORIGIN}","challenge":"{}","crossOrigin":false,"topOrigin":"https://outer.example"}}"#,
        URL_SAFE_NO_PAD.encode(challenge)
    )
    .into_bytes();
    key.sign(&mut a);
    assert_eq!(
        verifier.verify_assertion(&a, &challenge, &policy(), &key.public()),
        Err(CryptoError::HardwareKeyRejected)
    );
}
