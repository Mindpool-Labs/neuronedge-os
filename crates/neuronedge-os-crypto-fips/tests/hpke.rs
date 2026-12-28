//! Public HPKE protocol checks.
use neuronedge_os_crypto_fips::*;
use neuronedge_os_crypto_traits::*;

#[test]
fn binding_commits_to_order_and_domain_and_ballast_constants() {
    assert_eq!(HPKE_INFO_V1, b"ballast:hpke:v1");
    assert_eq!(HPKE_STREAM_INFO_V1, b"ballast:hpke:stream:v1");
    assert_eq!(
        HPKE_STREAM_DIGEST_DOMAIN,
        b"ballast:hpke:stream:digest:v1\0"
    );
    let bind = |a, b| {
        channel_key_binding_digest(
            &FipsHasher,
            &TlsSpkiSha256::from_bytes([a; 32]),
            &HpkePublicKey::from_bytes([b; 32]),
        )
    };
    let digest = bind(1, 2);
    assert_eq!(digest, bind(1, 2));
    assert_ne!(digest, bind(2, 1));
    assert_eq!(
        digest,
        FipsHasher.sha256(
            &[
                b"neuronedge-os:channel-key:v1\0".as_slice(),
                &[1; 32],
                &[2; 32]
            ]
            .concat()
        )
    );
}

#[test]
fn single_shot_rejects_stream_domain_info() -> Result<(), CryptoError> {
    let pair = RecipientKeypair::generate()?;
    assert!(matches!(
        setup_base_sender(pair.public_key().as_bytes(), HPKE_STREAM_INFO_V1),
        Err(CryptoError::InvalidInput)
    ));
    let (enc, mut tx) = setup_base_stream_sender(pair.public_key().as_bytes())?;
    let c0 = tx.seal_chunk(b"p", false, b"chunk0")?;
    assert!(matches!(
        open_once(&pair, &enc, HPKE_STREAM_INFO_V1, b"p", &c0),
        Err(CryptoError::InvalidInput)
    ));
    Ok(())
}

#[test]
fn spent_even_on_error() -> Result<(), CryptoError> {
    let pair = RecipientKeypair::generate()?;
    let (enc, mut tx) = setup_base_sender(pair.public_key().as_bytes(), HPKE_INFO_V1)?;
    let mut rx = setup_base_recipient(&pair, &enc, HPKE_INFO_V1)?;
    let ct = tx.seal(b"a", b"p")?;
    assert_eq!(tx.seal(b"a", b"p"), Err(CryptoError::HpkeContextReused));
    assert!(matches!(
        rx.open(b"b", &ct),
        Err(CryptoError::HpkeOpenFailed)
    ));
    assert!(matches!(
        rx.open(b"a", &ct),
        Err(CryptoError::HpkeContextReused)
    ));
    let mut good = setup_base_recipient(&pair, &enc, HPKE_INFO_V1)?;
    assert_eq!(good.open(b"a", &ct)?.as_slice(), b"p");
    assert!(matches!(
        good.open(b"a", &ct),
        Err(CryptoError::HpkeContextReused)
    ));
    Ok(())
}

#[test]
fn stream_and_transcript() -> Result<(), CryptoError> {
    let pair = RecipientKeypair::generate()?;
    let (enc, mut tx) = setup_base_stream_sender(pair.public_key().as_bytes())?;
    let mut rx = setup_base_stream_recipient(&pair, &enc)?;
    let mut hash = HpkeStreamDigest::new(&enc);
    let mut bytes = [HPKE_STREAM_DIGEST_DOMAIN, &enc].concat();
    for seq in 0u64..3 {
        let fin = seq == 2;
        let ct = tx.seal_chunk(b"prefix", fin, b"data")?;
        hash.update(seq, fin, &ct)?;
        bytes.extend(seq.to_be_bytes());
        bytes.push(fin.into());
        bytes.extend((ct.len() as u32).to_be_bytes());
        bytes.extend(&ct);
        assert_eq!(rx.open_chunk(b"prefix", fin, &ct)?.as_slice(), b"data");
        assert_eq!(rx.is_completed(), fin);
    }
    assert_eq!(hash.finalize()?, FipsHasher.sha256(&bytes));
    assert!(tx.is_completed());
    assert_eq!(
        tx.seal_chunk(b"", true, b""),
        Err(CryptoError::HpkeStreamFinished)
    );
    assert!(matches!(
        rx.open_chunk(b"", true, b""),
        Err(CryptoError::HpkeStreamFinished)
    ));
    rx.finish()?;
    // Truncated stream fails finish().
    let (enc2, mut tx2) = setup_base_stream_sender(pair.public_key().as_bytes())?;
    let c0 = tx2.seal_chunk(b"p", false, b"partial")?;
    let mut rx2 = setup_base_stream_recipient(&pair, &enc2)?;
    assert_eq!(rx2.open_chunk(b"p", false, &c0)?.as_slice(), b"partial");
    assert!(matches!(rx2.finish(), Err(CryptoError::HpkeOpenFailed)));
    Ok(())
}

#[test]
fn reject_truncation_reordering_and_fin_flip() -> Result<(), CryptoError> {
    let pair = RecipientKeypair::generate()?;
    let (enc, mut tx) = setup_base_stream_sender(pair.public_key().as_bytes())?;
    let first = tx.seal_chunk(b"", false, b"a")?;
    let last = tx.seal_chunk(b"", true, b"b")?;
    for ct in [&first, &last] {
        let mut rx = setup_base_stream_recipient(&pair, &enc)?;
        assert!(matches!(
            rx.open_chunk(b"", true, ct),
            Err(CryptoError::HpkeOpenFailed)
        ));
        assert_eq!(rx.status(), HpkeStreamStatus::Failed);
        assert!(matches!(
            rx.open_chunk(b"", false, &first),
            Err(CryptoError::HpkeStreamFinished)
        ));
        assert!(!rx.is_completed());
    }
    let mut hash = HpkeStreamDigest::new(&enc);
    assert_eq!(
        hash.update(1, true, &last),
        Err(CryptoError::HpkeStreamDigest)
    );
    let mut hash = HpkeStreamDigest::new(&enc);
    hash.update(0, false, &first)?;
    assert_eq!(hash.finalize(), Err(CryptoError::HpkeStreamDigest));
    assert!(matches!(
        open_once(&pair, &enc, HPKE_INFO_V1, &[0; 9], &first),
        Err(CryptoError::HpkeOpenFailed)
    ));
    Ok(())
}

#[test]
fn explicit_wipe_permanently_spends_both_contexts() -> Result<(), CryptoError> {
    use zeroize::Zeroize;
    let pair = RecipientKeypair::generate()?;
    let (enc, mut tx) = setup_base_sender(pair.public_key().as_bytes(), HPKE_INFO_V1)?;
    let mut rx = setup_base_recipient(&pair, &enc, HPKE_INFO_V1)?;
    tx.zeroize();
    rx.zeroize();
    assert_eq!(tx.seal(b"", b""), Err(CryptoError::HpkeContextReused));
    assert!(matches!(
        rx.open(b"", b""),
        Err(CryptoError::HpkeContextReused)
    ));
    Ok(())
}
