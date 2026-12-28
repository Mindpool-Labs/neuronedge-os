//! Provider contract tests.
#![allow(clippy::unwrap_used)]
use neuronedge_os_crypto_fips::*;
use neuronedge_os_crypto_traits::*;

#[test]
fn startup_policy() {
    let status = startup_self_test(FipsPolicy::BestEffort).unwrap();
    assert_eq!(status.fips_active, cfg!(feature = "fips"));
    assert_eq!(
        status.label(),
        if cfg!(feature = "fips") {
            "FIPS-capable via mindpool-fips (not CMVP-validated)"
        } else {
            "Non-FIPS aws-lc-rs development build (not CMVP-validated)"
        }
    );
    let required = startup_self_test(FipsPolicy::Required);
    if cfg!(feature = "fips") {
        assert_eq!(required, Ok(status))
    } else {
        assert_eq!(required, Err(FipsError::FipsModuleInactive))
    }
}

#[test]
fn hashes_and_macs() {
    let mut stream = FipsStreamingHasher::new();
    stream.update(b"a");
    stream.update(b"");
    stream.update(b"bc");
    assert_eq!(stream.finalize(), FipsHasher.sha256(b"abc"));
    assert_ne!(FipsHasher.sha256(b"abc"), FipsHasher.sha256(b"abd"));
    let key = SecretBytes::new(vec![5; 16]);
    let tag = FipsHmacSha256.sign(&key, b"msg").unwrap();
    FipsHmacSha256.verify(&key, b"msg", &tag).unwrap();
    assert_eq!(
        FipsHmacSha256.verify(&key, b"Msg", &tag),
        Err(CryptoError::HmacMismatch)
    );
    let short = SecretBytes::new(vec![5; 15]);
    assert_eq!(
        FipsHmacSha256.sign(&short, b"msg"),
        Err(CryptoError::InvalidKey)
    );
    assert_eq!(
        FipsHmacSha256.verify(&short, b"msg", &tag),
        Err(CryptoError::InvalidKey)
    );
}
#[test]
fn authenticated_envelope() {
    let key = SecretBytes::new(vec![7; 32]);
    let key = key.as_slice().try_into().unwrap();
    let seal = |nonce| {
        FipsAeadCipher
            .seal(key, &[nonce; 12], b"context", b"secret")
            .unwrap()
    };
    let first = seal(1);
    let second = seal(2);
    assert_ne!(&first.as_slice()[..12], &second.as_slice()[..12]);
    let open = |nonce, aad: &[u8], data: &[u8]| FipsAeadCipher.open(key, &[nonce; 12], aad, data);
    let plain = open(1, b"context", first.as_slice()).unwrap();
    assert_eq!(plain.as_slice(), b"secret");
    assert!(format!("{plain:?}").contains("REDACTED"));
    assert!(open(2, b"context", first.as_slice()).is_err());
    assert!(open(1, b"Context", first.as_slice()).is_err());
    assert!(open(1, b"context", &[0; 27]).is_err());
    for index in [0, 12, first.len() - 1] {
        let mut bad = first.as_slice().to_vec();
        bad[index] ^= 1;
        assert!(open(1, b"context", &bad).is_err());
    }
}
#[test]
fn signing_and_import() {
    let (signer, der) = FipsEd25519Signer::generate("writer").unwrap();
    assert!(format!("{der:?}").contains("REDACTED"));
    assert!(format!("{signer:?}").contains("REDACTED"));
    let loaded = FipsEd25519Signer::from_pkcs8("writer", der.as_slice()).unwrap();
    assert_eq!(loaded.key_id(), "writer");
    assert!(FipsEd25519Signer::from_pkcs8("writer", b"invalid").is_err());
    let pk = signer.public_key();
    let mut sig = loaded.sign(b"abc").unwrap();
    FipsEd25519Verifier.verify(&pk, b"abc", &sig).unwrap();
    let (other, _) = FipsEd25519Signer::generate("other").unwrap();
    assert!(FipsEd25519Verifier
        .verify(&other.public_key(), b"abc", &sig)
        .is_err());
    assert!(FipsEd25519Verifier.verify(&pk, b"abd", &sig).is_err());
    sig[0] ^= 1;
    assert!(FipsEd25519Verifier.verify(&pk, b"abc", &sig).is_err());
    for mut weak in [
        [0; 32],
        [0xff; 32],
        hex_literal::hex!("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"),
    ] {
        for sign in [0, 128] {
            weak[31] ^= sign;
            assert_eq!(
                FipsEd25519Verifier.verify(&weak, b"abc", &sig),
                Err(CryptoError::InvalidKey)
            );
        }
    }
    let mut identity = [0; 32];
    identity[0] = 1;
    assert_eq!(
        FipsEd25519Verifier.verify(&identity, b"abc", &sig),
        Err(CryptoError::InvalidKey)
    );
}
#[test]
fn random_bytes() {
    let mut a = [0; 64];
    let mut b = a;
    FipsCsprng.fill_bytes(&mut a).unwrap();
    FipsCsprng.fill_bytes(&mut b).unwrap();
    assert_ne!(a, [0; 64]);
    assert_ne!(b, a);
}
