//! Startup checks and primitive failure paths.
use neuronedge_os_crypto_nostd::*;
#[test]
fn startup() {
    assert!(startup_self_test().is_ok());
}
use neuronedge_os_crypto_traits::*;
use std::sync::Arc;
struct Failure;
impl Csprng for Failure {
    fn fill_bytes(&self, b: &mut [u8]) -> Result<(), CryptoError> {
        b[0] = 1;
        Err(CryptoError::InvalidInput)
    }
}
#[test]
fn failing_entropy() {
    let rng = NoStdEntropyRng::new(Arc::new(Failure));
    let mut output = [5; 32];
    assert_eq!(rng.fill_bytes(&mut output), Err(CryptoError::RandomFailed));
    assert_eq!(output, [0; 32]);
    assert!(matches!(
        NoStdEd25519Signer::generate("id", &rng),
        Err(CryptoError::RandomFailed)
    ));
    let p = tls::nostd_tls13_provider(Arc::new(Failure));
    assert!(p.secure_random.fill(&mut output).is_err());
    for group in &p.kx_groups {
        assert!(matches!(
            group.start(),
            Err(rustls::Error::FailedToGetRandomBytes)
        ))
    }
}
#[test]
fn hmac_minimum() -> Result<(), CryptoError> {
    let short = SecretBytes::new(vec![0; 15]);
    let mac = NoStdHmacSha256;
    assert_eq!(mac.sign(&short, b""), Err(CryptoError::InvalidKey));
    assert_eq!(
        mac.verify(&short, b"", &[0; 32]),
        Err(CryptoError::InvalidKey)
    );
    let key = SecretBytes::new(vec![1; 16]);
    mac.verify(&key, b"x", &mac.sign(&key, b"x")?)
}
#[test]
fn aead_rejects_modified_or_missing_tag() -> Result<(), CryptoError> {
    let a = NoStdAeadCipher;
    let mut ct = a
        .seal(&[7; 32], &[8; 12], b"aad", b"plaintext")?
        .as_slice()
        .to_vec();
    assert!(a.open(&[7; 32], &[8; 12], b"bad", &ct).is_err());
    assert!(a.open(&[7; 32], &[8; 12], b"aad", &ct[..15]).is_err());
    ct[10] ^= 1;
    assert!(a.open(&[7; 32], &[8; 12], b"aad", &ct).is_err());
    Ok(())
}
#[test]
fn strict_ed25519() -> Result<(), CryptoError> {
    assert!(NoStdEd25519Signer::from_seed("id", &[9; 31]).is_err());
    let key = NoStdEd25519Signer::from_seed("id", &[8; 32])?;
    let sig = key.sign(b"x")?;
    let verify = |pk: &[u8; 32], sig: &[u8; 64]| NoStdEd25519Verifier.verify(pk, b"x", sig);
    verify(&key.public_key(), &sig)?;
    let mut weak = [0; 32];
    for first in [0, 1] {
        weak[0] = first;
        assert_eq!(verify(&weak, &sig), Err(CryptoError::InvalidKey))
    }
    for range in [0..32, 32..64] {
        let mut bad = sig;
        bad[range].fill(255);
        assert!(verify(&key.public_key(), &bad).is_err());
    }
    Ok(())
}
