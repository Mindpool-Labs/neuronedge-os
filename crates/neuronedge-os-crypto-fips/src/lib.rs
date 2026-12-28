//! Cryptographic providers for NeuronEdge OS.
#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod hpke;
pub use hpke::*;
pub mod primitives;
use hex_literal::hex;
pub use mindpool_fips::FipsPolicy;
use neuronedge_os_crypto_traits::*;
pub use primitives::*;

/// Runtime posture of the module and TLS provider together.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FipsPosture {
    /// Both providers report FIPS mode.
    Active,
    /// At least one provider is outside FIPS mode.
    Development,
}
impl FipsPosture {
    /// Describe the runtime without asserting product certification.
    pub fn label(self) -> &'static str {
        match self {
            Self::Active => "FIPS-capable via mindpool-fips (not CMVP-validated)",
            Self::Development => "Non-FIPS aws-lc-rs development build (not CMVP-validated)",
        }
    }
}
/// Runtime checks completed at startup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FipsStatus {
    /// Both the module and the TLS provider report active FIPS mode.
    pub fips_active: bool,
    /// The underlying module was built with the FIPS feature.
    pub compiled_with_fips_feature: bool,
    /// Policy permitted an explicit development override.
    pub unvalidated_dev_override_used: bool,
}
impl FipsStatus {
    /// Combined runtime posture.
    pub fn posture(self) -> FipsPosture {
        if self.fips_active {
            FipsPosture::Active
        } else {
            FipsPosture::Development
        }
    }
    /// Human-readable runtime posture.
    pub fn label(self) -> &'static str {
        self.posture().label()
    }
}
/// Startup or TLS configuration failure.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum FipsError {
    /// Required module or TLS provider is inactive.
    #[error("required FIPS mode is inactive")]
    FipsModuleInactive,
    /// A primitive failed its startup check.
    #[error("cryptographic self-test failed")]
    SelfTestFailed,
    /// Trust anchors, pins or TLS configuration are invalid.
    #[error("invalid TLS configuration")]
    InvalidTlsConfig,
}
impl From<mindpool_fips::FipsError> for FipsError {
    fn from(err: mindpool_fips::FipsError) -> Self {
        match err {
            mindpool_fips::FipsError::FipsModuleInactive => Self::FipsModuleInactive,
            _ => Self::InvalidTlsConfig,
        }
    }
}
/// Check runtime policy, the selected TLS provider and primitive behavior.
/// Call before accepting work. Any error must stop startup.
pub fn startup_self_test(policy: FipsPolicy) -> Result<FipsStatus, FipsError> {
    mindpool_fips::enforce_fips_mode(policy)?;
    let (_, status) = mindpool_fips::tls::build_rustls_provider(policy)?;
    hpke::startup_check().map_err(|_| FipsError::SelfTestFailed)?;
    self_test().map_err(|_| FipsError::SelfTestFailed)?;
    Ok(FipsStatus {
        fips_active: status.fips_active,
        compiled_with_fips_feature: status.compiled_with_fips_feature,
        unvalidated_dev_override_used: status.unvalidated_dev_override_used,
    })
}
fn self_test() -> Result<(), CryptoError> {
    let failure = CryptoError::VerificationFailed;
    if FipsHasher.sha256(b"abc")
        != hex!("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    {
        return Err(failure);
    }
    // RFC 4231, case 1.
    let hkey = SecretBytes::new(vec![0x0b; 20]);
    let tag = FipsHmacSha256.sign(&hkey, b"Hi There")?;
    FipsHmacSha256.verify(&hkey, b"Hi There", &tag)?;
    if tag != hex!("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7")
        || FipsHmacSha256.verify(&hkey, b"Hi there", &tag) != Err(CryptoError::HmacMismatch)
    {
        return Err(failure);
    }
    // NIST SP 800-38D AES-256-GCM known-answer check with non-empty plaintext and AAD,
    // plus randomized-IV seal/open round-trip and tampered-AAD rejection.
    let kat_key = hex!("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308");
    let kat_iv = hex!("cafebabefacedbaddecaf888");
    let kat_aad = hex!("feedfacedeadbeeffeedfacedeadbeefabaddad2");
    let kat_pt = hex!(
        "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
        "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39"
    );
    let kat_ct_tag = hex!(
        "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa"
        "8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662"
        "76fc6ece0f4e1768cddf8853bb2d551b"
    );
    let opened_kat = mindpool_fips::aes256_gcm_open(&kat_key, &kat_iv, &kat_aad, &kat_ct_tag)
        .map_err(|_| failure)?;
    let storage = SecretBytes::new(vec![0; 32]);
    let key = storage.as_slice().try_into().map_err(|_| failure)?;
    let sealed = FipsAeadCipher.seal(key, &[1; 12], b"aad", b"test")?;
    if opened_kat.as_slice() != kat_pt.as_slice()
        || FipsAeadCipher
            .open(key, &[1; 12], b"aad", sealed.as_slice())?
            .as_slice()
            != b"test"
        || !matches!(
            FipsAeadCipher.open(key, &[1; 12], b"bad", sealed.as_slice()),
            Err(CryptoError::DecryptionFailed)
        )
    {
        return Err(failure);
    }
    // ES256 (P-256 ASN.1 DER) startup check covering WebAuthn hardware-key verification.
    let es_rng = aws_lc_rs::rand::SystemRandom::new();
    let es_pkcs8 = aws_lc_rs::signature::EcdsaKeyPair::generate_pkcs8(
        &aws_lc_rs::signature::ECDSA_P256_SHA256_ASN1_SIGNING,
        &es_rng,
    )
    .map_err(|_| failure)?;
    let es_kp = aws_lc_rs::signature::EcdsaKeyPair::from_pkcs8(
        &aws_lc_rs::signature::ECDSA_P256_SHA256_ASN1_SIGNING,
        es_pkcs8.as_ref(),
    )
    .map_err(|_| failure)?;
    let es_sig = es_kp.sign(&es_rng, b"es256-kat").map_err(|_| failure)?;
    let es_pub = aws_lc_rs::signature::UnparsedPublicKey::new(
        &aws_lc_rs::signature::ECDSA_P256_SHA256_ASN1,
        aws_lc_rs::signature::KeyPair::public_key(&es_kp).as_ref(),
    );
    es_pub
        .verify(b"es256-kat", es_sig.as_ref())
        .map_err(|_| failure)?;
    if es_pub.verify(b"es256-tampered", es_sig.as_ref()).is_ok() {
        return Err(failure);
    }
    // RFC 8032 section 7.1, test 1. Only public test material is needed.
    FipsEd25519Verifier.verify(
        &hex!("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"),
        b"",
        &hex!("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
              "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"),
    )?;
    let (signer, _) = FipsEd25519Signer::generate("startup")?;
    let sig = signer.sign(b"test")?;
    FipsEd25519Verifier.verify(&signer.public_key(), b"test", &sig)?;
    if FipsEd25519Verifier.verify(&signer.public_key(), b"Test", &sig)
        != Err(CryptoError::InvalidSignature)
    {
        return Err(failure);
    }
    let mut random = [0; 32];
    FipsCsprng.fill_bytes(&mut random)?;
    if random == [0; 32] {
        return Err(failure);
    }
    Ok(())
}

pub mod tls;
pub mod webauthn;
pub use tls::{PinnedServerCertVerifier, SpkiPinSet};
pub use webauthn::{FipsHardwareKeyVerifier, HardwarePublicKey};
