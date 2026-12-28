use aes_gcm::{aead::AeadInPlace, Aes256Gcm, KeyInit};
use alloc::{string::String, sync::Arc, vec::Vec};
use core::fmt;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use hmac::{Hmac, Mac};
use neuronedge_os_crypto_traits::*;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// SHA-256 for complete messages.
#[derive(Debug)]
pub struct NoStdHasher;
impl Hasher for NoStdHasher {
    fn sha256(&self, data: &[u8]) -> [u8; 32] {
        Sha256::digest(data).into()
    }
}
/// Incremental SHA-256.
#[derive(Debug, Default)]
pub struct NoStdStreamingHasher(Sha256);
impl NoStdStreamingHasher {
    /// Start with an empty message.
    pub fn new() -> Self {
        Self::default()
    }
}
impl StreamingHasher for NoStdStreamingHasher {
    fn update(&mut self, data: &[u8]) {
        self.0.update(data)
    }
    fn finalize(self) -> [u8; 32] {
        self.0.finalize().into()
    }
}

/// HMAC-SHA256 with a minimum 128-bit key.
#[derive(Debug)]
pub struct NoStdHmacSha256;
impl NoStdHmacSha256 {
    fn mac(key: &SecretBytes, data: &[u8]) -> Result<Hmac<Sha256>, CryptoError> {
        if key.len() < Self::MIN_KEY_LEN {
            return Err(CryptoError::InvalidKey);
        }
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key.as_slice())
            .map_err(|_| CryptoError::InvalidKey)?;
        mac.update(data);
        Ok(mac)
    }
}
impl HmacSha256 for NoStdHmacSha256 {
    fn sign(&self, key: &SecretBytes, data: &[u8]) -> Result<[u8; 32], CryptoError> {
        Ok(Self::mac(key, data)?.finalize().into_bytes().into())
    }
    fn verify(&self, key: &SecretBytes, data: &[u8], tag: &[u8; 32]) -> Result<(), CryptoError> {
        Self::mac(key, data)?
            .verify_slice(tag)
            .map_err(|_| CryptoError::HmacMismatch)
    }
}

/// Ed25519 identity. Dalek erases the owned seed on drop.
#[derive(ZeroizeOnDrop)]
pub struct NoStdEd25519Signer {
    id: String,
    pub(crate) key: SigningKey,
}
impl fmt::Debug for NoStdEd25519Signer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NoStdEd25519Signer([REDACTED])")
    }
}
impl NoStdEd25519Signer {
    /// Import a verified seed. The caller retains responsibility for the source bytes.
    pub fn from_seed(id: impl Into<String>, seed: &[u8]) -> Result<Self, CryptoError> {
        let seed = seed.try_into().map_err(|_| CryptoError::InvalidKey)?;
        Ok(Self {
            id: id.into(),
            key: SigningKey::from_bytes(seed),
        })
    }
    /// Generate an identity after the HAL has verified its entropy source.
    pub fn generate(id: impl Into<String>, rng: &dyn Csprng) -> Result<Self, CryptoError> {
        let mut seed = Zeroizing::new([0; 32]);
        rng.fill_bytes(seed.as_mut())
            .map_err(|_| CryptoError::RandomFailed)?;
        Self::from_seed(id, seed.as_ref())
    }
}
impl Ed25519Signer for NoStdEd25519Signer {
    fn key_id(&self) -> &str {
        &self.id
    }
    fn public_key(&self) -> [u8; 32] {
        self.key.verifying_key().to_bytes()
    }
    fn sign(&self, msg: &[u8]) -> Result<[u8; 64], CryptoError> {
        Ok(self.key.sign(msg).to_bytes())
    }
}
/// Strict Ed25519 verification.
#[derive(Debug)]
pub struct NoStdEd25519Verifier;
impl Ed25519Verifier for NoStdEd25519Verifier {
    fn verify(&self, pk: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> Result<(), CryptoError> {
        let key = VerifyingKey::from_bytes(pk).map_err(|_| CryptoError::InvalidKey)?;
        if key.is_weak() {
            return Err(CryptoError::InvalidKey);
        }
        key.verify_strict(msg, &Signature::from_bytes(sig))
            .map_err(|_| CryptoError::InvalidSignature)
    }
}

/// AES-256-GCM. Never reuse a nonce with the same key.
#[derive(Debug)]
pub struct NoStdAeadCipher;
impl AeadCipher for NoStdAeadCipher {
    fn seal(
        &self,
        key: &[u8; 32],
        nonce: &[u8; 12],
        aad: &[u8],
        plain: &[u8],
    ) -> Result<SecretBytes, CryptoError> {
        let mut buf = Zeroizing::new(Vec::with_capacity(
            plain
                .len()
                .checked_add(16)
                .ok_or(CryptoError::InvalidInput)?,
        ));
        buf.extend_from_slice(plain);
        let tag = Aes256Gcm::new(key.into())
            .encrypt_in_place_detached(nonce.into(), aad, &mut buf)
            .map_err(|_| CryptoError::EncryptionFailed)?;
        buf.extend_from_slice(&tag);
        Ok(SecretBytes::new(core::mem::take(&mut buf)))
    }
    fn open(
        &self,
        key: &[u8; 32],
        nonce: &[u8; 12],
        aad: &[u8],
        cipher: &[u8],
    ) -> Result<SecretBytes, CryptoError> {
        let (body, tag) = cipher.split_at(
            cipher
                .len()
                .checked_sub(16)
                .ok_or(CryptoError::DecryptionFailed)?,
        );
        let mut buf = Zeroizing::new(body.to_vec());
        Aes256Gcm::new(key.into())
            .decrypt_in_place_detached(nonce.into(), aad, &mut buf, tag.into())
            .map_err(|_| CryptoError::DecryptionFailed)?;
        Ok(SecretBytes::new(core::mem::take(&mut buf)))
    }
}

/// Adapter for a verified, thread-safe HAL entropy source.
pub struct NoStdEntropyRng(Arc<dyn Csprng + Send + Sync>);
impl NoStdEntropyRng {
    /// Bind to a verified source. No fallback source is installed.
    pub fn new(source: Arc<dyn Csprng + Send + Sync>) -> Self {
        Self(source)
    }
}
impl fmt::Debug for NoStdEntropyRng {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NoStdEntropyRng")
    }
}
impl Csprng for NoStdEntropyRng {
    fn fill_bytes(&self, out: &mut [u8]) -> Result<(), CryptoError> {
        self.0.fill_bytes(out).map_err(|_| {
            out.zeroize();
            CryptoError::RandomFailed
        })
    }
}
