#![no_std]
#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![doc = "Provider contracts for Tier-1 cryptography."]
extern crate alloc;
mod hpke;
use alloc::{string::String, vec::Vec};
pub use hpke::*;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};
/// Provider failure without sensitive details.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CryptoError {
    /// Invalid Key.
    InvalidKey,
    /// Invalid Signature.
    InvalidSignature,
    /// Invalid Input.
    InvalidInput,
    /// Encryption Failed.
    EncryptionFailed,
    /// Decryption Failed.
    DecryptionFailed,
    /// Hmac Mismatch.
    HmacMismatch,
    /// Random Failed.
    RandomFailed,
    /// Verification Failed.
    VerificationFailed,
    /// Hardware Key Rejected.
    HardwareKeyRejected,
    /// Sign Count Regression.
    SignCountRegression,
    /// A single-use HPKE context was already spent.
    HpkeContextReused,
    /// HPKE authentication failed.
    HpkeOpenFailed,
    /// The stream completed or failed.
    HpkeStreamFinished,
    /// The stream has no slot for this chunk.
    HpkeStreamExhausted,
    /// The stream transcript is incomplete or invalid.
    HpkeStreamDigest,
}

/// Owned secret. Length is public.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SecretBytes(Vec<u8>);
impl SecretBytes {
    /// Take ownership without copying.
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }
    /// Borrow for a cryptographic operation.
    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }
    /// Compare in constant time for public lengths.
    pub fn ct_eq(&self, r: &Self) -> bool {
        self.0.ct_eq(&r.0).into()
    }
    /// Byte length.
    pub fn len(&self) -> usize {
        self.0.len()
    }
    /// Whether the secret is empty.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}
impl core::fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "SecretBytes([REDACTED; {} bytes])", self.len())
    }
}
/// SHA-256 provider.
pub trait Hasher {
    /// Hash one message.
    fn sha256(&self, data: &[u8]) -> [u8; 32];
}
/// Incremental SHA-256.
pub trait StreamingHasher {
    /// Absorb bytes in order.
    fn update(&mut self, chunk: &[u8]);
    /// Finish the digest.
    fn finalize(self) -> [u8; 32];
}
/// HMAC providers must reject short keys and compare tags in constant time.
pub trait HmacSha256 {
    /// Minimum key bytes.
    const MIN_KEY_LEN: usize = 16;
    /// Authenticate bytes.
    fn sign(&self, key: &SecretBytes, data: &[u8]) -> Result<[u8; 32], CryptoError>;
    /// Authenticate a received tag.
    fn verify(&self, key: &SecretBytes, data: &[u8], tag: &[u8; 32]) -> Result<(), CryptoError>;
}
/// Ed25519 signing provider.
pub trait Ed25519Signer {
    /// Stable signing key identifier.
    fn key_id(&self) -> &str;
    /// Verification key.
    fn public_key(&self) -> [u8; 32];
    /// Sign the exact message.
    fn sign(&self, message: &[u8]) -> Result<[u8; 64], CryptoError>;
}
/// Strict Ed25519 verification.
pub trait Ed25519Verifier {
    /// Reject invalid keys and noncanonical signatures.
    fn verify(
        &self,
        public_key: &[u8; 32],
        message: &[u8],
        signature: &[u8; 64],
    ) -> Result<(), CryptoError>;
}
/// Authenticated encryption with associated data.
pub trait AeadCipher {
    /// Required key length in bytes.
    const KEY_LEN: usize = 32;
    /// Required nonce length in bytes.
    const NONCE_LEN: usize = 12;
    /// Encrypt with a unique nonce for this key.
    fn seal(
        &self,
        key: &[u8; 32],
        nonce: &[u8; 12],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<SecretBytes, CryptoError>;
    /// Authenticate before returning plaintext.
    fn open(
        &self,
        key: &[u8; 32],
        nonce: &[u8; 12],
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<SecretBytes, CryptoError>;
}
/// Cryptographically secure randomness.
pub trait Csprng {
    /// Fill the complete destination or fail.
    fn fill_bytes(&self, dest: &mut [u8]) -> Result<(), CryptoError>;
}
/// WebAuthn user presence.
pub const WEBAUTHN_FLAG_UP: u8 = 1;
/// WebAuthn user verification.
pub const WEBAUTHN_FLAG_UV: u8 = 4;
/// Decoded assertion and original signed evidence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HardwareKeyAssertion {
    /// credential id.
    pub credential_id: String,
    /// rp id hash.
    pub rp_id_hash: [u8; 32],
    /// flags.
    pub flags: u8,
    /// sign count.
    pub sign_count: u32,
    /// challenge.
    pub challenge: [u8; 32],
    /// authenticator data.
    pub authenticator_data: Vec<u8>,
    /// client data json.
    pub client_data_json: Vec<u8>,
    /// signature.
    pub signature: Vec<u8>,
}

/// Relying party and stored credential state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HardwareKeyPolicy {
    /// Permit a counterless authenticator only while both counters are zero.
    pub allow_zero_counter: bool,
    /// expected rp id hash.
    pub expected_rp_id_hash: [u8; 32],
    /// require user verified.
    pub require_user_verified: bool,
    /// min sign count exclusive.
    pub min_sign_count_exclusive: u32,
}

impl HardwareKeyPolicy {
    /// Fail-closed policy requiring user verification and strictly increasing counters.
    pub const fn strict(expected_rp_id_hash: [u8; 32], min_sign_count_exclusive: u32) -> Self {
        Self {
            allow_zero_counter: false,
            expected_rp_id_hash,
            require_user_verified: true,
            min_sign_count_exclusive,
        }
    }
}

/// WebAuthn provider. Verify origin, type, key, signature and correspondence
/// of every decoded field with the signed bytes.
pub trait HardwareKeyVerifier {
    /// Authenticate the assertion against the expected challenge.
    fn verify_assertion(
        &self,
        assertion: &HardwareKeyAssertion,
        expected_challenge: &[u8; 32],
        policy: &HardwareKeyPolicy,
        enrolled_public_key: &[u8],
    ) -> Result<(), CryptoError>;
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn secrets() {
        let mut s = SecretBytes::new(alloc::vec![1, 2]);
        assert_eq!(alloc::format!("{s:?}"), "SecretBytes([REDACTED; 2 bytes])");
        assert!(s.ct_eq(&s));
        assert!(!s.ct_eq(&SecretBytes::new(alloc::vec![1, 3])));
        s.zeroize();
        assert!(s.is_empty())
    }
}
