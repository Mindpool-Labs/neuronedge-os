use crate::{CryptoError, Hasher};
use alloc::vec::Vec;

/// Length of an X25519 public key or encapsulation.
pub const HPKE_PUBLIC_KEY_LEN: usize = 32;
/// Single-message application information.
pub const HPKE_INFO_V1: &[u8] = b"ballast:hpke:v1";
/// Stream application information.
pub const HPKE_STREAM_INFO_V1: &[u8] = b"ballast:hpke:stream:v1";
/// Prefix of the encrypted stream transcript.
pub const HPKE_STREAM_DIGEST_DOMAIN: &[u8] = b"ballast:hpke:stream:digest:v1\0";
/// Chunk limit including the mandatory final chunk.
pub const MAX_HPKE_STREAM_CHUNKS: u64 = 1_048_576;
/// Domain of the attested TLS and HPKE key pair.
pub const CHANNEL_KEY_BINDING_DOMAIN: &[u8] = b"neuronedge-os:channel-key:v1\0";

/// Verified SHA-256 digest of a peer's TLS SubjectPublicKeyInfo (SPKI).
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub struct TlsSpkiSha256([u8; 32]);
impl TlsSpkiSha256 {
    /// Wrap a verified 32-byte SPKI SHA-256 digest.
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
    /// Borrow the 32-byte digest.
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// Bind the verified TLS peer SPKI hash and attested HPKE key in that order.
pub fn channel_key_binding_digest(
    hasher: &dyn Hasher,
    tls_spki_sha256: &TlsSpkiSha256,
    hpke_recipient_pk: &HpkePublicKey,
) -> [u8; 32] {
    const N: usize = CHANNEL_KEY_BINDING_DOMAIN.len();
    let mut input = [0; N + 64];
    input[..N].copy_from_slice(CHANNEL_KEY_BINDING_DOMAIN);
    input[N..N + 32].copy_from_slice(tls_spki_sha256.as_bytes());
    input[N + 32..].copy_from_slice(hpke_recipient_pk.as_bytes());
    hasher.sha256(&input)
}

/// Encoded X25519 public key. Providers validate it before agreement.
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub struct HpkePublicKey([u8; HPKE_PUBLIC_KEY_LEN]);
impl HpkePublicKey {
    /// Wrap the wire encoding.
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
    /// Borrow the wire encoding.
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// Base mode encryption with fresh encapsulation per message.
pub trait HpkeSingleShot {
    /// Return the encapsulation and ciphertext with its authentication tag.
    fn seal_once(
        &self,
        recipient_pk: &[u8; 32],
        info: &[u8],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<([u8; 32], Vec<u8>), CryptoError>;
}

/// A receiver must observe completion before accepting the whole stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HpkeStreamStatus {
    /// Ready for another chunk.
    Active,
    /// The final chunk succeeded.
    Completed,
    /// A permanent error occurred.
    Failed,
}
