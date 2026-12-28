//! Adapters for the Tier-1 provider contracts.
use hex_literal::hex;
use neuronedge_os_crypto_traits::*;

/// One-shot SHA-256.
#[derive(Debug, Default)]
pub struct FipsHasher;
impl Hasher for FipsHasher {
    fn sha256(&self, data: &[u8]) -> [u8; 32] {
        mindpool_fips::sha256(data)
    }
}
/// Incremental SHA-256.
#[derive(Debug, Default)]
pub struct FipsStreamingHasher(mindpool_fips::StreamingSha256);
impl FipsStreamingHasher {
    /// Start an empty digest.
    pub fn new() -> Self {
        Self::default()
    }
}
impl StreamingHasher for FipsStreamingHasher {
    fn update(&mut self, chunk: &[u8]) {
        self.0.update(chunk)
    }
    fn finalize(self) -> [u8; 32] {
        self.0.finalize()
    }
}
/// HMAC-SHA-256 with a 128-bit minimum key.
#[derive(Debug, Default)]
pub struct FipsHmacSha256;
impl HmacSha256 for FipsHmacSha256 {
    fn sign(&self, key: &SecretBytes, data: &[u8]) -> Result<[u8; 32], CryptoError> {
        mindpool_fips::hmac_sha256(key.as_slice(), data).map_err(|_| CryptoError::InvalidKey)
    }
    fn verify(&self, key: &SecretBytes, data: &[u8], tag: &[u8; 32]) -> Result<(), CryptoError> {
        mindpool_fips::verify_hmac_sha256(key.as_slice(), data, tag).map_err(|e| match e {
            mindpool_fips::CryptoError::InvalidKey => CryptoError::InvalidKey,
            _ => CryptoError::HmacMismatch,
        })
    }
}

/// Ed25519 signing key with an application key identifier.
pub struct FipsEd25519Signer {
    id: String,
    pair: mindpool_fips::Ed25519KeyPair,
    public: [u8; 32],
}
impl std::fmt::Debug for FipsEd25519Signer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FipsEd25519Signer([REDACTED])")
    }
}
impl FipsEd25519Signer {
    fn new(id: String, pair: mindpool_fips::Ed25519KeyPair) -> Result<Self, CryptoError> {
        let public = pair
            .public_key_bytes()
            .try_into()
            .map_err(|_| CryptoError::InvalidKey)?;
        Ok(Self { id, pair, public })
    }
    /// Generate a key and return its zeroizing PKCS#8 representation.
    pub fn generate(key_id: impl Into<String>) -> Result<(Self, SecretBytes), CryptoError> {
        let (pair, mut der) =
            mindpool_fips::Ed25519KeyPair::generate().map_err(|_| CryptoError::InvalidKey)?;
        Ok((
            Self::new(key_id.into(), pair)?,
            SecretBytes::new(std::mem::take(&mut der)),
        ))
    }
    /// Import PKCS#8 from caller-owned secret storage.
    pub fn from_pkcs8(key_id: impl Into<String>, der: &[u8]) -> Result<Self, CryptoError> {
        Self::new(
            key_id.into(),
            mindpool_fips::Ed25519KeyPair::from_pkcs8(der).map_err(|_| CryptoError::InvalidKey)?,
        )
    }
}
impl Ed25519Signer for FipsEd25519Signer {
    fn key_id(&self) -> &str {
        &self.id
    }
    fn public_key(&self) -> [u8; 32] {
        self.public
    }
    fn sign(&self, message: &[u8]) -> Result<[u8; 64], CryptoError> {
        Ok(self.pair.sign(message))
    }
}

/// Ed25519 verification with canonical, non-small-order public keys.
#[derive(Debug, Default)]
pub struct FipsEd25519Verifier;

pub(crate) fn check_ed_key(mut y: [u8; 32]) -> Result<(), CryptoError> {
    // The high bit encodes the sign of x. Both signs have the same order.
    y[31] &= 0x7f;
    let mut one = [0; 32];
    one[0] = 1;
    let minus_one = hex!("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f");
    // Reject y >= p-1 (including noncanonical field encodings), zero,
    // identity, and the two remaining y coordinates of order-eight points.
    if y.iter().rev().ge(minus_one.iter().rev())
        || [
            [0; 32],
            one,
            hex!("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"),
            hex!("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"),
        ]
        .contains(&y)
    {
        return Err(CryptoError::InvalidKey);
    }
    Ok(())
}
impl Ed25519Verifier for FipsEd25519Verifier {
    fn verify(
        &self,
        key: &[u8; 32],
        message: &[u8],
        signature: &[u8; 64],
    ) -> Result<(), CryptoError> {
        check_ed_key(*key)?;
        mindpool_fips::ed25519_verify(key, message, signature)
            .map_err(|_| CryptoError::InvalidSignature)
    }
}

/// AES-256-GCM. The wire format is a random 12-byte provider IV followed
/// by ciphertext and a 16-byte tag. The caller nonce prefixes the AAD.
/// Borrow keys from secret storage, use a fresh caller nonce per seal, and
/// rotate data-encryption keys strictly before 2^32 seals per key (NIST SP 800-38D §8.3).
#[derive(Debug, Default)]
pub struct FipsAeadCipher;
impl AeadCipher for FipsAeadCipher {
    fn seal(
        &self,
        key: &[u8; 32],
        nonce: &[u8; 12],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<SecretBytes, CryptoError> {
        let (iv, body) =
            mindpool_fips::aes256_gcm_seal(key, &[nonce.as_slice(), aad].concat(), plaintext)
                .map_err(|_| CryptoError::EncryptionFailed)?;
        Ok(SecretBytes::new([iv.as_slice(), &body].concat()))
    }
    fn open(
        &self,
        key: &[u8; 32],
        nonce: &[u8; 12],
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<SecretBytes, CryptoError> {
        let (iv, body) = ciphertext
            .split_first_chunk::<12>()
            .filter(|(_, body)| body.len() >= 16)
            .ok_or(CryptoError::DecryptionFailed)?;
        let mut plain =
            mindpool_fips::aes256_gcm_open(key, iv, &[nonce.as_slice(), aad].concat(), body)
                .map_err(|_| CryptoError::DecryptionFailed)?;
        Ok(SecretBytes::new(std::mem::take(&mut plain)))
    }
}
/// AWS-LC secure random bytes.
#[derive(Debug, Default)]
pub struct FipsCsprng;
impl Csprng for FipsCsprng {
    fn fill_bytes(&self, dest: &mut [u8]) -> Result<(), CryptoError> {
        mindpool_fips::fill_random(dest).map_err(|_| CryptoError::RandomFailed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reject_low_order_and_noncanonical_keys_for_both_signs() {
        for mut point in [
            [0; 32],
            hex!("0100000000000000000000000000000000000000000000000000000000000000"),
            hex!("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
            hex!("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
            hex!("eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
            hex!("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"),
            hex!("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"),
        ] {
            assert_eq!(check_ed_key(point), Err(CryptoError::InvalidKey));
            point[31] |= 0x80;
            assert_eq!(check_ed_key(point), Err(CryptoError::InvalidKey));
        }
    }
}
