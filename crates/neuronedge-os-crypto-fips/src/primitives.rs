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

/// Validate that a compressed Ed25519 public key is canonical, on the curve,
/// and not a small-order torsion point.
pub fn validate_ed25519_public_key(key: &[u8; 32]) -> Result<(), CryptoError> {
    check_ed_key(*key)
}

#[derive(Clone, Copy)]
struct Fe([u64; 5]);

impl Fe {
    const MASK51: u64 = (1u64 << 51) - 1;
    const ONE: Self = Self([1, 0, 0, 0, 0]);
    // Edwards25519 curve constant d = -121665 / 121666 mod (2^255 - 19).
    const D: Self = Self([
        0x34dca135978a3,
        0x1a8283b156ebd,
        0x5e7a26001c029,
        0x739c663a03cbb,
        0x52036cee2b6ff,
    ]);

    fn from_canonical_le(y: [u8; 32]) -> Self {
        let w0 = u64::from_le_bytes(y[0..8].try_into().unwrap_or([0; 8]));
        let w1 = u64::from_le_bytes(y[8..16].try_into().unwrap_or([0; 8]));
        let w2 = u64::from_le_bytes(y[16..24].try_into().unwrap_or([0; 8]));
        let w3 = u64::from_le_bytes(y[24..32].try_into().unwrap_or([0; 8]));
        Self([
            w0 & Self::MASK51,
            ((w0 >> 51) | (w1 << 13)) & Self::MASK51,
            ((w1 >> 38) | (w2 << 26)) & Self::MASK51,
            ((w2 >> 25) | (w3 << 39)) & Self::MASK51,
            (w3 >> 12) & Self::MASK51,
        ])
    }

    fn reduce(mut t: [u128; 5]) -> Self {
        for _ in 0..2 {
            let c0 = t[0] >> 51;
            t[0] &= u128::from(Self::MASK51);
            t[1] += c0;
            let c1 = t[1] >> 51;
            t[1] &= u128::from(Self::MASK51);
            t[2] += c1;
            let c2 = t[2] >> 51;
            t[2] &= u128::from(Self::MASK51);
            t[3] += c2;
            let c3 = t[3] >> 51;
            t[3] &= u128::from(Self::MASK51);
            t[4] += c3;
            let c4 = t[4] >> 51;
            t[4] &= u128::from(Self::MASK51);
            t[0] += c4 * 19;
        }
        Self([
            t[0] as u64,
            t[1] as u64,
            t[2] as u64,
            t[3] as u64,
            t[4] as u64,
        ])
    }

    fn add(self, rhs: Self) -> Self {
        Self::reduce([
            u128::from(self.0[0]) + u128::from(rhs.0[0]),
            u128::from(self.0[1]) + u128::from(rhs.0[1]),
            u128::from(self.0[2]) + u128::from(rhs.0[2]),
            u128::from(self.0[3]) + u128::from(rhs.0[3]),
            u128::from(self.0[4]) + u128::from(rhs.0[4]),
        ])
    }

    fn sub(self, rhs: Self) -> Self {
        let two_p0 = 2 * ((1u128 << 51) - 19);
        let two_pm = 2 * u128::from(Self::MASK51);
        Self::reduce([
            u128::from(self.0[0]) + two_p0 - u128::from(rhs.0[0]),
            u128::from(self.0[1]) + two_pm - u128::from(rhs.0[1]),
            u128::from(self.0[2]) + two_pm - u128::from(rhs.0[2]),
            u128::from(self.0[3]) + two_pm - u128::from(rhs.0[3]),
            u128::from(self.0[4]) + two_pm - u128::from(rhs.0[4]),
        ])
    }

    fn mul(self, rhs: Self) -> Self {
        let a = self.0.map(u128::from);
        let b = rhs.0.map(u128::from);
        let mut t = [0u128; 5];
        for i in 0..5 {
            for j in 0..5 {
                let prod = a[i] * b[j];
                if i + j < 5 {
                    t[i + j] += prod;
                } else {
                    t[i + j - 5] += prod * 19;
                }
            }
        }
        Self::reduce(t)
    }

    fn pow_p_minus_1_div_2(self) -> Self {
        // (p - 1) / 2 = 2^254 - 10 = 0x3fff...fff6.
        const EXP: [u64; 4] = [
            0xffff_ffff_ffff_fff6,
            0xffff_ffff_ffff_ffff,
            0xffff_ffff_ffff_ffff,
            0x3fff_ffff_ffff_ffff,
        ];
        let mut acc = Self::ONE;
        let mut base = self;
        for word in EXP {
            for bit in 0..64 {
                if (word >> bit) & 1 == 1 {
                    acc = acc.mul(base);
                }
                base = base.mul(base);
            }
        }
        acc
    }

    fn is_one(self) -> bool {
        let mut q = (self.0[0] + 19) >> 51;
        q = (self.0[1] + q) >> 51;
        q = (self.0[2] + q) >> 51;
        q = (self.0[3] + q) >> 51;
        q = (self.0[4] + q) >> 51;
        let mut c = [0u64; 5];
        let mut carry = 19 * q;
        for (slot, limb) in c.iter_mut().zip(self.0) {
            let sum = limb + carry;
            *slot = sum & Self::MASK51;
            carry = sum >> 51;
        }
        c == [1, 0, 0, 0, 0]
    }
}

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
    // Verify y lies on Edwards25519: x^2 = (y^2 - 1) / (d * y^2 + 1) mod p.
    // Because y is not in {1, p - 1}, u = y^2 - 1 != 0; because d is a
    // non-square in GF(p), v = d * y^2 + 1 != 0. Thus u / v is a square iff
    // (u * v)^((p - 1) / 2) == 1 mod p.
    let y_fe = Fe::from_canonical_le(y);
    let y2 = y_fe.mul(y_fe);
    let u = y2.sub(Fe::ONE);
    let v = Fe::D.mul(y2).add(Fe::ONE);
    if !u.mul(v).pow_p_minus_1_div_2().is_one() {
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
    fn reject_low_order_off_curve_and_noncanonical_keys_for_both_signs() -> Result<(), CryptoError>
    {
        for mut point in [
            [0; 32],
            hex!("0100000000000000000000000000000000000000000000000000000000000000"),
            hex!("0200000000000000000000000000000000000000000000000000000000000000"),
            hex!("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
            hex!("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
            hex!("eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
            hex!("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
            hex!("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"),
            hex!("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"),
        ] {
            assert_eq!(
                validate_ed25519_public_key(&point),
                Err(CryptoError::InvalidKey)
            );
            point[31] |= 0x80;
            assert_eq!(
                validate_ed25519_public_key(&point),
                Err(CryptoError::InvalidKey)
            );
        }
        // Canonical on-curve y = 18 (whose noncanonical alias p + 18 = 2^255 - 1
        // is rejected above) must be accepted for both sign bits, proving the
        // validator rejects y >= p prior to modular reduction.
        let mut y18 = [0u8; 32];
        y18[0] = 18;
        assert_eq!(validate_ed25519_public_key(&y18), Ok(()));
        y18[31] |= 0x80;
        assert_eq!(validate_ed25519_public_key(&y18), Ok(()));
        // Valid RFC 8032 section 7.1 test 1 key, Edwards25519 basepoint (y = 4/5),
        // and freshly generated FIPS Ed25519 keys must be accepted.
        assert_eq!(
            validate_ed25519_public_key(&hex!(
                "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
            )),
            Ok(())
        );
        assert_eq!(
            validate_ed25519_public_key(&hex!(
                "5866666666666666666666666666666666666666666666666666666666666666"
            )),
            Ok(())
        );
        for _ in 0..8 {
            let (signer, _) = FipsEd25519Signer::generate("validate")?;
            assert_eq!(validate_ed25519_public_key(&signer.public_key()), Ok(()));
        }
        Ok(())
    }
}
