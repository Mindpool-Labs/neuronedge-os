//! Verification of signed WebAuthn authentication assertions.
use crate::{primitives::check_ed_key, FipsEd25519Verifier, FipsHasher};
use aws_lc_rs::signature::{UnparsedPublicKey, ECDSA_P256_SHA256_ASN1};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use neuronedge_os_crypto_traits::*;
use serde::{
    de::{Error, MapAccess, SeqAccess, Visitor},
    Deserialize, Deserializer,
};
use std::{collections::BTreeSet, fmt};
use subtle::ConstantTimeEq;

const REJECT: CryptoError = CryptoError::HardwareKeyRejected;
/// Public key formats stored in operator enrollment records.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HardwarePublicKey {
    /// Raw Ed25519 key. Enrollment adds a 0x01 tag.
    Ed25519([u8; 32]),
    /// P-256 x and y coordinates. Enrollment adds the uncompressed SEC1 prefix 0x04.
    Es256([u8; 64]),
}
impl HardwarePublicKey {
    /// Encode the algorithm and key without variable-length fields.
    pub fn to_enrolled_bytes(&self) -> Vec<u8> {
        match self {
            Self::Ed25519(k) => [&[1][..], k].concat(),
            Self::Es256(xy) => [&[4][..], xy].concat(),
        }
    }
    /// Decode only tagged Ed25519 or uncompressed P-256.
    pub fn from_enrolled_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        match bytes {
            [1, key @ ..] => {
                let key = key.try_into().map_err(|_| CryptoError::InvalidKey)?;
                check_ed_key(key)?;
                Ok(Self::Ed25519(key))
            }
            [4, xy @ ..] => Ok(Self::Es256(
                xy.try_into().map_err(|_| CryptoError::InvalidKey)?,
            )),
            _ => Err(CryptoError::InvalidKey),
        }
    }
}

/// Verifier for one exact, trusted relying-party origin.
#[derive(Debug)]
pub struct FipsHardwareKeyVerifier {
    expected_origin: String,
}
impl FipsHardwareKeyVerifier {
    /// Configure the exact canonical `https://host[:port]` origin.
    /// Non-HTTPS schemes, wildcards, whitespace, paths, and trailing slashes are rejected.
    pub fn new(expected_origin: impl Into<String>) -> Result<Self, CryptoError> {
        let expected_origin = expected_origin.into();
        if !is_canonical_https_origin(&expected_origin) {
            return Err(CryptoError::InvalidInput);
        }
        Ok(Self { expected_origin })
    }
    fn check_client(&self, json: &[u8], challenge: &[u8; 32]) -> Result<(), CryptoError> {
        if json.len() > 4096 {
            return Err(REJECT);
        }
        // Check all object members, including unknown extension objects.
        serde_json::from_slice::<UniqueJson>(json).map_err(|_| REJECT)?;
        let data: serde_json::Value = serde_json::from_slice(json).map_err(|_| REJECT)?;
        let encoded = data
            .get("challenge")
            .and_then(|v| v.as_str())
            .ok_or(REJECT)?;
        if data.get("type").and_then(|v| v.as_str()) != Some("webauthn.get")
            || data.get("origin").and_then(|v| v.as_str()) != Some(&self.expected_origin)
            || data
                .get("crossOrigin")
                .is_some_and(|v| v.as_bool() != Some(false))
            || data.get("topOrigin").is_some()
            || !bool::from(
                encoded
                    .as_bytes()
                    .ct_eq(URL_SAFE_NO_PAD.encode(challenge).as_bytes()),
            )
        {
            return Err(REJECT);
        }
        Ok(())
    }
}

fn is_canonical_https_origin(origin: &str) -> bool {
    let Some(authority) = origin.strip_prefix("https://") else {
        return false;
    };
    if authority.is_empty()
        || authority.contains(['/', '?', '#', '*', '@', '\\'])
        || authority
            .bytes()
            .any(|b| !b.is_ascii() || b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return false;
    }
    let (host, port_opt) = match authority.rsplit_once(':') {
        Some((h, p)) if !h.contains(']') => (h, Some(p)),
        _ => (authority, None),
    };
    if host.is_empty()
        || host.starts_with('.')
        || host.ends_with('.')
        || host.contains("..")
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        return false;
    }
    if let Some(port) = port_opt {
        if port.is_empty() || (port.len() > 1 && port.starts_with('0')) {
            return false;
        }
        if !matches!(port.parse::<u16>(), Ok(1..=65535)) {
            return false;
        }
    }
    true
}
impl HardwareKeyVerifier for FipsHardwareKeyVerifier {
    fn verify_assertion(
        &self,
        a: &HardwareKeyAssertion,
        challenge: &[u8; 32],
        p: &HardwareKeyPolicy,
        key: &[u8],
    ) -> Result<(), CryptoError> {
        let header = a.authenticator_data.first_chunk::<37>().ok_or(REJECT)?;
        let flags = header[32];
        let count = u32::from_be_bytes(header[33..].try_into().map_err(|_| REJECT)?);
        if a.authenticator_data.len() > 65536
            || header[..32] != p.expected_rp_id_hash
            || header[..32] != a.rp_id_hash
            || flags != a.flags
            || flags & WEBAUTHN_FLAG_UP == 0
            || (p.require_user_verified && flags & WEBAUTHN_FLAG_UV == 0)
            || count != a.sign_count
            || !bool::from(a.challenge.ct_eq(challenge))
        {
            return Err(REJECT);
        }
        if count <= p.min_sign_count_exclusive
            && !(p.allow_zero_counter && count == 0 && p.min_sign_count_exclusive == 0)
        {
            return Err(CryptoError::SignCountRegression);
        }
        check_extensions(flags, &a.authenticator_data[37..])?;
        self.check_client(&a.client_data_json, challenge)?;
        let signed = [
            a.authenticator_data.as_slice(),
            &FipsHasher.sha256(&a.client_data_json),
        ]
        .concat();
        match HardwarePublicKey::from_enrolled_bytes(key)? {
            HardwarePublicKey::Ed25519(public) => FipsEd25519Verifier.verify(
                &public,
                &signed,
                a.signature.as_slice().try_into().map_err(|_| REJECT)?,
            ),
            HardwarePublicKey::Es256(_) => {
                if !(8..=72).contains(&a.signature.len()) {
                    return Err(REJECT);
                }
                UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, key)
                    .verify(&signed, &a.signature)
                    .map_err(|_| CryptoError::InvalidSignature)
            }
        }
    }
}

// Walk without retaining values. serde_json limits recursion depth.
struct UniqueJson;
impl<'de> Deserialize<'de> for UniqueJson {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(Self)
    }
}
impl<'de> Visitor<'de> for UniqueJson {
    type Value = Self;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("JSON with unique object member names")
    }
    fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Self, M::Error> {
        let mut names = BTreeSet::new();
        while let Some(name) = map.next_key::<String>()? {
            if !names.insert(name) {
                return Err(M::Error::custom("duplicate member"));
            }
            map.next_value::<Self>()?;
        }
        Ok(self)
    }
    fn visit_seq<S: SeqAccess<'de>>(self, mut seq: S) -> Result<Self, S::Error> {
        while seq.next_element::<Self>()?.is_some() {}
        Ok(self)
    }
    fn visit_unit<E>(self) -> Result<Self, E> {
        Ok(self)
    }
    fn visit_bool<E>(self, _: bool) -> Result<Self, E> {
        Ok(self)
    }
    fn visit_str<E>(self, _: &str) -> Result<Self, E> {
        Ok(self)
    }
    fn visit_u64<E>(self, _: u64) -> Result<Self, E> {
        Ok(self)
    }
    fn visit_i64<E>(self, _: i64) -> Result<Self, E> {
        Ok(self)
    }
    fn visit_f64<E>(self, _: f64) -> Result<Self, E> {
        Ok(self)
    }
}

// Assertions cannot carry attested credential data. Backup state requires
// backup eligibility. Extension outputs must form exactly one CBOR map.
fn check_extensions(flags: u8, mut tail: &[u8]) -> Result<(), CryptoError> {
    const BE: u8 = 0x08;
    const BS: u8 = 0x10;
    const AT: u8 = 0x40;
    const ED: u8 = 0x80;
    if flags & AT != 0 || flags & (BE | BS) == BS {
        return Err(REJECT);
    }
    if flags & ED == 0 {
        return if tail.is_empty() { Ok(()) } else { Err(REJECT) };
    }
    let value: ciborium::Value =
        ciborium::de::from_reader_with_recursion_limit(&mut tail, 16).map_err(|_| REJECT)?;
    let entries = value.as_map().ok_or(REJECT)?;
    let mut names = BTreeSet::new();
    if !tail.is_empty()
        || entries.is_empty()
        || !entries.iter().all(|(k, _)| {
            k.as_text()
                .is_some_and(|s| !s.is_empty() && names.insert(s))
        })
    {
        return Err(REJECT);
    }
    Ok(())
}
