use crate::{lower_hex, Error};
use alloc::string::String;
use subtle::ConstantTimeEq;
/// A SHA-256 output with distinct OAGS and OIPS wire spellings.
#[derive(Clone, Copy, Debug, Eq)]
pub struct Sha256Digest([u8; 32]);
impl PartialEq for Sha256Digest {
    fn eq(&self, other: &Self) -> bool {
        self.0.ct_eq(&other.0).into()
    }
}
impl Sha256Digest {
    /// Wrap the raw hash.
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
    /// Borrow the raw hash.
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
    fn format(&self, prefix: &str) -> String {
        let mut s = String::from(prefix);
        let hex = b"0123456789abcdef";
        for b in self.0 {
            s.push(hex[usize::from(b >> 4)] as char);
            s.push(hex[usize::from(b & 15)] as char)
        }
        s
    }
    fn parse(s: &str, prefix: &str) -> Result<Self, Error> {
        let h = s
            .strip_prefix(prefix)
            .filter(|h| h.len() == 64 && lower_hex(h))
            .ok_or(Error::Invalid)?;
        let mut bytes = [0; 32];
        for (out, pair) in bytes.iter_mut().zip(h.as_bytes().as_chunks::<2>().0) {
            *out = u8::from_str_radix(core::str::from_utf8(pair).map_err(|_| Error::Invalid)?, 16)
                .map_err(|_| Error::Invalid)?;
        }
        Ok(Self(bytes))
    }
    /// Encode an OAGS digest.
    pub fn to_oags_string(&self) -> String {
        self.format("sha-256:")
    }
    /// Validate an OAGS digest.
    pub fn parse_oags(s: &str) -> Result<Self, Error> {
        Self::parse(s, "sha-256:")
    }
    /// Encode an OIPS digest.
    pub fn to_oips_string(&self) -> String {
        self.format("sha256:")
    }
    /// Validate an OIPS digest.
    pub fn parse_oips(s: &str) -> Result<Self, Error> {
        Self::parse(s, "sha256:")
    }
}
impl From<Sha256Digest> for crate::canonical::CanonicalValue {
    fn from(d: Sha256Digest) -> Self {
        d.to_oags_string().into()
    }
}
