use crate::{lower_hex, Error};
use alloc::string::String;
use subtle::{Choice, ConstantTimeEq};
/// Opaque vault handle with padded constant-time comparison.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct SecretRef([u8; 142]);
impl SecretRef {
    /// Validate and pad a handle.
    pub fn parse(s: &str) -> Result<Self, Error> {
        let h = s.strip_prefix("NE_SECRET_REF_").ok_or(Error::Invalid)?;
        if !(32..=128).contains(&h.len()) || !lower_hex(h) {
            return Err(Error::Invalid);
        }
        let mut buf = [0; 142];
        buf[..s.len()].copy_from_slice(s.as_bytes());
        Ok(Self(buf))
    }
    /// Borrow the sensitive handle for vault lookup.
    pub fn as_str(&self) -> &str {
        core::str::from_utf8(&self.0)
            .unwrap_or_default()
            .trim_end_matches('\0')
    }
}
impl From<SecretRef> for String {
    fn from(r: SecretRef) -> Self {
        r.as_str().into()
    }
}
impl TryFrom<String> for SecretRef {
    type Error = Error;
    fn try_from(s: String) -> Result<Self, Error> {
        Self::parse(&s)
    }
}
impl ConstantTimeEq for SecretRef {
    fn ct_eq(&self, r: &Self) -> Choice {
        self.0.ct_eq(&r.0)
    }
}
impl PartialEq for SecretRef {
    fn eq(&self, r: &Self) -> bool {
        self.ct_eq(r).into()
    }
}
impl Eq for SecretRef {}
impl core::fmt::Debug for SecretRef {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SecretRef([REDACTED])")
    }
}
