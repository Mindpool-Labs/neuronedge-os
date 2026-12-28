use crate::{Error, MAX_SAFE_INT};
use alloc::{string::String, vec::Vec};
use core::fmt::Write;
/// Integer-only JSON for signed records. Objects retain duplicates until validation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CanonicalValue {
    /// JSON null.
    Null,
    /// Boolean.
    Bool(bool),
    /// Signed safe integer.
    Int(i64),
    /// Unsigned safe integer.
    Uint(u64),
    /// Unicode string.
    String(String),
    /// Ordered values.
    Array(Vec<Self>),
    /// Unsorted members.
    Object(Vec<(String, Self)>),
}
/// Construct an object for canonical encoding.
pub fn object<const N: usize>(fields: [(&str, CanonicalValue); N]) -> CanonicalValue {
    CanonicalValue::Object(fields.into_iter().map(|(k, v)| (k.into(), v)).collect())
}
impl From<&str> for CanonicalValue {
    fn from(v: &str) -> Self {
        Self::String(v.into())
    }
}
impl From<&String> for CanonicalValue {
    fn from(v: &String) -> Self {
        Self::String(v.clone())
    }
}
impl From<String> for CanonicalValue {
    fn from(v: String) -> Self {
        Self::String(v)
    }
}
impl From<u64> for CanonicalValue {
    fn from(v: u64) -> Self {
        Self::Uint(v)
    }
}
impl From<bool> for CanonicalValue {
    fn from(v: bool) -> Self {
        Self::Bool(v)
    }
}

fn quote(out: &mut String, s: &str) -> Result<(), Error> {
    if s.len() > 65536 {
        return Err(Error::Limit);
    }
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\x0c' => out.push_str("\\f"),
            '\r' => out.push_str("\\r"),
            '\0'..='\x1f' => write!(out, "\\u{:04x}", c as u32).map_err(|_| Error::Invalid)?,
            _ => out.push(c),
        }
    }
    out.push('"');
    Ok(())
}
impl CanonicalValue {
    /// Encode RFC 8785 JSON with a 1 MiB output limit and at most 64 nested containers.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, Error> {
        let mut out = String::new();
        self.encode(&mut out, 0)?;
        Ok(out.into_bytes())
    }
    fn encode(&self, out: &mut String, depth: u8) -> Result<(), Error> {
        if out.len() > 1_048_576 {
            return Err(Error::Limit);
        }
        match self {
            Self::Null => out.push_str("null"),
            Self::Bool(v) => out.push_str(if *v { "true" } else { "false" }),
            Self::Int(v) if v.unsigned_abs() <= MAX_SAFE_INT => {
                write!(out, "{v}").map_err(|_| Error::Invalid)?
            }
            Self::Uint(v) if *v <= MAX_SAFE_INT => {
                write!(out, "{v}").map_err(|_| Error::Invalid)?
            }
            Self::String(s) => quote(out, s)?,
            Self::Array(a) if depth < 64 && a.len() <= 4096 => {
                out.push('[');
                for (i, v) in a.iter().enumerate() {
                    if i != 0 {
                        out.push(',')
                    }
                    v.encode(out, depth + 1)?
                }
                out.push(']')
            }
            Self::Object(o) if depth < 64 && o.len() <= 4096 => {
                if o.iter().any(|(k, _)| k.len() > 65536) {
                    return Err(Error::Limit);
                }
                let mut members: Vec<_> = o.iter().collect();
                members.sort_unstable_by(|a, b| a.0.encode_utf16().cmp(b.0.encode_utf16()));
                if members.windows(2).any(|w| w[0].0 == w[1].0) {
                    return Err(Error::Duplicate);
                }
                out.push('{');
                for (i, (k, v)) in members.into_iter().enumerate() {
                    if i != 0 {
                        out.push(',')
                    }
                    quote(out, k)?;
                    out.push(':');
                    v.encode(out, depth + 1)?
                }
                out.push('}')
            }
            _ => return Err(Error::Limit),
        }
        if out.len() > 1_048_576 {
            return Err(Error::Limit);
        }
        Ok(())
    }
}
