//! Reject credential echoes before and after projection.
use crate::EgressError::{self, *};
use base64::{
    engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE_NO_PAD},
    Engine,
};
use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};
use std::{collections::BTreeSet, fmt};
use zeroize::Zeroizing;

/// Defense in depth alongside the Trusted-Recipient Rule. A malicious recipient
/// can transform a secret in ways no echo detector can recognize.
#[derive(Debug)]
pub struct SecretScrubber;
impl SecretScrubber {
    /// Reject literal, percent-escaped, hex and embedded base64 echoes.
    pub fn check(data: &[u8], secrets: &[&[u8]]) -> Result<(), EgressError> {
        if secrets.is_empty() {
            return Ok(());
        }
        let decoded = data.contains(&b'%').then(|| percent_decode(data));
        let lower = Zeroizing::new(data.to_ascii_lowercase());
        for &s in secrets {
            if s.is_empty() || s.len() > data.len() {
                continue;
            }
            if memchr::memmem::find(data, s).is_some()
                || decoded
                    .as_ref()
                    .is_some_and(|d| memchr::memmem::find(d, s).is_some())
            {
                return Err(SecretEchoDetected);
            }
            let mut hex = Zeroizing::new(Vec::with_capacity(s.len() * 2));
            let digits = b"0123456789abcdef";
            for &b in s {
                hex.push(digits[(b >> 4) as usize]);
                hex.push(digits[(b & 15) as usize]);
            }
            if memchr::memmem::find(&lower, &hex).is_some() {
                return Err(SecretEchoDetected);
            }
            for offset in 0usize..3 {
                let mut padded = Zeroizing::new(vec![0; offset]);
                padded.extend_from_slice(s);
                // Only sextets entirely inside the secret are independent of adjacent bytes.
                let start = (offset * 8).div_ceil(6);
                let end = padded.len() * 8 / 6;
                for engine in [STANDARD_NO_PAD, URL_SAFE_NO_PAD] {
                    let encoded = Zeroizing::new(engine.encode(&*padded));
                    if start < end
                        && memchr::memmem::find(data, &encoded.as_bytes()[start..end]).is_some()
                    {
                        return Err(SecretEchoDetected);
                    }
                }
            }
        }
        Ok(())
    }
}
fn percent_decode(mut data: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(data.len()));
    while let Some((&b, rest)) = data.split_first() {
        if let [b'%', a, c, tail @ ..] = data {
            if let (Some(h), Some(l)) = ((*a as char).to_digit(16), (*c as char).to_digit(16)) {
                out.push((h * 16 + l) as u8);
                data = tail;
                continue;
            }
        }
        out.push(b);
        data = rest;
    }
    out
}

// Keep serde_json's recursion limit and reject duplicate names at every depth.
struct Strict(Value);
impl<'de> Deserialize<'de> for Strict {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(Json)
    }
}
struct Json;
impl<'de> Visitor<'de> for Json {
    type Value = Strict;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("JSON value")
    }
    fn visit_unit<E>(self) -> Result<Strict, E> {
        Ok(Strict(Value::Null))
    }
    fn visit_bool<E>(self, v: bool) -> Result<Strict, E> {
        Ok(Strict(v.into()))
    }
    fn visit_i64<E>(self, v: i64) -> Result<Strict, E> {
        Ok(Strict(v.into()))
    }
    fn visit_u64<E>(self, v: u64) -> Result<Strict, E> {
        Ok(Strict(v.into()))
    }
    fn visit_f64<E>(self, v: f64) -> Result<Strict, E> {
        Ok(Strict(v.into()))
    }
    fn visit_str<E>(self, v: &str) -> Result<Strict, E> {
        Ok(Strict(v.into()))
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Strict, A::Error> {
        let mut out = vec![];
        while let Some(Strict(v)) = seq.next_element()? {
            if out.len() >= 4096 {
                return Err(de::Error::custom("array limit"));
            }
            out.push(v)
        }
        Ok(Strict(Value::Array(out)))
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Strict, A::Error> {
        let mut out = Map::new();
        while let Some(k) = map.next_key::<String>()? {
            if out.contains_key(&k) || out.len() >= 1024 || k.len() > 256 {
                return Err(de::Error::custom("invalid field"));
            }
            out.insert(k, map.next_value::<Strict>()?.0);
        }
        Ok(Strict(Value::Object(out)))
    }
}
/// Check the full body and return only declared top-level fields.
pub fn project_json_response(
    raw_body: &[u8],
    allowed_fields: &BTreeSet<String>,
    secrets: &[&[u8]],
) -> Result<Map<String, Value>, EgressError> {
    SecretScrubber::check(raw_body, secrets)?;
    if allowed_fields.len() > 64 || raw_body.len() > 16 * 1024 * 1024 {
        return Err(InvalidResponse);
    }
    let Strict(Value::Object(mut map)) =
        serde_json::from_slice(raw_body).map_err(|_| InvalidResponse)?
    else {
        return Err(InvalidResponse);
    };
    check_object(&map, secrets)?;
    map.retain(|k, _| allowed_fields.contains(k));
    let encoded = Zeroizing::new(serde_json::to_vec(&map).map_err(|_| InvalidResponse)?);
    SecretScrubber::check(&encoded, secrets)?;
    Ok(map)
}

fn check_object(map: &Map<String, Value>, secrets: &[&[u8]]) -> Result<(), EgressError> {
    for (key, v) in map {
        SecretScrubber::check(key.as_bytes(), secrets)?;
        check_value(v, secrets)?;
    }
    Ok(())
}
fn check_value(v: &Value, secrets: &[&[u8]]) -> Result<(), EgressError> {
    match v {
        Value::Object(o) => check_object(o, secrets),
        Value::Array(a) => a.iter().try_for_each(|v| check_value(v, secrets)),
        Value::String(s) => SecretScrubber::check(s.as_bytes(), secrets),
        _ => Ok(()),
    }
}
