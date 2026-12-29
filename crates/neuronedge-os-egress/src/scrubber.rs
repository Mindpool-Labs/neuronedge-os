//! Reject credential echoes before and after projection.
use crate::EgressError::{self, *};
use memchr::memmem::Finder;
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
        let mut budget = DecodeBudget::default();
        let finders = finders(secrets);
        let Some(min) = finders.iter().map(|f| f.needle().len()).min() else {
            return Ok(());
        };
        budget.views(data, false, min, finders.len(), |view| {
            if finders.iter().any(|f| f.find(view.bytes).is_some()) {
                Err(SecretEchoDetected)
            } else {
                Ok(false)
            }
        })?;
        Ok(())
    }
}
pub(crate) fn finders<'a>(targets: &[&'a [u8]]) -> Vec<Finder<'a>> {
    targets
        .iter()
        .filter(|t| !t.is_empty())
        .map(|t| Finder::new(*t))
        .collect()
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

/// Representation observed at the dispatch boundary.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum TransformClass {
    /// Literal bytes.
    Raw,
    /// Percent escapes.
    PercentEncoded,
    /// JSON Unicode escapes.
    JsonUnicodeEscaped,
    /// Hexadecimal text.
    HexEncoded,
    /// Standard or alphabet-neutral Base64.
    Base64,
    /// Base64 with URL-specific symbols.
    Base64Url,
    /// At least sixteen consecutive body digits.
    HexFragment16,
}
impl TransformClass {
    /// Stable event label.
    pub fn wire(&self) -> &'static str {
        match self {
            Self::Raw => "raw",
            Self::PercentEncoded => "percent_encoded",
            Self::JsonUnicodeEscaped => "json_unicode_escaped",
            Self::HexEncoded => "hex_encoded",
            Self::Base64 => "base64",
            Self::Base64Url => "base64_url",
            Self::HexFragment16 => "hex_fragment16",
        }
    }
}

fn digits(data: &[u8], n: usize) -> Option<u32> {
    data.get(..n)?
        .iter()
        .try_fold(0, |v, &b| Some(v * 16 + (b as char).to_digit(16)?))
}
fn unicode_escape(data: &[u8]) -> Option<(char, usize)> {
    let first = digits(data.strip_prefix(br"\u")?, 4)?;
    if (0xd800..=0xdbff).contains(&first) {
        let second = digits(data[6..].strip_prefix(br"\u")?, 4)?;
        if !(0xdc00..=0xdfff).contains(&second) {
            return None;
        }
        Some((
            char::from_u32(0x10000 + ((first - 0xd800) << 10) + second - 0xdc00)?,
            12,
        ))
    } else {
        Some((char::from_u32(first)?, 6))
    }
}
use std::ops::Range;
use TransformClass::*;

fn escape(data: &[u8]) -> Option<(char, usize)> {
    if data.first() != Some(&b'\\') {
        return None;
    }
    let c = match *data.get(1)? {
        b'u' => return unicode_escape(data),
        b'"' => '"',
        b'\\' => '\\',
        b'/' => '/',
        b'b' => '\x08',
        b'f' => '\x0c',
        b'n' => '\n',
        b'r' => '\r',
        b't' => '\t',
        _ => return None,
    };
    Some((c, 2))
}

// Store only substitutions. Between them the source offset is constant.
struct Span {
    decoded: Range<usize>,
    original: Range<usize>,
}
fn offset(spans: &[Span], i: usize, end: bool) -> usize {
    let n = spans.partition_point(|s| s.decoded.start <= i);
    if n == 0 {
        return i;
    }
    let s = &spans[n - 1];
    if i < s.decoded.end {
        if end {
            s.original.end - 1
        } else {
            s.original.start
        }
    } else {
        i + (s.original.end - s.decoded.end)
    }
}

type Source<'a> = dyn Fn(Range<usize>) -> Range<usize> + 'a;
pub(crate) struct View<'a> {
    pub bytes: &'a [u8],
    pub class: TransformClass,
    source: &'a Source<'a>,
}

fn sextet(b: u8) -> Option<u8> {
    Some(match b {
        b'A'..=b'Z' => b - b'A',
        b'a'..=b'z' => b - b'a' + 26,
        b'0'..=b'9' => b - b'0' + 52,
        b'+' | b'-' => 62,
        b'/' | b'_' => 63,
        _ => return None,
    })
}

// Charge all branches and fields to the same limit, including unsuccessful
// alignment attempts. Three layers suffice for nested transport encodings.
pub(crate) struct DecodeBudget {
    bytes: usize,
    spans: usize,
}
impl Default for DecodeBudget {
    fn default() -> Self {
        Self {
            bytes: 128 * 1024 * 1024,
            spans: 65_536,
        }
    }
}
impl DecodeBudget {
    fn charge(&mut self, n: usize) -> Result<(), EgressError> {
        self.bytes = self.bytes.checked_sub(n).ok_or(RequestDenied)?;
        Ok(())
    }
    pub fn views(
        &mut self,
        data: &[u8],
        map: bool,
        min: usize,
        targets: usize,
        mut visit: impl FnMut(View<'_>) -> Result<bool, EgressError>,
    ) -> Result<bool, EgressError> {
        if data.len() > crate::MAX_SCAN_BYTES {
            return Err(RequestDenied);
        }
        Decoder {
            budget: self,
            map,
            min,
            targets,
            visit: &mut visit,
        }
        .walk(
            View {
                bytes: data,
                class: Raw,
                source: &|r| r,
            },
            3,
        )
    }
}
struct Decoder<'a, F> {
    budget: &'a mut DecodeBudget,
    map: bool,
    min: usize,
    targets: usize,
    visit: &'a mut F,
}
impl<F: FnMut(View<'_>) -> Result<bool, EgressError>> Decoder<'_, F> {
    fn walk(&mut self, view: View<'_>, depth: u8) -> Result<bool, EgressError> {
        let View {
            bytes,
            class,
            source,
        } = view;
        if bytes.len() < self.min {
            return Ok(false);
        }
        self.budget
            .charge(bytes.len().saturating_mul(self.targets.max(1)))?;
        if (self.visit)(View {
            bytes,
            class,
            source,
        })? {
            return Ok(true);
        }
        if depth == 0 {
            return Ok(false);
        }
        // A literal percent escape can be part of a JSON-escaped
        // credential (and vice versa). Preserve each interpretation too.
        let has_percent = memchr::memchr(b'%', bytes).is_some();
        let has_json = memchr::memchr(b'\\', bytes).is_some();
        let modes: &[(bool, bool)] = match (has_percent, has_json) {
            (true, true) => &[(true, true), (false, true), (true, false)],
            (false, false) => &[],
            _ => &[(has_percent, has_json)],
        };
        for &(percent, json) in modes {
            self.budget.charge(bytes.len())?;
            let mut out = Zeroizing::new(Vec::with_capacity(bytes.len()));
            let mut spans = Vec::new();
            let mut i = 0;
            let mut kind = PercentEncoded;
            while i < bytes.len() {
                let start = i;
                let before = out.len();
                if let Some((c, n)) = json.then(|| escape(&bytes[i..])).flatten() {
                    kind = JsonUnicodeEscaped;
                    out.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes());
                    i += n;
                } else if let Some(b) = percent
                    .then(|| bytes[i..].strip_prefix(b"%").and_then(|d| digits(d, 2)))
                    .flatten()
                {
                    out.push(b as u8);
                    i += 3;
                } else {
                    out.push(bytes[i]);
                    i += 1;
                    continue;
                }
                if self.map {
                    self.budget.spans = self.budget.spans.checked_sub(1).ok_or(RequestDenied)?;
                    spans.push(Span {
                        decoded: before..out.len(),
                        original: start..i,
                    });
                }
            }
            let map = |r: Range<usize>| {
                source(offset(&spans, r.start, false)..offset(&spans, r.end - 1, true) + 1)
            };
            if out.len() < bytes.len()
                && self.walk(
                    View {
                        bytes: &out,
                        class: kind,
                        source: &map,
                    },
                    depth - 1,
                )?
            {
                return Ok(true);
            }
        }
        // Encoded runs can start inside unrelated text. Try both nibble
        // phases and all four sextet phases, including partial groups.
        for bits in [4usize, 6] {
            let digit = |b: u8| {
                if bits == 4 {
                    (b as char).to_digit(16).map(|d| d as u8)
                } else {
                    sextet(b)
                }
            };
            let mut start = 0;
            for run in bytes.split(|&b| digit(b).is_none()) {
                if run.len() * bits >= self.min * 8 {
                    let class = if bits == 4 {
                        HexEncoded
                    } else if run.contains(&b'-') || run.contains(&b'_') {
                        Base64Url
                    } else {
                        Base64
                    };
                    for skip in (0..8).step_by(if bits == 4 { 4 } else { 2 }) {
                        if run.len() * bits < self.min * 8 + skip {
                            break;
                        }
                        self.budget.charge(run.len())?;
                        let mut buf = Zeroizing::new(Vec::with_capacity(run.len() * bits / 8));
                        let mut acc = 0u16;
                        let mut available = 0;
                        for &b in run {
                            acc = (acc << bits) | u16::from(digit(b).unwrap_or_default());
                            available += bits;
                            if available >= skip + 8 {
                                available -= 8;
                                buf.push((acc >> (available - skip)) as u8);
                            }
                        }
                        let map = |r: Range<usize>| {
                            source(
                                start + (skip + r.start * 8) / bits
                                    ..start + (skip + r.end * 8).div_ceil(bits),
                            )
                        };
                        if self.walk(
                            View {
                                bytes: &buf,
                                class,
                                source: &map,
                            },
                            depth - 1,
                        )? {
                            return Ok(true);
                        }
                    }
                }
                start += run.len() + 1;
            }
        }
        Ok(false)
    }
}

impl SecretScrubber {
    /// Redact overlapping echoes once, preserving unrelated stream bytes.
    /// Pass a complete buffer. This function carries no state between reads.
    /// Replace oversized output in full rather than exposing an unchecked suffix.
    pub fn scrub_stream_output(data: &[u8], targets: &[&[u8]]) -> (Vec<u8>, usize) {
        if targets.is_empty() {
            return (data.to_vec(), 0);
        }
        if data.len() > crate::MAX_SCAN_BYTES {
            return (b"[REDACTED]".to_vec(), 1);
        }
        let Some(min) = targets.iter().map(|t| t.len()).filter(|&n| n > 0).min() else {
            return (data.to_vec(), 0);
        };
        let mut mask = vec![false; data.len()];
        // Overlapping matches revisit bytes. Charge each repeated search
        // and source range independently of the per-view decoding limit.
        let mut match_budget = DecodeBudget::default();
        let mut redact = |range: Range<usize>, needle: usize| -> Result<(), EgressError> {
            match_budget.charge(range.len() + needle)?;
            mask[range].fill(true);
            Ok(())
        };
        let mut fragments = std::collections::HashSet::new();
        for t in targets {
            if let Some(body) = t
                .strip_prefix(b"NE_SECRET_REF_")
                .or_else(|| t.strip_prefix(b"NE_DECOY_REF_"))
            {
                for w in body.windows(crate::HEX_FRAGMENT_MIN_LEN) {
                    fragments.insert(w);
                }
            }
        }
        let finders = finders(targets);
        if DecodeBudget::default()
            .views(
                data,
                true,
                min.min(crate::HEX_FRAGMENT_MIN_LEN),
                finders.len(),
                |view| {
                    for finder in &finders {
                        let mut start = 0;
                        let t = finder.needle();
                        while let Some(i) = finder.find(&view.bytes[start..]) {
                            start += i;
                            redact((view.source)(start..start + t.len()), t.len())?;
                            start += 1;
                        }
                    }
                    if !fragments.is_empty() {
                        for (i, w) in view.bytes.windows(crate::HEX_FRAGMENT_MIN_LEN).enumerate() {
                            if !w.iter().all(u8::is_ascii_hexdigit) {
                                continue;
                            }
                            let mut lower = Zeroizing::new([0; crate::HEX_FRAGMENT_MIN_LEN]);
                            lower.copy_from_slice(w);
                            lower.make_ascii_lowercase();
                            if fragments.contains(&lower[..]) {
                                redact((view.source)(i..i + w.len()), w.len())?;
                            }
                        }
                    }
                    Ok(false)
                },
            )
            .is_err()
        {
            return (b"[REDACTED]".to_vec(), 1);
        }
        let mut out = Vec::new();
        let mut hits = 0;
        for (i, &b) in data.iter().enumerate() {
            if !mask[i] {
                out.push(b)
            } else if i == 0 || !mask[i - 1] {
                out.extend_from_slice(b"[REDACTED]");
                hits += 1;
            }
        }
        (out, hits)
    }
}
