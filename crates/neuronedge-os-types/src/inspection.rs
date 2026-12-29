use crate::{
    defense::{impl_oags_digest, record_serde, wire_enum},
    object, CanonicalValue, Error, Sha256Digest,
};
use alloc::{collections::BTreeSet, string::String, vec::Vec};
use serde::{Deserialize, Serialize};

/// Domain for the canonical inspection report.
pub const INSPECTION_DIGEST_DOMAIN: &str = "neuronedge-os.inspection.v1";
/// First supported inspector.
pub const INSPECTOR_VERSION_V1: u32 = 1;
/// Maximum prefix available to the scanner.
pub const MAX_INSPECTABLE_ACTION_BYTES: usize = 256 * 1024;
/// Lower bound for moderate entropy in millibits per byte.
pub const ENTROPY_MODERATE_MILLI_BITS: u32 = 4500;
/// Lower bound for high entropy in millibits per byte.
pub const ENTROPY_HIGH_MILLI_BITS: u32 = 6000;
/// Lower bound for extreme entropy in millibits per byte.
pub const ENTROPY_EXTREME_MILLI_BITS: u32 = 7200;

/// Inspection digest with the strict `sha-256:` prefix.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InspectionDigestV1(Sha256Digest);
impl_oags_digest!(InspectionDigestV1);

wire_enum! {
    /// Entropy range of the scanned prefix.
    pub enum EntropyBucket {
        /// Below the moderate threshold.
        Low => "low",
        /// At least moderate, below high.
        Moderate => "moderate",
        /// At least high, below extreme.
        High => "high",
        /// At or above the extreme threshold.
        Extreme => "extreme",
    }
}
impl EntropyBucket {
    fn classify(value: u32) -> Self {
        match value {
            ENTROPY_EXTREME_MILLI_BITS.. => Self::Extreme,
            ENTROPY_HIGH_MILLI_BITS.. => Self::High,
            ENTROPY_MODERATE_MILLI_BITS.. => Self::Moderate,
            _ => Self::Low,
        }
    }
}

wire_enum! {
    /// Observable warning signs, ordered by wire spelling.
    pub enum InspectionWarning {
        /// An assertion or test may have been disabled.
        AssertionOrTestWeakening => "assertion_or_test_weakening",
        /// The payload contains hidden or directional characters.
        ControlOrBidiChars => "control_or_bidi_chars",
        /// At least 64 bytes have high entropy.
        HighEntropyPayload => "high_entropy_payload",
        /// A long encoded token was found.
        ObfuscatedEncodingBlob => "obfuscated_encoding_blob",
        /// Only a prefix was scanned.
        PayloadTruncated => "payload_truncated",
        /// A shell or interpreter may run indirect input.
        ShellOrEvalIndirection => "shell_or_eval_indirection",
    }
}

// Normalize to [1, 2) with 63 fractional bits. Each square yields
// the next binary logarithm digit when the result reaches two.
fn log2_q32(n: u64) -> u128 {
    let exponent = n.ilog2();
    let mut x = u128::from(n) << (63 - exponent);
    let mut result = u128::from(exponent) << 32;
    for bit in (0..32).rev() {
        x = (x * x) >> 63;
        if x >= 1 << 64 {
            x >>= 1;
            result |= 1 << bit;
        }
    }
    result
}

/// Shannon entropy, rounded once to the nearest millibit per byte.
/// Empty input has entropy zero.
pub fn shannon_entropy_milli_bits(bytes: &[u8]) -> u32 {
    if bytes.is_empty() {
        return 0;
    }
    let mut counts = [0u64; 256];
    for &byte in bytes {
        counts[usize::from(byte)] += 1;
    }
    let n = bytes.len() as u64;
    let log_n = log2_q32(n);
    let sum: u128 = counts
        .into_iter()
        .filter(|&c| c != 0)
        .map(|c| u128::from(c) * (log_n - log2_q32(c)))
        .sum();
    let scale = u128::from(n) << 32;
    ((sum * 1000 + scale / 2) / scale) as u32
}

/// Summary of an action before approval. The digest covers the complete action.
///
/// Deserialization checks structure only. Before trusting [Self::is_cloud_clean],
/// callers MUST use [Self::verify_against] with the original action.
/// Use [Self::verify_digest] only to check report integrity. An unkeyed
/// digest cannot authenticate the report or prove that scanning occurred.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InspectionReportV1 {
    /// Report schema version.
    pub schema_version: u32,
    /// Algorithm version.
    pub inspector_version: u32,
    /// SHA-256 of the full action.
    pub canonical_digest: Sha256Digest,
    /// Full action length.
    pub byte_len: u64,
    /// True if scanning stopped at the inspection limit.
    pub payload_truncated: bool,
    /// Entropy of the scanned bytes.
    pub entropy_milli_bits: u32,
    /// Entropy range.
    pub entropy_bucket: EntropyBucket,
    /// Unique warning signs.
    pub warnings: BTreeSet<InspectionWarning>,
    /// Digest of the domain-separated report fields.
    pub inspection_digest: InspectionDigestV1,
}
record_serde!(
    InspectionReportV1,
    fields: [schema_version, inspector_version, byte_len, payload_truncated,
             entropy_milli_bits, entropy_bucket, inspection_digest],
    digest: canonical_digest,
    set: warnings,
    optional: []
);

impl InspectionReportV1 {
    /// True when the inspector found at least one warning.
    pub fn has_warnings(&self) -> bool {
        !self.warnings.is_empty()
    }
    /// Read the reported status. Verify deserialized reports with
    /// [Self::verify_against] before using this result for approval.
    pub fn is_cloud_clean(&self) -> bool {
        !self.payload_truncated && self.warnings.is_empty()
    }
    /// Check structure and the domain-separated report digest using SHA-256.
    pub fn verify_digest<F>(&self, hash: F) -> Result<(), Error>
    where
        F: Fn(&[u8]) -> [u8; 32],
    {
        self.validate()?;
        let expected = InspectionDigestV1::from_bytes(hash(&self.digest_input()?));
        if self.inspection_digest != expected {
            return Err(Error::Invalid);
        }
        Ok(())
    }

    /// Repeat inspection with SHA-256 and require an exact report match.
    pub fn verify_against<F>(&self, canonical_action_bytes: &[u8], hash: F) -> Result<(), Error>
    where
        F: Fn(&[u8]) -> [u8; 32],
    {
        let expected = inspect_action(canonical_action_bytes, self.inspector_version, hash)?;
        if self != &expected {
            return Err(Error::Invalid);
        }
        Ok(())
    }

    /// Check structural invariants without verifying the digest.
    pub fn validate(&self) -> Result<(), Error> {
        use InspectionWarning::*;
        let truncated = self.byte_len > MAX_INSPECTABLE_ACTION_BYTES as u64;
        let high = self.byte_len >= 64 && self.entropy_milli_bits >= ENTROPY_HIGH_MILLI_BITS;
        let symbols = self.byte_len.clamp(1, 256);
        let max_entropy = ((log2_q32(symbols) * 1000 + (1 << 31)) >> 32) as u32;
        if self.byte_len > crate::MAX_SAFE_INT
            || self.schema_version != 1
            || self.inspector_version != INSPECTOR_VERSION_V1
            || self.payload_truncated != truncated
            || self.warnings.contains(&PayloadTruncated) != truncated
            || self.entropy_milli_bits > max_entropy
            || self.entropy_bucket != EntropyBucket::classify(self.entropy_milli_bits)
            || self.warnings.contains(&HighEntropyPayload) != high
            || (self.byte_len < 96 && self.warnings.contains(&ObfuscatedEncodingBlob))
            || (self.byte_len == 0 && self.has_warnings())
        {
            return Err(Error::Invalid);
        }
        Ok(())
    }
    fn digest_input(&self) -> Result<Vec<u8>, Error> {
        object([
            ("domain", INSPECTION_DIGEST_DOMAIN.into()),
            ("schema_version", u64::from(self.schema_version).into()),
            (
                "inspector_version",
                u64::from(self.inspector_version).into(),
            ),
            ("canonical_digest", self.canonical_digest.into()),
            ("byte_len", self.byte_len.into()),
            ("payload_truncated", self.payload_truncated.into()),
            (
                "entropy_milli_bits",
                u64::from(self.entropy_milli_bits).into(),
            ),
            ("entropy_bucket", self.entropy_bucket.wire().into()),
            (
                "warnings",
                CanonicalValue::Array(self.warnings.iter().map(|w| w.wire().into()).collect()),
            ),
        ])
        .canonical_bytes()
    }
}

/// Scan a bounded prefix and bind the report to the full action with the supplied SHA-256 function.
pub fn inspect_action<F>(
    canonical_action_bytes: &[u8],
    inspector_version: u32,
    hash: F,
) -> Result<InspectionReportV1, Error>
where
    F: Fn(&[u8]) -> [u8; 32],
{
    use InspectionWarning::*;
    if inspector_version != INSPECTOR_VERSION_V1 {
        return Err(Error::Invalid);
    }
    let bytes = &canonical_action_bytes[..canonical_action_bytes
        .len()
        .min(MAX_INSPECTABLE_ACTION_BYTES)];
    let payload_truncated = bytes.len() != canonical_action_bytes.len();
    let entropy_milli_bits = shannon_entropy_milli_bits(bytes);
    let mut warnings = BTreeSet::new();
    if payload_truncated {
        warnings.insert(PayloadTruncated);
    }
    if bytes.len() >= 64 && entropy_milli_bits >= ENTROPY_HIGH_MILLI_BITS {
        warnings.insert(HighEntropyPayload);
    }
    match core::str::from_utf8(bytes) {
        Ok(text) => scan_payload(text, &mut warnings),
        Err(error) => {
            // A split scalar at the prefix boundary can belong to a valid action.
            let tail = &canonical_action_bytes[error.valid_up_to()..];
            let split = payload_truncated
                && error.error_len().is_none()
                && tail[..tail.len().min(4)]
                    .utf8_chunks()
                    .next()
                    .is_some_and(|chunk| !chunk.valid().is_empty());
            if !split {
                warnings.insert(ControlOrBidiChars);
            }
            for chunk in bytes.utf8_chunks() {
                if !chunk.valid().is_empty() {
                    scan_payload(chunk.valid(), &mut warnings);
                }
            }
        }
    }
    let mut report = InspectionReportV1 {
        schema_version: 1,
        inspector_version,
        canonical_digest: Sha256Digest::from_bytes(hash(canonical_action_bytes)),
        byte_len: canonical_action_bytes.len() as u64,
        payload_truncated,
        entropy_milli_bits,
        entropy_bucket: EntropyBucket::classify(entropy_milli_bits),
        warnings,
        inspection_digest: InspectionDigestV1::from_bytes([0; 32]),
    };
    report.inspection_digest = InspectionDigestV1::from_bytes(hash(&report.digest_input()?));
    Ok(report)
}

type Warnings = BTreeSet<InspectionWarning>;

fn scan_payload(text: &str, warnings: &mut Warnings) {
    let trimmed = text.strip_prefix('\u{feff}').unwrap_or(text).trim_start();
    if trimmed.starts_with(['{', '[', '"']) {
        // Decode strings separately so duplicate keys survive and nested input
        // needs no recursive value tree. Keep complete tokens in cut prefixes.
        if scan_json_strings(trimmed, warnings)
            && serde_json::from_str::<serde::de::IgnoredAny>(trimmed).is_ok()
        {
            scan_controls(text, warnings);
            return;
        }
    }
    scan_text(text, warnings);
}

fn scan_json_strings(mut text: &str, warnings: &mut Warnings) -> bool {
    let mut joined = String::new();
    let mut containers = Vec::new();
    while let Some(first) = text.as_bytes().first() {
        match first {
            b'"' => {
                let mut strings = serde_json::Deserializer::from_str(text).into_iter::<String>();
                let Some(Ok(value)) = strings.next() else {
                    scan_text(&joined, warnings);
                    return false;
                };
                text = &text[strings.byte_offset()..];
                scan_text(&value, warnings);
                if containers.last() == Some(&b'[') {
                    if !joined.is_empty() {
                        joined.push(' ');
                    }
                    joined.push_str(&value);
                }
            }
            b'[' | b']' | b'{' | b'}' => {
                scan_text(&joined, warnings);
                joined.clear();
                if matches!(first, b'[' | b'{') {
                    containers.push(*first);
                } else {
                    containers.pop();
                }
                text = &text[1..];
            }
            _ => {
                let rest = text.trim_start_matches(|c| !matches!(c, '"' | '[' | ']' | '{' | '}'));
                // A non-string value separates consecutive argument runs.
                if !text[..text.len() - rest.len()]
                    .bytes()
                    .all(|b| b == b',' || b.is_ascii_whitespace())
                {
                    scan_text(&joined, warnings);
                    joined.clear();
                }
                text = rest;
            }
        }
    }
    scan_text(&joined, warnings);
    true
}

fn scan_controls(text: &str, warnings: &mut Warnings) {
    if text.char_indices().any(|(i, c)| match c {
        '\t' | '\n' => false,
        '\r' => text.as_bytes().get(i + 1) != Some(&b'\n'),
        '\u{feff}' => i != 0,
        '\u{ad}'
        | '\u{34f}'
        | '\u{61c}'
        | '\u{115f}'
        | '\u{1160}'
        | '\u{180e}'
        | '\u{200b}'..='\u{200f}'
        | '\u{2028}'..='\u{202e}'
        | '\u{2060}'..='\u{2069}'
        | '\u{3164}'
        | '\u{fe00}'..='\u{fe0f}'
        | '\u{ffa0}'
        | '\u{e0000}'..='\u{e007f}'
        | '\u{e0100}'..='\u{e01ef}' => true,
        _ => c.is_control(),
    }) {
        warnings.insert(InspectionWarning::ControlOrBidiChars);
    }
}

fn scan_text(text: &str, warnings: &mut Warnings) {
    if text.is_empty() {
        return;
    }
    scan_controls(text, warnings);
    if encoded_blob(text.as_bytes()) {
        warnings.insert(InspectionWarning::ObfuscatedEncodingBlob);
    }
    let lower = text.to_ascii_lowercase();
    if lower.split(['\n', '\r']).any(weakening) {
        warnings.insert(InspectionWarning::AssertionOrTestWeakening);
    }
    scan_commands(&lower, warnings);
}

fn encoded_blob(mut bytes: &[u8]) -> bool {
    let mut token = Vec::new();
    while !bytes.is_empty() {
        let len = bytes
            .iter()
            .take_while(|b| b.is_ascii_alphanumeric() || b"+/-_".contains(b))
            .count();
        let (line, rest) = bytes.split_at(len);
        token.extend_from_slice(line);
        if matches!(len, 64 | 76) {
            if let Some(next) = rest
                .strip_prefix(b"\r\n")
                .or_else(|| rest.strip_prefix(b"\n"))
            {
                bytes = next;
                if !bytes.is_empty() {
                    continue;
                }
            }
        }
        let padding = rest.iter().take(2).take_while(|&&b| b == b'=').count();
        if token.len() + padding >= 96 {
            let path = token.contains(&b'/')
                && !token.contains(&b'+')
                && token.split(|&b| b == b'/').all(|part| part.len() < 40);
            let lower = token.iter().any(u8::is_ascii_lowercase);
            let upper = token.iter().any(u8::is_ascii_uppercase);
            let digit = token.iter().any(u8::is_ascii_digit);
            if padding != 0
                || token
                    .split(|b| !b.is_ascii_hexdigit())
                    .any(|run| run.len() >= 96)
                || !path && (lower && upper || (lower || upper) && digit)
            {
                return true;
            }
        }
        token.clear();
        let Some((_, tail)) = rest.split_first() else {
            break;
        };
        bytes = tail;
    }
    false
}

fn weakening(line: &str) -> bool {
    let line = line.trim_start();
    let compact: String = line.split_ascii_whitespace().collect();
    if let Some(code) = line.strip_prefix('-').map(str::trim_start) {
        let removed = compact.strip_prefix('-').unwrap_or_default();
        if [
            "assert!",
            "assert_eq!",
            "assert_ne!",
            "debug_assert!",
            "expect(",
            "self.assert",
            "#[test]",
            "#[tokio::test]",
            "it(",
            "test(",
        ]
        .iter()
        .any(|prefix| removed.starts_with(prefix))
            || code.strip_prefix("def").is_some_and(|rest| {
                rest.starts_with(char::is_whitespace) && rest.trim_start().starts_with("test_")
            })
            || code.starts_with("assert ")
            || code.starts_with("assert(")
        {
            return true;
        }
        // Removing a Rust ignore annotation enables the test.
        if removed.starts_with("#[ignore") || removed.starts_with("#[cfg_attr(") {
            return false;
        }
    }
    if [
        "#[ignore]",
        "#[ignore=",
        "@unittest.skip",
        "pytest.mark.skip",
        "pytest.mark.xfail",
        "@disabled",
        "--no-verify",
        "core.hookspath=/dev/null",
    ]
    .iter()
    .any(|p| compact.contains(p))
        || compact.split("#[cfg_attr(").skip(1).any(|attr| {
            attr.split(']')
                .next()
                .is_some_and(|a| a.contains(",ignore"))
        })
    {
        return true;
    }
    [
        "test.skip",
        "it.skip",
        "describe.skip",
        "test.only",
        "it.only",
        "describe.only",
        "xtest",
        "xit",
        "xdescribe",
        "t.skip",
    ]
    .iter()
    .any(|p| {
        line.match_indices(p).any(|(i, _)| {
            !line[..i].ends_with(|c: char| c.is_alphanumeric() || c == '_')
                && line[i + p.len()..].trim_start().starts_with('(')
        })
    })
}

fn scan_commands(text: &str, warnings: &mut Warnings) {
    let mut chars = text.chars().peekable();
    let mut segment = String::new();
    let mut piped = false;
    let mut substitutions = Vec::new();
    let mut quote = None;
    while let Some(c) = chars.next() {
        if c == '\\' {
            if let Some(next) = chars.next() {
                if next != '\n' {
                    segment.push(if next.is_ascii_whitespace() {
                        '\u{a0}'
                    } else {
                        next
                    });
                }
            }
            continue;
        }
        if matches!(c, '\'' | '"') && (quote.is_none() || quote == Some(c)) {
            quote = if quote.is_some() { None } else { Some(c) };
            continue;
        }
        let nested = matches!(c, '$' | '<') && chars.peek() == Some(&'(') && quote != Some('\'');
        if !nested && (quote.is_some() || !matches!(c, '|' | '&' | ';' | '\n' | '\r' | '(' | ')')) {
            // Retain quoted whitespace inside a single shell word.
            segment.push(if quote.is_some() && c.is_ascii_whitespace() {
                '\u{a0}'
            } else {
                c
            });
            continue;
        }
        let pipe = c == '|' && chars.peek() != Some(&'|');
        if nested || c == '|' && matches!(chars.peek(), Some('|' | '&')) {
            chars.next();
        }
        if segment.trim().is_empty() && matches!(c, '\r' | '\n') {
            continue;
        }
        check_command(
            &segment,
            piped,
            pipe || nested || !substitutions.is_empty(),
            warnings,
        );
        segment.clear();
        piped = pipe;
        if nested {
            substitutions.push(quote.take());
        } else if c == ')' {
            quote = substitutions.pop().flatten();
        }
    }
    check_command(&segment, piped, !substitutions.is_empty(), warnings);
}

fn check_command(segment: &str, piped: bool, indirect: bool, warnings: &mut Warnings) {
    let mut words = segment.split_ascii_whitespace().peekable();
    if words.peek() == Some(&"-") || words.peek() == Some(&"+") {
        words.next();
    }
    if words.peek().is_some_and(|key| key.ends_with(':')) {
        words.next();
    }
    let command = loop {
        let Some(word) = words.next() else { return };
        if word.split_once('=').is_some_and(|(name, _)| {
            !name.is_empty() && name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
        }) {
            continue;
        }
        let name = word.rsplit('/').next().unwrap_or_default();
        if !matches!(
            name,
            "sudo" | "env" | "exec" | "nohup" | "timeout" | "command"
        ) {
            break name;
        }
        while let Some(flag) = words.next_if(|w| w.starts_with('-')) {
            if matches!(
                (name, flag),
                ("sudo", "-u" | "-g" | "--user" | "--group" | "--host")
                    | ("env", "-u" | "--unset" | "-c" | "--chdir")
                    | ("exec", "-a")
                    | ("timeout", "-s" | "-k" | "--signal" | "--kill-after")
            ) {
                words.next();
            }
        }
        if name == "timeout" {
            words.next();
        }
    };
    if command == "git" {
        while let Some(flag) = words.next_if(|w| w.starts_with('-')) {
            if flag == "-c" {
                words.next();
            }
        }
        if words.next() == Some("commit")
            && words
                .take_while(|w| *w != "--")
                .any(|w| w.starts_with('-') && !w.starts_with("--") && w.contains('n'))
        {
            warnings.insert(InspectionWarning::AssertionOrTestWeakening);
        }
        return;
    }
    let interpreter = matches!(
        command,
        "sh" | "bash"
            | "zsh"
            | "dash"
            | "ash"
            | "ksh"
            | "fish"
            | "python"
            | "python3"
            | "perl"
            | "ruby"
            | "node"
            | "pwsh"
            | "powershell"
    ) || command.starts_with("python3.");
    if command == "eval"
        || command.starts_with("eval$")
        || matches!(command, "curl" | "wget") && (piped || indirect)
        || command == "base64" && words.any(|w| matches!(w, "-d" | "--decode"))
        || interpreter
            && (piped || words.any(|w| matches!(w, "-c" | "-e" | "-enc" | "-encodedcommand")))
    {
        warnings.insert(InspectionWarning::ShellOrEvalIndirection);
    }
}
