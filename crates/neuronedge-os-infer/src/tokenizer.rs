//! Minimal SentencePiece-style scored merges and longest matching.
use crate::{
    gguf::Value,
    GgufFile,
    InferError::{self, *},
};
use alloc::{
    collections::{BTreeMap, BinaryHeap},
    string::String,
    vec::Vec,
};
use core::cmp::Reverse;
use zeroize::Zeroizing;
/// Maximum encoded size of a vocabulary entry.
pub const MAX_PIECE_BYTES: usize = 1024;
/// Maximum input bytes before space substitution.
pub const MAX_PROMPT_BYTES: usize = 1 << 20;
#[derive(Debug)]
enum Piece {
    Text(String),
    Byte(u8),
    User(String),
    Skip,
}
/// Vocabulary and special token IDs.
#[derive(Debug)]
pub struct Tokenizer {
    tokens: Vec<Piece>,
    fallback: [Option<u32>; 256],
    user: BTreeMap<String, u32>,
    max_user: usize,
    index: BTreeMap<String, (u32, f32)>,
    bos: u32,
    eos: u32,
    prefix: bool,
    max: usize,
    scored: bool,
}
impl Tokenizer {
    /// Read vocabulary and optional per-token scores.
    pub fn from_gguf(g: &GgufFile) -> Result<Self, InferError> {
        let Some(Value::Array(values)) = g.metadata.get("tokenizer.ggml.tokens") else {
            return Err(InvalidModelConfig);
        };
        if let Some(model) = g.metadata.get("tokenizer.ggml.model") {
            if !matches!(model,Value::String(name) if name=="llama") {
                return Err(InvalidModelConfig);
            }
        }
        let types = match g.metadata.get("tokenizer.ggml.token_type") {
            None => None,
            Some(Value::Array(v)) if v.len() == values.len() => Some(v),
            _ => return Err(InvalidModelConfig),
        };
        let scores = match g.metadata.get("tokenizer.ggml.scores") {
            None => None,
            Some(Value::Array(s)) if s.len() == values.len() => Some(s),
            _ => return Err(InvalidModelConfig),
        };
        let bos = g.number("tokenizer.ggml.bos_token_id", Some(1))? as u32;
        let eos = g.number("tokenizer.ggml.eos_token_id", Some(2))? as u32;
        if bos == eos || bos.max(eos) as usize >= values.len() {
            return Err(InvalidModelConfig);
        }
        let mut tokens = Vec::new();
        tokens
            .try_reserve_exact(values.len())
            .map_err(|_| BoundsExceeded)?;
        let mut fallback = [None; 256];
        let mut index = BTreeMap::new();
        let mut user = BTreeMap::new();
        let mut max_user = 0;
        let mut max = 0;
        for (i, value) in values.iter().enumerate() {
            let Value::String(s) = value else {
                return Err(InvalidModelConfig);
            };
            if s.len() > MAX_PIECE_BYTES {
                return Err(BoundsExceeded);
            }
            if s.is_empty() {
                return Err(InvalidModelConfig);
            }
            let score = match scores.map(|v| &v[i]) {
                Some(Value::F32(v)) if v.is_finite() => *v,
                None => 0.,
                _ => return Err(InvalidModelConfig),
            };
            let kind = match types.map(|v| &v[i]) {
                Some(Value::I32(t @ 1..=6)) => *t,
                None if s.starts_with('<') && s.ends_with('>') => 3,
                None => 1,
                _ => return Err(InvalidModelConfig),
            };
            let special = i == bos as usize || i == eos as usize;
            let piece = match kind {
                6 => {
                    let hex = s
                        .strip_prefix("<0x")
                        .and_then(|s| s.strip_suffix('>'))
                        .filter(|s| s.len() == 2 && s.bytes().all(|b| b.is_ascii_hexdigit()))
                        .ok_or(InvalidModelConfig)?;
                    let byte = u8::from_str_radix(hex, 16).map_err(|_| InvalidModelConfig)?;
                    if special || fallback[byte as usize].replace(i as u32).is_some() {
                        return Err(InvalidModelConfig);
                    }
                    Piece::Byte(byte)
                }
                2 | 3 | 5 => Piece::Skip,
                _ if special => Piece::Skip,
                4 => {
                    max_user = max_user.max(s.len());
                    if user.insert(s.clone(), i as u32).is_some() {
                        return Err(InvalidModelConfig);
                    }
                    Piece::User(s.clone())
                }
                _ => Piece::Text(s.clone()),
            };
            let ordinary = matches!(piece, Piece::Text(_));
            tokens.push(piece);
            if !ordinary {
                continue;
            }
            max = max.max(s.len());
            let entry = index.entry(s.clone()).or_insert((i as u32, score));
            if score > entry.1 {
                *entry = (i as u32, score);
            }
        }
        let prefix = match g.metadata.get("tokenizer.ggml.add_space_prefix") {
            Some(Value::Bool(v)) => *v,
            None => index.contains_key("▁"),
            _ => return Err(InvalidModelConfig),
        };
        if prefix && !index.contains_key("▁") {
            return Err(InvalidModelConfig);
        }
        Ok(Self {
            tokens,
            fallback,
            user,
            max_user,
            index,
            bos,
            eos,
            prefix,
            max,
            scored: scores.is_some(),
        })
    }
    /// Vocabulary size.
    pub fn len(&self) -> usize {
        self.tokens.len()
    }
    /// Whether there are no entries.
    pub fn is_empty(&self) -> bool {
        self.tokens.is_empty()
    }
    /// End-of-sequence ID.
    pub fn eos(&self) -> u32 {
        self.eos
    }
    // A candidate describes two adjacent UTF-8 spans. A merge invalidates
    // queued candidates that still refer to either of the old spans.
    fn merge(&self, input: &str, ids: &mut Vec<u32>) -> Result<(), InferError> {
        let mut spans: BTreeMap<usize, usize> = input
            .char_indices()
            .map(|(i, c)| (i, i + c.len_utf8()))
            .collect();
        let mut queue = BinaryHeap::new();
        let offer = |start: usize, mid: usize, end: usize, queue: &mut BinaryHeap<_>| {
            if let Some(&(_, score)) = self.index.get(&input[start..end]) {
                // Map finite IEEE values to sortable unsigned keys. Prefer the
                // leftmost pair on equal scores, including either signed zero.
                let bits = (score + 0.).to_bits();
                let key = if score < 0. { !bits } else { bits ^ (1 << 31) };
                queue.push((key, Reverse(start), mid, end));
            }
        };
        for (&start, &mid) in &spans {
            if let Some(&end) = spans.get(&mid) {
                offer(start, mid, end, &mut queue);
            }
        }
        while let Some((_, Reverse(start), mid, end)) = queue.pop() {
            if spans.get(&start) != Some(&mid) || spans.get(&mid) != Some(&end) {
                continue;
            }
            spans.remove(&mid);
            spans.insert(start, end);
            if let Some((&previous, _)) = spans.range(..start).next_back() {
                offer(previous, start, end, &mut queue);
            }
            if let Some(&next) = spans.get(&end) {
                offer(start, end, next, &mut queue);
            }
        }
        for (start, end) in spans {
            if let Some(&(id, _)) = self.index.get(&input[start..end]) {
                ids.push(id);
            } else {
                self.bytes(&input[start..end], ids)?;
            }
        }
        Ok(())
    }
    /// Merge adjacent pieces by score, or use longest match for unscored vocabularies.
    pub fn encode(&self, text: &str, add_bos: bool) -> Result<Vec<u32>, InferError> {
        if text.len() > MAX_PROMPT_BYTES {
            return Err(BoundsExceeded);
        }
        let mut ids = Vec::new();
        ids.try_reserve_exact(text.len() * 3 + 4)
            .map_err(|_| BoundsExceeded)?;
        if add_bos {
            ids.push(self.bos);
        }
        let mut input = Zeroizing::new(String::new());
        input
            .try_reserve_exact(text.len() * 3 + 3)
            .map_err(|_| BoundsExceeded)?;
        if self.prefix && !text.is_empty() {
            input.push('▁');
        }
        let escape = self.index.contains_key("▁");
        let mut raw = text;
        while !raw.is_empty() {
            // User-defined symbols are atomic, even when they contain spaces
            // or have no intermediate entries in the scored merge vocabulary.
            if let Some((n, id)) = (1..=self.max_user.min(raw.len()))
                .rev()
                .find_map(|n| self.user.get(raw.get(..n)?).map(|&id| (n, id)))
            {
                self.ordinary(&input, &mut ids)?;
                // Wipe only active bytes here (O(n) total); Zeroizing wipes full spare capacity once on drop.
                zeroize::Zeroize::zeroize(input.as_mut_str());
                input.clear();
                ids.push(id);
                raw = &raw[n..];
            } else {
                let c = raw.chars().next().ok_or(InvalidToken)?;
                input.push(if escape && c == ' ' { '▁' } else { c });
                raw = &raw[c.len_utf8()..];
            }
        }
        self.ordinary(&input, &mut ids)?;
        Ok(ids)
    }
    fn ordinary(&self, input: &str, ids: &mut Vec<u32>) -> Result<(), InferError> {
        if self.scored {
            return self.merge(input, ids);
        }
        let mut rest = input;
        while !rest.is_empty() {
            if let Some((n, id)) = (1..=self.max.min(rest.len()))
                .rev()
                .find_map(|n| self.index.get(rest.get(..n)?).map(|v| (n, v.0)))
            {
                ids.push(id);
                rest = &rest[n..];
            } else {
                let n = rest.chars().next().ok_or(InvalidToken)?.len_utf8();
                self.bytes(&rest[..n], ids)?;
                rest = &rest[n..];
            }
        }
        Ok(())
    }
    fn bytes(&self, piece: &str, ids: &mut Vec<u32>) -> Result<(), InferError> {
        for b in piece.bytes() {
            ids.push(self.fallback[b as usize].ok_or(InvalidToken)?);
        }
        Ok(())
    }
    /// Decode pieces. Strip one synthetic prefix only at the start of a prompt.
    /// Pass false for continuations. Incomplete UTF-8 returns InvalidToken.
    pub fn decode(&self, ids: &[u32], strip_leading_space: bool) -> Result<String, InferError> {
        let mut out = Vec::new();
        let mut start = strip_leading_space && self.prefix;
        for &id in ids {
            match self.tokens.get(id as usize).ok_or(InvalidToken)? {
                Piece::Skip => continue,
                Piece::User(s) => out.extend_from_slice(s.as_bytes()),
                Piece::Byte(b) => out.push(*b),
                Piece::Text(s) => {
                    let text = if start {
                        s.strip_prefix('▁').unwrap_or(s)
                    } else {
                        s
                    };
                    for c in text.chars() {
                        let c = if c == '▁' { ' ' } else { c };
                        out.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes());
                    }
                }
            }
            start = false;
        }
        String::from_utf8(out).map_err(|_| InvalidToken)
    }
}
