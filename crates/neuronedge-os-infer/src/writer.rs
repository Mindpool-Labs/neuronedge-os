//! Deterministic tiny GGUF v3 fixtures for independent CPU comparisons.
use crate::GgmlType::{self, *};
use alloc::{
    format,
    string::{String, ToString},
    vec::Vec,
};
use half::f16;
fn string(out: &mut Vec<u8>, s: &str) {
    out.extend((s.len() as u64).to_le_bytes());
    out.extend(s.as_bytes());
}
#[derive(Default)]
struct Header {
    data: Vec<u8>,
    count: u64,
}
impl Header {
    fn key(&mut self, name: &str, tag: u32) {
        self.count += 1;
        string(&mut self.data, name);
        self.data.extend(tag.to_le_bytes());
    }
    fn text(&mut self, name: &str, value: &str) {
        self.key(name, 8);
        string(&mut self.data, value);
    }
    fn number(&mut self, name: &str, value: u32) {
        self.key(name, 4);
        self.data.extend(value.to_le_bytes());
    }
    fn array(&mut self, name: &str, tag: u32, n: usize) {
        self.key(name, 9);
        self.data.extend(tag.to_le_bytes());
        self.data.extend((n as u64).to_le_bytes());
    }
}
fn metadata(tokens: &[String]) -> Header {
    let mut h = Header::default();
    h.text("general.architecture", "llama");
    h.text("general.name", "Tiny Llama");
    for (key, n) in [
        ("context_length", 128),
        ("embedding_length", 64),
        ("feed_forward_length", 128),
        ("block_count", 2),
        ("attention.head_count", 4),
        ("attention.head_count_kv", 2),
        ("rope.dimension_count", 16),
    ] {
        h.number(&format!("llama.{key}"), n);
    }
    h.key("llama.attention.layer_norm_rms_epsilon", 6);
    h.data.extend(1e-5f32.to_le_bytes());
    h.number("general.quantization_version", 2);
    h.text("tokenizer.ggml.model", "llama");
    h.number("tokenizer.ggml.bos_token_id", 1);
    h.number("tokenizer.ggml.eos_token_id", 2);
    h.number("tokenizer.ggml.unknown_token_id", 0);
    h.key("tokenizer.ggml.add_space_prefix", 7);
    h.data.push(1);
    h.array("tokenizer.ggml.tokens", 8, tokens.len());
    for token in tokens {
        string(&mut h.data, token);
    }
    h.array("tokenizer.ggml.scores", 6, tokens.len());
    for i in 0..tokens.len() {
        h.data.extend((-(i as f32)).to_le_bytes());
    }
    h.array("tokenizer.ggml.token_type", 5, tokens.len());
    for i in 0..tokens.len() {
        h.data.extend(
            match i {
                0 => 2i32,
                1 | 2 => 3,
                _ => 1,
            }
            .to_le_bytes(),
        );
    }
    h
}
struct Writer {
    seed: u32,
    index: Vec<u8>,
    data: Vec<u8>,
    count: u64,
}
impl Writer {
    fn sample(&mut self) -> f32 {
        self.seed = self.seed.wrapping_mul(1664525).wrapping_add(1013904223);
        (self.seed as i32 as f32) / 2147483648. * 0.14
    }
    fn tensor(&mut self, name: &str, dims: &[usize], kind: GgmlType) {
        self.count += 1;
        string(&mut self.index, &format!("{name}.weight"));
        self.index.extend((dims.len() as u32).to_le_bytes());
        for &d in dims {
            self.index.extend((d as u64).to_le_bytes());
        }
        self.index.extend((kind as u32).to_le_bytes());
        self.index.extend((self.data.len() as u64).to_le_bytes());
        let count: usize = dims.iter().product();
        for _ in 0..count / 32 {
            let block: [f32; 32] =
                core::array::from_fn(|_| if dims.len() == 1 { 1. } else { self.sample() });
            match kind {
                F32 => {
                    for x in block {
                        self.data.extend(x.to_le_bytes())
                    }
                }
                F16 => {
                    for x in block {
                        self.data.extend(f16::from_f32(x).to_le_bytes())
                    }
                }
                Q4_0 | Q8_0 => {
                    let limit = if kind == Q4_0 { 7. } else { 127. };
                    let d = f16::from_f32(block.iter().fold(0f32, |a, x| a.max(x.abs())) / limit);
                    self.data.extend(d.to_le_bytes());
                    let q = block.map(|v| libm::roundf(v / d.to_f32()) as i8);
                    if kind == Q8_0 {
                        self.data.extend(q.map(|x| x as u8));
                    } else {
                        for j in 0..16 {
                            self.data
                                .push((q[j] + 8) as u8 | (((q[j + 16] + 8) as u8) << 4));
                        }
                    }
                }
            }
        }
        self.data.resize(self.data.len().next_multiple_of(32), 0);
    }
}
/// Build two GQA layers with 64 channels, 128 FFN units, a 128-token
/// context and one piece per printable ASCII character. Norms remain F32.
pub fn tiny_llama(kind: GgmlType, seed: u32) -> Vec<u8> {
    let mut tokens: Vec<String> = ["<unk>", "<s>", "</s>", "▁"].map(String::from).into();
    tokens.extend((b'!'..=b'~').map(|c| (c as char).to_string()));
    let h = metadata(&tokens);
    let mut w = Writer {
        seed,
        index: Vec::new(),
        data: Vec::new(),
        count: 0,
    };
    w.tensor("token_embd", &[64, tokens.len()], kind);
    for i in 0..2 {
        for norm in ["attn_norm", "ffn_norm"] {
            w.tensor(&format!("blk.{i}.{norm}"), &[64], F32);
        }
        for (key, cols, rows) in [
            ("attn_q", 64, 64),
            ("attn_k", 64, 32),
            ("attn_v", 64, 32),
            ("attn_output", 64, 64),
            ("ffn_gate", 64, 128),
            ("ffn_up", 64, 128),
            ("ffn_down", 128, 64),
        ] {
            w.tensor(&format!("blk.{i}.{key}"), &[cols, rows], kind);
        }
    }
    w.tensor("output_norm", &[64], F32);
    w.tensor("output", &[64, tokens.len()], kind);
    let mut out = b"GGUF".to_vec();
    out.extend(3u32.to_le_bytes());
    out.extend(w.count.to_le_bytes());
    out.extend(h.count.to_le_bytes());
    out.extend(h.data);
    out.extend(w.index);
    out.resize(out.len().next_multiple_of(32), 0);
    out.extend(w.data);
    out
}
