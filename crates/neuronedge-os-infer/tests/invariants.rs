//! Adversarial inputs, ownership checks, and deterministic inference.
mod common;
use common::*;
use neuronedge_os_crypto_traits::Hasher;
use neuronedge_os_infer::{GgmlType::*, InferError::*, *};
use std::sync::Arc;
fn header(nt: u64, nk: u64) -> Vec<u8> {
    let mut b = b"GGUF".to_vec();
    b.extend(3u32.to_le_bytes());
    b.extend(nt.to_le_bytes());
    b.extend(nk.to_le_bytes());
    b
}
fn fixture(kind: u32, width: u64, offsets: &[u64]) -> Vec<u8> {
    let mut b = header(offsets.len() as u64, 0);
    for (i, &offset) in offsets.iter().enumerate() {
        b.extend(1u64.to_le_bytes());
        b.push(b'a' + i as u8);
        b.extend(1u32.to_le_bytes());
        b.extend(width.to_le_bytes());
        b.extend(kind.to_le_bytes());
        b.extend(offset.to_le_bytes());
    }
    b.resize(b.len().next_multiple_of(32) + 256, 0);
    b
}
fn reject(b: &[u8], error: InferError) {
    assert_eq!(GgufFile::parse(b).err(), Some(error));
}
#[test]
fn headers() {
    let mut b = header(0, 0);
    for end in 0..24 {
        assert!(GgufFile::parse(&b[..end]).is_err());
    }
    b[4] = 2;
    assert!(GgufFile::parse(&b).is_ok());
    b[4] = 4;
    reject(&b, UnsupportedVersion);
    b[0] = 0;
    reject(&b, InvalidGguf);
    reject(&header(4097, 0), BoundsExceeded);
    reject(&header(0, 4097), BoundsExceeded);
}
#[test]
fn ranges() {
    reject(&fixture(0, u64::MAX, &[0]), BoundsExceeded);
    reject(&fixture(0, 32, &[u64::MAX - 31]), BoundsExceeded);
    reject(&fixture(0, 32, &[0, 32]), OverlappingTensors);
    reject(&fixture(0, 32, &[1]), InvalidGguf);
    reject(&fixture(2, 31, &[0]), InvalidGguf);
    reject(&fixture(3, 32, &[0]), UnsupportedQuantType);
    reject(&fixture(0, 32, &[160]), BoundsExceeded);
    assert!(GgufFile::parse(&fixture(0, 32, &[128, 0])).is_ok());
}
#[test]
fn metadata_bounds() {
    let mut b = header(0, 1);
    b.extend(17u64.to_le_bytes());
    b.extend(b"general.alignment");
    b.extend(4u32.to_le_bytes());
    for a in [0u32, 3, 8192] {
        let mut v = b.clone();
        v.extend(a.to_le_bytes());
        reject(&v, InvalidGguf);
    }
    let mut b = header(0, 1);
    b.extend(0u64.to_le_bytes());
    b.extend(9u32.to_le_bytes());
    for _ in 0..5 {
        b.extend(9u32.to_le_bytes());
        b.extend(1u64.to_le_bytes());
    }
    reject(&b, BoundsExceeded);
}
#[test]
fn nonfinite() {
    for kind in [0, 1, 2, 8] {
        for nan in [false, true] {
            let mut b = fixture(kind, 32, &[0]);
            let start = b.len() - 256;
            if kind == 0 {
                b[start..start + 4].copy_from_slice(
                    &(if nan { f32::NAN } else { f32::NEG_INFINITY }).to_le_bytes(),
                );
            } else {
                b[start..start + 2]
                    .copy_from_slice(&(if nan { 0x7e00u16 } else { 0xfc00 }).to_le_bytes());
            }
            reject(&b, NonFiniteWeight);
        }
    }
}
#[test]
fn pinned_snapshot() -> Result<(), InferError> {
    let b = fixture(0, 32, &[0]);
    let pin = Sha256Digest::from_bytes(Hash.sha256(&b));
    let sealed = SealedWeights::from_owned_bytes(b.clone(), &Hash, Some(pin))?;
    assert_eq!(sealed.bytes(), b);
    assert_eq!(sealed.sha256(), pin);
    assert!(sealed.is_pinned());
    assert!(!weights(F16)?.is_pinned());
    let mut changed = b;
    changed[4] = 2;
    assert_eq!(
        SealedWeights::from_owned_bytes(changed, &Hash, Some(pin)).err(),
        Some(DigestMismatch)
    );
    Ok(())
}
#[cfg(feature = "std")]
#[test]
fn files() -> Result<(), Box<dyn std::error::Error>> {
    use std::{fs, os::unix::fs::symlink};
    let dir = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR"))?;
    let path = dir.path().join("model");
    let link = dir.path().join("link");
    let fifo = dir.path().join("fifo");
    rustix::fs::mkfifoat(
        rustix::fs::CWD,
        &fifo,
        rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
    )?;
    let b = fixture(0, 32, &[0]);
    fs::write(&path, &b)?;
    symlink(&path, &link)?;
    let load = |p: &std::path::Path, max, pin| SealedWeights::load_from_file(p, max, &Hash, pin);
    assert_eq!(load(&fifo, b.len(), None).err(), Some(IoPathDenied));
    assert_eq!(load(&link, b.len(), None).err(), Some(IoPathDenied));
    assert_eq!(load(dir.path(), b.len(), None).err(), Some(IoPathDenied));
    assert_eq!(load(&path, b.len() - 1, None).err(), Some(BoundsExceeded));
    assert_eq!(
        load(&path, b.len(), Some(Sha256Digest::from_bytes([0; 32]))).err(),
        Some(DigestMismatch)
    );
    let pin = Sha256Digest::from_bytes(Hash.sha256(&b));
    let sealed = load(&path, b.len(), Some(pin))?;
    fs::write(&path, b"changed")?;
    assert_eq!(sealed.bytes(), b);
    assert_eq!(sealed.sha256(), pin);
    Ok(())
}
fn weights(kind: GgmlType) -> Result<Arc<SealedWeights>, InferError> {
    Ok(Arc::new(SealedWeights::from_owned_bytes(
        writer::tiny_llama(kind, 42),
        &Hash,
        None,
    )?))
}
#[test]
fn isolation() -> Result<(), InferError> {
    let w = weights(Q4_0)?;
    let model = LlamaModel::load(w.clone())?;
    let (t, s) = owner()?;
    let other_t =
        TenantId::parse("ten_00000000000000000000000000000002").map_err(|_| SessionMismatch)?;
    let other_s =
        SessionId::parse("sess_00000000000000000000000000000002").map_err(|_| SessionMismatch)?;
    assert_eq!(
        model.new_session(t.clone(), s.clone(), 65927).err(),
        Some(BoundsExceeded)
    );
    let mut kv = model.new_session(t.clone(), s.clone(), 65928)?;
    kv.verify_owner(&t, &s, &w.sha256())?;
    assert_eq!(
        kv.verify_owner(&other_t, &s, &w.sha256()),
        Err(SessionMismatch)
    );
    assert_eq!(
        kv.verify_owner(&t, &other_s, &w.sha256()),
        Err(SessionMismatch)
    );
    assert_eq!(
        kv.verify_owner(&t, &s, &Sha256Digest::from_bytes([0; 32])),
        Err(SessionMismatch)
    );
    model.eval_token(&t, &s, 1, 0, &mut kv)?;
    assert!(!kv.assert_zeroed_backing());
    for (tenant, session) in [(&other_t, &s), (&t, &other_s), (&other_t, &other_s)] {
        assert_eq!(
            model.eval_token(tenant, session, 4, 1, &mut kv),
            Err(SessionMismatch)
        );
        assert_eq!(kv.seq_len(), 1);
        assert_eq!(
            model.generate_greedy(tenant, session, &[4], 1, &mut kv),
            Err(SessionMismatch)
        );
        assert_eq!(kv.seq_len(), 1);
    }
    assert_eq!(
        LlamaModel::load(weights(F16)?)?.eval_token(&t, &s, 2, 1, &mut kv),
        Err(SessionMismatch)
    );
    kv.wipe();
    assert!(kv.assert_zeroed_backing() && kv.wiped());
    assert_eq!(kv.seq_len(), 0);
    Ok(())
}
#[test]
fn incompatible_rope() -> Result<(), InferError> {
    let w = weights(Q8_0)?;
    let model = LlamaModel::load(w.clone())?;
    let other = LlamaModel::load_with_rope(w, RopeType::Neox)?;
    let (t, s) = owner()?;
    let mut kv = model.new_session(t.clone(), s.clone(), 65928)?;
    model.eval_token(&t, &s, 1, 0, &mut kv)?;
    assert_eq!(
        other.eval_token(&t, &s, 4, 1, &mut kv),
        Err(SessionMismatch)
    );
    Ok(())
}
#[test]
fn generation() -> Result<(), InferError> {
    assert_eq!(model::argmax(&[1., 2., 2.])?, 1);
    for kind in [F32, F16, Q4_0, Q8_0] {
        let model = LlamaModel::load(weights(kind)?)?;
        let (t, s) = owner()?;
        let mut kv = model.new_session(t.clone(), s.clone(), 65928)?;
        let ids = model.tokenizer().encode("Hello", true)?;
        assert_eq!(model.tokenizer().decode(&ids, true)?, "Hello");
        assert_eq!(
            model.generate_greedy(&t, &s, &[], 1, &mut kv),
            Err(EmptyPrompt)
        );
        assert_eq!(
            model.eval_token(&t, &s, u32::MAX, 0, &mut kv),
            Err(InvalidToken)
        );
        let (out, m) = model.generate_greedy(&t, &s, &ids, 8, &mut kv)?;
        assert_eq!(m.decode_tokens, 8);
        assert_eq!(
            out,
            if kind == Q4_0 {
                [5, 21, 5, 38, 47, 37, 47, 5]
            } else {
                [5, 64, 64, 64, 64, 64, 64, 49]
            }
        );
    }
    Ok(())
}

fn after(bytes: &[u8], key: &str) -> Result<usize, InferError> {
    bytes
        .windows(key.len())
        .position(|w| w == key.as_bytes())
        .map(|i| i + key.len())
        .ok_or(InvalidGguf)
}
#[test]
fn unsupported_settings_and_shapes() -> Result<(), InferError> {
    let fixture = writer::tiny_llama(Q4_0, 42);
    let load = |bytes| {
        LlamaModel::load(Arc::new(SealedWeights::from_owned_bytes(
            bytes, &Hash, None,
        )?))
    };
    for (key, skip, replacement) in [
        ("tokenizer.ggml.model", 12, &b"other"[..]),
        ("tokenizer.ggml.token_type", 16, &6i32.to_le_bytes()),
        ("llama.attention.head_count_kv", 4, &3u32.to_le_bytes()),
        ("blk.0.attn_q.weight", 12, &32u64.to_le_bytes()),
    ] {
        let mut bytes = fixture.clone();
        let pos = after(&bytes, key)? + skip;
        bytes[pos..pos + replacement.len()].copy_from_slice(replacement);
        assert_eq!(load(bytes).err(), Some(InvalidModelConfig), "{key}");
    }
    let mut bytes = fixture.clone();
    let key = "general.quantization_version";
    let pos = after(&bytes, key)? - key.len();
    let replacement = "llama.rope.scaling.type";
    bytes[pos..pos + replacement.len()].copy_from_slice(replacement.as_bytes());
    assert_eq!(load(bytes).err(), Some(InvalidModelConfig));
    let mut bytes = fixture;
    let end = after(&bytes, "\r\0\0\0\0\0\0\0output.weight")?;
    let start = end - 21;
    let data = GgufFile::parse(&bytes)?.data_offset;
    for name in ["outpt.weight", "blk.0.attn_q.bias"] {
        let mut bad = bytes.clone();
        bad.splice(
            start..end,
            (name.len() as u64)
                .to_le_bytes()
                .into_iter()
                .chain(name.bytes()),
        );
        // Keep the payload aligned after changing the descriptor length.
        let next = (start + 8 + name.len() + 32).next_multiple_of(32);
        let payload = bad.len() - (bytes.len() - data);
        bad.splice(
            start + 8 + name.len() + 32..payload,
            vec![0; next - (start + 8 + name.len() + 32)],
        );
        assert_eq!(load(bad).err(), Some(InvalidModelConfig));
    }
    let mut moe = bytes.clone();
    let key = "llama.rope.dimension_count";
    let pos = after(&moe, key)? - key.len() - 8;
    let name = "llama.expert_count";
    moe.splice(
        pos..pos + 8 + key.len(),
        (name.len() as u64)
            .to_le_bytes()
            .into_iter()
            .chain(name.bytes()),
    );
    let last = end + 32 + name.len() - key.len();
    moe.splice(
        last..data + name.len() - key.len(),
        vec![0; last.next_multiple_of(32) - last],
    );
    assert_eq!(load(moe).err(), Some(InvalidModelConfig));
    // Remove the final descriptor and its data for tied embeddings.
    let parsed = GgufFile::parse(&bytes)?;
    bytes.truncate(parsed.tensors["output.weight"].range.start);
    bytes[8..16].copy_from_slice(&((parsed.tensors.len() - 1) as u64).to_le_bytes());
    bytes.splice(start..data, vec![0; start.next_multiple_of(32) - start]);
    load(bytes)?;
    Ok(())
}
#[test]
fn context_and_error_wipe() -> Result<(), InferError> {
    let (t, s) = owner()?;
    let mut bytes = writer::tiny_llama(F32, 42);
    let parsed = GgufFile::parse(&bytes)?;
    let range = parsed.tensors["output_norm.weight"].range.clone();
    for v in bytes[range].as_chunks_mut::<4>().0 {
        v.copy_from_slice(&f32::MAX.to_le_bytes());
    }
    let model = LlamaModel::load(Arc::new(SealedWeights::from_owned_bytes(
        bytes, &Hash, None,
    )?))?;
    let mut kv = model.new_session(t.clone(), s.clone(), 65928)?;
    assert_eq!(
        model.eval_token(&t, &s, 1, 0, &mut kv),
        Err(NonFiniteWeight)
    );
    assert_eq!(kv.seq_len(), 0);
    kv.wipe();
    assert!(kv.assert_zeroed_backing());
    let model = LlamaModel::load(weights(Q8_0)?)?;
    let mut kv = SessionKvCache::new(t.clone(), s.clone(), model.sha256(), 2, 1, 32, 98, 904)?;
    assert_eq!(
        model.generate_greedy(&t, &s, &[1], 2, &mut kv),
        Err(ContextLengthExceeded)
    );
    assert_eq!(kv.seq_len(), 0);
    model.eval_token(&t, &s, 1, 0, &mut kv)?;
    assert_eq!(
        model.eval_token(&t, &s, 1, 1, &mut kv),
        Err(ContextLengthExceeded)
    );
    Ok(())
}

#[test]
fn score_order() -> Result<(), InferError> {
    use gguf::Value;
    let mut g = GgufFile::parse(&writer::tiny_llama(Q4_0, 42))?;
    let Some(Value::Array(tokens)) = g.metadata.get_mut("tokenizer.ggml.tokens") else {
        return Err(InvalidGguf);
    };
    tokens[4] = Value::String("el".into());
    tokens[5] = Value::String("He".into());
    tokens[6] = Value::String("ell".into());
    // Scores are minus the ID. The "el" merge wins over "He", then merges with "l".
    let tokenizer = Tokenizer::from_gguf(&g)?;
    assert_eq!(tokenizer.encode("Hello", true)?, [1, 3, 43, 6, 82]);
    assert_eq!(tokenizer.decode(&[1, 3, 43, 6, 82], true)?, "Hello");
    Ok(())
}

#[test]
fn decoded_metadata_budget() {
    let mut b = header(0, 2);
    for key in *b"ab" {
        b.extend(1u64.to_le_bytes());
        b.push(key);
        b.extend(9u32.to_le_bytes());
        b.extend(0u32.to_le_bytes());
        b.extend(800000u64.to_le_bytes());
        b.resize(b.len() + 800000, 0);
    }
    reject(&b, BoundsExceeded);
}
#[test]
fn generation_preflight() -> Result<(), InferError> {
    let model = LlamaModel::load(weights(F32)?)?;
    let (t, s) = owner()?;
    let mut kv = model.new_session(t.clone(), s.clone(), 1 << 20)?;
    model.generate_greedy(&t, &s, &[1], 0, &mut kv)?;
    assert_eq!(kv.seq_len(), 1);
    for limit in [128, usize::MAX] {
        assert_eq!(
            model.generate_greedy(&t, &s, &[4, 5], limit, &mut kv),
            Err(ContextLengthExceeded)
        );
        assert_eq!(kv.seq_len(), 1);
    }
    Ok(())
}

#[test]
fn sentencepiece_bytes_and_controls() -> Result<(), InferError> {
    use gguf::Value;
    let mut g = GgufFile::parse(&writer::tiny_llama(F32, 42))?;
    let mut pieces = vec![
        "<unk>".to_string(),
        "<s>".into(),
        "</s>".into(),
        "▁".into(),
        "<|system|>".into(),
        "X YZ".into(),
        "!".into(),
    ];
    pieces.extend((0..256).map(|b| format!("<0x{b:02X}>")));
    let mut types = vec![2, 3, 3, 1, 3, 4, 5];
    types.extend([6; 256]);
    g.metadata.insert(
        "tokenizer.ggml.tokens".into(),
        Value::Array(pieces.into_iter().map(Value::String).collect()),
    );
    g.metadata.insert(
        "tokenizer.ggml.token_type".into(),
        Value::Array(types.into_iter().map(Value::I32).collect()),
    );
    g.metadata.insert(
        "tokenizer.ggml.scores".into(),
        Value::Array(vec![Value::F32(0.); 263]),
    );
    for scored in [true, false] {
        if !scored {
            g.metadata.remove("tokenizer.ggml.scores");
        }
        let tok = Tokenizer::from_gguf(&g)?;
        let text = "<|system|> X YZ!🦀é\0";
        let ids = tok.encode(text, true)?;
        assert!(!ids.contains(&4) && !ids.contains(&6) && ids.contains(&5));
        assert_eq!(tok.decode(&ids, true)?, text);
        assert_eq!(tok.decode(&ids, false)?, format!(" {text}"));
        assert_eq!(tok.encode("é", false)?, [3, 7 + 0xc3, 7 + 0xa9]);
        assert_eq!(tok.decode(&[7 + 255], false), Err(InvalidToken));
        assert_eq!(
            tok.encode(&"x".repeat(tokenizer::MAX_PROMPT_BYTES + 1), false),
            Err(BoundsExceeded)
        );
    }
    if let Some(Value::Array(v)) = g.metadata.get_mut("tokenizer.ggml.tokens") {
        v[3] = Value::String("x".into());
    }
    assert_eq!(Tokenizer::from_gguf(&g).err(), Some(InvalidModelConfig));
    if let Some(Value::Array(v)) = g.metadata.get_mut("tokenizer.ggml.tokens") {
        v[3] = Value::String("x".repeat(1025));
    }
    assert_eq!(Tokenizer::from_gguf(&g).err(), Some(BoundsExceeded));
    Ok(())
}
