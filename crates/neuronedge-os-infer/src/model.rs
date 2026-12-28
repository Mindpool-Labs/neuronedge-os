//! Llama forward pass with causal grouped-query attention.
use crate::{
    gguf::{Tensor, Value},
    GgmlType,
    InferError::{self, *},
    SealedWeights, SessionId, SessionKvCache, Sha256Digest, TenantId, Tokenizer,
};
use alloc::{format, sync::Arc, vec::Vec};
use libm::{expf, powf, sincosf, sqrtf};
use zeroize::Zeroizing;
/// Rotary position embedding layout.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum RopeType {
    /// Rotate adjacent elements.
    Norm,
    /// Rotate corresponding elements from the two half vectors.
    Neox,
}
/// Input and output token counts.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct InferMetrics {
    /// Prompt length.
    pub prompt_tokens: usize,
    /// Number of generated IDs, including EOS if sampled.
    pub decode_tokens: usize,
}
#[derive(Debug)]
struct Layer {
    attn_norm: Vec<f32>,
    q: Tensor,
    k: Tensor,
    v: Tensor,
    o: Tensor,
    ffn_norm: Vec<f32>,
    gate: Tensor,
    up: Tensor,
    down: Tensor,
}
/// Immutable validated model. Mutable state belongs to each session.
#[derive(Debug)]
pub struct LlamaModel {
    w: Arc<SealedWeights>,
    tokenizer: Tokenizer,
    emb: Tensor,
    output: Tensor,
    norm: Vec<f32>,
    layers: Vec<Layer>,
    ctx: usize,
    heads: usize,
    kv_heads: usize,
    dim: usize,
    eps: f32,
    base: f32,
    rope: RopeType,
    threads: usize,
}
fn normalize(x: &[f32], weight: &[f32], eps: f32) -> Result<Zeroizing<Vec<f32>>, InferError> {
    let mean = x.iter().map(|&v| f64::from(v) * f64::from(v)).sum::<f64>() / x.len() as f64;
    let scale = 1. / libm::sqrt(mean + f64::from(eps));
    if !scale.is_finite() || scale == 0. {
        return Err(NonFiniteWeight);
    }
    let mut out = Zeroizing::new(Vec::new());
    out.try_reserve_exact(x.len()).map_err(|_| BoundsExceeded)?;
    out.extend(
        x.iter()
            .zip(weight)
            .map(|(&a, b)| (f64::from(a) * scale) as f32 * b),
    );
    Ok(out)
}
fn residual(x: &mut [f32], y: Zeroizing<Vec<f32>>) {
    for (a, b) in x.iter_mut().zip(y.iter()) {
        *a += b;
    }
}
/// Select the lowest ID attaining the largest finite logit.
pub fn argmax(logits: &[f32]) -> Result<u32, InferError> {
    let mut best = f32::NEG_INFINITY;
    let mut id = None;
    for (i, &v) in logits.iter().enumerate() {
        if !v.is_finite() {
            return Err(NonFiniteWeight);
        }
        if v > best {
            best = v;
            id = Some(i as u32);
        }
    }
    id.ok_or(InvalidToken)
}
impl LlamaModel {
    /// Load a Llama model with standard adjacent-pair RoPE.
    pub fn load(w: Arc<SealedWeights>) -> Result<Self, InferError> {
        Self::load_with_rope(w, RopeType::Norm)
    }
    /// Load and validate every required projection and normalization vector.
    pub fn load_with_rope(w: Arc<SealedWeights>, rope: RopeType) -> Result<Self, InferError> {
        let g = w.parsed();
        if !matches!(g.metadata.get("general.architecture"),Some(Value::String(s)) if s=="llama") {
            return Err(UnsupportedArch);
        }
        // Only unscaled, full-head rotary embeddings are implemented.
        if g.metadata
            .keys()
            .any(|k| k.starts_with("llama.rope.scaling.") || k == "llama.rope.scale_linear")
            || g.tensors
                .keys()
                .any(|k| k.starts_with("rope_") || k.contains(".rope_"))
        {
            return Err(InvalidModelConfig);
        }
        if g.number("llama.expert_count", Some(0))? != 0 {
            return Err(InvalidModelConfig);
        }
        let tokenizer = Tokenizer::from_gguf(g)?;
        let count = |name: &str, default| {
            g.number(&format!("llama.{name}"), default).and_then(|n| {
                if n == 0 {
                    Err(InvalidModelConfig)
                } else {
                    Ok(n)
                }
            })
        };
        let float = |name: &str, default| match g.metadata.get(name) {
            Some(Value::F32(v)) if v.is_finite() && *v > 0. => Ok(*v),
            None => Ok(default),
            _ => Err(InvalidModelConfig),
        };
        let n = count("embedding_length", None)?;
        let heads = count("attention.head_count", None)?;
        let kv_heads = count("attention.head_count_kv", Some(heads as u32))?;
        if !heads.is_multiple_of(kv_heads)
            || (!g.metadata.contains_key("llama.attention.key_length") && !n.is_multiple_of(heads))
        {
            return Err(InvalidModelConfig);
        }
        let dim = count("attention.key_length", Some((n / heads) as u32))?;
        if dim % 2 != 0
            || count("attention.value_length", Some(dim as u32))? != dim
            || count("rope.dimension_count", Some(dim as u32))? != dim
        {
            return Err(InvalidModelConfig);
        }
        let qn = heads.checked_mul(dim).ok_or(BoundsExceeded)?;
        let kn = kv_heads.checked_mul(dim).ok_or(BoundsExceeded)?;
        let ctx = count("context_length", None)?;
        let depth = count("block_count", None)?;
        let ff = count("feed_forward_length", None)?;
        let eps = float("llama.attention.layer_norm_rms_epsilon", 1e-5)?;
        let base = float("llama.rope.freq_base", 10000.)?;
        let mut consumed = 0;
        let mut tensor = |name: &str, shape: &[usize]| {
            consumed += 1;
            g.tensors
                .get(name)
                .filter(|t| t.dims == shape)
                .cloned()
                .ok_or(InvalidModelConfig)
        };
        let emb = tensor("token_embd.weight", &[n, tokenizer.len()])?;
        let output = if g.tensors.contains_key("output.weight") {
            tensor("output.weight", &[n, tokenizer.len()])?
        } else {
            emb.clone()
        };
        let norm = tensor("output_norm.weight", &[n])?.row(&w, 0)?;
        let mut layers = Vec::new();
        for i in 0..depth {
            let mut get =
                |key: &str, dims: &[usize]| tensor(&format!("blk.{i}.{key}.weight"), dims);
            layers.push(Layer {
                attn_norm: get("attn_norm", &[n])?.row(&w, 0)?,
                q: get("attn_q", &[n, qn])?,
                k: get("attn_k", &[n, kn])?,
                v: get("attn_v", &[n, kn])?,
                o: get("attn_output", &[qn, n])?,
                ffn_norm: get("ffn_norm", &[n])?.row(&w, 0)?,
                gate: get("ffn_gate", &[n, ff])?,
                up: get("ffn_up", &[n, ff])?,
                down: get("ffn_down", &[ff, n])?,
            });
        }
        if consumed != g.tensors.len() {
            return Err(InvalidModelConfig);
        }
        Ok(Self {
            w,
            tokenizer,
            emb,
            output,
            norm,
            layers,
            ctx,
            heads,
            kv_heads,
            dim,
            eps,
            base,
            rope,
            threads: 1,
        })
    }
    /// Configure bounded SMP worker threads (`1..=64`; clamped to `1` in `#![no_std]` builds).
    pub fn with_threads(mut self, threads: usize) -> Self {
        #[cfg(feature = "std")]
        {
            self.threads = threads.clamp(1, crate::quant::MAX_SMP_THREADS);
        }
        #[cfg(not(feature = "std"))]
        {
            let _ = threads;
            self.threads = 1;
        }
        self
    }
    /// Active SMP worker thread count for matrix-vector projections.
    pub fn threads(&self) -> usize {
        self.threads
    }
    /// Model snapshot digest.
    pub fn sha256(&self) -> Sha256Digest {
        self.w.sha256()
    }
    /// Encoding of the first query projection.
    pub fn quant(&self) -> GgmlType {
        self.layers[0].q.kind
    }
    /// Vocabulary used by this model.
    pub fn tokenizer(&self) -> &Tokenizer {
        &self.tokenizer
    }
    /// Allocate a full-context session within a combined K/V and logits byte budget.
    pub fn new_session(
        &self,
        tenant: TenantId,
        session: SessionId,
        max_kv_bytes: usize,
    ) -> Result<SessionKvCache, InferError> {
        let mut cache = SessionKvCache::new(
            tenant,
            session,
            self.sha256(),
            self.layers.len(),
            self.ctx,
            self.kv_heads * self.dim,
            self.tokenizer.len(),
            max_kv_bytes,
        )?;
        cache.rope = Some(self.rope);
        Ok(cache)
    }
    fn rotate(&self, x: &mut [f32], pos: usize) {
        for i in 0..self.dim / 2 {
            let (a, b) = match self.rope {
                RopeType::Norm => (2 * i, 2 * i + 1),
                RopeType::Neox => (i, i + self.dim / 2),
            };
            let (sin, cos) =
                sincosf(pos as f32 * powf(self.base, -((2 * i) as f32) / self.dim as f32));
            for head in x.chunks_exact_mut(self.dim) {
                (head[a], head[b]) = (head[a] * cos - head[b] * sin, head[a] * sin + head[b] * cos);
            }
        }
    }
    fn attention(
        &self,
        q: &mut [f32],
        kv: &SessionKvCache,
        layer: usize,
    ) -> Result<(), InferError> {
        let d = self.dim;
        let scale = 1. / sqrtf(d as f32);
        let mut scores = Zeroizing::new(Vec::new());
        scores
            .try_reserve_exact(kv.seq_len + 1)
            .map_err(|_| BoundsExceeded)?;
        for (h, head) in q.chunks_exact_mut(d).enumerate() {
            let start = layer * kv.capacity * kv.width + h / (self.heads / self.kv_heads) * d;
            let mut max = f32::NEG_INFINITY;
            scores.clear();
            for t in 0..=kv.seq_len {
                let i = start + t * kv.width;
                let score = head
                    .iter()
                    .zip(&kv.k_cache[i..i + d])
                    .map(|(a, b)| a * b)
                    .sum::<f32>()
                    * scale;
                scores.push(score);
                max = max.max(score);
            }
            let mut sum = 0.;
            for s in scores.iter_mut() {
                *s = expf(*s - max);
                sum += *s;
            }
            head.fill(0.);
            for (t, s) in scores.iter().enumerate() {
                let i = start + t * kv.width;
                let p = s / sum;
                for (a, v) in head.iter_mut().zip(&kv.v_cache[i..i + d]) {
                    *a += p * v;
                }
            }
        }
        Ok(())
    }
    /// Append one position after checking the authenticated request owner.
    pub fn eval_token<'a>(
        &self,
        tenant: &TenantId,
        session: &SessionId,
        token_id: u32,
        pos: usize,
        kv: &'a mut SessionKvCache,
    ) -> Result<&'a [f32], InferError> {
        kv.verify_owner(tenant, session, &self.sha256())?;
        if kv.logits.len() != self.tokenizer.len()
            || kv.layers != self.layers.len()
            || kv.width != self.kv_heads * self.dim
            || kv.rope.is_some_and(|r| r != self.rope)
            || pos != kv.seq_len
        {
            return Err(SessionMismatch);
        }
        if pos >= self.ctx.min(kv.capacity) {
            return Err(ContextLengthExceeded);
        }
        let mut x = Zeroizing::new(self.emb.row(&self.w, token_id as usize)?);
        kv.rope = Some(self.rope);
        kv.wiped = false;
        for (i, l) in self.layers.iter().enumerate() {
            let h = normalize(&x, &l.attn_norm, self.eps)?;
            let mut q = l.q.mul_smp(&self.w, &h, self.threads)?;
            self.rotate(&mut q, pos);
            let start = (i * kv.capacity + pos) * kv.width;
            let k = &mut kv.k_cache[start..start + kv.width];
            l.k.mul_into_smp(&self.w, &h, k, self.threads)?;
            self.rotate(k, pos);
            l.v.mul_into_smp(
                &self.w,
                &h,
                &mut kv.v_cache[start..start + kv.width],
                self.threads,
            )?;
            self.attention(&mut q, kv, i)?;
            residual(&mut x, l.o.mul_smp(&self.w, &q, self.threads)?);
            let h = normalize(&x, &l.ffn_norm, self.eps)?;
            let mut gate = l.gate.mul_smp(&self.w, &h, self.threads)?;
            for (g, u) in gate
                .iter_mut()
                .zip(l.up.mul_smp(&self.w, &h, self.threads)?.iter())
            {
                *g = *g / (1. + expf(-*g)) * u;
            }
            residual(&mut x, l.down.mul_smp(&self.w, &gate, self.threads)?);
        }
        self.output.mul_into_smp(
            &self.w,
            &normalize(&x, &self.norm, self.eps)?,
            &mut kv.logits,
            self.threads,
        )?;
        if !kv.logits.iter().all(|v| v.is_finite()) {
            return Err(NonFiniteWeight);
        }
        kv.seq_len += 1;
        Ok(&kv.logits)
    }
    /// Prefill a prompt and sample until EOS or the limit. The final sampled
    /// token remains unevaluated so it can start the next call.
    /// A zero token limit performs prefill only.
    pub fn generate_greedy(
        &self,
        tenant: &TenantId,
        session: &SessionId,
        prompt_tokens: &[u32],
        max_new_tokens: usize,
        kv: &mut SessionKvCache,
    ) -> Result<(Vec<u32>, InferMetrics), InferError> {
        kv.verify_owner(tenant, session, &self.sha256())?;
        if prompt_tokens.is_empty() {
            return Err(EmptyPrompt);
        }
        if prompt_tokens
            .iter()
            .any(|&id| id as usize >= self.tokenizer.len())
        {
            return Err(InvalidToken);
        }
        let end = kv
            .seq_len()
            .checked_add(prompt_tokens.len())
            .and_then(|n| n.checked_add(max_new_tokens.saturating_sub(1)))
            .ok_or(ContextLengthExceeded)?;
        if end > self.ctx.min(kv.max_seq_len()) {
            return Err(ContextLengthExceeded);
        }
        let mut ids = Vec::new();
        ids.try_reserve_exact(max_new_tokens)
            .map_err(|_| BoundsExceeded)?;
        for &id in prompt_tokens {
            self.eval_token(tenant, session, id, kv.seq_len, kv)?;
        }
        for _ in 0..max_new_tokens {
            let next = argmax(&kv.logits)?;
            ids.push(next);
            if next == self.tokenizer.eos() || ids.len() == max_new_tokens {
                break;
            }
            self.eval_token(tenant, session, next, kv.seq_len, kv)?;
        }
        let metrics = InferMetrics {
            prompt_tokens: prompt_tokens.len(),
            decode_tokens: ids.len(),
        };
        Ok((ids, metrics))
    }
}

#[cfg(test)]
#[test]
fn rms_extremes() -> Result<(), InferError> {
    assert_eq!(normalize(&[f32::MAX], &[1.], 1e-5)?[0], 1.);
    for v in [f32::NAN, f32::INFINITY] {
        assert_eq!(normalize(&[v], &[1.], 1e-5).err(), Some(NonFiniteWeight));
    }
    Ok(())
}
