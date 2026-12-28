//! Hosted CPU timing.
use crate::{
    model::argmax, quant, GgmlType, InferError, LlamaModel, SessionId, Sha256Digest, TenantId,
};
use std::time::Instant;
/// Wall-clock measurements excluding model loading and cache allocation.
#[derive(Debug)]
pub struct BenchReport {
    /// Selected dot kernel.
    pub backend: &'static str,
    /// Query projection encoding.
    pub quant: GgmlType,
    /// Prompt evaluation and first selection in milliseconds.
    pub ttft_ms: f64,
    /// Timed steps after the first selection.
    pub decode_tokens: usize,
    /// Steady-state token rate.
    pub decode_tok_per_sec: f64,
    /// Digest of the model bytes.
    pub model_sha256: Sha256Digest,
}
/// Time a fixed number of single-token steps, continuing through EOS.
pub fn run_cpu_benchmark(
    model: &LlamaModel,
    tenant: TenantId,
    session: SessionId,
    prompt_tokens: &[u32],
    decode_tokens: usize,
) -> Result<BenchReport, InferError> {
    if prompt_tokens.is_empty() {
        return Err(InferError::EmptyPrompt);
    }
    let mut kv = model.new_session(tenant.clone(), session.clone(), 1 << 30)?;
    let start = Instant::now();
    for &id in prompt_tokens {
        model.eval_token(&tenant, &session, id, kv.seq_len(), &mut kv)?;
    }
    let mut next = argmax(&kv.logits)?;
    let ttft_ms = start.elapsed().as_secs_f64() * 1000.;
    let start = Instant::now();
    for _ in 0..decode_tokens {
        next = argmax(model.eval_token(&tenant, &session, next, kv.seq_len(), &mut kv)?)?;
    }
    let elapsed = start.elapsed().as_secs_f64();
    Ok(BenchReport {
        backend: quant::active_backend(),
        quant: model.quant(),
        ttft_ms,
        decode_tokens,
        decode_tok_per_sec: decode_tokens as f64 / elapsed.max(f64::EPSILON),
        model_sha256: model.sha256(),
    })
}
