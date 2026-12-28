//! Row-major GGML matrix operations.
use crate::{
    gguf::Tensor,
    GgmlType::{self, *},
    InferError::{self, *},
    SealedWeights,
};
use alloc::vec::Vec;
use zeroize::Zeroizing;
pub(crate) fn buffer(n: usize) -> Result<Vec<f32>, InferError> {
    let mut v = Vec::new();
    v.try_reserve_exact(n).map_err(|_| BoundsExceeded)?;
    v.resize(n, 0.);
    Ok(v)
}
use half::f16;
/// Selected quantized dot product implementation.
pub fn active_backend() -> &'static str {
    #[cfg(feature = "simd")]
    return neuronedge_os_infer_simd::active_backend();
    #[cfg(not(feature = "simd"))]
    "scalar"
}
fn unpack(b: &[u8], out: &mut [f32]) -> f32 {
    for (j, &v) in b[2..].iter().enumerate() {
        if b.len() == 18 {
            out[j] = (v & 15) as f32 - 8.;
            out[j + 16] = (v >> 4) as f32 - 8.;
        } else {
            out[j] = v as i8 as f32;
        }
    }
    f16::from_le_bytes([b[0], b[1]]).to_f32()
}
/// Decode one complete row into a caller-sized slice.
pub fn dequantize_row(kind: GgmlType, data: &[u8], out: &mut [f32]) -> Result<(), InferError> {
    if data.len() != kind.row_bytes(out.len())? {
        return Err(BoundsExceeded);
    }
    let (n, size) = kind.layout();
    for (b, v) in data.chunks_exact(size).zip(out.chunks_exact_mut(n)) {
        match kind {
            F32 => v[0] = f32::from_le_bytes([b[0], b[1], b[2], b[3]]),
            F16 => v[0] = f16::from_le_bytes([b[0], b[1]]).to_f32(),
            _ => {
                let d = unpack(b, v);
                for x in v {
                    *x *= d;
                }
            }
        }
    }
    Ok(())
}
fn dot(kind: GgmlType, data: &[u8], x: &[f32]) -> Result<f32, InferError> {
    #[cfg(feature = "simd")]
    match kind {
        Q4_0 => return neuronedge_os_infer_simd::dot_q4_0_f32(data, x).ok_or(BoundsExceeded),
        Q8_0 => return neuronedge_os_infer_simd::dot_q8_0_f32(data, x).ok_or(BoundsExceeded),
        _ => {}
    }
    let (n, size) = kind.layout();
    let mut sum = 0.;
    for (b, v) in data.chunks_exact(size).zip(x.chunks_exact(n)) {
        sum += match kind {
            F32 => f32::from_le_bytes([b[0], b[1], b[2], b[3]]) * v[0],
            F16 => f16::from_le_bytes([b[0], b[1]]).to_f32() * v[0],
            _ => {
                let mut q = [0.; 32];
                let d = unpack(b, &mut q);
                d * q.iter().zip(v).map(|(a, b)| a * b).sum::<f32>()
            }
        }
    }
    Ok(sum)
}
/// Maximum worker threads permitted for SMP row-sharded matrix-vector multiplication.
pub const MAX_SMP_THREADS: usize = 64;
#[cfg(feature = "std")]
const SMP_MIN_ROWS: usize = 64;

/// Multiply a matrix of contiguous rows by a column vector.
pub fn matvec(kind: GgmlType, data: &[u8], x: &[f32], y: &mut [f32]) -> Result<(), InferError> {
    let stride = kind.row_bytes(x.len())?;
    if stride.checked_mul(y.len()) != Some(data.len()) {
        return Err(BoundsExceeded);
    }
    for (row, dst) in data.chunks_exact(stride).zip(y) {
        *dst = dot(kind, row, x)?;
    }
    Ok(())
}

#[cfg(all(test, feature = "std"))]
std::thread_local! {static REFUSE_THREADS:core::cell::Cell<bool>=const{core::cell::Cell::new(false)};}

/// Multiply a matrix of contiguous rows by a column vector across bounded worker threads.
///
/// Output rows are computed independently with the exact same dot kernel as [`matvec`],
/// guaranteeing bit-for-bit numerical identity across thread counts.
pub fn matvec_smp(
    kind: GgmlType,
    data: &[u8],
    x: &[f32],
    y: &mut [f32],
    threads: usize,
) -> Result<(), InferError> {
    let stride = kind.row_bytes(x.len())?;
    if stride.checked_mul(y.len()) != Some(data.len()) {
        return Err(BoundsExceeded);
    }
    #[cfg(feature = "std")]
    {
        let requested = threads.clamp(1, MAX_SMP_THREADS);
        if requested > 1 && y.len() >= SMP_MIN_ROWS {
            let workers = requested.min(y.len() / 16).max(1);
            if workers > 1 {
                let rows_per = y.len().div_ceil(workers);
                let mut results = Vec::new();
                results
                    .try_reserve_exact(workers)
                    .map_err(|_| BoundsExceeded)?;
                // Keep ownership outside the closure so a failed spawn cannot lose the rows.
                let chunks: Vec<_> = y.chunks_mut(rows_per).map(std::sync::Mutex::new).collect();
                std::thread::scope(|scope| {
                    let mut handles = Vec::new();
                    for (data_chunk, rows) in data.chunks(rows_per * stride).zip(&chunks) {
                        let compute = move || {
                            matvec(
                                kind,
                                data_chunk,
                                x,
                                &mut rows.lock().map_err(|_| BoundsExceeded)?,
                            )
                        };
                        let spawn = || std::thread::Builder::new().spawn_scoped(scope, compute);
                        #[cfg(test)]
                        let spawn = || {
                            if REFUSE_THREADS.get() {
                                Err(std::io::ErrorKind::WouldBlock.into())
                            } else {
                                spawn()
                            }
                        };
                        match spawn() {
                            Ok(handle) => handles.push(handle),
                            Err(_) => results.push(compute()),
                        }
                    }
                    for handle in handles {
                        match handle.join() {
                            Ok(res) => results.push(res),
                            Err(_) => results.push(Err(BoundsExceeded)),
                        }
                    }
                });
                for res in results {
                    res?;
                }
                return Ok(());
            }
        }
    }
    #[cfg(not(feature = "std"))]
    let _ = threads;
    matvec(kind, data, x, y)
}
impl Tensor {
    pub(crate) fn row(&self, w: &SealedWeights, index: usize) -> Result<Vec<f32>, InferError> {
        let n = self.dims[0];
        let stride = self.kind.row_bytes(n)?;
        let data = w.bytes()[self.range.clone()]
            .chunks_exact(stride)
            .nth(index)
            .ok_or(InvalidToken)?;
        let mut out = buffer(n)?;
        dequantize_row(self.kind, data, &mut out)?;
        Ok(out)
    }
    pub(crate) fn mul_into_smp(
        &self,
        w: &SealedWeights,
        x: &[f32],
        out: &mut [f32],
        threads: usize,
    ) -> Result<(), InferError> {
        let data = &w.bytes()[self.range.clone()];
        if !matches!(self.kind, Q4_0 | Q8_0) {
            return matvec_smp(self.kind, data, x, out, threads);
        }
        // GGML CPU projections pair both formats with Q8_0 activations.
        // Round once per input block and share it across all matrix rows.
        let mut rounded = Zeroizing::new(buffer(x.len())?);
        for (src, dst) in x
            .as_chunks::<32>()
            .0
            .iter()
            .zip(rounded.as_chunks_mut::<32>().0)
        {
            if !src.iter().all(|v| v.is_finite()) {
                return Err(NonFiniteWeight);
            }
            let peak = src.iter().fold(0f32, |a, v| a.max(v.abs()));
            let scale = peak / 127.;
            if scale == 0. {
                continue;
            }
            let stored = f16::from_f32(scale).to_f32();
            if !stored.is_finite() {
                return Err(NonFiniteWeight);
            }
            for (&v, r) in src.iter().zip(dst) {
                *r = libm::rintf(v / scale) * stored;
            }
        }
        matvec_smp(self.kind, data, &rounded, out, threads)
    }
    pub(crate) fn mul_smp(
        &self,
        w: &SealedWeights,
        x: &[f32],
        threads: usize,
    ) -> Result<zeroize::Zeroizing<Vec<f32>>, InferError> {
        let mut out = Zeroizing::new(buffer(self.dims[1])?);
        self.mul_into_smp(w, x, &mut out, threads)?;
        Ok(out)
    }
}

#[cfg(all(test, feature = "std"))]
#[test]
fn matvec_smp_is_bit_identical_to_single_thread() -> Result<(), InferError> {
    let rows = 131;
    let cols = 64;
    let x: Vec<f32> = (0..cols).map(|i| ((i as f32) - 31.5) * 0.05).collect();
    let data: Vec<u8> = (0..rows * cols)
        .flat_map(|i| (((i % 29) as f32 - 14.0) * 0.125).to_le_bytes())
        .collect();
    let mut seq = alloc::vec![0.0f32; rows];
    let mut par = alloc::vec![0.0f32; rows];
    matvec(F32, &data, &x, &mut seq)?;
    matvec_smp(F32, &data, &x, &mut par, 4)?;
    assert_eq!(
        seq.iter().map(|v| v.to_bits()).collect::<Vec<_>>(),
        par.iter().map(|v| v.to_bits()).collect::<Vec<_>>()
    );
    Ok(())
}

#[cfg(all(test, feature = "std"))]
#[test]
fn refused_thread_creation_computes_all_rows_inline() -> Result<(), InferError> {
    let mut out = [0.0; 131];
    let bytes = 1.5f32.to_le_bytes().repeat(out.len());
    REFUSE_THREADS.set(true);
    let result = matvec_smp(F32, &bytes, &[2.0], &mut out, 4);
    REFUSE_THREADS.set(false);
    result?;
    assert_eq!(out, [3.0; 131]);
    Ok(())
}
