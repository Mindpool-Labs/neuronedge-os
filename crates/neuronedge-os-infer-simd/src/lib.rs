//! Checked GGML block dot products. All backends sum products in lane order.
#![no_std]
#![deny(unsafe_code)]
#![deny(missing_docs)]
#[cfg(any(test, feature = "std"))]
extern crate std;

/// Elements per Q4_0 block.
pub const QK4_0: usize = 32;
/// Elements per Q8_0 block.
pub const QK8_0: usize = 32;
/// Expand an IEEE binary16 bit pattern.
pub fn f16_to_f32(bits: u16) -> f32 {
    half::f16::from_bits(bits).to_f32()
}
/// Round to binary16, ties to even.
pub fn f32_to_f16(val: f32) -> u16 {
    half::f16::from_f32(val).to_bits()
}

type Kernel = fn(&[f32; 32], &[f32; 32]) -> f32;
fn scalar(q: &[f32; 32], x: &[f32; 32]) -> f32 {
    q.iter().zip(x).map(|(a, b)| a * b).sum()
}

#[cfg(target_arch = "aarch64")]
#[allow(unsafe_code)]
/// # Safety
/// The caller must verify CPU support for neon.
#[target_feature(enable = "neon")]
unsafe fn neon(q: &[f32; 32], x: &[f32; 32]) -> f32 {
    use core::arch::aarch64::*;
    let mut products = [0.; 32];
    // SAFETY: dispatch requires NEON. Each load/store covers four lanes within 32.
    unsafe {
        for i in (0..32).step_by(4) {
            vst1q_f32(
                products.as_mut_ptr().add(i),
                vmulq_f32(vld1q_f32(q.as_ptr().add(i)), vld1q_f32(x.as_ptr().add(i))),
            );
        }
    }
    products.iter().sum()
}
#[cfg(target_arch = "x86_64")]
#[allow(unsafe_code)]
/// # Safety
/// The caller must verify CPU support for avx2,fma.
#[target_feature(enable = "avx2,fma")]
unsafe fn avx2(q: &[f32; 32], x: &[f32; 32]) -> f32 {
    use core::arch::x86_64::*;
    let mut products = [0.; 32];
    // SAFETY: dispatch requires AVX2 and FMA. Unaligned eight-lane accesses end at lane 31.
    unsafe {
        for i in (0..32).step_by(8) {
            _mm256_storeu_ps(
                products.as_mut_ptr().add(i),
                _mm256_fmadd_ps(
                    _mm256_loadu_ps(q.as_ptr().add(i)),
                    _mm256_loadu_ps(x.as_ptr().add(i)),
                    _mm256_setzero_ps(),
                ),
            );
        }
    }
    products.iter().sum()
}
#[cfg(target_arch = "x86_64")]
#[rustversion::since(1.89)]
#[allow(unsafe_code)]
/// # Safety
/// The caller must verify CPU support for avx512f.
#[target_feature(enable = "avx512f")]
unsafe fn avx512(q: &[f32; 32], x: &[f32; 32]) -> f32 {
    use core::arch::x86_64::*;
    let mut products = [0.; 32];
    // SAFETY: dispatch requires AVX512F. Both 16-lane ranges fit the arrays.
    unsafe {
        for i in [0, 16] {
            _mm512_storeu_ps(
                products.as_mut_ptr().add(i),
                _mm512_mul_ps(
                    _mm512_loadu_ps(q.as_ptr().add(i)),
                    _mm512_loadu_ps(x.as_ptr().add(i)),
                ),
            );
        }
    }
    products.iter().sum()
}
#[allow(unsafe_code)]
fn select(_allow_wide: bool) -> (&'static str, Kernel) {
    #[cfg(target_arch = "aarch64")]
    if cfg!(target_feature = "neon") {
        // SAFETY: the target guarantees NEON.
        return ("aarch64-neon", |q, x| unsafe { neon(q, x) });
    }
    #[cfg(target_arch = "x86_64")]
    {
        macro_rules! detected {
            ($f:tt) => {{
                #[cfg(any(test, feature = "std"))]
                let supported = std::arch::is_x86_feature_detected!($f);
                #[cfg(not(any(test, feature = "std")))]
                let supported = cfg!(target_feature = $f);
                supported
            }};
        }
        #[rustversion::since(1.89)]
        fn wide() -> Option<Kernel> {
            // SAFETY: the closure is returned only after AVX-512F detection.
            detected!("avx512f").then_some(|q, x| unsafe { avx512(q, x) })
        }
        #[rustversion::before(1.89)]
        fn wide() -> Option<Kernel> {
            None
        }
        if let Some(kernel) = wide().filter(|_| _allow_wide) {
            return ("x86_64-avx512f", kernel);
        }
        if detected!("avx2") && detected!("fma") {
            // SAFETY: both AVX2 and FMA were detected.
            return ("x86_64-avx2-fma", |q, x| unsafe { avx2(q, x) });
        }
    }
    ("scalar", scalar)
}
/// Runtime or compile-time selected implementation.
pub fn active_backend() -> &'static str {
    select(true).0
}
fn dot<const B: usize>(blocks: &[u8], x: &[f32], kernel: Kernel) -> Option<f32> {
    if !x.len().is_multiple_of(32) || (x.len() / 32).checked_mul(B)? != blocks.len() {
        return None;
    }
    let mut total = 0.;
    for (b, v) in blocks.as_chunks::<B>().0.iter().zip(x.as_chunks::<32>().0) {
        let mut q = [0.; 32];
        for (i, &byte) in b[2..].iter().enumerate() {
            if B == 18 {
                q[i] = (byte & 15) as f32 - 8.;
                q[i + 16] = (byte >> 4) as f32 - 8.;
            } else {
                q[i] = byte as i8 as f32;
            }
        }
        total += f16_to_f32(u16::from_le_bytes([b[0], b[1]])) * kernel(&q, v);
    }
    Some(total)
}
/// Q4_0 dot product, or None for invalid lengths.
pub fn dot_q4_0_f32(b: &[u8], x: &[f32]) -> Option<f32> {
    dot::<18>(b, x, select(true).1)
}
/// Q8_0 dot product, or None for invalid lengths.
pub fn dot_q8_0_f32(b: &[u8], x: &[f32]) -> Option<f32> {
    dot::<34>(b, x, select(true).1)
}
/// Scalar Q4_0 reference.
pub fn dot_q4_0_f32_scalar(b: &[u8], x: &[f32]) -> Option<f32> {
    dot::<18>(b, x, scalar)
}
/// Scalar Q8_0 reference.
pub fn dot_q8_0_f32_scalar(b: &[u8], x: &[f32]) -> Option<f32> {
    dot::<34>(b, x, scalar)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn layouts() {
        let mut x = [0.; 32];
        x[0] = 2.;
        x[16] = 3.;
        let mut b = [0; 34];
        b[..2].copy_from_slice(&f32_to_f16(1.).to_le_bytes());
        b[2] = 0xf0;
        assert_eq!(dot_q4_0_f32(&b[..18], &x), Some(5.));
        b[2] = 128;
        b[18] = 127;
        assert_eq!(dot_q8_0_f32(&b, &x), Some(125.));
        assert_eq!(dot_q8_0_f32(&b, &x[..31]), None);
        assert_eq!(dot_q4_0_f32(&b, &x), None);
    }
    #[test]
    fn detected_tiers() {
        let q = core::array::from_fn(|i| i as f32 - 16.);
        let x = core::array::from_fn(|i| i as f32 / 7.);
        let check = |wide, name| {
            let (actual, kernel) = select(wide);
            assert_eq!(actual, name);
            assert_eq!(kernel(&q, &x), scalar(&q, &x));
            std::eprintln!("verified {actual}");
        };
        check(true, active_backend());
        #[cfg(target_arch = "aarch64")]
        assert_eq!(active_backend(), "aarch64-neon");
        #[cfg(target_arch = "x86_64")]
        {
            if std::is_x86_feature_detected!("avx2") && std::is_x86_feature_detected!("fma") {
                check(false, "x86_64-avx2-fma");
            }
            #[rustversion::since(1.89)]
            fn check_wide(check: impl Fn(bool, &'static str)) {
                if std::is_x86_feature_detected!("avx512f") {
                    check(true, "x86_64-avx512f");
                }
            }
            #[rustversion::before(1.89)]
            fn check_wide(_: impl Fn(bool, &'static str)) {}
            check_wide(check);
        }
    }
    #[test]
    fn parity() {
        let mut seed = 37u32;
        let mut next = || {
            seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
            (seed >> 24) as u8
        };
        for n in 1..=9 {
            let mut x = [0.; 288];
            for v in &mut x {
                *v = next() as i8 as f32 / 71.;
            }
            for size in [18, 34] {
                let mut bytes = [0; 306];
                let b = &mut bytes[..size * n];
                for (i, block) in b.chunks_exact_mut(size).enumerate() {
                    block[..2].copy_from_slice(
                        &f32_to_f16([-0.25, 65504., 0., -2., 0.001][i % 5]).to_le_bytes(),
                    );
                    for v in &mut block[2..] {
                        *v = next()
                    }
                }
                let v = &x[..32 * n];
                let (a, b) = if size == 18 {
                    (dot_q4_0_f32(b, v), dot_q4_0_f32_scalar(b, v))
                } else {
                    (dot_q8_0_f32(b, v), dot_q8_0_f32_scalar(b, v))
                };
                assert!(a.zip(b).is_some_and(|(a, b)| (a - b).abs() <= 1e-4));
            }
        }
    }
    #[test]
    fn halves() {
        for bits in 0..=u16::MAX {
            let x = f16_to_f32(bits);
            if !x.is_nan() {
                assert_eq!(f32_to_f16(x), bits)
            }
        }
        assert_eq!(f32_to_f16(1. + 1. / 2048.), 0x3c00);
    }
}
