//! Per-CPU interrupt and vector-state accounting.
use crate::HalError;
use core::sync::atomic::{AtomicU32, Ordering};
use zeroize::{Zeroize, ZeroizeOnDrop};
/// One discipline per CPU. Guards must stay on that CPU.
#[repr(C)]
#[derive(Default)]
pub struct SimdDiscipline {
    isr_depth: AtomicU32,
    scrubs: AtomicU32,
}
impl SimdDiscipline {
    /// Create an idle CPU state.
    pub const fn new() -> Self {
        Self {
            isr_depth: AtomicU32::new(0),
            scrubs: AtomicU32::new(0),
        }
    }
    /// Enter an interrupt. Saturation permanently disables SIMD.
    pub fn enter_isr(&self) -> IsrGuard<'_> {
        let mut d = self.isr_depth.load(Ordering::SeqCst);
        while let Some(next) = d.checked_add(1) {
            match self
                .isr_depth
                .compare_exchange_weak(d, next, Ordering::SeqCst, Ordering::SeqCst)
            {
                Ok(_) => break,
                Err(actual) => d = actual,
            }
        }
        IsrGuard(self, core::marker::PhantomData)
    }
    fn exit_isr(&self) {
        let mut d = self.isr_depth.load(Ordering::SeqCst);
        while d != u32::MAX {
            let Some(next) = d.checked_sub(1) else {
                break;
            };
            match self
                .isr_depth
                .compare_exchange_weak(d, next, Ordering::SeqCst, Ordering::SeqCst)
            {
                Ok(_) => break,
                Err(actual) => d = actual,
            }
        }
    }
    /// Reject interrupt context before touching vector state.
    pub fn begin_simd_section(&self) -> Result<SimdSectionGuard<'_>, HalError> {
        if self.isr_depth.load(Ordering::SeqCst) != 0 {
            return Err(HalError::SimdForbiddenInIsr);
        }
        Ok(SimdSectionGuard(self, core::marker::PhantomData))
    }
    /// Completed section cleanups.
    pub fn scrub_count(&self) -> u32 {
        self.scrubs.load(Ordering::SeqCst)
    }
}
/// Drop to exit this interrupt level.
#[must_use]
pub struct IsrGuard<'a>(&'a SimdDiscipline, core::marker::PhantomData<*mut ()>);
impl Drop for IsrGuard<'_> {
    fn drop(&mut self) {
        self.0.exit_isr()
    }
}
/// Drop at the end of the protected section. Host builds model the hardware scrub.
#[must_use]
pub struct SimdSectionGuard<'a>(&'a SimdDiscipline, core::marker::PhantomData<*mut ()>);
impl Drop for SimdSectionGuard<'_> {
    fn drop(&mut self) {
        #[cfg(all(target_arch = "x86_64", target_os = "none"))]
        crate::arch_x86_64::x86_hw::scrub();
        self.0.scrubs.fetch_add(1, Ordering::SeqCst);
    }
}
/// Legacy plus XSAVE header and AVX upper halves. No extended components.
#[repr(C, align(64))]
#[derive(ZeroizeOnDrop)]
pub struct XsaveArea {
    bytes: [u8; 832],
    saves: u64,
    restores: u64,
    scrubs: u64,
    len: usize,
}
impl Default for XsaveArea {
    fn default() -> Self {
        Self {
            bytes: [0; 832],
            saves: 0,
            restores: 0,
            scrubs: 0,
            len: 0,
        }
    }
}
impl XsaveArea {
    /// Record a complete FX or XSAVE image.
    pub fn save(&mut self, image: &[u8]) -> Result<(), HalError> {
        if !matches!(image.len(), 512 | 832) {
            return Err(HalError::Bounds);
        }
        self.bytes.zeroize();
        self.len = image.len();
        self.bytes[..self.len].copy_from_slice(image);
        self.saves = self.saves.saturating_add(1);
        Ok(())
    }
    /// Consume the image and erase the saved copy.
    pub fn restore(&mut self, out: &mut [u8]) -> Result<(), HalError> {
        if self.len == 0 || out.len() != self.len {
            return Err(HalError::Bounds);
        }
        out.copy_from_slice(&self.bytes[..self.len]);
        self.restores = self.restores.saturating_add(1);
        self.scrub();
        Ok(())
    }
    /// Discard all saved vector state.
    pub fn scrub(&mut self) {
        self.bytes.zeroize();
        self.len = 0;
        self.scrubs = self.scrubs.saturating_add(1)
    }
    /// Completed saves.
    pub fn save_count(&self) -> u64 {
        self.saves
    }
    /// Completed restores.
    pub fn restore_count(&self) -> u64 {
        self.restores
    }
    /// Explicit erasures.
    pub fn scrub_count(&self) -> u64 {
        self.scrubs
    }
}
