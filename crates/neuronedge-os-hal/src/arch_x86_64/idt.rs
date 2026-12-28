//! Fatal interrupt gates. No Rust prologue or formatter runs with TS set.
use crate::simd::SimdDiscipline;
/// Shared accounting for this single boot CPU. Assembly increments the first
/// repr(C) field with a locked instruction before setting TS.
pub static SIMD: SimdDiscipline = SimdDiscipline::new();
#[allow(unsafe_code)]
// SAFETY: Called once with interrupts disabled, a writable GDT and private
// aligned IDT/TSS/IST storage. Fatal paths consume normalized CPU frames,
// never return, and clear TS only for the final register scrub.
mod assembly {
    core::arch::global_asm!(include_str!("idt.S"),depth=sym super::SIMD,scrub=sym super::super::x86_hw::scrub);
}
