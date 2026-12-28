//! Entry shim. The kernel supplies `extern "C" fn neuronedge_os_pvh_entry(u64) -> !`.
//! Load the identity-linked image below 1 GiB with BSS in exclusive RAM.
#[allow(unsafe_code)]
// SAFETY: Xen enters protected mode at CPL0 with EBX pointing outside the image.
// The linker reserves all tables, BSS and stack, with page-aligned permission boundaries.
mod assembly {
    core::arch::global_asm!(include_str!("boot.S"), mmio_start=const crate::pvh_info::MMIO_REGION_START);
}
