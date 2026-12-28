//! Single-CPU identity map established by the HAL before Rust entry.
#![allow(unsafe_code)]
use core::{
    arch::asm,
    ptr::{addr_of, read_volatile},
};
use neuronedge_os_hal::{
    arch_x86_64::{mmio_phys::PhysMmioBus, x86_hw::VaultSwitchContext},
    paging::{matches_identity_leaf, PagePerm},
    pvh_info::*,
    virtio::{probe_mmio_device, DeviceKind},
    HalError,
};

// SeaBIOS places the PVH command line at 0x560. Preserve low memory
// before the HAL unmaps page zero. Never enable null access in Rust.
core::arch::global_asm!(
    r#"
.section .note.appliance,"a",@note
.balign 4
.long 4,4,18
.asciz "Xen"
.long pvh_boot
.section .data.boot,"aw"
.global low_copy
low_copy: .skip 4096
.section .text.pvh,"ax"
.code32
.global pvh_boot
pvh_boot:
 cli
 cld
 xor esi,esi
 mov edi,offset low_copy
 mov ecx,1024
 rep movsd
 jmp _start_pvh
.code64
"#
);
unsafe extern "C" {
    static low_copy: [u8; 4096];
    static __heap_start: u8;
    static __heap_end: u8;
    static hal_network_root: u8;
    static hal_vault_root: u8;
    static __vault_stack_bottom: u8;
    static __vault_stack_top: u8;
    static mut __vault_page: [u8; 4096];
    static __text_start: u8;
    static __text_end: u8;
    static __rodata_end: u8;
    static hal_tables_end: u8;
    static __stack_guard: u8;
    static __heap_guard: u8;
    static __vault_stack_guard: u8;
}
/// Called once before the first allocation on the boot CPU.
pub(super) unsafe fn init_heap() {
    let start = addr_of!(__heap_start) as usize;
    unsafe {
        super::HEAP
            .lock()
            .init(start as *mut u8, addr_of!(__heap_end) as usize - start)
    }
}
// Boot records reside in conventional low RAM or free high RAM in the
// fixed 64 MiB machine profile. Never read from the image, MMIO or page zero.
fn copy_ram(address: u64, out: &mut [u8]) -> Result<(), HalError> {
    let end = address
        .checked_add(out.len() as u64)
        .ok_or(HalError::Bounds)?;
    if !(address >= 4096 && end <= 0xa0000
        || address >= addr_of!(__heap_end) as u64 && end <= 64 << 20)
    {
        return Err(HalError::Bounds);
    }
    for (i, b) in out.iter_mut().enumerate() {
        // SAFETY: checked identity-mapped boot RAM, before DMA initialization.
        *b = unsafe { read_volatile((address as usize + i) as *const u8) };
    }
    Ok(())
}
pub(super) fn arguments(address: u64) -> Result<Cmdline, HalError> {
    let mut raw = [0; 56];
    copy_ram(address, &mut raw)?;
    let info = HvmStartInfo::parse(&raw)?;
    if info.nr_modules != 0 {
        return Err(HalError::InvalidBootInfo);
    }
    if info.memmap_entries == 0 || info.memmap_entries > 256 {
        return Err(HalError::InvalidBootInfo);
    }
    let mut map = alloc::vec::Vec::new();
    for i in 0..info.memmap_entries {
        let mut entry = [0; 24];
        let start = info.memmap_paddr + u64::from(i) * 24;
        if start < 4096 {
            // SAFETY: immutable pre-paging copy, bounds checked below.
            entry.copy_from_slice(
                unsafe { low_copy.get(start as usize..start as usize + 24) }
                    .ok_or(HalError::Bounds)?,
            );
        } else {
            copy_ram(start, &mut entry)?
        }
        map.push(HvmMemmapTableEntry::parse(&entry)?);
    }
    check_dma_ram(
        &map,
        RNG..NET + 0x41000,
        addr_of!(__text_start) as u64..addr_of!(__heap_end) as u64,
    )?;
    if info.cmdline_paddr == 0 {
        return Ok(Cmdline::default());
    }
    let mut args = [0; MAX_CMDLINE_LEN];
    if info.cmdline_paddr < 4096 {
        // SAFETY: the entry shim initialized this immutable page before boot.
        let low = unsafe { &low_copy[info.cmdline_paddr as usize..] };
        args[..low.len()].copy_from_slice(low);
        copy_ram(4096, &mut args[low.len()..])?;
    } else {
        copy_ram(info.cmdline_paddr, &mut args)?;
    }
    let end = args.iter().position(|x| *x == 0).ok_or(HalError::Bounds)?;
    let line = core::str::from_utf8(&args[..end]).map_err(|_| HalError::InvalidBootInfo)?;
    if line
        .split_ascii_whitespace()
        .any(|arg| arg.starts_with("neuronedge-os.epoch=") && parse_cmdline(arg).is_err())
    {
        return Err(HalError::ClockUnavailable);
    }
    parse_cmdline(line)
}
fn registers() -> (u64, u64) {
    let (root, sp): (u64, u64);
    // SAFETY: ring zero, read-only register inspection.
    unsafe { asm!("mov {}, cr3","mov {}, rsp",out(reg)root,out(reg)sp,options(nomem,nostack)) }
    (root, sp)
}
fn leaf(root: u64, address: u64) -> Option<u64> {
    let mut table = root;
    for shift in [39, 30, 21, 12] {
        if table < addr_of!(__text_end) as u64
            || table >= addr_of!(__heap_end) as u64
            || table & 4095 != 0
        {
            return None;
        }
        // SAFETY: the HAL owns these aligned, read-only page tables.
        let entry = unsafe {
            read_volatile((table as *const u64).add(((address >> shift) & 511) as usize))
        };
        if shift == 12 {
            return Some(entry);
        }
        if entry & 0x81 != 1 {
            return None;
        }
        table = entry & 0x000f_ffff_ffff_f000;
    }
    None
}
pub(super) fn isolation() -> bool {
    let network = addr_of!(hal_network_root) as u64;
    let vault = addr_of!(hal_vault_root) as u64;
    let bottom = addr_of!(__vault_stack_bottom) as u64;
    let top = addr_of!(__vault_stack_top) as u64;
    let private = addr_of!(__vault_page) as u64;
    if registers().0 != network || network == vault || top - bottom != 16384 {
        return false;
    }
    let (cr0, efer): (u64, u32);
    // SAFETY: HAL boot enabled EFER.NXE and CR0.WP at CPL0.
    unsafe {
        asm!("mov {}, cr0",out(reg)cr0,options(nostack));
        asm!("rdmsr",in("ecx")0xc0000080u32,out("eax")efer,out("edx")_,options(nostack))
    }
    if cr0 & (1 << 16) == 0 || efer & (1 << 11) == 0 {
        return false;
    }
    for address in (addr_of!(__text_start) as u64..addr_of!(__heap_end) as u64).step_by(4096) {
        for root in [network, vault] {
            let Some(e) = leaf(root, address) else {
                return false;
            };
            let guard = [
                addr_of!(__stack_guard) as u64,
                addr_of!(__heap_guard) as u64,
                addr_of!(__vault_stack_guard) as u64,
            ]
            .contains(&address);
            let readonly = (addr_of!(__text_end) as u64..addr_of!(__rodata_end) as u64)
                .contains(&address)
                || (network..addr_of!(hal_tables_end) as u64).contains(&address);
            let expected = if guard || (root == network && (private..top).contains(&address)) {
                None
            } else if address < addr_of!(__text_end) as u64 {
                Some(PagePerm::ReadExecute)
            } else if readonly {
                Some(PagePerm::ReadOnly)
            } else {
                Some(PagePerm::ReadWrite)
            };
            if !matches_identity_leaf(e, address, expected) {
                return false;
            }
        }
    }
    let mut context = VaultSwitchContext;
    let checked = context.with_vault_context(|page| {
        let (root, sp) = registers();
        root == vault && (bottom..top).contains(&sp) && page == private
    });
    checked == Ok(true) && registers().0 == network && context.scrub_count() > 0
}
pub(super) struct Devices {
    pub rng: Option<PhysMmioBus>,
    pub net: Option<PhysMmioBus>,
}
pub(super) const RNG: u64 = 32 << 20;
pub(super) const NET: u64 = RNG + 0x20000;
pub(super) fn devices(args: &Cmdline) -> Result<Devices, HalError> {
    let mut found = Devices {
        rng: None,
        net: None,
    };
    let mut probe = |base: u64, size: u64| -> Result<(), HalError> {
        // SAFETY: validated PVH windows, exclusive to this driver. The fixed
        // machine reserves disjoint RNG and network pools outside the ELF.
        let window = base..base + size;
        // Probe without assigning either live device's DMA pool.
        let probe_pool = NET + 0x40000;
        let identity = {
            let mut bus =
                unsafe { PhysMmioBus::new(window.clone(), probe_pool..probe_pool + 4096) }?;
            probe_mmio_device(&mut bus)
        };
        match identity {
            Ok((_, DeviceKind::Rng)) if found.rng.is_none() => {
                found.rng = Some(unsafe { PhysMmioBus::new(window, RNG..NET)? })
            }
            Ok((_, DeviceKind::Net)) if found.net.is_none() => {
                found.net = Some(unsafe { PhysMmioBus::new(window, NET..NET + 0x40000)? })
            }
            _ => {}
        }
        Ok(())
    };
    if args.devices.is_empty() {
        for i in 0..24 {
            probe(0xfeb00000 + i * 512, 512)?;
        }
        for i in 0..8 {
            probe(0xc0001000 + i * 4096, 4096)?;
        }
    } else {
        for d in &args.devices {
            probe(d.base, d.size)?
        }
    }
    Ok(found)
}

// QEMU microvm omits the speaker gate for PIT channel 2. On TCG use
// channel 0, exclusively owned by the boot CPU with interrupts disabled.
// All rate, sample spread and invariant-TSC checks stay in the HAL.
pub(super) fn clock() -> Result<neuronedge_os_hal::arch_x86_64::x86_hw::X86MonotonicClock, HalError> {
    use neuronedge_os_hal::arch_x86_64::x86_hw::X86MonotonicClock;
    let id = core::arch::x86_64::__cpuid(0x40000000);
    if [id.ebx, id.ecx, id.edx] == [0x54474354, 0x43544743, 0x47435447] {
        X86MonotonicClock::calibrate_with_pit(pit_zero)
    } else {
        X86MonotonicClock::calibrate()
    }
}
fn pit_zero() -> Result<u64, HalError> {
    const COUNT: u16 = 23864;
    let ticks = || {
        let (lo, hi): (u32, u32);
        // SAFETY: the HAL checks TSC support before calling this sampler.
        unsafe { asm!("lfence","rdtsc","lfence",out("eax")lo,out("edx")hi,options(nostack)) }
        (u64::from(hi) << 32) | u64::from(lo)
    };
    // SAFETY: PIT channel zero is unused after firmware handoff. Mode 0
    // starts on the high-byte write. Read-back latches status without count.
    unsafe {
        asm!("out 0x43,al","mov ax,dx","out 0x40,al","mov al,ah","out 0x40,al",inout("ax")0x30u16=>_,in("dx")COUNT,options(nostack))
    }
    let start = ticks();
    let mut low = false;
    for _ in 0..2_000_000 {
        let status: u8;
        // SAFETY: status read-back for channel 0 only.
        unsafe { asm!("out 0x43,al","in al,0x40",inout("al")0xe2u8=>status,options(nostack)) }
        if status & 0x3f != 0x30 {
            return Err(HalError::ClockUnavailable);
        }
        if status & 0xc0 == 0 {
            low = true
        }
        if low && status & 0xc0 == 0x80 {
            return ticks()
                .checked_sub(start)
                .and_then(|d| d.checked_mul(1_193_182))
                .map(|v| v / u64::from(COUNT))
                .ok_or(HalError::ClockUnavailable);
        }
    }
    Err(HalError::ClockUnavailable)
}

use neuronedge_os_crypto_nostd::NoStdEd25519Signer;
use neuronedge_os_crypto_traits::{CryptoError, Csprng, Ed25519Signer};
use neuronedge_os_hal::{arch_x86_64::x86_hw::X86HardwareEntropy, entropy::RawEntropySource};
use neuronedge_os_pvh_core::{VaultKeyBackend, VaultKeySlot};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

pub(super) struct HardwareVaultBackend;
type Seeds = [[u8; 32]; 3];
fn inside<T>(f: impl FnOnce(&mut Seeds) -> T) -> Result<T, CryptoError> {
    VaultSwitchContext
        .with_vault_context(|page| {
            // SAFETY: only the boot CPU can enter, with interrupts disabled. The HAL
            // checks the caller root and maps this page exclusively in the vault.
            f(unsafe { &mut *(page as *mut Seeds) })
        })
        .map_err(|_| CryptoError::InvalidKey)
}
pub(super) fn empty() -> bool {
    inside(|s| *s == [[0; 32]; 3]) == Ok(true)
}
impl VaultKeyBackend for HardwareVaultBackend {
    fn isolated(&self) -> bool {
        true
    }
    fn generate_slot(&self, slot: VaultKeySlot, rng: &dyn Csprng) -> Result<[u8; 32], CryptoError> {
        inside(|seeds| {
            let seed = &mut seeds[slot as usize];
            if *seed != [0; 32] {
                return Err(CryptoError::InvalidKey);
            }
            let mut caller = Zeroizing::new([0u8; 32]);
            let mut local = Zeroizing::new([0u8; 32]);
            rng.fill_bytes(&mut caller[..])?;
            X86HardwareEntropy
                .fill_raw(&mut local[..])
                .map_err(|_| CryptoError::RandomFailed)?;
            if *local == [0; 32] || *caller == [0; 32] {
                return Err(CryptoError::RandomFailed);
            }
            let mut hash = Sha256::new();
            hash.update(b"neuronedge-os:vault:seed:v1\0");
            hash.update([slot as u8]);
            hash.update(&caller[..]);
            hash.update(&local[..]);
            hash.finalize_into(seed.into());
            if *seed == [0; 32] {
                return Err(CryptoError::RandomFailed);
            }
            // Empty key IDs do not allocate. Only the public result crosses CR3.
            Ok(NoStdEd25519Signer::from_seed("", seed)?.public_key())
        })?
    }
    fn sign_slot(&self, slot: VaultKeySlot, msg: &[u8]) -> Result<[u8; 64], CryptoError> {
        inside(|seeds| {
            let seed = &seeds[slot as usize];
            if *seed == [0; 32] {
                return Err(CryptoError::InvalidKey);
            }
            NoStdEd25519Signer::from_seed("", seed)?.sign(msg)
        })?
    }
    fn wipe_all(&self) {
        if registers().0 == addr_of!(hal_vault_root) as u64 {
            // A panic inside the vault cannot re-enter. Never return to that frame.
            // SAFETY: volatile stores to the private page, without borrowing the live seed.
            unsafe {
                for i in 0..96 {
                    core::ptr::write_volatile(
                        core::ptr::addr_of_mut!(__vault_page).cast::<u8>().add(i),
                        0,
                    )
                }
            }
        } else {
            let _ = inside(|s| s.zeroize());
        }
    }
}

#[cfg(feature = "fault-injection")]
pub(super) fn test_terminal_wipe(fault: bool) {
    let _ = VaultSwitchContext.with_vault_context(|_| {
        let marker = [0x5au8; 256];
        core::hint::black_box(&marker);
        if fault {
            // SAFETY: isolated test image. The #UD handler must terminate the VM.
            unsafe { asm!("ud2", options(noreturn)) }
        }
        #[allow(clippy::panic)]
        {
            panic!("vault wipe test")
        }
    });
}

#[cfg(feature = "fault-injection")]
pub(super) fn check_vault_entropy() -> Result<(), CryptoError> {
    struct Fixed;
    impl Csprng for Fixed {
        fn fill_bytes(&self, out: &mut [u8]) -> Result<(), CryptoError> {
            out.fill(0x5a);
            Ok(())
        }
    }
    let draw = || {
        let pk = HardwareVaultBackend.generate_slot(VaultKeySlot::TlsLeaf, &Fixed);
        HardwareVaultBackend.wipe_all();
        pk
    };
    if draw()? == draw()? {
        return Err(CryptoError::RandomFailed);
    }
    Ok(())
}
