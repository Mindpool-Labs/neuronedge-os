//! Privileged operations on the single PVH boot CPU.
use super::{
    idt::SIMD,
    serial::{input, output},
};
use crate::{
    clock::{ClockSourceKind, RawClockSource},
    entropy::{EntropySourceKind, RawEntropySource},
    HalError::{self, ClockUnavailable, EntropyUnavailable},
};
use core::arch::asm;
use zeroize::Zeroize;
/// Test harness exit values.
#[repr(u8)]
pub enum ExitCode {
    /// Normal termination.
    Success = 0,
    /// Fatal CPU exception.
    Fault = 3,
}
/// Signal the debug device and request reset. Halt if both are absent.
pub fn exit_vm(code: u8) -> ! {
    #[allow(unsafe_code)]
    // SAFETY: CPL0 guest owns the debug and reset ports. No execution resumes.
    unsafe {
        asm!("jmp hal_terminal_exit",in("edi")u32::from(code),options(noreturn))
    }
}
fn cpuid(leaf: u32) -> [u32; 4] {
    let (a, b, c, d): (u32, u64, u32, u32);
    #[allow(unsafe_code)]
    // SAFETY: CPUID is mandatory in long mode. Preserve LLVM's reserved RBX.
    unsafe {
        asm!("mov {tmp},rbx","cpuid","xchg {tmp},rbx",tmp=out(reg)b,inout("eax")leaf=>a,inout("ecx")0u32=>c,out("edx")d,options(nostack,nomem))
    }
    [a, b as u32, c, d]
}
/// CPU randomness with bounded retries.
pub struct X86HardwareEntropy;
impl X86HardwareEntropy {
    fn word(seed: bool) -> Result<u64, HalError> {
        for _ in 0..16 {
            let value: u64;
            let ok: u8;
            #[allow(unsafe_code)]
            // SAFETY: fill_raw checks the selected instruction's CPUID feature first.
            unsafe {
                if seed {
                    asm!("rdseed {}","setc {}",out(reg)value,out(reg_byte)ok,options(nostack,nomem))
                } else {
                    asm!("rdrand {}","setc {}",out(reg)value,out(reg_byte)ok,options(nostack,nomem))
                }
            }
            if ok != 0 {
                return Ok(value);
            }
            core::hint::spin_loop()
        }
        Err(EntropyUnavailable)
    }
    /// XOR equal-size CPU and device samples. Both sources must succeed.
    pub fn combined<R: RawEntropySource>(self, device: R) -> Combined<R> {
        Combined(device)
    }
}
impl RawEntropySource for X86HardwareEntropy {
    fn fill_raw(&mut self, out: &mut [u8]) -> Result<EntropySourceKind, HalError> {
        let seed = cpuid(0)[0] >= 7 && cpuid(7)[1] & (1 << 18) != 0;
        if !seed && cpuid(1)[2] & (1 << 30) == 0 {
            return Err(EntropyUnavailable);
        }
        for chunk in out.chunks_mut(8) {
            let mut word = Self::word(seed)?.to_le_bytes();
            chunk.copy_from_slice(&word[..chunk.len()]);
            word.zeroize();
        }
        Ok(if seed {
            EntropySourceKind::RdSeed
        } else {
            EntropySourceKind::RdRand
        })
    }
}
/// CPU plus guest random device.
pub struct Combined<R>(R);
impl<R: RawEntropySource> RawEntropySource for Combined<R> {
    fn fill_raw(&mut self, out: &mut [u8]) -> Result<EntropySourceKind, HalError> {
        crate::entropy::combine(&mut X86HardwareEntropy, &mut self.0, out)
    }
}
fn ticks() -> u64 {
    let (hi, lo): (u32, u32);
    #[allow(unsafe_code)]
    // SAFETY: Only used after the TSC feature check at CPL0. LFENCE orders samples.
    unsafe {
        asm!("lfence","rdtsc","lfence",out("eax")lo,out("edx")hi,options(nostack))
    }
    (u64::from(hi) << 32) | u64::from(lo)
}
fn pit_sample() -> Result<u64, HalError> {
    let old = input(0x61);
    output(0x61, old & !3);
    output(0x43, 0xb0);
    let count = 11932u16;
    output(0x42, count as u8);
    output(0x42, (count >> 8) as u8);
    let start = ticks();
    output(0x61, (old & !2) | 1);
    let low = (0..10000).any(|_| input(0x61) & 32 == 0);
    let done = low && (0..2_000_000).any(|_| input(0x61) & 32 != 0);
    let end = ticks();
    output(0x61, old);
    if !done {
        return Err(ClockUnavailable);
    }
    end.checked_sub(start)
        .and_then(|d| d.checked_mul(1_193_182))
        .map(|v| v / u64::from(count))
        .ok_or(ClockUnavailable)
}
/// Nanoseconds relative to calibration.
pub struct X86MonotonicClock {
    origin: u64,
    hz: u64,
    kind: ClockSourceKind,
}
impl X86MonotonicClock {
    /// Prefer the architectural crystal ratio, then the hypervisor TSC rate or PIT.
    pub fn calibrate() -> Result<Self, HalError> {
        Self::calibrate_with_pit(pit_sample)
    }
    /// Calibrate with the platform's exclusive PIT channel when CPUID lacks a rate.
    pub fn calibrate_with_pit(pit_sample: fn() -> Result<u64, HalError>) -> Result<Self, HalError> {
        let max = cpuid(0)[0];
        let features = cpuid(1);
        // A frequency estimate alone cannot establish a stable rate.
        if features[3] & 16 == 0
            || cpuid(0x8000_0000)[0] < 0x8000_0007
            || cpuid(0x8000_0007)[3] & (1 << 8) == 0
        {
            return Err(ClockUnavailable);
        }
        let mut hz = 0;
        let mut kind = ClockSourceKind::CalibratedTsc;
        if max >= 0x15 {
            let [den, num, crystal, _] = cpuid(0x15);
            if den != 0 {
                hz = u64::from(num) * u64::from(crystal) / u64::from(den)
            }
        }
        if hz == 0 && max >= 0x16 {
            hz = u64::from(cpuid(0x16)[0] & 0xffff) * 1_000_000;
        }
        if hz == 0 && features[2] >> 31 != 0 && cpuid(0x40000000)[0] >= 0x40000010 {
            hz = u64::from(cpuid(0x40000010)[0]) * 1000;
        }
        if hz == 0 {
            kind = ClockSourceKind::PitCalibratedTsc;
            let mut samples = [0; 5];
            for hz in &mut samples {
                *hz = pit_sample()?;
            }
            hz = crate::clock::pit_median(samples)?
        }
        crate::clock::check_rate(hz)?;
        let origin = ticks();
        if ticks() <= origin {
            return Err(ClockUnavailable);
        }
        Ok(Self { origin, hz, kind })
    }
}
impl RawClockSource for X86MonotonicClock {
    fn frequency_hz(&self) -> u64 {
        self.hz
    }
    fn source_kind(&self) -> ClockSourceKind {
        self.kind
    }
    fn read_nanos(&self) -> Result<u64, HalError> {
        let elapsed = ticks()
            .checked_sub(self.origin)
            .ok_or(HalError::ClockRegression)?;
        u64::try_from(u128::from(elapsed) * 1_000_000_000 / u128::from(self.hz))
            .map_err(|_| ClockUnavailable)
    }
}
pub(crate) extern "C" fn scrub() {
    #[allow(unsafe_code)]
    // SAFETY: Boot enables SSE2 and limits XCR0 to x87/SSE. All XMM outputs
    // are declared clobbered. The MXCSR operand is a live default control word. Terminal cleanup clears TS before calling this path.
    unsafe {
        asm!(
            // Overwrite all eight physical x87/MMX slots, including exponent
            // bits. FNINIT alone only marks them empty.
            "fninit",
            "fldz","fldz","fldz","fldz","fldz","fldz","fldz","fldz",
            "fninit",
            "ldmxcsr [{default_mxcsr}]",
            "pxor xmm0,xmm0",
            "pxor xmm1,xmm1",
            "pxor xmm2,xmm2",
            "pxor xmm3,xmm3",
            "pxor xmm4,xmm4",
            "pxor xmm5,xmm5",
            "pxor xmm6,xmm6",
            "pxor xmm7,xmm7",
            "pxor xmm8,xmm8",
            "pxor xmm9,xmm9",
            "pxor xmm10,xmm10",
            "pxor xmm11,xmm11",
            "pxor xmm12,xmm12",
            "pxor xmm13,xmm13",
            "pxor xmm14,xmm14",
            "pxor xmm15,xmm15",
            default_mxcsr = in(reg) &0x1f80u32,
            clobber_abi("C"),
            options(nostack)
        )
    }
}
/// A synchronous vault entry. Only use trusted code inside the closure.
/// The caller must keep interrupts disabled, as established by PVH entry.
pub struct VaultSwitchContext;
impl VaultSwitchContext {
    /// Run trusted code with a 16 KiB private stack. Captures and the explicit
    /// return value are shared. Keep secrets inside the closure and vault page.
    pub fn with_vault_context<T>(&mut self, f: impl FnOnce(u64) -> T) -> Result<T, HalError> {
        Self::enter(f)
    }
    fn enter<T, F: FnOnce(u64) -> T>(f: F) -> Result<T, HalError> {
        extern "C" fn invoke<T, F: FnOnce(u64) -> T>(
            frame: &mut (Option<F>, Option<T>),
            page: u64,
        ) {
            if let Some(f) = frame.0.take() {
                frame.1 = Some(f(page));
            }
        }
        let (flags, root, network): (u64, u64, u64);
        #[allow(unsafe_code)]
        // SAFETY: Read CPL0 state and the pinned root address. PUSHFQ is balanced.
        unsafe {
            asm!("pushfq","pop {}","mov {},cr3","lea {},[rip+hal_network_root]",out(reg)flags,out(reg)root,out(reg)network);
        }
        crate::paging::check_vault_entry(flags, root, network)?;
        let guard = SIMD.begin_simd_section()?;
        let mut frame = (Some(f), None::<T>);
        #[allow(unsafe_code)]
        // SAFETY: Both roots map code and the caller frame. R12 survives both
        // SysV calls. The private stack is aligned before CALL. No unwinding,
        // interrupts, PCIDs or global translations. Restore RSP before CR3.
        unsafe {
            asm!(
                "mov r12,rsp",
                "lea rax,[rip+hal_vault_root]",
                "mov cr3,rax",
                "lea rsp,[rip+__vault_stack_top]",
                "lea rsi,[rip+__vault_page]",
                "call {invoke}",
                "call {scrub}",
                "lea rdi,[rip+__vault_stack_bottom]",
                "mov rcx,rsp","sub rcx,rdi","xor eax,eax","cld","rep stosb",
                // Clear remaining caller-saved scratch registers before exit.
                "xor edx,edx","xor esi,esi","xor edi,edi",
                "xor r8d,r8d","xor r9d,r9d","xor r10d,r10d","xor r11d,r11d",
                "mov rsp,r12",
                "lea rax,[rip+hal_network_root]","mov cr3,rax",
                invoke=sym invoke::<T,F>,scrub=sym scrub,
                in("rdi") &mut frame,out("r12") _,clobber_abi("C")
            );
        }
        drop(guard);
        frame.1.ok_or(HalError::AddressSpaceIsolationViolation)
    }
    /// Number of completed SIMD section cleanups on this CPU.
    pub fn scrub_count(&self) -> u32 {
        SIMD.scrub_count()
    }
}
