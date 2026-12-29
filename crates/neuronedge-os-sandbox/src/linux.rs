use super::*;
use landlock::{
    path_beneath_rules, Access, AccessFs, CompatLevel, Compatible, Ruleset, RulesetAttr,
    RulesetCreatedAttr, RulesetStatus, ABI,
};
use seccompiler::{BpfProgram, SeccompAction, SeccompFilter, TargetArch};
struct Host;
fn require_single_thread() -> Result<(), SandboxError> {
    let mut tasks = std::fs::read_dir("/proc/self/task").map_err(|_| FdAuditFailed)?;
    if !matches!(tasks.next(), Some(Ok(_))) || tasks.next().is_some() {
        return Err(FdAuditFailed);
    }
    Ok(())
}

pub(super) fn apply(p: &ConfinementPolicy) -> Result<ConfinementReport, SandboxError> {
    require_single_thread()?;
    evaluate_linux(p, &Host)
}

pub(super) fn apply_minimal(p: &ConfinementPolicy) -> Result<ConfinementReport, SandboxError> {
    require_single_thread()?;
    for stat in [
        rustix::fs::fstat(std::io::stdin()),
        rustix::fs::fstat(std::io::stdout()),
    ] {
        if rustix::fs::FileType::from_raw_mode(stat.map_err(|_| FdAuditFailed)?.st_mode)
            != rustix::fs::FileType::Fifo
        {
            return Err(FdAuditFailed);
        }
    }
    evaluate_linux(p, &MinimalHost)
}

struct MinimalHost;
impl LinuxConfinementProbe for MinimalHost {
    fn check_identity(&self, p: &ConfinementPolicy) -> Result<(), SandboxError> {
        Host.check_identity(p)
    }
    fn status(&self) -> Result<String, SandboxError> {
        Host.status()
    }
    fn list_open_fds(&self) -> Result<Vec<u32>, SandboxError> {
        Host.list_open_fds()
    }
    fn enforce_landlock(&self, p: &ConfinementPolicy) -> Result<bool, SandboxError> {
        Host.enforce_landlock(p)
    }
    fn enforce_seccomp(&self) -> Result<(), SandboxError> {
        seccompiler::apply_filter_all_threads(&minimal_program()?).map_err(|_| SeccompFailed)
    }
}
impl LinuxConfinementProbe for Host {
    fn check_identity(&self, p: &ConfinementPolicy) -> Result<(), SandboxError> {
        let u = nix::unistd::getresuid().map_err(|_| UidGidMismatch)?;
        let g = nix::unistd::getresgid().map_err(|_| UidGidMismatch)?;
        verify_non_root_identity(
            u.real.as_raw(),
            u.effective.as_raw(),
            u.saved.as_raw(),
            g.real.as_raw(),
            g.effective.as_raw(),
            g.saved.as_raw(),
            p.expected_uid,
            p.expected_gid,
        )
    }
    fn status(&self) -> Result<String, SandboxError> {
        std::fs::read_to_string("/proc/self/status").map_err(|_| NonEmptyCapabilities)
    }
    fn list_open_fds(&self) -> Result<Vec<u32>, SandboxError> {
        scan_fds()
    }
    fn enforce_landlock(&self, p: &ConfinementPolicy) -> Result<bool, SandboxError> {
        rustix::thread::set_no_new_privs(true).map_err(|_| SeccompFailed)?;
        let all = AccessFs::from_all(ABI::V5);
        let read = AccessFs::from_read(ABI::V5);
        let ro: Vec<_> = path_beneath_rules(&p.read_only_paths, read).collect();
        let rw: Vec<_> = path_beneath_rules(&p.read_write_paths, all).collect();
        if ro.len() != p.read_only_paths.len() || rw.len() != p.read_write_paths.len() {
            return Err(LandlockFailed);
        }
        let ruleset = Ruleset::default()
            .set_compatibility(CompatLevel::HardRequirement)
            .handle_access(all)
            .map_err(|_| LandlockFailed)?
            .create()
            .map_err(|_| LandlockFailed)?
            .add_rules(ro)
            .map_err(|_| LandlockFailed)?
            .add_rules(rw)
            .map_err(|_| LandlockFailed)?;
        // Re-verify single-threaded startup immediately before restricting self,
        // while /proc/self/task is still readable without adding procfs to the policy.
        require_single_thread()?;
        let status = ruleset.restrict_self().map_err(|_| LandlockFailed)?;
        fully_enforced(status.ruleset)
    }
    fn enforce_seccomp(&self) -> Result<(), SandboxError> {
        seccompiler::apply_filter_all_threads(&program()?).map_err(|_| SeccompFailed)
    }
}
fn fully_enforced(status: RulesetStatus) -> Result<bool, SandboxError> {
    if status == RulesetStatus::FullyEnforced {
        Ok(true)
    } else {
        Err(LandlockUnavailable)
    }
}
#[test]
fn reject_partial_landlock() {
    for status in [RulesetStatus::PartiallyEnforced, RulesetStatus::NotEnforced] {
        assert_eq!(fully_enforced(status), Err(LandlockUnavailable));
    }
    assert_eq!(fully_enforced(RulesetStatus::FullyEnforced), Ok(true));
}
#[cfg(target_arch = "x86_64")]
const TARGET_ARCH: TargetArch = TargetArch::x86_64;
#[cfg(target_arch = "aarch64")]
const TARGET_ARCH: TargetArch = TargetArch::aarch64;

const NAMESPACE_BITS: [u64; 8] = [
    0x00020000, 0x02000000, 0x04000000, 0x08000000, 0x10000000, 0x20000000, 0x40000000, 0x00000080,
];
fn program() -> Result<BpfProgram, SandboxError> {
    use libc::*;
    let denied = [
        SYS_execve,
        SYS_execveat,
        SYS_ptrace,
        SYS_mount,
        SYS_umount2,
        SYS_bpf,
        SYS_kexec_load,
        SYS_kexec_file_load,
        SYS_init_module,
        SYS_finit_module,
        SYS_delete_module,
        SYS_userfaultfd,
        SYS_pivot_root,
        SYS_chroot,
        SYS_setuid,
        SYS_setgid,
        SYS_unshare,
        SYS_setns,
        SYS_setresuid,
        SYS_setreuid,
        SYS_setresgid,
        SYS_setregid,
        SYS_setgroups,
        SYS_capset,
        SYS_process_vm_readv,
        SYS_process_vm_writev,
        SYS_pidfd_getfd,
        SYS_io_uring_setup,
        SYS_io_uring_enter,
        SYS_io_uring_register,
        SYS_perf_event_open,
        SYS_keyctl,
        SYS_open_by_handle_at,
        SYS_open_tree,
        SYS_move_mount,
        SYS_fsopen,
        SYS_fsconfig,
        SYS_fsmount,
        SYS_fspick,
    ];
    use seccompiler::{SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompRule};
    let mut rules: std::collections::BTreeMap<_, _> =
        denied.into_iter().map(|n| (n, vec![])).collect();
    let mut clones = vec![];
    for bit in NAMESPACE_BITS {
        let condition =
            SeccompCondition::new(0, SeccompCmpArgLen::Dword, SeccompCmpOp::MaskedEq(bit), bit)
                .map_err(|_| SeccompFailed)?;
        clones.push(SeccompRule::new(vec![condition]).map_err(|_| SeccompFailed)?);
    }
    rules.insert(SYS_clone, clones);
    let filter = SeccompFilter::new(
        rules,
        SeccompAction::Allow,
        SeccompAction::Errno(EPERM as u32),
        TARGET_ARCH,
    )
    .map_err(|_| SeccompFailed)?;
    let program: BpfProgram = filter.try_into().map_err(|_| SeccompFailed)?;
    use seccompiler::sock_filter;
    let mut guarded = Vec::new();
    // x32 shares AUDIT_ARCH_X86_64. Reject its tagged numbers and
    // legacy reserved slots 512..547 before the default-allow filter.
    #[cfg(target_arch = "x86_64")]
    guarded.extend([
        sock_filter {
            code: (BPF_LD | BPF_W | BPF_ABS) as u16,
            jt: 0,
            jf: 0,
            k: 0,
        },
        sock_filter {
            code: (BPF_JMP | BPF_JGE | BPF_K) as u16,
            jt: 0,
            jf: 1,
            k: 512,
        },
        sock_filter {
            code: (BPF_RET | BPF_K) as u16,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_KILL_PROCESS,
        },
    ]);
    // Use a separate ENOSYS verdict so glibc falls back to filtered clone.
    let clone3 = SeccompFilter::new(
        [(SYS_clone3, vec![])].into(),
        SeccompAction::Allow,
        SeccompAction::Errno(ENOSYS as u32),
        TARGET_ARCH,
    )
    .map_err(|_| SeccompFailed)?;
    let prelude: BpfProgram = clone3.try_into().map_err(|_| SeccompFailed)?;
    let len = prelude.len();
    for (index, instruction) in prelude.into_iter().enumerate() {
        if instruction.code == (BPF_RET | BPF_K) as u16 && instruction.k == SECCOMP_RET_ALLOW {
            // All allow branches continue into the main filter below.
            guarded.push(sock_filter {
                code: (BPF_JMP | BPF_JA) as u16,
                jt: 0,
                jf: 0,
                k: (len - index - 1) as u32,
            });
        } else {
            guarded.push(instruction);
        }
    }
    guarded.extend(program);
    Ok(guarded)
}

fn minimal_program() -> Result<BpfProgram, SandboxError> {
    use libc::*;
    #[cfg(target_arch = "x86_64")]
    use seccompiler::sock_filter;
    let allowed = [
        SYS_read,
        SYS_write,
        SYS_close,
        SYS_brk,
        SYS_mmap,
        SYS_munmap,
        SYS_mprotect,
        SYS_rt_sigreturn,
        SYS_futex,
        SYS_exit,
        SYS_exit_group,
    ];
    let rules = allowed.into_iter().map(|nr| (nr, vec![])).collect();
    let filter = SeccompFilter::new(
        rules,
        SeccompAction::KillProcess,
        SeccompAction::Allow,
        TARGET_ARCH,
    )
    .map_err(|_| SeccompFailed)?;
    let program: BpfProgram = filter.try_into().map_err(|_| SeccompFailed)?;
    let mut guarded = Vec::new();
    #[cfg(target_arch = "x86_64")]
    guarded.extend([
        sock_filter {
            code: (BPF_LD | BPF_W | BPF_ABS) as u16,
            jt: 0,
            jf: 0,
            k: 0,
        },
        sock_filter {
            code: (BPF_JMP | BPF_JGE | BPF_K) as u16,
            jt: 0,
            jf: 1,
            k: 512,
        },
        sock_filter {
            code: (BPF_RET | BPF_K) as u16,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_KILL_PROCESS,
        },
    ]);
    guarded.extend(program);
    Ok(guarded)
}

#[test]
fn minimal_filter_allowlist_and_architecture_guard() -> Result<(), SandboxError> {
    let code = minimal_program()?;
    let run = |nr, arch| {
        let mut a = 0;
        let mut pc = 0;
        while let Some(i) = code.get(pc) {
            pc += 1;
            match i.code {
                0x20 => {
                    a = match i.k {
                        0 => nr,
                        4 => arch,
                        16 => 0,
                        _ => return None,
                    }
                }
                0x54 => a &= i.k,
                0x35 => pc += if a >= i.k { i.jt } else { i.jf } as usize,
                0x15 => pc += if a == i.k { i.jt } else { i.jf } as usize,
                0x05 => pc += i.k as usize,
                0x06 => return Some(i.k),
                _ => return None,
            }
        }
        None
    };
    #[cfg(target_arch = "x86_64")]
    let (arch, allowed, denied): (u32, &[u32], &[u32]) = (
        0xc000003e,
        &[0, 1, 3, 12, 9, 11, 10, 15, 202, 60, 231],
        &[41, 257, 59, 56, 435, 425, 101],
    );
    #[cfg(target_arch = "aarch64")]
    let (arch, allowed, denied): (u32, &[u32], &[u32]) = (
        0xc00000b7,
        &[63, 64, 57, 214, 222, 215, 226, 139, 98, 93, 94],
        &[198, 56, 221, 220, 435, 425, 117],
    );
    for &nr in allowed {
        assert_eq!(run(nr, arch), Some(libc::SECCOMP_RET_ALLOW), "{nr}");
    }
    for &nr in denied {
        assert_eq!(run(nr, arch), Some(libc::SECCOMP_RET_KILL_PROCESS), "{nr}");
    }
    #[cfg(target_arch = "x86_64")]
    for (nr, abi) in [(0x40000208, arch), (512, arch), (0, 0x40000003)] {
        assert_eq!(run(nr, abi), Some(libc::SECCOMP_RET_KILL_PROCESS));
    }
    #[cfg(target_arch = "aarch64")]
    for (nr, abi) in [(63, 0x40000028), (0, 0xc000003e)] {
        assert_eq!(run(nr, abi), Some(libc::SECCOMP_RET_KILL_PROCESS));
    }
    Ok(())
}

#[test]
fn filter_architecture_guard() -> Result<(), SandboxError> {
    let code = program()?;
    let run = |nr, arch, flags| {
        let mut a = 0;
        let mut pc = 0;
        while let Some(i) = code.get(pc) {
            pc += 1;
            match i.code {
                0x20 => {
                    a = match i.k {
                        0 => nr,
                        4 => arch,
                        16 => flags,
                        _ => return None,
                    }
                }
                0x54 => a &= i.k,
                0x35 => pc += if a >= i.k { i.jt } else { i.jf } as usize,
                0x15 => pc += if a == i.k { i.jt } else { i.jf } as usize,
                0x05 => pc += i.k as usize,
                0x06 => return Some(i.k),
                _ => return None,
            }
        }
        None
    };
    // Independent fixed Linux kernel ABI syscall numbers (must not reuse libc::SYS_*
    // constants from `program()` so filter/table mismatches fail loudly).
    #[cfg(target_arch = "x86_64")]
    let (arch, read_nr, execve_nr, clone_nr, clone3_nr, denied_nrs): (
        u32,
        u32,
        u32,
        u32,
        u32,
        &[u32],
    ) = (
        0xc000003e,
        0,
        59,
        56,
        435,
        &[
            117, 113, 119, 114, 116, 126, 310, 311, 438, 425, 426, 427, 298, 250, 304, 428, 429,
            430, 431, 432, 433,
        ],
    );
    #[cfg(target_arch = "aarch64")]
    let (arch, read_nr, execve_nr, clone_nr, clone3_nr, denied_nrs): (
        u32,
        u32,
        u32,
        u32,
        u32,
        &[u32],
    ) = (
        0xc00000b7,
        63,
        221,
        220,
        435,
        &[
            147, 145, 149, 143, 159, 91, 270, 271, 438, 425, 426, 427, 241, 219, 265, 428, 429,
            430, 431, 432, 433,
        ],
    );
    let deny = Some(libc::SECCOMP_RET_ERRNO | 1);
    assert_eq!(run(read_nr, arch, 0), Some(libc::SECCOMP_RET_ALLOW));
    assert_eq!(run(execve_nr, arch, 0), deny);
    assert_eq!(run(clone3_nr, arch, 0), Some(libc::SECCOMP_RET_ERRNO | 38));
    assert_eq!(run(clone_nr, arch, 0x100), Some(libc::SECCOMP_RET_ALLOW));
    for bit in NAMESPACE_BITS {
        assert_eq!(run(clone_nr, arch, bit as u32 | 0x100), deny);
    }
    for &nr in denied_nrs {
        assert_eq!(run(nr, arch, 0), deny, "{nr}");
    }
    #[cfg(target_arch = "x86_64")]
    for (nr, abi) in [(0x40000208, arch), (520, arch), (0, 0x40000003)] {
        assert_eq!(run(nr, abi, 0), Some(libc::SECCOMP_RET_KILL_PROCESS));
    }
    #[cfg(target_arch = "aarch64")]
    for (nr, abi) in [(63, 0x40000028), (0, 0xc000003e)] {
        assert_eq!(run(nr, abi, 0), Some(libc::SECCOMP_RET_KILL_PROCESS));
    }
    Ok(())
}

/// Restrict this single-threaded process to an empty filesystem allowlist.
pub fn enforce_empty_landlock() -> Result<bool, SandboxError> {
    Host.enforce_landlock(&ConfinementPolicy::default())
}
