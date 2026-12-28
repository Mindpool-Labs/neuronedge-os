//! Apply process constraints before reading any guest data.
use neuronedge_os_lane_wasm::wire::ConfinementLevel;

// Linux 6.13 syscall numbers on the seccompiler targets. The pinned
// libc crate does not yet expose these names.
#[cfg(target_os = "linux")]
const SETXATTRAT: libc::c_long = 463;
#[cfg(target_os = "linux")]
const REMOVEXATTRAT: libc::c_long = 466;
#[cfg(target_os = "linux")]
const FILE_SETATTR: libc::c_long = 469;
use rustix::{
    fs::{open, Dir, Mode, OFlags},
    process::{setrlimit, Resource, Rlimit},
};
use std::os::fd::AsRawFd;

pub(super) fn apply(allow_dev: bool) -> Result<ConfinementLevel, Box<dyn std::error::Error>> {
    let path = if cfg!(target_os = "linux") {
        "/proc/self/fd"
    } else {
        "/dev/fd"
    };
    let fd = open(
        path,
        OFlags::DIRECTORY | OFlags::RDONLY | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    #[cfg(target_os = "linux")]
    if rustix::fs::fstatfs(&fd)?.f_type != rustix::fs::PROC_SUPER_MAGIC {
        return Err("missing procfs".into());
    }
    let dir = Dir::new(fd)?;
    let own = dir.fd()?.as_raw_fd();
    let mut seen = [false; 3];
    for entry in dir {
        let entry = entry?;
        let name = entry.file_name().to_str()?;
        if matches!(name, "." | "..") {
            continue;
        }
        let n = name.parse::<i32>()?;
        if n != own {
            *seen.get_mut(n as usize).ok_or("unexpected descriptor")? = true;
        }
    }
    if !seen.into_iter().all(|x| x) {
        return Err("missing pipe".into());
    }
    for (resource, value) in [(Resource::Core, 0), (Resource::Nofile, 64)] {
        setrlimit(
            resource,
            Rlimit {
                current: Some(value),
                maximum: Some(value),
            },
        )?;
    }
    #[cfg(target_os = "linux")]
    {
        linux(allow_dev)
    }
    #[cfg(not(target_os = "linux"))]
    if cfg!(target_os = "macos") && allow_dev {
        Ok(ConfinementLevel::MacOsDevPreview)
    } else {
        Err("unsupported confinement".into())
    }
}
#[cfg(target_os = "linux")]
fn linux(allow_dev: bool) -> Result<ConfinementLevel, Box<dyn std::error::Error>> {
    use landlock::{Access, AccessFs, Ruleset, RulesetAttr, ABI};
    use libc::*;
    use rustix::process::{set_dumpable_behavior, DumpableBehavior};
    use seccompiler::{
        BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter,
        SeccompRule,
    };
    set_dumpable_behavior(DumpableBehavior::NotDumpable)?;
    rustix::thread::set_no_new_privs(true)?;
    let status = Ruleset::default()
        .handle_access(AccessFs::from_all(ABI::V5))?
        .create()?
        .restrict_self()?;
    let level = landlock_level(&status.ruleset, allow_dev)?;
    let blocked = [
        SYS_socket,
        SYS_socketpair,
        SYS_connect,
        SYS_bind,
        SYS_listen,
        SYS_accept,
        SYS_accept4,
        SYS_execve,
        SYS_execveat,
        SYS_ptrace,
        SYS_mount,
        SYS_umount2,
        SYS_setns,
        SYS_unshare,
        SYS_process_vm_readv,
        SYS_process_vm_writev,
        SYS_pidfd_getfd,
        SYS_openat,
        SYS_openat2,
        SYS_io_uring_setup,
        SYS_bpf,
        SYS_kill,
        SYS_tkill,
        SYS_tgkill,
        SYS_rt_sigqueueinfo,
        SYS_rt_tgsigqueueinfo,
        SYS_pidfd_send_signal,
        SYS_prlimit64,
        SYS_shmget,
        SYS_shmat,
        SYS_shmdt,
        SYS_shmctl,
        SYS_msgget,
        SYS_msgsnd,
        SYS_msgrcv,
        SYS_msgctl,
        SYS_semget,
        SYS_semop,
        SYS_semtimedop,
        SYS_semctl,
        SYS_mq_open,
        SYS_mq_unlink,
        SYS_mq_timedsend,
        SYS_mq_timedreceive,
        SYS_mq_notify,
        SYS_mq_getsetattr,
        SYS_sched_setscheduler,
        SYS_sched_setattr,
        SYS_sched_setaffinity,
        SYS_setpriority,
        SYS_ioprio_set,
        SYS_perf_event_open,
        SYS_userfaultfd,
        SYS_keyctl,
        SYS_add_key,
        SYS_request_key,
        SYS_open_tree,
        SYS_move_mount,
        SYS_fsopen,
        SYS_fsconfig,
        SYS_fsmount,
        SYS_fspick,
        SYS_mount_setattr,
        #[cfg(target_arch = "x86_64")]
        SYS_unlink,
        SYS_unlinkat,
        #[cfg(target_arch = "x86_64")]
        SYS_rename,
        SYS_renameat,
        SYS_renameat2,
        SYS_truncate,
        SYS_ftruncate,
        #[cfg(target_arch = "x86_64")]
        SYS_chmod,
        SYS_fchmod,
        SYS_fchmodat,
        SYS_fchmodat2,
        #[cfg(target_arch = "x86_64")]
        SYS_chown,
        #[cfg(target_arch = "x86_64")]
        SYS_lchown,
        SYS_fchown,
        SYS_fchownat,
        #[cfg(target_arch = "x86_64")]
        SYS_utime,
        #[cfg(target_arch = "x86_64")]
        SYS_utimes,
        #[cfg(target_arch = "x86_64")]
        SYS_futimesat,
        SYS_utimensat,
        SETXATTRAT,
        REMOVEXATTRAT,
        FILE_SETATTR,
        SYS_setxattr,
        SYS_lsetxattr,
        SYS_fsetxattr,
        SYS_removexattr,
        SYS_lremovexattr,
        SYS_fremovexattr,
        #[cfg(target_arch = "x86_64")]
        SYS_mkdir,
        SYS_mkdirat,
        #[cfg(target_arch = "x86_64")]
        SYS_rmdir,
        #[cfg(target_arch = "x86_64")]
        SYS_link,
        SYS_linkat,
        #[cfg(target_arch = "x86_64")]
        SYS_symlink,
        SYS_symlinkat,
        #[cfg(target_arch = "x86_64")]
        SYS_mknod,
        SYS_mknodat,
        #[cfg(target_arch = "x86_64")]
        SYS_open,
        #[cfg(target_arch = "x86_64")]
        SYS_creat,
    ];
    let mut rules: std::collections::BTreeMap<i64, Vec<SeccompRule>> =
        blocked.into_iter().map(|n| (n, vec![])).collect();
    // Prevent cross-process signal delivery via async I/O ownership (`F_SETOWN`,
    // `F_SETSIG`, `F_SETOWN_EX`). Compare Dword because Linux ignores upper 32 bits.
    let mut fcntl_rules = Vec::new();
    for cmd in [8_u64, 10_u64, 15_u64] {
        let cond = SeccompCondition::new(1, SeccompCmpArgLen::Dword, SeccompCmpOp::Eq, cmd)?;
        fcntl_rules.push(SeccompRule::new(vec![cond])?);
    }
    rules.insert(SYS_fcntl, fcntl_rules);
    let filter: BpfProgram = SeccompFilter::new(
        rules,
        SeccompAction::Allow,
        SeccompAction::Errno(EPERM as u32),
        std::env::consts::ARCH.try_into()?,
    )?
    .try_into()?;
    // The x32 ABI shares the x86-64 audit architecture. Reject tagged
    // syscall numbers and the legacy reserved range before the deny list.
    #[cfg(target_arch = "x86_64")]
    {
        use seccompiler::sock_filter;
        seccompiler::apply_filter(&[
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
            sock_filter {
                code: (BPF_RET | BPF_K) as u16,
                jt: 0,
                jf: 0,
                k: SECCOMP_RET_ALLOW,
            },
        ])?;
    }
    seccompiler::apply_filter(&filter)?;
    Ok(level)
}

// The watchdog exists before this second filter. Guest execution never
// needs to create another thread or process.
#[cfg(target_os = "linux")]
pub(super) fn deny_descendants() -> Result<(), Box<dyn std::error::Error>> {
    use libc::*;
    use seccompiler::{BpfProgram, SeccompAction, SeccompFilter};
    let blocked = [
        SYS_clone,
        SYS_clone3,
        #[cfg(target_arch = "x86_64")]
        SYS_fork,
        #[cfg(target_arch = "x86_64")]
        SYS_vfork,
    ];
    let program: BpfProgram = SeccompFilter::new(
        blocked.into_iter().map(|n| (n, vec![])).collect(),
        SeccompAction::Allow,
        SeccompAction::Errno(EPERM as u32),
        std::env::consts::ARCH.try_into()?,
    )?
    .try_into()?;
    seccompiler::apply_filter_all_threads(&program)?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn landlock_level(
    status: &landlock::RulesetStatus,
    allow_dev: bool,
) -> Result<ConfinementLevel, &'static str> {
    if *status == landlock::RulesetStatus::FullyEnforced {
        Ok(ConfinementLevel::LinuxLandlockSeccomp)
    } else if allow_dev {
        Ok(ConfinementLevel::LinuxDevNoLandlock)
    } else {
        Err("incomplete Landlock enforcement")
    }
}
#[cfg(all(test, target_os = "linux"))]
#[test]
fn partial_or_missing_landlock_requires_opt_in() {
    use landlock::RulesetStatus::*;
    for status in [PartiallyEnforced, NotEnforced] {
        assert!(landlock_level(&status, false).is_err());
        assert_eq!(
            landlock_level(&status, true),
            Ok(ConfinementLevel::LinuxDevNoLandlock)
        );
    }
    assert_eq!(
        landlock_level(&FullyEnforced, false),
        Ok(ConfinementLevel::LinuxLandlockSeccomp)
    );
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn linux_filters_cover_watchdog_and_external_files() -> Result<(), Box<dyn std::error::Error>> {
    use std::os::unix::fs::PermissionsExt;
    const CHILD: &str = "NEURONEDGE_OS_CONFINEMENT_TEST_SENTINEL";
    if let Some(path) = std::env::var_os(CHILD) {
        apply(true)?;
        let (tx, rx) = std::sync::mpsc::channel();
        let watchdog = std::thread::spawn(move || {
            rx.recv().is_ok() && std::thread::Builder::new().spawn(|| {}).is_err()
        });
        deny_descendants()?;
        tx.send(())?;
        assert!(matches!(watchdog.join(), Ok(true)));
        assert_eq!(
            std::fs::remove_file(&path)
                .err()
                .and_then(|e| e.raw_os_error()),
            Some(libc::EPERM)
        );
        assert_eq!(
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o777))
                .err()
                .and_then(|e| e.raw_os_error()),
            Some(libc::EPERM)
        );
        assert_eq!(
            rustix::fs::utimensat(
                rustix::fs::CWD,
                &path,
                &rustix::fs::Timestamps {
                    last_access: Default::default(),
                    last_modification: Default::default()
                },
                rustix::fs::AtFlags::empty()
            ),
            Err(rustix::io::Errno::PERM)
        );
        for number in [SETXATTRAT, REMOVEXATTRAT, FILE_SETATTR] {
            // SAFETY: Pass an invalid fd and null pointers. No user memory is
            // accessible even if the kernel were to dispatch the syscall.
            #[allow(unsafe_code)]
            let rc = unsafe { libc::syscall(number, -1_i64, 0_i64, 0_i64, 0_i64, 0_i64, 0_i64) };
            assert_eq!(rc, -1);
            assert_eq!(
                std::io::Error::last_os_error().raw_os_error(),
                Some(libc::EPERM)
            );
        }
        for cmd in [8_i64, 10_i64, 15_i64] {
            // SAFETY: Invoking fcntl with blocked async-signal commands on an invalid fd
            // is intercepted by seccomp with EPERM before kernel execution.
            #[allow(unsafe_code)]
            let rc = unsafe { libc::syscall(libc::SYS_fcntl, -1_i64, cmd, 0_i64) };
            assert_eq!(rc, -1);
            assert_eq!(
                std::io::Error::last_os_error().raw_os_error(),
                Some(libc::EPERM)
            );
        }
        return Ok(());
    }
    let sentinel = tempfile::NamedTempFile::new()?;
    let cwd = tempfile::tempdir()?;
    let status = std::process::Command::new(std::env::current_exe()?)
        .args([
            "--exact",
            "confinement::linux_filters_cover_watchdog_and_external_files",
            "--nocapture",
        ])
        .env(CHILD, sentinel.path())
        .current_dir(cwd.path())
        .status()?;
    assert!(status.success() && sentinel.path().exists());
    Ok(())
}
