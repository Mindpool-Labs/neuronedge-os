//! Hosted sandbox controls.
#![forbid(unsafe_code)]
#![deny(missing_docs)]
use std::{collections::BTreeSet, path::PathBuf};
use SandboxError::*;

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod linux;
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub use linux::enforce_empty_landlock;
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
mod macos;

/// Available host enforcement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlatformPosture {
    /// Linux x86-64 or ARM64.
    LinuxHardenedHost,
    /// Apple silicon preview.
    MacOsUncredentialedPreview,
    /// No supported backend.
    UnsupportedPlatform,
}
/// Credential source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CredentialMode {
    /// Real credentials.
    Live,
    /// Test data only.
    #[default]
    SyntheticPreview,
}
/// Startup requirements. Set both IDs before use.
#[derive(Debug)]
pub struct ConfinementPolicy {
    /// Service user.
    pub expected_uid: u32,
    /// Service group.
    pub expected_gid: u32,
    /// Additional permitted supplementary groups. Empty by default.
    pub allowed_supplementary_gids: BTreeSet<u32>,
    /// Exact descriptors permitted to remain open.
    pub allowed_fds: BTreeSet<u32>,
    /// Filesystem read grants.
    pub read_only_paths: Vec<PathBuf>,
    /// Filesystem write grants including read access.
    pub read_write_paths: Vec<PathBuf>,
    /// Requested credentials.
    pub credential_mode: CredentialMode,
    /// Mandatory on hardened hosts.
    pub require_landlock: bool,
    /// Mandatory on hardened hosts.
    pub require_seccomp: bool,
}
impl Default for ConfinementPolicy {
    fn default() -> Self {
        Self {
            expected_uid: 0,
            expected_gid: 0,
            allowed_supplementary_gids: BTreeSet::new(),
            allowed_fds: [0, 1, 2].into(),
            read_only_paths: vec![],
            read_write_paths: vec![],
            credential_mode: CredentialMode::SyntheticPreview,
            require_landlock: true,
            require_seccomp: true,
        }
    }
}
/// Verified startup state. Only the native backend can issue this report.
/// ```compile_fail
/// fn forge(mut report: neuronedge_os_sandbox::ConfinementReport) {
///     report.live_credentials_permitted = true;
/// }
/// ```
/// ```compile_fail
/// use neuronedge_os_sandbox::{evaluate_linux, LinuxConfinementProbe};
/// ```
#[derive(Debug, PartialEq, Eq)]
pub struct ConfinementReport {
    /// Host backend.
    posture: PlatformPosture,
    /// Service user.
    uid: u32,
    /// Service group.
    gid: u32,
    /// Number of inherited descriptors.
    audited_fd_count: usize,
    /// Filesystem restrictions active.
    landlock_active: bool,
    /// Syscall restrictions active.
    seccomp_active: bool,
    /// Live credentials requested and permitted.
    live_credentials_permitted: bool,
}
impl ConfinementReport {
    /// Host backend.
    pub fn posture(&self) -> PlatformPosture {
        self.posture
    }
    /// Service user.
    pub fn uid(&self) -> u32 {
        self.uid
    }
    /// Service group.
    pub fn gid(&self) -> u32 {
        self.gid
    }
    /// Number of inherited descriptors.
    pub fn audited_fd_count(&self) -> usize {
        self.audited_fd_count
    }
    /// Filesystem restrictions active.
    pub fn landlock_active(&self) -> bool {
        self.landlock_active
    }
    /// Syscall restrictions active.
    pub fn seccomp_active(&self) -> bool {
        self.seccomp_active
    }
    /// Live credentials requested and permitted.
    pub fn live_credentials_permitted(&self) -> bool {
        self.live_credentials_permitted
    }
}
/// Startup refusal.
#[derive(Debug, PartialEq, Eq)]
pub enum SandboxError {
    /// No native tool execution.
    UntrustedToolLaunchDisabledInPhase0,
    /// Preview permits synthetic credentials only.
    LiveCredentialsRefusedOnMacOsPreview,
    /// Privileged identity.
    RootExecutionRefused,
    /// Missing or nonzero capability state.
    NonEmptyCapabilities,
    /// Missing or unapproved supplementary groups.
    UndeclaredSupplementaryGroups,
    /// Unexpected identity.
    UidGidMismatch,
    /// Descriptors outside the allowlist.
    UndeclaredOpenFds(Vec<u32>),
    /// Descriptor scan incomplete.
    FdAuditFailed,
    /// No enforced Landlock ruleset.
    LandlockUnavailable,
    /// Filesystem policy installation failed.
    LandlockFailed,
    /// Filter installation failed.
    SeccompFailed,
    /// No supported backend.
    UnsupportedPlatform,
}
/// Phase zero has no tool execution backend.
pub fn launch_untrusted_tool(_command: &str, _args: &[&str]) -> Result<(), SandboxError> {
    Err(UntrustedToolLaunchDisabledInPhase0)
}
/// Identify the compiled backend.
pub fn current_platform_posture() -> PlatformPosture {
    if cfg!(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )) {
        PlatformPosture::LinuxHardenedHost
    } else if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
        PlatformPosture::MacOsUncredentialedPreview
    } else {
        PlatformPosture::UnsupportedPlatform
    }
}
/// Check credential eligibility before loading any credentials.
pub fn validate_credential_mode(
    posture: PlatformPosture,
    mode: CredentialMode,
) -> Result<(), SandboxError> {
    match (posture, mode) {
        (PlatformPosture::MacOsUncredentialedPreview, CredentialMode::Live) => {
            Err(LiveCredentialsRefusedOnMacOsPreview)
        }
        (PlatformPosture::UnsupportedPlatform, _) => Err(UnsupportedPlatform),
        _ => Ok(()),
    }
}
/// Reject every inherited descriptor outside the explicit allowlist.
pub fn audit_fd_set(open_fds: &[u32], allowed_fds: &BTreeSet<u32>) -> Result<(), SandboxError> {
    let extra: Vec<_> = open_fds
        .iter()
        .copied()
        .filter(|fd| !allowed_fds.contains(fd))
        .collect();
    if extra.is_empty() {
        Ok(())
    } else {
        Err(UndeclaredOpenFds(extra))
    }
}
/// Check real, effective and saved identity values.
#[allow(clippy::too_many_arguments)]
pub fn verify_non_root_identity(
    uid: u32,
    euid: u32,
    suid: u32,
    gid: u32,
    egid: u32,
    sgid: u32,
    expected_uid: u32,
    expected_gid: u32,
) -> Result<(), SandboxError> {
    if [uid, euid, suid, gid, egid, sgid].contains(&0) {
        Err(RootExecutionRefused)
    } else if [uid, euid, suid] != [expected_uid; 3] || [gid, egid, sgid] != [expected_gid; 3] {
        Err(UidGidMismatch)
    } else {
        Ok(())
    }
}
#[cfg(any(
    test,
    all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )
))]
fn verify_status(status: &str, p: &ConfinementPolicy) -> Result<(), SandboxError> {
    let field = |name: &str| {
        let mut lines = status.lines().filter_map(|line| line.strip_prefix(name));
        let value = lines.next()?;
        lines.next().is_none().then_some(value.trim())
    };
    for (name, expected) in [("Uid:", p.expected_uid), ("Gid:", p.expected_gid)] {
        let ids: Vec<u32> = field(name)
            .ok_or(UidGidMismatch)?
            .split_ascii_whitespace()
            .map(|v| v.parse::<u32>().map_err(|_| UidGidMismatch))
            .collect::<Result<_, _>>()?;
        if ids.len() != 4 {
            return Err(UidGidMismatch);
        }
        if ids.contains(&0) {
            return Err(RootExecutionRefused);
        }
        if ids.iter().any(|&id| id != expected) {
            return Err(UidGidMismatch);
        }
    }
    for name in ["CapEff:", "CapPrm:", "CapInh:", "CapAmb:"] {
        if field(name) != Some("0000000000000000") {
            return Err(NonEmptyCapabilities);
        }
    }
    verify_supplementary_groups(field("Groups:").ok_or(UndeclaredSupplementaryGroups)?, p)
}
/// Validate the supplementary group list from Linux process status.
#[cfg(any(test, target_os = "linux"))]
pub fn verify_supplementary_groups(
    groups: &str,
    p: &ConfinementPolicy,
) -> Result<(), SandboxError> {
    for group in groups.split_ascii_whitespace() {
        let gid = group
            .parse::<u32>()
            .map_err(|_| UndeclaredSupplementaryGroups)?;
        if gid != p.expected_gid && !p.allowed_supplementary_gids.contains(&gid) {
            return Err(UndeclaredSupplementaryGroups);
        }
    }
    Ok(())
}
/// Linux startup operations, in enforcement order.
#[cfg(any(
    test,
    all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )
))]
pub(crate) trait LinuxConfinementProbe {
    /// Verify all identity values against policy.
    fn check_identity(&self, p: &ConfinementPolicy) -> Result<(), SandboxError>;
    fn status(&self) -> Result<String, SandboxError>;
    /// Enumerate descriptors before opening resources.
    fn list_open_fds(&self) -> Result<Vec<u32>, SandboxError>;
    /// Return true only for an enforced ruleset.
    fn enforce_landlock(&self, p: &ConfinementPolicy) -> Result<bool, SandboxError>;
    /// Install the syscall filter.
    fn enforce_seccomp(&self) -> Result<(), SandboxError>;
}
/// Evaluate the Linux sequence. Only the native backend establishes real confinement.
#[cfg(any(
    test,
    all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )
))]
pub(crate) fn evaluate_linux(
    p: &ConfinementPolicy,
    probe: &impl LinuxConfinementProbe,
) -> Result<ConfinementReport, SandboxError> {
    probe.check_identity(p)?;
    verify_status(&probe.status()?, p)?;
    let fds = probe.list_open_fds()?;
    audit_fd_set(&fds, &p.allowed_fds)?;
    if !p.require_landlock || !probe.enforce_landlock(p)? {
        return Err(LandlockUnavailable);
    }
    if !p.require_seccomp {
        return Err(SeccompFailed);
    }
    probe.enforce_seccomp()?;
    Ok(ConfinementReport {
        posture: PlatformPosture::LinuxHardenedHost,
        uid: p.expected_uid,
        gid: p.expected_gid,
        audited_fd_count: fds.len(),
        landlock_active: true,
        seccomp_active: true,
        live_credentials_permitted: p.credential_mode == CredentialMode::Live,
    })
}
/// Apply once at single-threaded startup. Exit immediately on any error.
pub fn apply_daemon_confinement(
    policy: &ConfinementPolicy,
) -> Result<ConfinementReport, SandboxError> {
    validate_credential_mode(current_platform_posture(), policy.credential_mode)?;
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    return linux::apply(policy);
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    return macos::apply(policy);
    #[cfg(not(any(
        all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ),
        all(target_os = "macos", target_arch = "aarch64")
    )))]
    Err(UnsupportedPlatform)
}

/// Report whether the strict Linux honeypot confinement backend is available.
pub const fn supports_strict_honeypot_confinement() -> bool {
    cfg!(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))
}

/// Apply strict confinement for a honeypot with no filesystem path grants.
///
/// The process must be single-threaded at startup. Linux installs Landlock and
/// a syscall allowlist. Other platforms return [`SandboxError::UnsupportedPlatform`].
pub fn apply_minimal_pipe_confinement(
    policy: &ConfinementPolicy,
) -> Result<ConfinementReport, SandboxError> {
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    {
        if !policy.read_only_paths.is_empty() || !policy.read_write_paths.is_empty() {
            return Err(LandlockFailed);
        }
        validate_credential_mode(current_platform_posture(), policy.credential_mode)?;
        linux::apply_minimal(policy)
    }
    #[cfg(not(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )))]
    {
        let _ = policy;
        Err(UnsupportedPlatform)
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn scan_fds() -> Result<Vec<u32>, SandboxError> {
    use rustix::fs::{open, Dir, Mode, OFlags};
    use std::os::fd::AsRawFd;
    let path = if cfg!(target_os = "linux") {
        "/proc/self/fd"
    } else {
        "/dev/fd"
    };
    let file = open(
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|_| FdAuditFailed)?;
    #[cfg(target_os = "linux")]
    let procfs = rustix::fs::fstatfs(&file)
        .map_err(|_| FdAuditFailed)?
        .f_type
        == rustix::fs::PROC_SUPER_MAGIC;
    #[cfg(target_os = "linux")]
    let mut observed = false;
    let dir = Dir::new(file).map_err(|_| FdAuditFailed)?;
    let own = dir.fd().map_err(|_| FdAuditFailed)?.as_raw_fd() as u32;
    let mut fds = vec![];
    for entry in dir {
        let entry = entry.map_err(|_| FdAuditFailed)?;
        let name = entry.file_name().to_str().map_err(|_| FdAuditFailed)?;
        if matches!(name, "." | "..") {
            continue;
        }
        let fd = name.parse().map_err(|_| FdAuditFailed)?;
        #[cfg(target_os = "linux")]
        {
            observed |= fd == own;
        }
        if fd != own {
            fds.push(fd)
        }
    }
    #[cfg(target_os = "linux")]
    check_scan(procfs, observed)?;
    Ok(fds)
}
#[cfg(any(test, target_os = "linux"))]
fn check_scan(procfs: bool, observed: bool) -> Result<(), SandboxError> {
    if procfs && observed {
        Ok(())
    } else {
        Err(FdAuditFailed)
    }
}
#[cfg(any(test, all(target_os = "macos", target_arch = "aarch64")))]
fn check_preview_uid(uid: u32, euid: u32) -> Result<(), SandboxError> {
    if uid == 0 || euid == 0 {
        Err(RootExecutionRefused)
    } else {
        Ok(())
    }
}
#[cfg(test)]
mod tests;

/// Open an executable from the installation without following its final link.
pub fn open_pack(path: &std::path::Path) -> std::io::Result<std::fs::File> {
    use rustix::fs::{open, Mode, OFlags};
    use std::os::unix::fs::MetadataExt;
    let file = std::fs::File::from(open(
        path,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
        Mode::empty(),
    )?);
    let m = file.metadata()?;
    if !path.is_absolute()
        || !m.is_file()
        || m.len() > 256 * 1024 * 1024
        || m.mode() & 0o6022 != 0
        || m.mode() & 0o111 == 0
        || ![0, rustix::process::geteuid().as_raw()].contains(&m.uid())
    {
        return Err(std::io::ErrorKind::PermissionDenied.into());
    }
    Ok(file)
}
/// Linux process creation for the fixed, signed template selector.
#[cfg(target_os = "linux")]
pub mod launcher;

/// Terminate a confined child using only exit_group after protocol flush.
#[cfg(target_os = "linux")]
pub fn exit_confined(status: i32) -> ! {
    rustix::runtime_5edd8d90a46b646a::exit_group(status)
}
