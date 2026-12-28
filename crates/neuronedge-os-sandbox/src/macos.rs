use super::*;
pub(super) fn apply(p: &ConfinementPolicy) -> Result<ConfinementReport, SandboxError> {
    check_preview_uid(
        rustix::process::getuid().as_raw(),
        rustix::process::geteuid().as_raw(),
    )?;
    let fds = scan_fds()?;
    audit_fd_set(&fds, &p.allowed_fds)?;
    Ok(ConfinementReport {
        posture: PlatformPosture::MacOsUncredentialedPreview,
        uid: rustix::process::geteuid().as_raw(),
        gid: rustix::process::getegid().as_raw(),
        audited_fd_count: fds.len(),
        landlock_active: false,
        seccomp_active: false,
        live_credentials_permitted: false,
    })
}
