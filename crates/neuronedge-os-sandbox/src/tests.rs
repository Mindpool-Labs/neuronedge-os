use super::*;
#[test]
fn tool_refused() {
    for cmd in ["", "echo", "/bin/sh"] {
        assert_eq!(
            launch_untrusted_tool(cmd, &["-c"]),
            Err(UntrustedToolLaunchDisabledInPhase0)
        )
    }
}
#[test]
fn preview() {
    let posture = PlatformPosture::MacOsUncredentialedPreview;
    assert_eq!(
        validate_credential_mode(posture, CredentialMode::Live),
        Err(LiveCredentialsRefusedOnMacOsPreview)
    );
    assert_eq!(
        validate_credential_mode(posture, CredentialMode::SyntheticPreview),
        Ok(())
    );
    assert_eq!(
        validate_credential_mode(PlatformPosture::UnsupportedPlatform, CredentialMode::Live),
        Err(UnsupportedPlatform)
    );
}
struct Probe(u32, u32, Vec<u32>, bool, bool);
impl LinuxConfinementProbe for Probe {
    fn check_identity(&self, p: &ConfinementPolicy) -> Result<(), SandboxError> {
        verify_non_root_identity(
            10,
            10,
            self.0,
            20,
            self.1,
            20,
            p.expected_uid,
            p.expected_gid,
        )
    }
    fn status(&self) -> Result<String, SandboxError> {
        Ok(STATUS.into())
    }
    fn list_open_fds(&self) -> Result<Vec<u32>, SandboxError> {
        Ok(self.2.clone())
    }
    fn enforce_landlock(&self, _: &ConfinementPolicy) -> Result<bool, SandboxError> {
        Ok(self.3)
    }
    fn enforce_seccomp(&self) -> Result<(), SandboxError> {
        if self.4 {
            Ok(())
        } else {
            Err(SeccompFailed)
        }
    }
}
#[test]
fn linux_startup() {
    let p = ConfinementPolicy {
        expected_uid: 10,
        expected_gid: 20,
        credential_mode: CredentialMode::Live,
        ..Default::default()
    };
    let mut host = Probe(0, 20, vec![0, 1, 2, 7], false, false);
    assert_eq!(evaluate_linux(&p, &host), Err(RootExecutionRefused));
    host.0 = 11;
    assert_eq!(evaluate_linux(&p, &host), Err(UidGidMismatch));
    host.0 = 10;
    host.1 = 21;
    assert_eq!(evaluate_linux(&p, &host), Err(UidGidMismatch));
    host.1 = 20;
    assert_eq!(evaluate_linux(&p, &host), Err(UndeclaredOpenFds(vec![7])));
    host.2.pop();
    assert_eq!(evaluate_linux(&p, &host), Err(LandlockUnavailable));
    host.3 = true;
    assert_eq!(evaluate_linux(&p, &host), Err(SeccompFailed));
    host.4 = true;
    assert!(matches!(
        evaluate_linux(&p, &host),
        Ok(ConfinementReport {
            landlock_active: true,
            seccomp_active: true,
            live_credentials_permitted: true,
            audited_fd_count: 3,
            ..
        })
    ));
}
#[test]
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn live_scan() -> Result<(), SandboxError> {
    use std::os::fd::AsRawFd;
    let file = std::fs::File::open("/dev/null").map_err(|_| FdAuditFailed)?;
    let fd = file.as_raw_fd() as u32;
    let fds = scan_fds()?;
    assert!(fds.contains(&fd));
    let mut allowed: BTreeSet<_> = fds.iter().copied().collect();
    audit_fd_set(&fds, &allowed)?;
    allowed.remove(&fd);
    assert_eq!(
        audit_fd_set(&fds, &allowed),
        Err(UndeclaredOpenFds(vec![fd]))
    );
    Ok(())
}

const STATUS:&str="Uid:\t10\t10\t10\t10\nGid:\t20\t20\t20\t20\nCapEff: 0000000000000000\nCapPrm: 0000000000000000\nCapInh: 0000000000000000\nCapAmb: 0000000000000000\nGroups: 20";
#[test]
fn capabilities_and_groups() {
    let mut p = ConfinementPolicy {
        expected_uid: 10,
        expected_gid: 20,
        ..Default::default()
    };
    assert_eq!(verify_status(STATUS, &p), Ok(()));
    assert_eq!(
        verify_status(
            &STATUS.replace("Uid:\t10\t10\t10\t10", "Uid:\t10\t10\t10\t99"),
            &p
        ),
        Err(UidGidMismatch)
    );
    assert_eq!(
        verify_status(
            &STATUS.replace("Uid:\t10\t10\t10\t10", "Uid:\t10\t10\t10\t0"),
            &p
        ),
        Err(RootExecutionRefused)
    );
    assert_eq!(
        verify_status(
            &STATUS.replace("Gid:\t20\t20\t20\t20", "Gid:\t20\t20\t20\t99"),
            &p
        ),
        Err(UidGidMismatch)
    );
    assert_eq!(
        verify_status(
            &STATUS.replace("Gid:\t20\t20\t20\t20", "Gid:\t20\t20\t20\t0"),
            &p
        ),
        Err(RootExecutionRefused)
    );
    for cap in ["CapEff", "CapPrm", "CapInh", "CapAmb"] {
        for bad in ["missing", "nonzero"] {
            let value = if bad == "missing" {
                "absent".into()
            } else {
                format!("{cap}: 0000000000000001")
            };
            assert_eq!(
                verify_status(
                    &STATUS.replace(&format!("{cap}: 0000000000000000"), &value),
                    &p
                ),
                Err(NonEmptyCapabilities)
            );
        }
    }
    let status = format!("{STATUS} 30");
    assert_eq!(
        verify_status(&status, &p),
        Err(UndeclaredSupplementaryGroups)
    );
    p.allowed_supplementary_gids.insert(30);
    assert_eq!(verify_status(&status, &p), Ok(()));
    assert_eq!(
        verify_status(&STATUS.replace("Groups:", "missing:"), &p),
        Err(UndeclaredSupplementaryGroups)
    );
}
#[test]
fn descriptor_visibility_and_preview_identity() {
    for (fs, seen) in [(false, true), (true, false), (false, false)] {
        assert_eq!(check_scan(fs, seen), Err(FdAuditFailed));
    }
    for ids in [(0, 1), (1, 0), (0, 0)] {
        assert_eq!(check_preview_uid(ids.0, ids.1), Err(RootExecutionRefused));
    }
    assert_eq!(check_preview_uid(1, 1), Ok(()));
}
