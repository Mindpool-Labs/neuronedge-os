//! Exercise the real pack and forbidden operations in fresh processes.
#![forbid(unsafe_code)]
#![deny(missing_docs)]

#[cfg(target_os = "linux")]
fn main() -> std::io::Result<()> {
    use neuronedge_os_sandbox::launcher;
    use neuronedge_os_sandbox::{apply_minimal_pipe_confinement, ConfinementPolicy};
    use std::{
        io::{Read, Write},
        os::unix::process::ExitStatusExt,
        process::{Command, Stdio},
    };
    let binary = std::path::Path::new(env!("CARGO_BIN_EXE_neuronedge-os-sensor-ingest"));
    if std::env::args().nth(1).as_deref() == Some("--template-launcher") {
        let expected = std::fs::read(binary)?;
        return launcher::serve(binary, |bytes| bytes == expected);
    }
    let groups: std::collections::BTreeSet<_> = rustix::process::getgroups()?
        .into_iter()
        .map(|g| g.as_raw())
        .filter(|g| *g != rustix::process::getgid().as_raw())
        .collect();
    let args = groups
        .iter()
        .flat_map(|g| ["--allow-gid".to_owned(), g.to_string()])
        .collect::<Vec<_>>();
    if std::env::args().nth(1).as_deref() == Some("landlock") {
        let file = "/etc/hosts";
        assert!(!std::fs::read(file)?.is_empty());
        assert_eq!(neuronedge_os_sandbox::enforce_empty_landlock(), Ok(true));
        assert_eq!(
            std::fs::read(file).err().and_then(|e| e.raw_os_error()),
            Some(13)
        );
        return Ok(());
    }
    if let Some(probe) = std::env::args()
        .nth(1)
        .filter(|p| matches!(p.as_str(), "file" | "socket" | "connect" | "execve"))
    {
        let policy = ConfinementPolicy {
            allowed_supplementary_gids: groups.clone(),
            expected_uid: rustix::process::getuid().as_raw(),
            expected_gid: rustix::process::getgid().as_raw(),
            ..Default::default()
        };
        if apply_minimal_pipe_confinement(&policy).is_err() {
            std::process::exit(2)
        }
        if probe == "file" {
            let _ = std::fs::File::open("/etc/hosts");
        } else if probe == "execve" {
            let _ = nix::unistd::execve(c"/bin/true", &[c"true"], &[c""]);
        } else if probe == "connect" {
            // Invoke connect directly. An allowed syscall would return ENOTSOCK.
            let _ = rustix::net::connect(
                std::io::stdin(),
                &std::net::SocketAddrV4::new(std::net::Ipv4Addr::LOCALHOST, 9),
            );
        } else {
            let _ = std::net::UdpSocket::bind("127.0.0.1:0");
        }
        neuronedge_os_sandbox::exit_confined(3)
    }
    assert!(Command::new(std::env::current_exe()?)
        .arg("landlock")
        .status()?
        .success());
    let child = || {
        let mut cmd = Command::new(binary);
        cmd.env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        cmd
    };
    assert_eq!(
        neuronedge_os_sandbox::verify_supplementary_groups(
            "1234",
            &ConfinementPolicy {
                expected_gid: 123,
                ..Default::default()
            }
        ),
        Err(neuronedge_os_sandbox::SandboxError::UndeclaredSupplementaryGroups)
    );
    for flag in ["--expected-uid", "--expected-gid"] {
        let (mut input, mut writer) = std::io::pipe()?;
        let bytes = b"must remain unread";
        writer.write_all(bytes)?;
        drop(writer);
        let status = child()
            .args(&args)
            .args([flag, "0"])
            .stdin(input.try_clone()?)
            .status()?;
        assert_eq!(status.code(), Some(1));
        let mut left = vec![];
        input.read_to_end(&mut left)?;
        assert_eq!(left, bytes);
    }
    if !groups.is_empty() {
        assert_eq!(child().args(&args[2..]).status()?.code(), Some(1));
    }
    assert_eq!(
        child()
            .args(&args)
            .env("DAEMON_SENTINEL", "visible")
            .status()?
            .code(),
        Some(1)
    );
    assert_eq!(
        child().args(&args).stdin(Stdio::null()).status()?.code(),
        Some(1)
    );
    assert_eq!(
        child().args(&args).stdout(Stdio::null()).status()?.code(),
        Some(1)
    );
    {
        use std::os::fd::AsRawFd;
        let extra = std::fs::File::open("/dev/null")?;
        assert!(extra.as_raw_fd() > 2);
        rustix::io::fcntl_setfd(&extra, rustix::io::FdFlags::empty())?;
        assert_eq!(child().args(&args).status()?.code(), Some(1));
    }
    let mut pack = Command::new(binary)
        .args(&args)
        .env("DAEMON_SENTINEL", "hidden")
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let mut input = pack.stdin.take().ok_or(std::io::ErrorKind::BrokenPipe)?;
    input.write_all(&[0, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0, 1, 1, 2, 3])?;
    drop(input);
    let mut out = String::new();
    pack.stdout
        .take()
        .ok_or(std::io::ErrorKind::BrokenPipe)?
        .read_to_string(&mut out)?;
    assert!(pack.wait()?.success());
    assert!(out.contains("nominal"));
    let launcher = launcher::Launcher::start(&std::env::current_exe()?, binary, "test", &groups)?;
    let (mut input, output, mut status) = launcher.spawn()?;
    input.write_all(&[0, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0, 1, 1, 2, 3])?;
    use std::io::BufRead;
    let mut line = String::new();
    std::io::BufReader::new(output).read_line(&mut line)?;
    assert!(line.contains("nominal"));
    status.shutdown(std::net::Shutdown::Write)?;
    status.set_read_timeout(Some(std::time::Duration::from_secs(2)))?;
    assert_eq!(status.read(&mut [0])?, 0);
    for probe in ["file", "socket", "connect", "execve"] {
        let status = Command::new(std::env::current_exe()?)
            .arg(probe)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .env_clear()
            .status()?;
        assert_eq!(status.signal(), Some(31), "{probe} {status}");
    }
    Ok(())
}
#[cfg(not(target_os = "linux"))]
fn main() {}
