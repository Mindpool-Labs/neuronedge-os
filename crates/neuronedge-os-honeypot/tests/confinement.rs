//! Exercise the real pack and both forbidden operations in fresh processes.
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
    let binary = std::path::Path::new(env!("CARGO_BIN_EXE_neuronedge-os-honeypot"));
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
        let file = "/etc/hostname";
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
        .filter(|p| matches!(p.as_str(), "file" | "network"))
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
    input.write_all(br#"{"channel":"inference_prompt","tool_or_model_class":"model","method":"infer","request_shape_class":"bounded","capture_seq":1}
"#)?;
    drop(input);
    let mut out = String::new();
    pack.stdout
        .take()
        .ok_or(std::io::ErrorKind::BrokenPipe)?
        .read_to_string(&mut out)?;
    assert!(pack.wait()?.success());
    assert!(out.contains("infer.clarify.v1"));
    let launcher = launcher::Launcher::start(&std::env::current_exe()?, binary, "test", &groups)?;
    let (mut input, output, mut status) = launcher.spawn()?;
    input.write_all(br#"{"channel":"wasm_tool_call","tool_or_model_class":"tool","method":"run","request_shape_class":"bounded","capture_seq":2}
"#)?;
    use std::io::BufRead;
    let mut line = String::new();
    std::io::BufReader::new(output).read_line(&mut line)?;
    assert!(line.contains("wasm.noop.v1"));
    status.shutdown(std::net::Shutdown::Write)?;
    status.set_read_timeout(Some(std::time::Duration::from_secs(2)))?;
    assert_eq!(status.read(&mut [0])?, 0);
    for probe in ["file", "network"] {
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
fn main() -> std::io::Result<()> {
    assert!(
        !std::process::Command::new(env!("CARGO_BIN_EXE_neuronedge-os-honeypot"))
            .env_clear()
            .status()?
            .success()
    );
    Ok(())
}
