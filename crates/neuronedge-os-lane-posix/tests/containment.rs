//! Lane B boundary tests.
#![allow(clippy::unwrap_used)]
use neuronedge_os_lane_posix::*;
#[test]
fn rejects_wasmkernel() {
    for result in [
        validate_backend(PosixVmBackendKind::WasmKernel),
        "wasmkernel".parse::<PosixVmBackendKind>().map(drop),
    ] {
        assert!(matches!(
            result,
            Err(PosixLaneError::UnsupportedOrRejectedBackend(
                "wasmkernel is not an accepted security boundary"
            ))
        ));
    }
}

use firecracker::*;
use neuronedge_os_crypto_fips::FipsHasher;
use neuronedge_os_crypto_traits::Hasher;
use neuronedge_os_types::{SecretRef, Sha256Digest};
use neuronedge_os_types::{SessionId, TenantId};
use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    os::unix::{
        fs::{symlink, PermissionsExt},
        net::UnixListener,
    },
    path::Path,
    thread,
    time::Duration,
};
fn tenant() -> TenantId {
    TenantId::parse(&format!("ten_{}", "1".repeat(32))).unwrap()
}
fn session(n: u8) -> SessionId {
    SessionId::parse(&format!("sess_{n:032x}")).unwrap()
}
struct Checker;
impl KnownSecrets for Checker {
    fn check(&self, b: &[u8]) -> Result<()> {
        neuronedge_os_egress::SecretScrubber::check(b, &[b"actual-password-value"])
            .map_err(|_| PosixLaneError::Denied)
    }
    fn permits(&self, _: &TenantId, s: &SessionId, _: &SecretRef) -> bool {
        s == &session(1)
    }
}
fn images(dir: &Path) -> VmImageSpec {
    let kernel_path = dir.join("vmlinux");
    let rootfs_path = dir.join("disk.img");
    let bytes = vec![0; 4096 * 256];
    fs::write(&kernel_path, &bytes).unwrap();
    fs::write(&rootfs_path, &bytes).unwrap();
    let pin = Sha256Digest::from_bytes(FipsHasher.sha256(&bytes));
    VmImageSpec {
        kernel_path,
        rootfs_path,
        initrd_path: None,
        kernel_sha256: pin,
        rootfs_sha256: pin,
        initrd_sha256: None,
        boot_args: FIRECRACKER_BOOT.into(),
    }
}
fn limits() -> VmLimits {
    VmLimits {
        vcpus: 2,
        memory_mib: 512,
        scratch_mib: 0,
        vsock_port: 5000,
    }
}
#[test]
fn tamper_symlink_and_mode() {
    let dir = tempfile::tempdir().unwrap();
    let spec = images(dir.path());
    spec.validate(&Checker).unwrap();
    for path in [&spec.kernel_path, &spec.rootfs_path] {
        let mut bytes = fs::read(path).unwrap();
        bytes[777] ^= 1;
        fs::write(path, &bytes).unwrap();
        assert!(spec.validate(&Checker).is_err());
        bytes[777] ^= 1;
        fs::write(path, bytes).unwrap();
    }
    fs::remove_file(&spec.kernel_path).unwrap();
    symlink(&spec.rootfs_path, &spec.kernel_path).unwrap();
    assert!(spec.validate(&Checker).is_err());
    let fresh = tempfile::tempdir().unwrap();
    let spec = images(fresh.path());
    fs::set_permissions(&spec.rootfs_path, fs::Permissions::from_mode(0o666)).unwrap();
    assert!(spec.validate(&Checker).is_err());
}
#[test]
fn deny_boot_injection() {
    let dir = tempfile::tempdir().unwrap();
    let mut spec = images(dir.path());
    for flag in [
        "ip=dhcp",
        "nfsroot=/",
        "net.ifnames=0",
        "GITHUB_TOKEN=abc",
        "NE_SECRET_REF_1234",
        "\n",
        "init=/bin/sh",
    ] {
        spec.boot_args = format!("{APPLE_BOOT} {flag}");
        assert!(spec.validate(&Checker).is_err());
    }
}
#[test]
fn secrets_and_paths() {
    let mut w = PosixWorkspaceInput::default();
    for path in [
        "/etc/passwd",
        "../etc/passwd",
        "dir/../x",
        "a//b",
        "./a",
        "a\\b",
    ] {
        w.files = [(path.into(), vec![])].into();
        assert!(w.validate(&tenant(), &session(1), &Checker).is_err());
    }
    w.files = [("a".into(), b"actual-password-value".to_vec())].into();
    assert!(w.validate(&tenant(), &session(1), &Checker).is_err());
    w.files.clear();
    for (key, value) in [
        ("HOME", "actual-password-value"),
        ("GITHUB_TOKEN", "x"),
        ("AWS_SECRET_ACCESS_KEY", "x"),
        ("ANTHROPIC_API_KEY", "x"),
        ("OPENAI_API_KEY", "x"),
        ("PRIVATE_KEY", "x"),
    ] {
        w.env = [(key.into(), value.into())].into();
        assert!(w.validate(&tenant(), &session(1), &Checker).is_err());
    }
    w.env.clear();
    w.args.push("actual-password-value".into());
    assert!(w.validate(&tenant(), &session(1), &Checker).is_err());
    let r = SecretRef::parse(&format!("NE_SECRET_REF_{}", "a".repeat(64))).unwrap();
    w.args = vec![r.as_str().into()];
    assert!(w.validate(&tenant(), &session(1), &Checker).is_err());
    w.egress_placeholders.push(r);
    assert!(w.validate(&tenant(), &session(2), &Checker).is_err());
    w.validate(&tenant(), &session(1), &Checker).unwrap();
}
#[test]
fn frame_bounds_and_duplicate_keys() {
    assert!(read_frame::<GuestEvent>(&u32::MAX.to_be_bytes()[..]).is_err());
    assert!(write_frame(Vec::new(), &"a".repeat(MAX_LANE_B_FRAME_BYTES)).is_err());
    let body =
        br#"{"ExecResult":{"stdout":[],"stderr":[],"duration_ms":0,"exit_code":0,"exit_code":1}}"#;
    let bytes = [&(body.len() as u32).to_be_bytes()[..], body].concat();
    assert!(read_frame::<GuestEvent>(&bytes[..]).is_err());
}
#[test]
fn upstream_puts() {
    let dir = tempfile::tempdir().unwrap();
    let plan = build_plan(&images(dir.path()), limits(), 3, dir.path()).unwrap();
    let socket = dir.path().join("api.sock");
    let server_socket = socket.clone();
    let server = thread::spawn(move || {
        thread::sleep(Duration::from_millis(30));
        let listener = UnixListener::bind(server_socket).unwrap();
        let mut requests = vec![];
        for _ in 0..6 {
            let mut input = BufReader::new(listener.accept().unwrap().0);
            let mut head = String::new();
            input.read_line(&mut head).unwrap();
            let mut size = 0;
            loop {
                let mut line = String::new();
                assert!(input.read_line(&mut line).unwrap() > 0);
                if line == "\r\n" {
                    break;
                }
                if let Some(n) = line.strip_prefix("Content-Length: ") {
                    size = n.trim().parse().unwrap()
                }
            }
            let mut body = vec![0; size];
            input.read_exact(&mut body).unwrap();
            requests.push((
                head,
                serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
            ));
            input
                .get_mut()
                .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                .unwrap();
        }
        requests
    });
    FirecrackerApiClient {
        socket,
        timeout: Duration::from_secs(3),
    }
    .configure(&plan)
    .unwrap();
    let requests = server.join().unwrap();
    assert_eq!(plan.requests().len(), 6);
    for ((head, _), path) in requests.iter().zip([
        "/machine-config",
        "/boot-source",
        "/drives/rootfs",
        "/entropy",
        "/vsock",
        "/actions",
    ]) {
        assert_eq!(head, &format!("PUT {path} HTTP/1.1\r\n"));
        assert!(!head.contains("network-interfaces"));
    }
    assert_eq!(
        requests[0].1,
        serde_json::json!({"vcpu_count":2,"mem_size_mib":512,"smt":false,"track_dirty_pages":false})
    );
    assert_eq!(requests[2].1["is_read_only"], true);
    assert_eq!(requests[3].1, serde_json::json!({}));
    assert_eq!(requests[5].1["action_type"], "InstanceStart");
}
#[test]
fn api_denies_redirect_and_timeout() {
    for slow in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let plan = build_plan(&images(dir.path()), limits(), 3, dir.path()).unwrap();
        let socket = dir.path().join("api.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let server = thread::spawn(move || {
            let mut s = listener.accept().unwrap().0;
            let mut buf = [0; 1024];
            let _ = s.read(&mut buf);
            if slow {
                thread::sleep(Duration::from_millis(150))
            } else {
                s.write_all(b"HTTP/1.1 302 Found\r\n\r\n").unwrap()
            }
        });
        assert!(FirecrackerApiClient {
            socket,
            timeout: Duration::from_millis(50)
        }
        .configure(&plan)
        .is_err());
        server.join().unwrap();
    }
}
#[test]
fn scratch_bounds() {
    let dir = tempfile::tempdir().unwrap();
    let img = images(dir.path());
    let mut l = limits();
    l.scratch_mib = 256;
    assert_eq!(
        build_plan(&img, l, 3, dir.path()).unwrap().requests()[3].0,
        "/drives/scratch"
    );
    l.scratch_mib = 257;
    assert!(build_plan(&img, l, 3, dir.path()).is_err());
    assert!(build_plan(&img, limits(), 2, dir.path()).is_err());
}
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[test]
fn live_apple_validation() {
    use apple_vz::*;
    let dir = tempfile::tempdir().unwrap();
    let helper = dir.path().join("helper");
    AppleVzHelperBuilder::compile_and_sign(&helper).unwrap();
    let mut img = images(dir.path());
    img.boot_args = APPLE_BOOT.into();
    let mut cfg = AppleVzBackend::configuration(&img, limits(), dir.path(), 5000).unwrap();
    let path = dir.path().join("config.json");
    let check = |cfg: &serde_json::Value| {
        fs::write(&path, serde_json::to_vec(cfg).unwrap()).unwrap();
        std::process::Command::new(&helper)
            .env_clear()
            .args(["--check-config", "--config"])
            .arg(&path)
            .args(["--timeout-ms", "5000"])
            .output()
            .unwrap()
    };
    let out = check(&cfg);
    assert!(out.status.success(), "{:?}", out);
    let result: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        result,
        serde_json::json!({"status":"ok","network_devices":0,"socket_devices":1,"cpu_count":2,"memory_bytes":536870912})
    );
    let signed = std::process::Command::new("/usr/bin/codesign")
        .args(["-dv", "--verbose=4"])
        .arg(&helper)
        .output()
        .unwrap();
    assert!(signed.status.success() && String::from_utf8_lossy(&signed.stderr).contains("runtime"));
    let link = dir.path().join("alias");
    symlink(&path, &link).unwrap();
    for (target, args) in [
        (&link, vec!["--timeout-ms", "5000"]),
        (&path, vec![]),
        (&path, vec!["--timeout-ms", "5001"]),
    ] {
        let out = std::process::Command::new(&helper)
            .args(["--check-config", "--config"])
            .arg(target)
            .args(args)
            .output()
            .unwrap();
        assert!(!out.status.success());
    }
    for (field, value) in [
        ("unknown", serde_json::json!(false)),
        ("timeout_ms", serde_json::json!(0)),
        ("oversize", serde_json::json!("x".repeat(65536))),
    ] {
        let mut bad = cfg.clone();
        bad[field] = value;
        assert!(!check(&bad).status.success());
    }
    cfg["network_devices"] = 1.into();
    assert!(!check(&cfg).status.success());
}

#[test]
fn denies_file_aliases_keys_and_excess_size() {
    for files in [
        [("a".into(), vec![]), ("a/b".into(), vec![])].into(),
        [("env".into(), b"GITHUB_TOKEN=unregistered".to_vec())].into(),
        [("large".into(), vec![0; 256 * 1024 + 1])].into(),
    ] {
        let w = PosixWorkspaceInput {
            files,
            ..Default::default()
        };
        assert!(w.validate(&tenant(), &session(1), &Checker).is_err());
    }
}
#[test]
fn initrd_requires_matching_pin() {
    let dir = tempfile::tempdir().unwrap();
    let mut spec = images(dir.path());
    spec.initrd_path = Some(spec.kernel_path.clone());
    assert!(spec.validate(&Checker).is_err());
    spec.initrd_sha256 = Some(spec.kernel_sha256);
    spec.validate(&Checker).unwrap();
    spec.initrd_sha256 = Some(Sha256Digest::from_bytes([9; 32]));
    assert!(spec.validate(&Checker).is_err());
}

#[test]
fn rejects_unregistered_credentials() {
    for raw in [
        "-----BEGIN RSA PRIVATE KEY-----",
        "DB_PASSWORD=x",
        "ghp_abcdefghij1234",
        "github_pat_abcdefghij1234",
        "sk-abcdefghij1234",
        "AKIAIOSFODNN7EXAMPLE",
        "xoxb-abcdefghij1234",
    ] {
        let mut w = PosixWorkspaceInput::default();
        w.files.insert("config".into(), raw.as_bytes().to_vec());
        assert!(
            w.validate(&tenant(), &session(1), &Checker).is_err(),
            "{raw}"
        );
    }
    // Ordinary source code mentioning task-runtime / disk-image / numeric token caps must pass.
    let mut benign = PosixWorkspaceInput::default();
    benign.files.insert(
        "src/config.rs".into(),
        b"const CRATE: &str = \"task-runtime\";\nconst IMG: &str = \"disk-image\";\nmax_tokens = 100;\n"
            .to_vec(),
    );
    assert!(benign.validate(&tenant(), &session(1), &Checker).is_ok());
    for flag in ["--password", "--token", "--secret", "--api-key"] {
        let w = PosixWorkspaceInput {
            args: vec![flag.into(), "value".into()],
            ..Default::default()
        };
        assert!(w.validate(&tenant(), &session(1), &Checker).is_err());
    }
}

#[test]
fn production_requires_valid_jailer() {
    let dir = tempfile::tempdir().unwrap();
    let images = images(dir.path());
    let pin = images.kernel_sha256;
    let mut cfg = FirecrackerConfig {
        binary: "/firecracker".into(),
        binary_sha256: pin,
        jailer: None,
        allow_unjailed_dev: false,
        images,
        limits: limits(),
        guest_cid: 3,
    };
    assert!(cfg.validate_jail().is_err());
    cfg.allow_unjailed_dev = true;
    cfg.validate_jail().unwrap();
    cfg.jailer = Some(FirecrackerJailerConfig {
        jailer_bin: "/jailer".into(),
        jailer_sha256: pin,
        uid: 0,
        gid: 1001,
        chroot_base_dir: "/srv/jailer".into(),
        netns_path: "/run/netns/empty".into(),
        cgroup_version: 2,
    });
    assert!(cfg.validate_jail().is_err());
    cfg.jailer.as_mut().unwrap().uid = 1001;
    cfg.allow_unjailed_dev = false;
    cfg.validate_jail().unwrap();
}
