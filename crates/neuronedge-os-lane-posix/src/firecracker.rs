//! Firecracker API. The request list is closed and has no network device.
use crate::*;
use serde_json::{json, Value};
use socket2::{Domain, SockAddr, Socket, Type};
use std::{
    io::{Read, Write},
    os::unix::net::{UnixListener, UnixStream},
    path::{Path, PathBuf},
    process::Command,
    time::{Duration, Instant},
};

/// Ordered PUT operations. Only the builder can construct this sequence.
#[derive(Debug)]
pub struct FirecrackerPlan(Vec<(&'static str, Value)>);
impl FirecrackerPlan {
    /// Inspect the request targets and bodies.
    pub fn requests(&self) -> &[(&'static str, Value)] {
        &self.0
    }
}
/// Construct the exact configuration for an already pinned image set.
pub fn build_plan(
    images: &VmImageSpec,
    limits: VmLimits,
    guest_cid: u32,
    dir: &Path,
) -> Result<FirecrackerPlan> {
    limits.check()?;
    if guest_cid < 3
        || guest_cid == u32::MAX
        || images.boot_args != FIRECRACKER_BOOT
        || images.initrd_path.is_some() != images.initrd_sha256.is_some()
    {
        return Err(Denied);
    }
    let text = |p: &Path| {
        p.to_str()
            .filter(|_| p.is_absolute())
            .map(str::to_owned)
            .ok_or(Denied)
    };
    let mut boot =
        json!({"kernel_image_path":text(&images.kernel_path)?,"boot_args":images.boot_args});
    if let Some(p) = &images.initrd_path {
        boot["initrd_path"] = Value::String(text(p)?)
    }
    let mut list = vec![
        (
            "/machine-config",
            json!({"vcpu_count":limits.vcpus,"mem_size_mib":limits.memory_mib,"smt":false,"track_dirty_pages":false}),
        ),
        ("/boot-source", boot),
        (
            "/drives/rootfs",
            json!({"drive_id":"rootfs","path_on_host":text(&images.rootfs_path)?,"is_root_device":true,"is_read_only":true}),
        ),
    ];
    if limits.scratch_mib > 0 {
        list.push((
            "/drives/scratch",
            json!({
                "drive_id":"scratch",
                "path_on_host":text(&dir.join("scratch"))?,
                "is_root_device":false,
                "is_read_only":false
            }),
        ));
    }
    list.push(("/entropy", json!({})));
    list.push((
        "/vsock",
        json!({"guest_cid":guest_cid,"uds_path":text(&dir.join("vsock"))?}),
    ));
    list.push(("/actions", json!({"action_type":"InstanceStart"})));
    Ok(FirecrackerPlan(list))
}

/// Bounded HTTP/1.1 over a private Unix socket.
#[derive(Debug)]
pub struct FirecrackerApiClient {
    /// API socket inside the execution directory.
    pub socket: PathBuf,
    /// Total time for all requests.
    pub timeout: Duration,
}
impl FirecrackerApiClient {
    /// Require a complete HTTP 204 response to every PUT. Retry only before sending bytes.
    pub fn configure(&self, plan: &FirecrackerPlan) -> Result<()> {
        let deadline = Instant::now().checked_add(self.timeout).ok_or(Stopped)?;
        let left = || {
            deadline
                .checked_duration_since(Instant::now())
                .filter(|d| !d.is_zero())
                .ok_or(Stopped)
        };
        for (path, value) in plan.requests() {
            left()?;
            // A full accept queue must not block the watchdog or the API client.
            let fd = loop {
                left()?;
                let fd = Socket::new(Domain::UNIX, Type::STREAM, None)?;
                fd.set_nonblocking(true)?;
                match fd.connect(&SockAddr::unix(&self.socket)?) {
                    Ok(()) => break fd,
                    Err(err)
                        if matches!(
                            err.kind(),
                            std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::NotFound
                        ) =>
                    {
                        std::thread::sleep(left()?.min(Duration::from_millis(5)))
                    }
                    Err(err) => return Err(err.into()),
                }
            };
            let mut s = UnixStream::from(fd);
            let body = encode(value)?;
            let mut request=format!(
                "PUT {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            ).into_bytes();
            request.extend(body);
            let mut pending = request.as_slice();
            while !pending.is_empty() {
                left()?;
                match s.write(pending) {
                    Ok(0) => return Err(Protocol),
                    Ok(n) => pending = &pending[n..],
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(1))
                    }
                    Err(err) => return Err(err.into()),
                }
            }
            let mut response = Vec::new();
            while !response.ends_with(b"\r\n\r\n") {
                if response.len() >= 8192 {
                    return Err(Protocol);
                }
                left()?;
                let mut byte = [0];
                match s.read_exact(&mut byte) {
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(1));
                        continue;
                    }
                    result => result?,
                }
                response.push(byte[0]);
            }
            let mut lines = std::str::from_utf8(&response)
                .map_err(|_| Protocol)?
                .split("\r\n");
            if !lines.next().is_some_and(|l| l.starts_with("HTTP/1.1 204 ")) {
                return Err(Protocol);
            }
            for line in lines.take_while(|l| !l.is_empty()) {
                let (key, v) = line.split_once(':').ok_or(Protocol)?;
                if key.eq_ignore_ascii_case("transfer-encoding")
                    || key.eq_ignore_ascii_case("content-length") && v.trim() != "0"
                {
                    return Err(Protocol);
                }
            }
        }
        Ok(())
    }
}
/// Trusted Linux jail configuration.
#[derive(Debug)]
pub struct FirecrackerJailerConfig {
    /// Upstream jailer.
    pub jailer_bin: PathBuf,
    /// Jailer binary pin.
    pub jailer_sha256: neuronedge_os_types::Sha256Digest,
    /// Dedicated unprivileged user.
    pub uid: u32,
    /// Dedicated unprivileged group.
    pub gid: u32,
    /// Trusted parent for private execution trees.
    pub chroot_base_dir: PathBuf,
    /// Pre-provisioned empty network namespace.
    pub netns_path: PathBuf,
    /// Linux hierarchy version, 1 or 2.
    pub cgroup_version: u8,
}
/// Linux x86-64 VMM driver.
#[derive(Debug)]
pub struct FirecrackerConfig {
    /// VMM binary pin.
    pub binary_sha256: neuronedge_os_types::Sha256Digest,
    /// Required in production.
    pub jailer: Option<FirecrackerJailerConfig>,
    /// Explicit opt-in for local development only.
    pub allow_unjailed_dev: bool,
    /// Trusted absolute executable path.
    pub binary: PathBuf,
    /// Pinned boot media.
    pub images: VmImageSpec,
    /// Resource bounds.
    pub limits: VmLimits,
    /// Guest context identifier.
    pub guest_cid: u32,
}
/// Launch configuration and driver.
pub type FirecrackerBackend = FirecrackerConfig;
impl FirecrackerConfig {
    /// Check production isolation settings before any staging.
    pub fn validate_jail(&self) -> Result<()> {
        match &self.jailer {
            Some(j)
                if !matches!(j.uid, 0 | u32::MAX)
                    && !matches!(j.gid, 0 | u32::MAX)
                    && matches!(j.cgroup_version, 1 | 2)
                    && j.netns_path.is_absolute()
                    && j.chroot_base_dir.is_absolute()
                    && j.jailer_bin.is_absolute() =>
            {
                Ok(())
            }
            None if self.allow_unjailed_dev => Ok(()),
            _ => Err(Denied),
        }
    }
}
impl PosixVmDriver for FirecrackerBackend {
    fn kind(&self) -> PosixVmBackendKind {
        PosixVmBackendKind::FirecrackerLinux
    }
    fn launch(&self, e: &Execution, secrets: &dyn KnownSecrets) -> Result<UnixStream> {
        validate_backend(PosixVmBackendKind::FirecrackerLinux)?;
        self.validate_jail()?;
        self.limits.check()?;
        let vmm = executable(e, &self.binary, "firecracker", self.binary_sha256)?;
        let (dir, mut cmd) = if let Some(j) = &self.jailer {
            let jailer = executable(e, &j.jailer_bin, "jailer", j.jailer_sha256)?;
            let base = e.jail_dir(&j.chroot_base_dir)?;
            let id = base.file_name().ok_or(Denied)?;
            let root = base.join("firecracker").join(id).join("root");
            let mut cmd = Command::new(jailer);
            let memory = (u64::from(self.limits.memory_mib) + 256) << 20;
            let key = if j.cgroup_version == 2 {
                "memory.max"
            } else {
                "memory.limit_in_bytes"
            };
            cmd.arg("--id")
                .arg(id)
                .arg("--exec-file")
                .arg(&vmm)
                .arg("--uid")
                .arg(j.uid.to_string())
                .arg("--gid")
                .arg(j.gid.to_string())
                .arg("--chroot-base-dir")
                .arg(&base)
                .arg("--netns")
                .arg(&j.netns_path)
                .arg("--cgroup-version")
                .arg(j.cgroup_version.to_string())
                .arg("--cgroup")
                .arg(format!("{key}={memory}"))
                .args(["--", "--api-sock", "/api.sock"]);
            (root, cmd)
        } else {
            let mut cmd = Command::new(vmm);
            cmd.arg("--api-sock").arg(e.dir().join("api.sock"));
            (e.dir().to_owned(), cmd)
        };
        let mut staged = self
            .images
            .stage(Some(e), &dir, FIRECRACKER_BOOT, secrets)?;
        if self.limits.scratch_mib > 0 {
            e.scratch_in(&dir, self.limits.scratch_mib)?;
        }
        let vsock = dir.join(format!("vsock_{}", self.limits.vsock_port));
        let listener = UnixListener::bind(&vsock)?;
        let socket = dir.join("api.sock");
        let guest_dir = if let Some(j) = &self.jailer {
            for path in [&staged.kernel_path, &staged.rootfs_path, &vsock]
                .into_iter()
                .chain(staged.initrd_path.iter())
                .chain(
                    (self.limits.scratch_mib > 0)
                        .then(|| dir.join("scratch"))
                        .iter(),
                )
            {
                std::os::unix::fs::chown(path, Some(j.uid), Some(j.gid))?;
            }
            staged.kernel_path = "/kernel".into();
            staged.rootfs_path = "/rootfs".into();
            staged.initrd_path = staged.initrd_path.map(|_| "/initrd".into());
            Path::new("/")
        } else {
            &dir
        };
        let plan = build_plan(&staged, self.limits, self.guest_cid, guest_dir)?;
        e.spawn(&mut cmd)?;
        FirecrackerApiClient {
            socket,
            timeout: e.remaining()?.min(Duration::from_secs(10)),
        }
        .configure(&plan)?;
        e.accept(listener)
    }
}
