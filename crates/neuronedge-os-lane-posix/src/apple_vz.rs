//! Apple silicon helper build and launch.
use crate::*;
use serde_json::{json, Value};
use std::{
    fs,
    os::unix::net::{UnixListener, UnixStream},
    path::{Path, PathBuf},
    process::Command,
};

/// Build only from embedded sources into a fresh output path.
#[derive(Debug)]
pub struct AppleVzHelperBuilder;
impl AppleVzHelperBuilder {
    /// Compile and ad-hoc sign the helper without a shell.
    pub fn compile_and_sign(output_bin: &Path) -> Result<()> {
        if !cfg!(all(target_os = "macos", target_arch = "aarch64"))
            || !output_bin.is_absolute()
            || output_bin.file_name().is_none()
        {
            return Err(Denied);
        }
        let parent = output_bin.parent().ok_or(Denied)?;
        if !parent.is_dir()
            || parent.is_symlink()
            || output_bin.try_exists()?
            || output_bin.is_symlink()
        {
            return Err(Denied);
        }
        let temp = tempfile::Builder::new().tempdir_in(parent)?;
        let src = temp.path().join("neuronedge-os-vz-helper.swift");
        let ent = temp.path().join("entitlements.plist");
        fs::write(&src, include_str!("../swift/neuronedge-os-vz-helper.swift"))?;
        fs::write(&ent, include_str!("../swift/entitlements.plist"))?;
        let bin = temp.path().join("helper");
        if !Command::new("/usr/bin/swiftc")
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("TMPDIR", temp.path())
            .args(["-O", "-module-cache-path"])
            .arg(temp.path().join("cache"))
            .arg(src)
            .args(["-framework", "Virtualization", "-o"])
            .arg(&bin)
            .status()?
            .success()
        {
            return Err(Denied);
        }
        if !Command::new("/usr/bin/codesign")
            .env_clear()
            .args([
                "--force",
                "--options",
                "runtime",
                "--sign",
                "-",
                "--entitlements",
            ])
            .arg(ent)
            .arg(&bin)
            .status()?
            .success()
        {
            return Err(Denied);
        }
        fs::hard_link(bin, output_bin)?;
        Ok(())
    }
}
/// Apple Linux VM with a single virtio socket.
#[derive(Debug)]
pub struct AppleVzConfig {
    /// Pin of the signed helper.
    pub binary_sha256: neuronedge_os_types::Sha256Digest,
    /// Trusted signed helper.
    pub binary: PathBuf,
    /// Pinned boot media.
    pub images: VmImageSpec,
    /// CPU, memory and socket limits.
    pub limits: VmLimits,
}
/// Launch configuration and driver.
pub type AppleVzBackend = AppleVzConfig;
impl AppleVzBackend {
    /// Produce exactly the helper's configuration format.
    pub fn configuration(
        images: &VmImageSpec,
        limits: VmLimits,
        dir: &Path,
        timeout_ms: u64,
    ) -> Result<Value> {
        limits.check()?;
        if !(1..=3600000).contains(&timeout_ms)
            || images.boot_args != APPLE_BOOT
            || limits.scratch_mib != 0
            || images.initrd_path.is_some() != images.initrd_sha256.is_some()
        {
            return Err(Denied);
        }
        let uds = dir.join("agent.sock");
        for p in [&images.kernel_path, &images.rootfs_path, &uds]
            .into_iter()
            .chain(images.initrd_path.iter())
        {
            if !p.is_absolute() || p.to_str().is_none() {
                return Err(Denied);
            }
        }
        Ok(json!({
            "cpu_count": limits.vcpus,"timeout_ms":timeout_ms,
            "memory_bytes": u64::from(limits.memory_mib) << 20,
            "network_devices": 0,
            "socket_devices": 1,
            "vsock_port": limits.vsock_port,
            "vsock_uds_path": uds,
            "kernel_path": images.kernel_path,
            "initrd_path": images.initrd_path,
            "rootfs_path": images.rootfs_path,
            "boot_args": images.boot_args
        }))
    }
}
impl PosixVmDriver for AppleVzBackend {
    fn kind(&self) -> PosixVmBackendKind {
        PosixVmBackendKind::AppleVirtualizationMacOs
    }
    fn launch(&self, e: &Execution, secrets: &dyn KnownSecrets) -> Result<UnixStream> {
        validate_backend(PosixVmBackendKind::AppleVirtualizationMacOs)?;
        let program = executable(e, &self.binary, "helper", self.binary_sha256)?;
        let images = self.images.stage(Some(e), e.dir(), APPLE_BOOT, secrets)?;
        let timeout = e.remaining()?.as_millis() as u64;
        let config = Self::configuration(&images, self.limits, e.dir(), timeout)?;
        let path = e.dir().join("config.json");
        fs::write(&path, encode(&config)?)?;
        let listener = UnixListener::bind(e.dir().join("agent.sock"))?;
        e.spawn(
            Command::new(program)
                .args(["--run", "--config"])
                .arg(path)
                .arg("--timeout-ms")
                .arg(timeout.to_string()),
        )?;
        e.accept(listener)
    }
}
