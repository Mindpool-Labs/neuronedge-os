use crate::*;
use neuronedge_os_crypto_fips::FipsStreamingHasher;
use neuronedge_os_crypto_traits::StreamingHasher;
use neuronedge_os_types::{SecretRef, Sha256Digest};
use neuronedge_os_types::{SessionId, TenantId};
use rustix::fs::{open, Mode, OFlags};
use std::{
    collections::BTreeMap,
    fs::{File, Permissions},
    io::{Read, Write},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};

/// Exact Apple kernel command line.
pub const APPLE_BOOT: &str = "console=hvc0 reboot=k panic=1";
/// Exact Firecracker command line.
pub const FIRECRACKER_BOOT: &str = "console=ttyS0 reboot=k panic=1 pci=off";

/// Trusted daemon adapter for the current session's live vault entries.
pub trait KnownSecrets: Sync {
    /// Reject raw or encoded credential echoes. Fail closed on lookup error.
    fn check(&self, bytes: &[u8]) -> Result<()>;
    /// Confirm the vault binding for this session.
    fn permits(&self, tenant: &TenantId, session: &SessionId, reference: &SecretRef) -> bool;
}

/// Immutable image pins supplied by the daemon.
#[derive(Debug, Clone)]
pub struct VmImageSpec {
    /// Linux kernel.
    pub kernel_path: PathBuf,
    /// Optional initial RAM disk.
    pub initrd_path: Option<PathBuf>,
    /// Root disk.
    pub rootfs_path: PathBuf,
    /// Kernel pin.
    pub kernel_sha256: Sha256Digest,
    /// Required exactly when an initrd is present.
    pub initrd_sha256: Option<Sha256Digest>,
    /// Root disk pin.
    pub rootfs_sha256: Sha256Digest,
    /// Exact backend command line.
    pub boot_args: String,
}

pub(crate) fn executable(
    e: &Execution,
    path: &Path,
    name: &str,
    pin: Sha256Digest,
) -> Result<PathBuf> {
    if !path.is_absolute() {
        return Err(Denied);
    }
    let dest = e.dir().join(name);
    snapshot(Some(e), path, &dest, pin, 256 << 20)?;
    std::fs::set_permissions(&dest, Permissions::from_mode(0o500))?;
    Ok(dest)
}

fn snapshot(
    e: Option<&Execution>,
    path: &Path,
    dest: &Path,
    pin: Sha256Digest,
    max: u64,
) -> Result<()> {
    if let Some(e) = e {
        e.check()?;
    }
    let fd = open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
    )
    .map_err(std::io::Error::from)?;
    let mut file = File::from(fd);
    let meta = file.metadata()?;
    if !meta.is_file() || meta.permissions().mode() & 2 != 0 || !(1..=max).contains(&meta.len()) {
        return Err(Denied);
    }
    let mut out = File::create_new(dest)?;
    let mut hash = FipsStreamingHasher::new();
    let mut buf = [0; 65536];
    let mut total = 0;
    loop {
        if let Some(e) = e {
            e.check()?;
        }
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total += n as u64;
        if total > meta.len() {
            return Err(Denied);
        }
        if let Some(e) = e {
            e.reserve_bytes(n as u64)?;
        }
        hash.update(&buf[..n]);
        out.write_all(&buf[..n])?;
    }
    if total != meta.len() || Sha256Digest::from_bytes(hash.finalize()) != pin {
        return Err(Denied);
    }
    out.set_permissions(Permissions::from_mode(0o400))?;
    Ok(())
}
impl VmImageSpec {
    pub(crate) fn stage(
        &self,
        e: Option<&Execution>,
        dir: &Path,
        boot: &str,
        secrets: &dyn KnownSecrets,
    ) -> Result<Self> {
        if self.boot_args != boot {
            return Err(Denied);
        }
        secrets.check(self.boot_args.as_bytes())?;
        let mut staged = self.clone();
        staged.kernel_path = dir.join("kernel");
        staged.rootfs_path = dir.join("rootfs");
        snapshot(
            e,
            &self.kernel_path,
            &staged.kernel_path,
            self.kernel_sha256,
            512 << 20,
        )?;
        staged.initrd_path = match (&self.initrd_path, self.initrd_sha256) {
            (Some(p), Some(pin)) => {
                let dest = dir.join("initrd");
                snapshot(e, p, &dest, pin, 512 << 20)?;
                Some(dest)
            }
            (None, None) => None,
            _ => return Err(Denied),
        };
        snapshot(
            e,
            &self.rootfs_path,
            &staged.rootfs_path,
            self.rootfs_sha256,
            16_u64 << 30,
        )?;
        Ok(staged)
    }
    /// Check the pins in an isolated temporary directory. Launch repeats this
    /// operation and boots only the private copies made during that launch.
    pub fn validate(&self, secrets: &dyn KnownSecrets) -> Result<()> {
        if !matches!(self.boot_args.as_str(), APPLE_BOOT | FIRECRACKER_BOOT) {
            return Err(Denied);
        }
        let dir = private_dir()?;
        self.stage(None, dir.path(), &self.boot_args, secrets)
            .map(drop)
    }
}

/// Guest input consists only of regular file bytes. No host paths or link types.
#[derive(Default)]
pub struct PosixWorkspaceInput {
    /// Allowlisted executable.
    pub command: PosixToolCommand,
    /// Arguments without shell interpolation.
    pub args: Vec<String>,
    /// Explicit environment.
    pub env: BTreeMap<String, String>,
    /// Relative, canonical names and contents.
    pub files: BTreeMap<String, Vec<u8>>,
    /// Vault references authorized for this execution.
    pub egress_placeholders: Vec<SecretRef>,
}
impl std::fmt::Debug for PosixWorkspaceInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PosixWorkspaceInput([redacted])")
    }
}
pub(crate) fn sensitive(key: &str) -> bool {
    let upper = key.to_ascii_uppercase().replace('-', "_");
    [
        "SECRET",
        "TOKEN",
        "API_KEY",
        "APIKEY",
        "PRIVATE_KEY",
        "PASSWORD",
        "CREDENTIAL",
        "AUTHORIZATION",
        "ACCESS_KEY",
        "COOKIE",
    ]
    .iter()
    .any(|k| upper.contains(k))
}
impl PosixWorkspaceInput {
    /// Check all names, byte payloads and vault bindings before launch.
    pub fn validate(
        &self,
        tenant: &TenantId,
        session: &SessionId,
        secrets: &dyn KnownSecrets,
    ) -> Result<()> {
        if self.files.len() > 128
            || self.env.len() > 128
            || self.args.len() > 256
            || self.egress_placeholders.len() > 64
        {
            return Err(Denied);
        }
        for r in &self.egress_placeholders {
            if !secrets.permits(tenant, session, r) {
                return Err(Denied);
            }
            secrets.check(r.as_str().as_bytes())?;
        }
        let mut remaining = MAX_LANE_B_FRAME_BYTES;
        let mut check = |b: &[u8]| -> Result<()> {
            remaining = remaining.checked_sub(b.len()).ok_or(Denied)?;
            secrets.check(b)?;
            let upper = b.to_ascii_uppercase();
            for key in [
                "AWS_SECRET_ACCESS_KEY",
                "AWS_ACCESS_KEY_ID",
                "GITHUB_TOKEN",
                "OPENAI_API_KEY",
                "ANTHROPIC_API_KEY",
                "PRIVATE_KEY",
            ] {
                if upper.windows(key.len()).any(|part| part == key.as_bytes()) {
                    return Err(Denied);
                }
            }
            let raw = String::from_utf8_lossy(b);
            if has_secret_token_prefix(raw.as_bytes())
                || raw.lines().any(|l| {
                    l.split_once("-----BEGIN ")
                        .is_some_and(|(_, tail)| tail.contains("PRIVATE KEY-----"))
                })
            {
                return Err(Denied);
            }
            let prefix = b"NE_SECRET_REF_";
            let mut rest = b;
            while let Some(i) = rest.windows(prefix.len()).position(|w| w == prefix) {
                let tail = &rest[i + prefix.len()..];
                let n = tail
                    .iter()
                    .take_while(|c| c.is_ascii_alphanumeric() || **c == b'_')
                    .count();
                let reference = &rest[i..i + prefix.len() + n];
                if !self
                    .egress_placeholders
                    .iter()
                    .any(|r| r.as_str().as_bytes() == reference)
                {
                    return Err(Denied);
                }
                rest = &tail[n..];
            }
            Ok(())
        };
        for arg in &self.args {
            if matches!(
                arg.to_ascii_lowercase().as_str(),
                "--password" | "--token" | "--secret" | "--api-key"
            ) || arg.contains('\0')
                || arg.split_once('=').is_some_and(|(k, _)| sensitive(k))
            {
                return Err(Denied);
            }
            check(arg.as_bytes())?;
        }
        for (k, v) in &self.env {
            if sensitive(k)
                || k.is_empty()
                || !k.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
                || v.contains('\0')
            {
                return Err(Denied);
            }
            check(k.as_bytes())?;
            check(v.as_bytes())?;
        }
        for (p, data) in &self.files {
            if p.len() > 1024
                || p.contains(['\\', ':'])
                || p.chars().any(char::is_control)
                || p.split('/')
                    .any(|s| matches!(s, "" | "." | "..") || s.len() > 255)
                || p.match_indices('/')
                    .any(|(i, _)| self.files.contains_key(&p[..i]))
                || data.len() > 256 * 1024
            {
                return Err(Denied);
            }
            check(p.as_bytes())?;
            check(data)?;
            if String::from_utf8_lossy(data)
                .lines()
                .any(has_sensitive_literal_assignment)
            {
                return Err(Denied);
            }
        }
        Ok(())
    }
}

fn has_secret_token_prefix(data: &[u8]) -> bool {
    for prefix in [
        b"ghp_".as_slice(),
        b"gho_",
        b"ghs_",
        b"github_pat_",
        b"sk-",
        b"AKIA",
        b"ASIA",
        b"xoxb-",
        b"xoxp-",
    ] {
        let mut pos = 0;
        while let Some(rel) = data[pos..].windows(prefix.len()).position(|w| w == prefix) {
            let start = pos + rel;
            let boundary_ok = start == 0
                || !data
                    .get(start - 1)
                    .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_');
            let suffix_start = start + prefix.len();
            let mut end = suffix_start;
            while data
                .get(end)
                .is_some_and(|b| b.is_ascii_alphanumeric() || b"_-+/=.".contains(b))
            {
                end += 1;
            }
            if boundary_ok && end - suffix_start >= 10 {
                return true;
            }
            pos = suffix_start;
        }
    }
    false
}

fn has_sensitive_literal_assignment(line: &str) -> bool {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("//") {
        return false;
    }
    let Some((raw_key, raw_val)) = trimmed.split_once('=').or_else(|| trimmed.split_once(':'))
    else {
        return false;
    };
    let key = raw_key
        .trim()
        .trim_matches(|c| matches!(c, '"' | '\''))
        .trim();
    if key.is_empty() || key.contains(char::is_whitespace) || !sensitive(key) {
        return false;
    }
    let val = raw_val
        .trim()
        .trim_end_matches([',', ';'])
        .trim()
        .trim_matches(|c| matches!(c, '"' | '\''));
    let env_style_upper = key.bytes().any(|b| b.is_ascii_uppercase())
        && key
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_');
    let min_len = if env_style_upper { 1 } else { 6 };
    if val.len() < min_len
        || val.starts_with("NE_SECRET_REF_")
        || val
            .bytes()
            .all(|b| b.is_ascii_digit() || b == b'_' || b == b'.')
        || matches!(
            val.to_ascii_lowercase().as_str(),
            "true" | "false" | "null" | "none" | "string" | "option" | "usize" | "u64" | "bool"
        )
    {
        return false;
    }
    // Reject obvious code expressions rather than literal credentials.
    !val.contains("()") && !val.contains("::") && !val.starts_with('&')
}

/// Sweep orphaned `neuronedge-os-lane-b-*` ephemeral directories left behind after an abrupt daemon crash.
///
/// Any `scratch.img` file inside a stale directory is zeroed before removal.
pub fn sweep_stale_ephemeral_dirs(base_dir: &std::path::Path) -> Result<usize> {
    let mut swept = 0usize;
    let entries = match std::fs::read_dir(base_dir) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(e.into()),
    };
    for entry in entries {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !name_str.starts_with("neuronedge-os-lane-b-") {
            continue;
        }
        let path = entry.path();
        if std::fs::symlink_metadata(&path)?.is_dir() {
            let scratch = path.join("scratch.img");
            if let Ok(meta) = std::fs::symlink_metadata(&scratch) {
                if meta.is_file() {
                    if let Ok(mut f) = std::fs::OpenOptions::new().write(true).open(&scratch) {
                        use std::io::Write;
                        let zeros = [0u8; 4096];
                        let mut rem = meta.len();
                        while rem > 0 {
                            let n = (rem as usize).min(zeros.len());
                            if f.write_all(&zeros[..n]).is_err() {
                                break;
                            }
                            rem -= n as u64;
                        }
                        let _ = f.sync_all();
                    }
                    let _ = std::fs::remove_file(&scratch);
                }
            }
            if std::fs::remove_dir_all(&path).is_ok() {
                swept += 1;
            }
        }
    }
    Ok(swept)
}

#[cfg(test)]
mod tests {
    use super::*;
    use neuronedge_os_crypto_fips::FipsHasher;
    use neuronedge_os_crypto_traits::Hasher;

    #[test]
    fn ordinary_code_passes_secret_screen_while_real_literals_fail() {
        assert!(!has_secret_token_prefix(b"task-runtime and disk-image"));
        let synthetic_token = [b"key=sk-".as_slice(), b"1234567890abcdef"].concat();
        assert!(has_secret_token_prefix(&synthetic_token));
        assert!(!has_sensitive_literal_assignment("max_tokens = 100"));
        assert!(!has_sensitive_literal_assignment(
            "api_key = \"NE_SECRET_REF_abc123\""
        ));
        assert!(has_sensitive_literal_assignment(
            "DB_PASSWORD=\"hunter2secret\""
        ));
        assert!(has_sensitive_literal_assignment(
            "\"api_token\": \"s3cr3tvalue123\""
        ));
    }

    #[test]
    fn source_replacement_cannot_change_staged_bytes() -> Result<()> {
        let dir = private_dir()?;
        let source = dir.path().join("image");
        let staged = dir.path().join("pinned");
        let original = b"verified image";
        std::fs::write(&source, original)?;
        let pin = Sha256Digest::from_bytes(FipsHasher.sha256(original));
        snapshot(None, &source, &staged, pin, 1024)?;
        std::fs::write(&source, b"replacement")?;
        assert_eq!(std::fs::read(&staged)?, original);
        assert_eq!(staged.metadata()?.permissions().mode() & 0o777, 0o400);
        assert!(snapshot(None, &source, &dir.path().join("small"), pin, 1).is_err());
        Ok(())
    }
}
