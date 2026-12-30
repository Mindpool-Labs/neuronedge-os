//! Bounded, symlink-refusing file input.

use serde::de::DeserializeOwned;
use std::fs::OpenOptions;
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

// `open(2)` flag values are kernel ABI. An unlisted target must fail to compile, because
// a wrong O_NOFOLLOW value would silently follow links.
#[cfg(target_os = "macos")]
mod flags {
    pub(super) const O_NOFOLLOW: i32 = 0x0100;
    pub(super) const O_NONBLOCK: i32 = 0x0004;
    pub(super) const ELOOP: i32 = 62;
}
#[cfg(target_os = "linux")]
mod flags {
    #[cfg(any(
        target_arch = "x86",
        target_arch = "x86_64",
        target_arch = "riscv64",
        target_arch = "s390x",
        target_arch = "loongarch64"
    ))]
    pub(super) const O_NOFOLLOW: i32 = 0x20000;
    // On these architectures 0x20000 is O_LARGEFILE.
    #[cfg(any(
        target_arch = "arm",
        target_arch = "aarch64",
        target_arch = "powerpc64"
    ))]
    pub(super) const O_NOFOLLOW: i32 = 0x8000;
    pub(super) const O_NONBLOCK: i32 = 0x0800;
    pub(super) const ELOOP: i32 = 40;
}

/// Input file refusal. Messages never include file contents.
#[derive(Debug, thiserror::Error)]
pub enum InputError {
    /// The file could not be inspected, opened or read.
    #[error("cannot read input file: {0}")]
    Io(#[from] std::io::Error),
    /// The final path component is a symbolic link.
    #[error("input file is a symbolic link")]
    Symlink,
    /// The path names a directory, socket, device or pipe.
    #[error("input path is not a regular file")]
    NotRegular,
    /// The file is empty.
    #[error("input file is empty")]
    Empty,
    /// The file exceeds its size limit.
    #[error("input file exceeds the {0} byte limit")]
    TooLarge(u64),
    /// The file is not JSON of the expected shape.
    #[error("input file is not valid JSON for this command (line {line}, column {column})")]
    Json {
        /// One-based line of the failure.
        line: usize,
        /// Column of the failure.
        column: usize,
    },
}

/// Read a regular file of at most `limit` bytes.
///
/// The open neither follows a final symbolic link nor waits for a pipe writer, and the type
/// check uses the opened descriptor. Replacing the path cannot redirect or block the read.
pub fn read_bounded(path: &Path, limit: u64) -> Result<Vec<u8>, InputError> {
    read_file(open_input(path)?, limit)
}

fn open_input(path: &Path) -> Result<std::fs::File, InputError> {
    OpenOptions::new()
        .read(true)
        .custom_flags(flags::O_NOFOLLOW | flags::O_NONBLOCK)
        .open(path)
        .map_err(|e| match e.raw_os_error() {
            Some(flags::ELOOP) => InputError::Symlink,
            _ => InputError::Io(e),
        })
}

pub(crate) fn read_capture_json<T: DeserializeOwned>(
    path: &Path,
    limit: u64,
) -> Result<T, InputError> {
    use std::os::unix::fs::MetadataExt;
    let file = open_input(path)?;
    let uid = file.metadata()?.uid();
    if uid != 0 && uid != rustix::process::geteuid().as_raw() {
        return Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied).into());
    }
    decode(&read_file(file, limit)?)
}

pub(crate) fn read_file(file: std::fs::File, limit: u64) -> Result<Vec<u8>, InputError> {
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(InputError::NotRegular);
    }
    if metadata.len() > limit {
        return Err(InputError::TooLarge(limit));
    }
    let mut bytes = Vec::new();
    file.take(limit.saturating_add(1)).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(InputError::TooLarge(limit));
    }
    if bytes.is_empty() {
        return Err(InputError::Empty);
    }
    Ok(bytes)
}

/// Read and decode a bounded JSON file.
pub fn read_json<T: DeserializeOwned>(path: &Path, limit: u64) -> Result<T, InputError> {
    decode(&read_bounded(path, limit)?)
}

pub(crate) fn read_anchor_json<T: DeserializeOwned>(
    path: &Path,
    limit: u64,
) -> Result<T, InputError> {
    let file = neuronedge_osd::open_trust_anchor(path)?;
    decode(&read_file(file, limit)?)
}

pub(crate) fn anchor_bytes(path: &Path, limit: u64) -> Result<Vec<u8>, InputError> {
    read_file(neuronedge_osd::open_trust_anchor(path)?, limit)
}
pub(crate) fn decode<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, InputError> {
    // serde_json messages can quote input values, so report only the position.
    serde_json::from_slice(bytes).map_err(|e| InputError::Json {
        line: e.line(),
        column: e.column(),
    })
}
