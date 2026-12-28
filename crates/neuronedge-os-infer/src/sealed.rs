//! Immutable snapshots. Parsing and digest checks use the same allocation.
use crate::{
    GgufFile,
    InferError::{self, *},
    Sha256Digest,
};
use alloc::{sync::Arc, vec::Vec};
use neuronedge_os_crypto_traits::Hasher;
use subtle::ConstantTimeEq;
/// A private immutable byte allocation and its index.
pub struct SealedWeights {
    bytes: Arc<[u8]>,
    sha256: Sha256Digest,
    pinned: bool,
    parsed: GgufFile,
}
impl core::fmt::Debug for SealedWeights {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SealedWeights")
            .field("sha256", &self.sha256)
            .finish_non_exhaustive()
    }
}
impl SealedWeights {
    /// Seal owned bytes, optionally checking a trusted digest before parsing.
    pub fn from_owned_bytes(
        bytes: Vec<u8>,
        hasher: &dyn Hasher,
        expected_sha256: Option<Sha256Digest>,
    ) -> Result<Self, InferError> {
        let bytes: Arc<[u8]> = bytes.into();
        let sha256 = Sha256Digest::from_bytes(hasher.sha256(&bytes));
        if expected_sha256.is_some_and(|pin| !bool::from(pin.as_bytes().ct_eq(sha256.as_bytes()))) {
            return Err(DigestMismatch);
        }
        let parsed = GgufFile::parse(&bytes)?;
        Ok(Self {
            bytes,
            sha256,
            pinned: expected_sha256.is_some(),
            parsed,
        })
    }
    /// Snapshot a bounded regular file. The final path component cannot be a symlink.
    #[cfg(feature = "std")]
    pub fn load_from_file(
        path: &std::path::Path,
        max_bytes: usize,
        hasher: &dyn Hasher,
        expected_sha256: Option<Sha256Digest>,
    ) -> Result<Self, InferError> {
        use rustix::fs::{fstat, open, FileType, Mode, OFlags};
        use std::io::Read;
        let fd = open(
            path,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|_| IoPathDenied)?;
        let stat = fstat(&fd).map_err(|_| IoError)?;
        if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
            return Err(IoPathDenied);
        }
        let size = usize::try_from(stat.st_size).map_err(|_| BoundsExceeded)?;
        if size > max_bytes {
            return Err(BoundsExceeded);
        }
        let mut bytes = Vec::new();
        std::fs::File::from(fd)
            .take((max_bytes as u64).saturating_add(1))
            .read_to_end(&mut bytes)
            .map_err(|_| IoError)?;
        if bytes.len() > max_bytes {
            return Err(BoundsExceeded);
        }
        if bytes.len() != size {
            return Err(IoError);
        }
        Self::from_owned_bytes(bytes, hasher, expected_sha256)
    }
    /// Whether the supplied expected digest was verified.
    pub fn is_pinned(&self) -> bool {
        self.pinned
    }
    /// Digest of the immutable private snapshot.
    pub fn sha256(&self) -> Sha256Digest {
        self.sha256
    }
    /// Immutable file contents.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
    /// Validated index.
    pub fn parsed(&self) -> &GgufFile {
        &self.parsed
    }
}
