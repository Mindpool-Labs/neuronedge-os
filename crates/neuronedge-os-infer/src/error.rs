//! Inference failures.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
/// Validation or execution failure.
pub enum InferError {
    /// The GGUF structure or alignment is invalid.
    InvalidGguf,
    /// Only little-endian GGUF versions 2 and 3 are supported.
    UnsupportedVersion,
    /// The model architecture is not Llama.
    UnsupportedArch,
    /// The tensor encoding is not supported.
    UnsupportedQuantType,
    /// A size, range, or allocation exceeds its limit.
    BoundsExceeded,
    /// Two tensor payloads share bytes.
    OverlappingTensors,
    /// A weight, scale, or computed logit is not finite.
    NonFiniteWeight,
    /// The snapshot does not match the pinned SHA-256 digest.
    DigestMismatch,
    /// A file operation failed or its length changed during the read.
    IoError,
    /// Model metadata or tensor shapes are incompatible.
    InvalidModelConfig,
    /// The token ID or input piece is outside the vocabulary.
    InvalidToken,
    /// The next position exceeds the context or session capacity.
    ContextLengthExceeded,
    /// The owner, model, arena geometry, or next position does not match.
    SessionMismatch,
    /// Generation requires at least one prompt token.
    EmptyPrompt,
    /// The file could not be opened as a regular file without following a final symlink.
    IoPathDenied,
}
impl core::fmt::Display for InferError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{self:?}")
    }
}
#[cfg(feature = "std")]
impl std::error::Error for InferError {}
