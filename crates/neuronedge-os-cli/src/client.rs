//! Bounded newline-delimited JSON client for the `neuronedge-osd` Unix socket.

use neuronedge_osd::ipc::{DaemonRequest, DaemonResponse, MAX_IPC_FRAME_BYTES};
use std::os::unix::fs::FileTypeExt;
use std::path::Path;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use zeroize::Zeroizing;

/// Default deadline for each of the connect, write and read phases.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);

/// Include time for the daemon to send the coordinator verdict over IPC.
pub(crate) const ANCHOR_TIMEOUT: Duration =
    neuronedge_osd::ipc::ANCHOR_DEADLINE.saturating_add(DEFAULT_TIMEOUT);

/// Transport or framing failure. Messages never include frame contents.
#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    /// System endpoints must have a pinned service identity.
    #[error("system sockets require --expected-daemon-uid")]
    DaemonUidRequired,
    /// The client runtime could not start.
    #[error("cannot start the IPC client: {0}")]
    Runtime(std::io::Error),
    /// The blocking client was called from asynchronous code.
    #[error("the blocking IPC client cannot run inside an async runtime; use send_request_async")]
    InsideRuntime,
    /// The effective UID of this process could not be determined.
    #[error("cannot determine the current user: {0}")]
    CurrentUser(std::io::Error),
    /// The socket path is a symbolic link.
    #[error("daemon socket path is a symbolic link; nothing was sent")]
    SocketSymlink,
    /// The socket path is not a Unix socket.
    #[error("daemon socket path is not a Unix socket; nothing was sent")]
    NotSocket,
    /// The kernel did not report who owns the other end.
    #[error("cannot identify the daemon process: {0}; nothing was sent")]
    PeerCredentials(std::io::Error),
    /// Another user owns the other end of the socket.
    #[error(
        "daemon socket peer has UID {actual}, expected {expected}; nothing was sent \
         (set --expected-daemon-uid to the daemon's service account)"
    )]
    PeerUidMismatch {
        /// Required daemon UID.
        expected: u32,
        /// UID reported by the kernel.
        actual: u32,
    },
    /// The socket is missing or refused the connection.
    #[error("cannot connect to the daemon socket: {0}")]
    Connect(std::io::Error),
    /// The connection failed after it was established.
    #[error("daemon connection failed: {0}; a submitted change may still have been applied")]
    Io(#[from] std::io::Error),
    /// A phase exceeded its deadline.
    #[error("daemon {0} timed out; a submitted change may still have been applied")]
    Timeout(&'static str),
    /// The request could not be encoded.
    #[error("cannot encode the daemon request")]
    Encode,
    /// The request exceeds the protocol frame limit.
    #[error("request exceeds the {MAX_IPC_FRAME_BYTES} byte IPC frame limit")]
    RequestTooLarge,
    /// The response exceeds the protocol frame limit.
    #[error("daemon response exceeds the {MAX_IPC_FRAME_BYTES} byte IPC frame limit")]
    ResponseTooLarge,
    /// The daemon closed the connection before finishing the frame.
    #[error("daemon closed the connection before completing its response")]
    Truncated,
    /// Bytes followed the single response frame.
    #[error("daemon sent data after its response frame")]
    TrailingData,
    /// The frame is not a protocol response.
    #[error("daemon response is not valid protocol JSON")]
    Decode,
}

/// Effective UID of this process, read from the kernel credentials of a local socket pair.
/// Requires a Tokio runtime with I/O enabled.
async fn effective_uid() -> Result<u32, ClientError> {
    let (local, _peer) = UnixStream::pair().map_err(ClientError::CurrentUser)?;
    Ok(local.peer_cred().map_err(ClientError::CurrentUser)?.uid())
}

/// Blocking form of [`send_request_async`]. Refuses to run inside a Tokio runtime.
pub fn send(
    socket: &Path,
    request: &DaemonRequest,
    expected_daemon_uid: Option<u32>,
    timeout: Duration,
) -> Result<DaemonResponse, ClientError> {
    if tokio::runtime::Handle::try_current().is_ok() {
        return Err(ClientError::InsideRuntime);
    }
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(ClientError::Runtime)?
        .block_on(send_request_async(
            socket,
            request,
            expected_daemon_uid,
            timeout,
        ))
}

/// Send one request and read exactly one response frame, followed by end of stream.
///
/// The peer must run as `expected_daemon_uid`, or as the effective UID of this process when
/// `None`. The kernel-reported UID is checked before any request byte is written.
/// `timeout` applies in full to each of the connect, write and read phases.
pub async fn send_request_async(
    socket: &Path,
    request: &DaemonRequest,
    expected_daemon_uid: Option<u32>,
    timeout: Duration,
) -> Result<DaemonResponse, ClientError> {
    let absolute = std::path::absolute(socket).map_err(ClientError::Connect)?;
    let mut normalized = std::path::PathBuf::new();
    for component in absolute.components() {
        match component {
            std::path::Component::ParentDir => {
                normalized.pop();
            }
            other => normalized.push(other),
        }
    }
    let system = |path: &Path| {
        ["/run", "/var/run", "/private/var/run"]
            .iter()
            .any(|root| path.starts_with(root))
    };
    if expected_daemon_uid.is_none() && system(&normalized) {
        return Err(ClientError::DaemonUidRequired);
    }
    let mut frame = Zeroizing::new(Vec::with_capacity(MAX_IPC_FRAME_BYTES));
    serde_json::to_writer(&mut *frame, request).map_err(|_| ClientError::Encode)?;
    frame.push(b'\n');
    if frame.len() > MAX_IPC_FRAME_BYTES {
        return Err(ClientError::RequestTooLarge);
    }
    let expected = match expected_daemon_uid {
        Some(uid) => uid,
        None => effective_uid().await?,
    };
    // Resolve only the parent, so the final component is still checked for symlinks.
    let parent = absolute
        .parent()
        .ok_or(ClientError::NotSocket)?
        .canonicalize()
        .map_err(ClientError::Connect)?;
    let resolved = parent.join(absolute.file_name().ok_or(ClientError::NotSocket)?);
    if expected_daemon_uid.is_none() && system(&resolved) {
        return Err(ClientError::DaemonUidRequired);
    }
    let socket = resolved.as_path();
    let kind = std::fs::symlink_metadata(socket)
        .map_err(ClientError::Connect)?
        .file_type();
    if kind.is_symlink() {
        return Err(ClientError::SocketSymlink);
    }
    if !kind.is_socket() {
        return Err(ClientError::NotSocket);
    }
    let mut stream = tokio::time::timeout(timeout, UnixStream::connect(socket))
        .await
        .map_err(|_| ClientError::Timeout("connect"))?
        .map_err(ClientError::Connect)?;
    // The path may have been replaced since the check above. The connected peer cannot be.
    let actual = stream
        .peer_cred()
        .map_err(ClientError::PeerCredentials)?
        .uid();
    if actual != expected {
        return Err(ClientError::PeerUidMismatch { expected, actual });
    }
    tokio::time::timeout(timeout, stream.write_all(&frame))
        .await
        .map_err(|_| ClientError::Timeout("write"))??;
    drop(frame);
    let limit = if matches!(
        request,
        DaemonRequest::ApprovalInspect { .. } | DaemonRequest::ExportSinkholeCapture { .. }
    ) {
        neuronedge_osd::ipc::MAX_INSPECTION_REPLY_BYTES
    } else {
        MAX_IPC_FRAME_BYTES
    };
    let line = tokio::time::timeout(timeout, read_frame(&mut stream, limit))
        .await
        .map_err(|_| ClientError::Timeout("read"))??;
    serde_json::from_slice(&line).map_err(|_| ClientError::Decode)
}

async fn read_frame(
    stream: &mut UnixStream,
    limit: usize,
) -> Result<Zeroizing<Vec<u8>>, ClientError> {
    let mut line = Zeroizing::new(Vec::with_capacity(MAX_IPC_FRAME_BYTES));
    let mut chunk = Zeroizing::new([0u8; 8192]);
    loop {
        let n = stream.read(&mut *chunk).await?;
        let received = chunk.get(..n).unwrap_or_default();
        if received.is_empty() {
            return Err(ClientError::Truncated);
        }
        let end = received.iter().position(|b| *b == b'\n');
        let body = received.get(..end.unwrap_or(n)).unwrap_or_default();
        // The delimiter counts toward the frame limit.
        if line.len() + body.len() + 1 > limit {
            return Err(ClientError::ResponseTooLarge);
        }
        line.extend_from_slice(body);
        if let Some(end) = end {
            // Later bytes are as invalid as bytes in this chunk, so wait for end of stream.
            // The caller's read deadline covers this wait.
            return if end + 1 == n && stream.read(&mut *chunk).await? == 0 {
                Ok(line)
            } else {
                Err(ClientError::TrailingData)
            };
        }
    }
}
