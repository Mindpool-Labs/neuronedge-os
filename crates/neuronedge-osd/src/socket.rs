//! One bounded request and one bounded reply per local connection.
use crate::{ipc::*, NeuronEdgeOsDaemon};
use std::{
    fs,
    future::Future,
    io,
    os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{UnixListener, UnixStream},
    task::JoinSet,
    time::timeout,
};
const DEADLINE: Duration = Duration::from_secs(5);
const MAX_CLIENTS: usize = 32;
/// A listener whose socket name is removed on clean shutdown.
#[derive(Debug)]
pub struct UnixSocketServer {
    listener: UnixListener,
    path: PathBuf,
    identity: (u64, u64),
}
impl UnixSocketServer {
    /// Reclaim only a refused socket in a protected service directory.
    pub fn bind(path: &Path, group_access: bool) -> io::Result<Self> {
        let denied = || io::Error::from(io::ErrorKind::PermissionDenied);
        let parent = path.parent().ok_or_else(denied)?;
        let path =
            crate::config::protected_directory(parent)?.join(path.file_name().ok_or_else(denied)?);
        if let Ok(old) = fs::symlink_metadata(&path) {
            if !old.file_type().is_socket()
                || old.uid() != rustix::process::geteuid().as_raw()
                || !matches!(std::os::unix::net::UnixStream::connect(&path),Err(e) if e.kind()==io::ErrorKind::ConnectionRefused)
            {
                return Err(denied());
            }
            let current = fs::symlink_metadata(&path)?;
            if (old.dev(), old.ino()) != (current.dev(), current.ino()) {
                return Err(denied());
            }
            fs::remove_file(&path)?;
        }
        let listener = UnixListener::bind(&path)?;
        let m = fs::symlink_metadata(&path)?;
        let server = Self {
            listener,
            path,
            identity: (m.dev(), m.ino()),
        };
        fs::set_permissions(
            &server.path,
            fs::Permissions::from_mode(if group_access { 0o660 } else { 0o600 }),
        )?;
        Ok(server)
    }
    /// Stop accepting on shutdown and drain the bounded set of active requests.
    pub async fn serve(
        self,
        daemon: Arc<NeuronEdgeOsDaemon>,
        shutdown: impl Future<Output = ()>,
    ) -> io::Result<()> {
        tokio::pin!(shutdown);
        let mut tasks = JoinSet::new();
        let (stop, _) = tokio::sync::watch::channel(false);
        let ordinary = Arc::new(tokio::sync::Semaphore::new(MAX_CLIENTS - 2));
        let control_global = Arc::new(tokio::sync::Semaphore::new(2));
        let mut peers =
            std::collections::BTreeMap::<u32, std::sync::Weak<tokio::sync::Semaphore>>::new();
        let mut control_peers =
            std::collections::BTreeMap::<u32, std::sync::Weak<tokio::sync::Semaphore>>::new();
        loop {
            tokio::select! {
                biased;
                _ = &mut shutdown => break,
                Some(_) = tasks.join_next(), if !tasks.is_empty() => {},
                accepted = self.listener.accept(), if tasks.len() < MAX_CLIENTS => {
                    let (stream, _) = match accepted {
                        Ok(pair)=>pair,
                        Err(err)=>{
                            tracing::warn!(error=%err,"IPC accept failed");
                            tokio::time::sleep(Duration::from_millis(100)).await;
                            continue;
                        }
                    };
                    let Ok(cred) = stream.peer_cred() else { continue };
                    peers.retain(|_,weak| weak.strong_count()>0);
                    control_peers.retain(|_,weak| weak.strong_count()>0);
                    let slots=peers.entry(cred.uid()).or_default();
                    let pool=slots.upgrade().unwrap_or_else(||Arc::new(tokio::sync::Semaphore::new(8)));
                    *slots=Arc::downgrade(&pool);
                    // Reserve before reading so idle peers cannot consume the whole listener.
                    let permit = if let Some(pair) = pool
                        .try_acquire_owned()
                        .ok()
                        .and_then(|peer| ordinary.clone().try_acquire_owned().ok().map(|global| (peer, global)))
                    {
                        SlotPermit::Ordinary(pair)
                    } else {
                        // Overflow connections are strictly bounded (2 global, 1 per UID) and may
                        // only submit control requests (`RevokeLaneSession` / `CapabilityDisable`).
                        let c_slot = control_peers.entry(cred.uid()).or_default();
                        let c_pool = c_slot
                            .upgrade()
                            .unwrap_or_else(|| Arc::new(tokio::sync::Semaphore::new(1)));
                        *c_slot = Arc::downgrade(&c_pool);
                        let Some(pair) = c_pool
                            .try_acquire_owned()
                            .ok()
                            .and_then(|peer| control_global.clone().try_acquire_owned().ok().map(|global| (peer, global)))
                        else {
                            continue;
                        };
                        SlotPermit::ControlOnly(pair)
                    };
                    let daemon = daemon.clone();
                    let shutdown = stop.subscribe();
                    tasks.spawn(async move {
                        let _ = connection(stream, cred.uid(), &daemon, shutdown, permit).await;
                    });
                }
            }
        }
        stop.send_replace(true);
        while tasks.join_next().await.is_some() {}
        Ok(())
    }
}
impl Drop for UnixSocketServer {
    fn drop(&mut self) {
        if fs::symlink_metadata(&self.path).is_ok_and(|m| (m.dev(), m.ino()) == self.identity) {
            let _ = fs::remove_file(&self.path);
        }
    }
}
enum SlotPermit {
    Ordinary(
        #[allow(dead_code)]
        (
            tokio::sync::OwnedSemaphorePermit,
            tokio::sync::OwnedSemaphorePermit,
        ),
    ),
    ControlOnly(
        #[allow(dead_code)]
        (
            tokio::sync::OwnedSemaphorePermit,
            tokio::sync::OwnedSemaphorePermit,
        ),
    ),
}
impl SlotPermit {
    fn is_ordinary(&self) -> bool {
        matches!(self, Self::Ordinary(_))
    }
}
fn error(code: &str) -> DaemonResponse {
    DaemonResponse::Err {
        code: code.into(),
        message: "IPC frame refused".into(),
    }
}
async fn connection(
    mut stream: UnixStream,
    uid: u32,
    daemon: &NeuronEdgeOsDaemon,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
    permit: SlotPermit,
) -> io::Result<()> {
    // Read directly into a single allocation. A buffered reader would retain
    // a second copy of the prompt outside the zeroizing frame.
    let mut frame = zeroize::Zeroizing::new(vec![0; MAX_IPC_FRAME_BYTES + 1]);
    let mut used = 0;
    // Overflow connections can submit a control frame but cannot hold a
    // reserved slot idle for the normal request timeout.
    let read_timeout = if permit.is_ordinary() {
        DEADLINE
    } else {
        Duration::from_millis(250)
    };
    timeout(read_timeout, async {
        while used < frame.len() {
            let n = stream.read(&mut frame[used..]).await?;
            if n == 0 {
                break;
            }
            let start = used;
            used += n;
            if frame[start..used].contains(&b'\n') {
                break;
            }
        }
        Ok::<_, io::Error>(())
    })
    .await??;
    frame.truncate(used);
    let response = if frame.len() > MAX_IPC_FRAME_BYTES || frame.last() != Some(&b'\n') {
        error(if frame.len() >= MAX_IPC_FRAME_BYTES {
            "frame_too_large"
        } else {
            "incomplete_frame"
        })
    } else {
        match serde_json::from_slice(&frame) {
            Ok(req) => {
                tracing::info!(caller_uid = uid, "local request");
                drop(frame);
                if matches!(
                    req,
                    DaemonRequest::RevokeLaneSession { .. }
                        | DaemonRequest::CapabilityDisable { .. }
                ) {
                    if permit.is_ordinary() {
                        drop(permit);
                    }
                } else if !permit.is_ordinary() {
                    return Ok(());
                }
                if matches!(
                    req,
                    DaemonRequest::Infer { .. } | DaemonRequest::RunWasmTool { .. }
                ) {
                    // Dropping the router future signals its blocking worker.
                    let mut extra = zeroize::Zeroizing::new([0u8; 1]);
                    tokio::select! {
                        biased;
                        _ = shutdown.changed() => return Ok(()),
                        _ = stream.read(&mut *extra) => return Ok(()),
                        response = daemon.handle_request(uid, req) => response,
                    }
                } else {
                    daemon.handle_request(uid, req).await
                }
            }
            Err(_) => error("invalid_request"),
        }
    };
    let frame = encode(&response)?;
    timeout(DEADLINE, stream.write_all(&frame)).await??;
    Ok(())
}
pub(crate) fn encode(response: &DaemonResponse) -> io::Result<zeroize::Zeroizing<Vec<u8>>> {
    let mut frame = zeroize::Zeroizing::new(vec![0; MAX_IPC_FRAME_BYTES]);
    let mut output = io::Cursor::new(&mut frame[..MAX_IPC_FRAME_BYTES - 1]);
    if serde_json::to_writer(&mut output, &response).is_err() {
        frame = zeroize::Zeroizing::new(serde_json::to_vec(&error("frame_too_large"))?);
    } else {
        let n = output.position() as usize;
        frame.truncate(n);
    }
    frame.push(b'\n');
    Ok(frame)
}
