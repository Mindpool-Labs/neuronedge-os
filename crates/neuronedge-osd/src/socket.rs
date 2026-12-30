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
/// Authorization boundary selected at bind time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SocketPlane {
    /// Administrative and audit requests.
    Operator,
    /// Harness requests.
    Agent,
}
/// A listener whose socket name is removed on clean shutdown.
#[derive(Debug)]
pub struct UnixSocketServer {
    plane: SocketPlane,
    #[cfg(test)]
    pub(crate) test_slots: Option<(
        std::collections::VecDeque<u32>,
        tokio::sync::mpsc::UnboundedSender<bool>,
    )>,
    listener: UnixListener,
    path: PathBuf,
    identity: (u64, u64),
}
impl UnixSocketServer {
    /// Reclaim only a refused socket in a protected service directory.
    pub fn bind(path: &Path, group_access: bool) -> io::Result<Self> {
        Self::bind_plane(path, SocketPlane::Operator, group_access)
    }
    /// Bind one plane in a protected directory.
    pub fn bind_plane(path: &Path, plane: SocketPlane, group_access: bool) -> io::Result<Self> {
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
            plane,
            #[cfg(test)]
            test_slots: None,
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
        let plane = self.plane;
        #[cfg(test)]
        let mut test_slots = self.test_slots.clone();
        let (capacity, reserved) = match plane {
            SocketPlane::Operator => (16, 4),
            SocketPlane::Agent => (32, 0),
        };
        let ordinary = Arc::new(tokio::sync::Semaphore::new(capacity));
        let control_global = Arc::new(tokio::sync::Semaphore::new(reserved));
        let mut peers =
            std::collections::BTreeMap::<u32, std::sync::Weak<tokio::sync::Semaphore>>::new();
        let mut control_peers =
            std::collections::BTreeMap::<u32, std::sync::Weak<tokio::sync::Semaphore>>::new();
        loop {
            let (stream, _) = tokio::select! {
                biased;
                _ = &mut shutdown => break,
                Some(_) = tasks.join_next(), if !tasks.is_empty() => continue,
                accepted = self.listener.accept(), if tasks.len() < capacity + reserved => match accepted {
                    Ok(pair)=>pair,
                    Err(err)=>{
                        tracing::warn!(error=%err,"IPC accept failed");
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        continue;
                    }
                }
            };
            let Ok(cred) = stream.peer_cred() else {
                continue;
            };
            let uid = cred.uid();
            // Only the isolated test server can supply peer identities.
            #[cfg(test)]
            let uid = test_slots
                .as_mut()
                .and_then(|(b, _)| b.pop_front())
                .unwrap_or(uid);

            let permit = if let Some(pair) = reserve(&mut peers, uid, 8, &ordinary) {
                SlotPermit::Ordinary(pair)
            } else if plane == SocketPlane::Agent {
                let frame = encode(&crate::DaemonError::Denied.into())?;
                tasks.spawn(async move {
                    tokio::time::sleep(AGENT_DENIAL_FLOOR).await;
                    let mut stream = stream;
                    let _ = timeout(Duration::from_millis(50), stream.write_all(&frame)).await;
                });
                continue;
            } else if !daemon.is_runtime_admin(uid).await {
                continue;
            } else if let Some(pair) = reserve(&mut control_peers, uid, 2, &control_global) {
                SlotPermit::ControlOnly(pair)
            } else {
                continue;
            };
            #[cfg(test)]
            if let Some((_, observer)) = &test_slots {
                let _ = observer.send(permit.is_ordinary());
            }
            let daemon = daemon.clone();
            let shutdown = stop.subscribe();
            tasks.spawn(async move {
                let _ = connection(plane, stream, uid, &daemon, shutdown, permit).await;
            });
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
type Pair = (
    tokio::sync::OwnedSemaphorePermit,
    tokio::sync::OwnedSemaphorePermit,
);
fn reserve(
    peers: &mut std::collections::BTreeMap<u32, std::sync::Weak<tokio::sync::Semaphore>>,
    uid: u32,
    cap: usize,
    global: &Arc<tokio::sync::Semaphore>,
) -> Option<Pair> {
    peers.retain(|_, weak| weak.strong_count() > 0);
    let slots = peers.entry(uid).or_default();
    let pool = slots
        .upgrade()
        .unwrap_or_else(|| Arc::new(tokio::sync::Semaphore::new(cap)));
    *slots = Arc::downgrade(&pool);
    Some((
        pool.try_acquire_owned().ok()?,
        global.clone().try_acquire_owned().ok()?,
    ))
}
enum SlotPermit {
    Ordinary(#[allow(dead_code)] Pair),
    ControlOnly(#[allow(dead_code)] Pair),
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
/// Minimum processing time for all negative agent replies.
pub const AGENT_DENIAL_FLOOR: Duration = Duration::from_millis(25);
async fn connection(
    plane: SocketPlane,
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
        Duration::from_millis(50)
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
    let started = tokio::time::Instant::now();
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
                if !permit.is_ordinary()
                    && !matches!(
                        req,
                        DaemonRequest::ContainSession { .. }
                            | DaemonRequest::ApplyRevocationDirective { .. }
                            | DaemonRequest::SyncRevocations { .. }
                            | DaemonRequest::EscalateSinkhole { .. }
                            | DaemonRequest::CapabilityDisable { .. }
                    )
                {
                    return stream
                        .write_all(&encode(&crate::DaemonError::Denied.into())?)
                        .await;
                }
                if matches!(
                    req,
                    DaemonRequest::Infer { .. }
                        | DaemonRequest::ApprovalAdvisorySummarize { .. }
                        | DaemonRequest::RunWasmTool { .. }
                        | DaemonRequest::AnchorReceiptHead { .. }
                ) {
                    // Drop the active request on disconnect or shutdown.
                    let mut extra = zeroize::Zeroizing::new([0u8; 1]);
                    tokio::select! {
                        biased;
                        _ = shutdown.changed() => return Ok(()),
                        _ = stream.read(&mut *extra) => return Ok(()),
                        response = daemon.handle_request_on_plane(plane,uid, req) => response,
                    }
                } else {
                    daemon.handle_request_on_plane(plane, uid, req).await
                }
            }
            Err(_) => error("invalid_request"),
        }
    };
    let (frame, denied) = encode_for(plane, &response)?;
    if plane == SocketPlane::Agent && denied {
        tokio::time::sleep_until(started + AGENT_DENIAL_FLOOR).await;
    }
    timeout(DEADLINE, stream.write_all(&frame)).await??;
    Ok(())
}
pub(crate) fn encode(response: &DaemonResponse) -> io::Result<zeroize::Zeroizing<Vec<u8>>> {
    encode_for(SocketPlane::Operator, response).map(|(frame, _)| frame)
}
fn encode_for(
    plane: SocketPlane,
    response: &DaemonResponse,
) -> io::Result<(zeroize::Zeroizing<Vec<u8>>, bool)> {
    if plane == SocketPlane::Agent && matches!(response, DaemonResponse::Err { .. }) {
        return Ok((encode(&crate::DaemonError::Denied.into())?, true));
    }
    let limit = if plane == SocketPlane::Operator
        && matches!(
            response,
            DaemonResponse::Ok {
                payload: ResponsePayload::ApprovalInspect(_)
                    | ResponsePayload::SinkholeCaptureExport(_)
            }
        ) {
        MAX_INSPECTION_REPLY_BYTES
    } else {
        MAX_IPC_FRAME_BYTES
    };
    let mut frame = zeroize::Zeroizing::new(vec![0; limit]);
    let mut output = io::Cursor::new(&mut frame[..limit - 1]);
    if serde_json::to_writer(&mut output, &response).is_err() {
        if plane == SocketPlane::Agent {
            return Ok((encode(&crate::DaemonError::Denied.into())?, true));
        }
        frame = zeroize::Zeroizing::new(serde_json::to_vec(&error("frame_too_large"))?);
    } else {
        let n = output.position() as usize;
        frame.truncate(n);
    }
    frame.push(b'\n');
    Ok((frame, matches!(response, DaemonResponse::Err { .. })))
}

/// Independently bounded operator and agent listeners.
#[derive(Debug)]
pub struct DualSocketServer {
    operator: UnixSocketServer,
    agent: UnixSocketServer,
}
impl DualSocketServer {
    /// Bind both group-accessible sockets before accepting traffic.
    pub fn bind(operator: &Path, agent: &Path) -> io::Result<Self> {
        Ok(Self {
            operator: UnixSocketServer::bind(operator, true)?,
            agent: UnixSocketServer::bind_plane(agent, SocketPlane::Agent, true)?,
        })
    }
    /// Stop both listeners together and drain accepted requests.
    pub async fn serve(
        self,
        daemon: Arc<NeuronEdgeOsDaemon>,
        shutdown: impl Future<Output = ()>,
    ) -> io::Result<()> {
        if let Some(gid) = daemon.operator_gid {
            if gid == u32::MAX {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            rustix::fs::chown(
                &self.operator.path,
                None,
                Some(rustix::process::Gid::from_raw(gid)),
            )?;
            if fs::symlink_metadata(&self.operator.path)?.gid() != gid {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
        }
        // Dropping the set aborts an in-flight exchange even if serve is cancelled.
        let mut background = JoinSet::new();
        if let Some(tenant) = daemon
            .runtime()
            .export_head_anchor_opt_in()
            .filter(|_| daemon.runtime().coordinator().is_ok())
            .cloned()
        {
            let interval = daemon.anchor_interval;
            let runtime = daemon.runtime().clone();
            background.spawn(async move {
                loop {
                    tokio::time::sleep(interval).await;
                    match runtime.anchor_receipt_head(&tenant).await {
                        Err(e) => {
                            tracing::warn!(reason=%e.reason_code, "receipt head anchor failed")
                        }
                        Ok(
                            task_runtime_runtime::ExportHeadAnchorOutcome::ContinuityViolation {
                                ..
                            },
                        ) => tracing::warn!("receipt head continuity violation"),
                        _ => {}
                    }
                }
            });
        }
        let (stop, rx) = tokio::sync::watch::channel(false);
        let mut other = rx.clone();
        let mut rx = rx;
        let servers = async {
            tokio::try_join!(
                self.operator.serve(daemon.clone(), async {
                    let _ = rx.changed().await;
                }),
                self.agent.serve(daemon, async {
                    let _ = other.changed().await;
                })
            )?;
            Ok(())
        };
        tokio::pin!(servers);
        tokio::select! {
            result = &mut servers => result,
            () = shutdown => {
                stop.send_replace(true);
                background.shutdown().await;
                servers.await
            }
        }
    }
}
