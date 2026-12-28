//! Private Unix socket pairs model authenticated, domain-local publishers.
use crate::{Response, Result, SimMotionReceiver, DENIED, DOWN};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, Read, Write},
    os::unix::net::UnixStream,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};
use task_runtime_core::motion::{SignedEnvelope, SignedMotionCommandV1};

/// A passive counter for one domain. It has no publishing rights.
#[derive(Clone, Debug, Default)]
pub struct DomainObserver(Arc<AtomicU64>);
impl DomainObserver {
    /// Count delivered frames.
    pub fn frames(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}

/// Server-side router. Only the installation owns this object.
#[derive(Debug)]
pub struct IsolatedSimRouter {
    receiver: Arc<SimMotionReceiver>,
    acl: BTreeMap<String, BTreeSet<String>>,
    observers: Mutex<BTreeMap<String, Vec<DomainObserver>>>,
}
impl IsolatedSimRouter {
    /// Register only the pinned publisher on the derived topic.
    pub fn new(receiver: Arc<SimMotionReceiver>) -> Arc<Self> {
        let cfg = &receiver.config;
        let acl = BTreeMap::from([(
            cfg.derived_topic(),
            BTreeSet::from([cfg.authorized_publisher_id.clone()]),
        )]);
        Arc::new(Self {
            receiver,
            acl,
            observers: Mutex::default(),
        })
    }
    /// Attach a passive probe. There is no route between domains.
    pub fn observe(&self, domain: &str) -> Result<DomainObserver> {
        let observer = DomainObserver::default();
        self.observers
            .lock()
            .map_err(|_| DOWN)?
            .entry(domain.into())
            .or_default()
            .push(observer.clone());
        Ok(observer)
    }
    /// Issue the dedicated bridge connection.
    pub fn publisher(self: &Arc<Self>) -> Result<RouterPeerHandle> {
        self.connect(self.receiver.config.authorized_publisher_id.clone())
    }
    /// Issue a fresh unprivileged identity.
    pub fn guest(self: &Arc<Self>) -> Result<RouterPeerHandle> {
        self.connect(format!("guest:{}", task_runtime_runtime::ids::nonce()))
    }
    fn connect(self: &Arc<Self>, peer: String) -> Result<RouterPeerHandle> {
        let (client, server) = UnixStream::pair().map_err(|_| DOWN)?;
        self.serve(server, peer)?;
        RouterPeerHandle::receive(client)
    }
    /// Attach the one connection authenticated by the activation supervisor.
    /// Check kernel credentials before issuing the pinned identity.
    pub fn serve_publisher(
        self: &Arc<Self>,
        server: UnixStream,
        expected_uid: u32,
        expected_pid: Option<u32>,
    ) -> Result<()> {
        #[cfg(target_os = "linux")]
        let (uid, pid) = {
            let cred = rustix::net::sockopt::socket_peercred(&server).map_err(|_| DENIED)?;
            (cred.uid.as_raw(), Some(cred.pid.as_raw_pid() as u32))
        };
        #[cfg(not(target_os = "linux"))]
        let (uid, pid) = {
            tokio::runtime::Handle::try_current().map_err(|_| DOWN)?;
            server.set_nonblocking(true).map_err(|_| DOWN)?;
            let peer = tokio::net::UnixStream::from_std(server.try_clone().map_err(|_| DOWN)?)
                .map_err(|_| DOWN)?;
            let cred = peer.peer_cred().map_err(|_| DENIED)?;
            server.set_nonblocking(false).map_err(|_| DOWN)?;
            (cred.uid(), cred.pid().map(|p| p as u32))
        };
        if uid != expected_uid || expected_pid.is_some_and(|p| Some(p) != pid) {
            return Err(DENIED);
        }
        self.serve(server, self.receiver.config.authorized_publisher_id.clone())
    }
    fn serve(self: &Arc<Self>, mut server: UnixStream, peer: String) -> Result<()> {
        let router = self.clone();
        write_frame(&mut server, peer.as_bytes())?;
        std::thread::Builder::new()
            .spawn(move || {
                let _ = serve_frames(server, |topic, bytes| router.deliver(&peer, topic, bytes));
            })
            .map_err(|_| DOWN)?;
        Ok(())
    }
    fn deliver(&self, peer: &str, topic: &str, bytes: &[u8]) -> Result<Response> {
        if !self
            .acl
            .get(topic)
            .is_some_and(|allowed| allowed.contains(peer))
        {
            return Err(DENIED);
        }
        let cmd = SignedEnvelope::<SignedMotionCommandV1>::decode(bytes)?;
        if let Some(probes) = self
            .observers
            .lock()
            .map_err(|_| DOWN)?
            .get(&self.receiver.config.isolated_sim_domain_id)
        {
            for probe in probes {
                probe.0.fetch_add(1, Ordering::Relaxed);
            }
        }
        self.receiver.handle_command(peer, topic, false, &cmd)
    }
}
pub(crate) const LIMIT: usize = 16384;
pub(crate) fn write_frame(s: &mut impl Write, data: &[u8]) -> Result<()> {
    if data.len() > LIMIT {
        return Err(DENIED);
    }
    s.write_all(&(data.len() as u32).to_be_bytes())
        .and_then(|_| s.write_all(data))
        .map_err(|_| DOWN)
}
pub(crate) fn read_frame(s: &mut impl Read) -> Result<Vec<u8>> {
    let mut len = [0; 4];
    s.read_exact(&mut len).map_err(|_| DOWN)?;
    let n = u32::from_be_bytes(len) as usize;
    if n > LIMIT {
        return Err(DENIED);
    }
    let mut bytes = vec![0; n];
    s.read_exact(&mut bytes).map_err(|_| DOWN)?;
    Ok(bytes)
}
// Use one absolute deadline even if a peer sends only one byte per read.
pub(crate) struct TimedSocket<'a>(&'a mut UnixStream, Instant);
impl<'a> TimedSocket<'a> {
    pub(crate) fn new(stream: &'a mut UnixStream, budget: Duration) -> Self {
        Self(stream, Instant::now() + budget)
    }
    fn remaining(&self) -> io::Result<Duration> {
        self.1
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or(io::ErrorKind::TimedOut.into())
    }
}
impl Read for TimedSocket<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.set_read_timeout(Some(self.remaining()?))?;
        self.0.read(buf)
    }
}
impl Write for TimedSocket<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.set_write_timeout(Some(self.remaining()?))?;
        self.0.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}
/// Client endpoint. The server binds identity before reading any frame.
#[derive(Debug)]
pub struct RouterPeerHandle {
    authenticated_peer_id: String,
    stream: Mutex<Option<UnixStream>>,
}
impl RouterPeerHandle {
    /// Receive a peer identity from a trusted supervisor socket.
    pub fn receive(mut stream: UnixStream) -> Result<Self> {
        let authenticated_peer_id = String::from_utf8(read_frame(&mut TimedSocket::new(
            &mut stream,
            Duration::from_secs(2),
        ))?)
        .map_err(|_| DENIED)?;
        Ok(Self {
            authenticated_peer_id,
            stream: Mutex::new(Some(stream)),
        })
    }
    /// Read the server-assigned name.
    pub fn authenticated_peer_id(&self) -> &str {
        &self.authenticated_peer_id
    }
    /// Publish from an async executor without blocking its timer tasks.
    pub async fn publish_async(
        self: &Arc<Self>,
        topic: String,
        bytes: Vec<u8>,
    ) -> Result<Response> {
        let peer = self.clone();
        tokio::task::spawn_blocking(move || peer.publish(&topic, &bytes))
            .await
            .map_err(|_| DOWN)?
    }
    /// Forward an opaque command on a dedicated synchronous worker.
    pub fn publish(&self, topic: &str, bytes: &[u8]) -> Result<Response> {
        if bytes.len() > LIMIT {
            return Err(DENIED);
        }
        let mut slot = self.stream.try_lock().map_err(|_| DOWN)?;
        let mut stream = slot.take().ok_or(DOWN)?;
        let mut s = TimedSocket::new(&mut stream, Duration::from_millis(100));
        write_frame(&mut s, topic.as_bytes())?;
        write_frame(&mut s, bytes)?;
        let reply = read_frame(&mut s)?;
        *slot = Some(stream);
        match reply.split_first() {
            Some((0, data)) => serde_json::from_slice(data).map_err(|_| DOWN),
            Some((1, _)) => Err(DENIED),
            Some((2, _)) => Err(task_runtime_core::reason::ReasonCode::EnvelopeBoundsExceeded),
            _ => Err(DOWN),
        }
    }
}
pub(crate) fn serve_frames(
    mut stream: UnixStream,
    deliver: impl Fn(&str, &[u8]) -> Result<Response>,
) -> Result<()> {
    loop {
        let topic = read_frame(&mut stream)?;
        let bytes = read_frame(&mut stream)?;
        let mut reply = Vec::new();
        match deliver(std::str::from_utf8(&topic).map_err(|_| DENIED)?, &bytes) {
            Ok(value) => {
                reply.push(0);
                serde_json::to_writer(&mut reply, &value).map_err(|_| DOWN)?;
            }
            Err(DENIED) => reply.push(1),
            Err(task_runtime_core::reason::ReasonCode::EnvelopeBoundsExceeded) => reply.push(2),
            Err(_) => reply.push(3),
        }
        write_frame(&mut stream, &reply)?;
    }
}
