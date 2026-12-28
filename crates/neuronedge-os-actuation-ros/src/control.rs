//! Private, length-prefixed control frames. Each reply echoes the request ID.
use crate::{
    router::{read_frame, write_frame, LIMIT},
    Result, SimMotionReceiver, DENIED, DOWN,
};
use std::{
    collections::BTreeMap,
    os::unix::net::{UnixListener, UnixStream},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};
use task_runtime_core::motion::*;
use task_runtime_runtime::motion::SimReceiver;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::{mpsc, oneshot},
};

/// Supervisor-owned listener for one private activation.
#[derive(Debug)]
pub struct DirectControlServer {
    listener: UnixListener,
    receiver: Arc<SimMotionReceiver>,
}
impl DirectControlServer {
    /// Take a listener already bound at the installation pin.
    pub fn new(listener: UnixListener, receiver: Arc<SimMotionReceiver>) -> Result<Self> {
        if listener.local_addr().map_err(|_| DOWN)?.as_pathname()
            != Some(std::path::Path::new(&receiver.config.direct_control_socket))
        {
            return Err(DENIED);
        }
        Ok(Self { listener, receiver })
    }
    /// Accept one host and serve it until disconnect on a blocking worker.
    pub fn serve(self) -> Result<()> {
        let (stream, _) = self.listener.accept().map_err(|_| DOWN)?;
        Self::serve_stream(stream, &self.receiver)
    }
    /// Serve a private, supervisor-authenticated stream.
    pub fn serve_stream(mut stream: UnixStream, receiver: &SimMotionReceiver) -> Result<()> {
        while let Ok(frame) = read_frame(&mut stream) {
            let (id, request) = frame.split_at_checked(8).ok_or(DENIED)?;
            let reply = receiver.control_request(request).unwrap_or_default();
            write_frame(&mut stream, &[id, &reply].concat())?;
        }
        Ok(())
    }
}
impl SimMotionReceiver {
    /// Connect a private socket pair with the same protocol as a listener.
    pub fn direct_control(self: &Arc<Self>) -> Result<Arc<DirectControl>> {
        let (client, server) = UnixStream::pair().map_err(|_| DOWN)?;
        let receiver = self.clone();
        std::thread::Builder::new()
            .spawn(move || {
                let _ = DirectControlServer::serve_stream(server, &receiver);
            })
            .map_err(|_| DOWN)?;
        DirectControlClient::from_stream(client, self.config.clone())
    }
    fn control_request(&self, frame: &[u8]) -> Result<Vec<u8>> {
        let (op, body) = frame.split_first().ok_or(DENIED)?;
        match op {
            0 => serde_json::to_vec(
                &self.issue_challenge(std::str::from_utf8(body).map_err(|_| DENIED)?)?,
            ),
            1 => serde_json::to_vec(&self.handle_open(
                &self.config.authorized_publisher_id,
                &self.config.derived_topic(),
                &SignedEnvelope::decode(body)?,
            )?),
            // A null response means braking is still in progress. Retry the signed stop.
            2 => serde_json::to_vec(&self.handle_command(
                "",
                "",
                true,
                &SignedEnvelope::decode(body)?,
            )?),
            3 => serde_json::to_vec(&self.handle_status_query(&SignedEnvelope::decode(body)?)?),
            4 => serde_json::to_vec(
                &self.sample_pose(std::str::from_utf8(body).map_err(|_| DENIED)?)?,
            ),
            _ => return Err(DENIED),
        }
        .map_err(|_| DOWN)
    }
}

type Command = SignedEnvelope<SignedMotionCommandV1>;
type Replies = Arc<Mutex<BTreeMap<u64, oneshot::Sender<Vec<u8>>>>>;
/// Host endpoint with an independent priority queue for safe stops.
#[derive(Debug)]
pub struct DirectControlClient {
    config: PinnedSimActuatorConfig,
    normal: mpsc::Sender<Vec<u8>>,
    stops: mpsc::Sender<Vec<u8>>,
    next: AtomicU64,
    replies: Replies,
    last_stop: Mutex<Option<Command>>,
}
/// Host endpoint for a private socket pair.
pub type DirectControl = DirectControlClient;

impl DirectControlClient {
    /// Connect to the pinned supervisor socket without a receiver signing key.
    pub fn connect(config: PinnedSimActuatorConfig) -> Result<Arc<Self>> {
        config.validate()?;
        let stream = UnixStream::connect(&config.direct_control_socket).map_err(|_| DOWN)?;
        Self::from_stream(stream, config)
    }
    /// Attach a trusted stream inside an I/O-enabled Tokio runtime.
    pub fn from_stream(stream: UnixStream, config: PinnedSimActuatorConfig) -> Result<Arc<Self>> {
        config.validate()?;
        stream.set_nonblocking(true).map_err(|_| DOWN)?;
        let (mut read, mut write) = tokio::net::UnixStream::from_std(stream)
            .map_err(|_| DOWN)?
            .into_split();
        let (normal, mut requests) = mpsc::channel::<Vec<u8>>(8);
        let (stops, mut urgent) = mpsc::channel::<Vec<u8>>(8);
        let replies = Replies::default();
        let pending = replies.clone();
        let write_budget = Duration::from_millis(2 * config.link_margin_ms);
        // Never wait for a response in the writer. A timed-out call only loses its own ID.
        let writer = async move {
            loop {
                let frame = tokio::select! {biased;
                    Some(stop) = urgent.recv() => stop,
                    Some(request) = requests.recv() => request,
                    else => break,
                };
                // Only a failed or incomplete write poisons framing. A delayed
                // reply never holds the writer or closes the connection.
                let send = async {
                    write.write_u32(frame.len() as u32).await?;
                    write.write_all(&frame).await
                };
                if !matches!(tokio::time::timeout(write_budget, send).await, Ok(Ok(()))) {
                    break;
                }
            }
        };
        let incoming = pending.clone();
        let reader = async move {
            while let Ok(n) = read.read_u32().await {
                if !(8..=LIMIT).contains(&(n as usize)) {
                    break;
                }
                let Ok(id) = read.read_u64().await else { break };
                let mut data = vec![0; n as usize - 8];
                if read.read_exact(&mut data).await.is_err() {
                    break;
                }
                let Ok(mut map) = incoming.lock() else { break };
                if let Some(tx) = map.remove(&id) {
                    let _ = tx.send(data);
                }
            }
        };
        tokio::spawn(async move {
            tokio::select! { () = writer => (), () = reader => () }
            if let Ok(mut map) = pending.lock() {
                map.clear();
            }
        });
        Ok(Arc::new(Self {
            config,
            normal,
            stops,
            next: AtomicU64::new(1),
            replies,
            last_stop: Mutex::default(),
        }))
    }
    fn send(&self, id: u64, op: u8, body: &[u8]) -> Result<()> {
        if body.len() > LIMIT - 9 {
            return Err(DENIED);
        }
        let queue = if op == 2 { &self.stops } else { &self.normal };
        queue
            .try_send([&id.to_be_bytes()[..], &[op], body].concat())
            .map_err(|_| DOWN)
    }
    async fn exchange(&self, op: u8, body: &[u8]) -> Result<Vec<u8>> {
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        self.replies.lock().map_err(|_| DOWN)?.insert(id, tx);
        // Cancellation, queue refusal and timeout must all retire the ID.
        struct Pending<'a>(&'a Replies, u64);
        impl Drop for Pending<'_> {
            fn drop(&mut self) {
                if let Ok(mut map) = self.0.lock() {
                    map.remove(&self.1);
                }
            }
        }
        let _pending = Pending(&self.replies, id);
        self.send(id, op, body)?;
        let reply = tokio::time::timeout(Duration::from_millis(2 * self.config.link_margin_ms), rx)
            .await
            .map_err(|_| DOWN)?
            .map_err(|_| DOWN)?;
        if reply.is_empty() {
            return Err(DENIED);
        }
        Ok(reply)
    }
    /// Send a stop. Return signed evidence only once stationary.
    pub async fn safe_stop(&self, c: &Command) -> Result<Option<SignedEnvelope<SafeStopAckV1>>> {
        let reply = self
            .exchange(2, &serde_json::to_vec(c).map_err(|_| DENIED)?)
            .await?;
        if reply == b"null" {
            return Ok(None);
        }
        SignedEnvelope::decode(&reply).map(Some)
    }
    /// Retry the last runtime stop for this actuator to retrieve its signed evidence.
    pub async fn stop_ack(&self, id: &str) -> Result<Option<SignedEnvelope<SafeStopAckV1>>> {
        let command = self.last_stop.lock().map_err(|_| DOWN)?.clone();
        match command {
            Some(c) if c.payload.attempt_id == id => self.safe_stop(&c).await,
            _ => Ok(None),
        }
    }
    /// Retrieve a signed reconciliation reply.
    pub async fn status(
        &self,
        q: &SignedEnvelope<ReceiverStatusQueryV1>,
    ) -> Result<SignedEnvelope<ReceiverStatusReplyV1>> {
        SignedEnvelope::decode(
            &self
                .exchange(3, &serde_json::to_vec(q).map_err(|_| DENIED)?)
                .await?,
        )
    }
    /// Retrieve a signed pose for a receiver nonce.
    pub async fn pose(&self, nonce: &str) -> Result<SignedEnvelope<TrustedPoseV1>> {
        SignedEnvelope::decode(&self.exchange(4, nonce.as_bytes()).await?)
    }
}
#[async_trait::async_trait]
impl SimReceiver for DirectControlClient {
    fn isolated_sim_domain_id(&self) -> &str {
        &self.config.isolated_sim_domain_id
    }
    fn direct_control_socket(&self) -> &str {
        &self.config.direct_control_socket
    }
    async fn challenge(&self, host: &str) -> Result<SignedEnvelope<ReceiverChallengeV1>> {
        SignedEnvelope::decode(&self.exchange(0, host.as_bytes()).await?)
    }
    async fn open(
        &self,
        o: SignedEnvelope<EnvelopeOpenV1>,
    ) -> Result<SignedEnvelope<EnvelopeOpenAckV1>> {
        SignedEnvelope::decode(
            &self
                .exchange(1, &serde_json::to_vec(&o).map_err(|_| DENIED)?)
                .await?,
        )
    }
    fn stop(&self, c: &Command) {
        if let Ok(mut last) = self.last_stop.lock() {
            *last = Some(c.clone());
        }
        if let Ok(body) = serde_json::to_vec(c) {
            let _ = self.send(self.next.fetch_add(1, Ordering::Relaxed), 2, &body);
        }
    }
}
