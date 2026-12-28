//! One bounded TCP peer. Rustls exposes its unbuffered API on bare metal.
use crate::{infer_hook, policy_gate::timestamp, ApplianceLifecycle, Live, PvhError};
use alloc::{vec, vec::Vec};
use neuronedge_os_crypto_nostd::{NoStdEd25519Verifier, NoStdHasher};
use neuronedge_os_crypto_traits::{Csprng, Ed25519Verifier, Hasher};
use neuronedge_os_hal::HalError;
use zeroize::Zeroizing;
const MAX_UNAUTH_REQUESTS_PER_CONN: u8 = 2;
const UNAUTH_SESSION_DEADLINE_NS: u64 = 5_000_000_000;
const REQUEST_DEADLINE_NS: u64 = 5_000_000_000;

fn fatal_tx(result: Result<(), HalError>) -> bool {
    matches!(result, Err(HalError::Device | HalError::Descriptor))
}
use neuronedge_os_hal::virtio::{MmioBus, PrivateFrame, VirtioNetDevice};
use rustls::{server::UnbufferedServerConnection, unbuffered::ConnectionState};
use serde_json::{json, Value};
use smoltcp::{
    iface::{Config, Interface, SocketHandle, SocketSet},
    phy::{self, Device, DeviceCapabilities},
    socket::tcp,
    time::{Duration, Instant},
    wire::{EthernetAddress, IpAddress, IpCidr, Ipv4Address},
};
use PvhError::{Network, Request};

/// Maximum plaintext bytes before a newline.
pub const MAX_REQUEST_BYTES: usize = 16_384;
const MTU: usize = 1514;
const WIRE: usize = 32 * 1024;

/// The HAL takes exactly one snapshot of each received DMA frame.
pub struct VirtioNetPhy<'a, B: MmioBus> {
    device: &'a mut VirtioNetDevice<B>,
    failed: bool,
}
/// Private frame with no further access to DMA.
#[derive(Debug)]
pub struct Rx(PrivateFrame);
impl phy::RxToken for Rx {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(self.0.bytes())
    }
}
/// Synchronous transmit capability.
pub struct Tx<'a, B: MmioBus>(&'a mut VirtioNetDevice<B>, &'a mut bool);
impl<B: MmioBus> phy::TxToken for Tx<'_, B> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut frame = vec![0; len];
        let r = f(&mut frame);
        *self.1 |= len > MTU || fatal_tx(self.0.transmit(&frame));
        r
    }
}
impl<B: MmioBus> Device for VirtioNetPhy<'_, B> {
    type RxToken<'a>
        = Rx
    where
        Self: 'a;
    type TxToken<'a>
        = Tx<'a, B>
    where
        Self: 'a;
    fn capabilities(&self) -> DeviceCapabilities {
        let mut c = DeviceCapabilities::default();
        c.max_transmission_unit = MTU;
        c
    }
    fn receive(&mut self, _: Instant) -> Option<(Rx, Tx<'_, B>)> {
        match self.device.receive() {
            Ok(Some(frame)) if frame.bytes().len() <= MTU => {
                Some((Rx(frame), Tx(self.device, &mut self.failed)))
            }
            Err(_) => {
                self.failed = true;
                None
            }
            _ => None,
        }
    }
    fn transmit(&mut self, _: Instant) -> Option<Tx<'_, B>> {
        Some(Tx(self.device, &mut self.failed))
    }
}

/// Sign compact, recursively key-sorted JSON after removing op and both client fields.
/// The operation and sequence are separately bound in the request domain.
pub fn request_message(
    nonce: &[u8; 16],
    seq: u64,
    op: &str,
    payload: &Value,
) -> Result<Vec<u8>, PvhError> {
    let mut body = payload.clone();
    body.sort_all_objects();
    let digest = NoStdHasher.sha256(&serde_json::to_vec(&body).map_err(|_| Request)?);
    let mut msg = b"neuronedge-os:pvh:req:v1\0".to_vec();
    msg.extend(nonce);
    msg.extend(seq.to_be_bytes());
    msg.extend(op.as_bytes());
    msg.push(0);
    msg.extend(digest);
    Ok(msg)
}
impl Live {
    fn handle(&mut self, line: &[u8]) -> Result<Value, PvhError> {
        if line.len() > MAX_REQUEST_BYTES {
            return Err(Request);
        }
        let mut body: Value = serde_json::from_slice(line).map_err(|_| Request)?;
        let op = body.get_mut("op").ok_or(Request)?.take();
        let op = op.as_str().ok_or(Request)?;
        if op == "status" {
            let mut v = self.summary.clone();
            v["receipt_count"] = self.ledger.count().into();
            return Ok(v);
        }
        let denied = || Ok(json!({"decision":"deny","reason":"unauthorized_client"}));
        let map = body.as_object_mut().ok_or(Request)?;
        map.remove("op");
        let Some(seq) = map.remove("client_seq").and_then(|n| n.as_u64()) else {
            return denied();
        };
        let sig = map.remove("client_sig_hex").unwrap_or_default();
        let mut signature = [0; 64];
        if seq <= self.last_seq
            || (self.last_seq == 0 && seq != 1)
            || hex::decode_to_slice(sig.as_str().unwrap_or(""), &mut signature).is_err()
        {
            return denied();
        }
        let msg = request_message(&self.nonce, seq, op, &body)?;
        if NoStdEd25519Verifier
            .verify(&self.pins.client, &msg, &signature)
            .is_err()
        {
            return denied();
        }
        self.last_seq = seq;
        let now = timestamp(self.now()?)?;
        match op {
            "evaluate_grant" => {
                let digest = neuronedge_os_types::Sha256Digest::from_bytes(
                    msg[msg.len() - 32..].try_into().map_err(|_| Request)?,
                );
                self.evaluate(
                    serde_json::from_value(body).map_err(|_| Request)?,
                    digest,
                    now,
                )
            }
            "export_receipts" if body == json!({}) => Ok(self.export()),
            "infer_local" if body["data_class"] == "local_only" => {
                infer_hook::infer(
                    now,
                    body["prompt_tokens"]
                        .as_u64()
                        .and_then(|v| v.try_into().ok())
                        .ok_or(Request)?,
                )?;
                Ok(json!({"route":"local","local_only_enforced":true,"infer_ok":true}))
            }
            "shutdown" if body == json!({}) => Ok(json!({"ok":true,"shutting_down":true})),
            _ => Err(Request),
        }
    }
}
impl ApplianceLifecycle {
    /// Run one bounded control request locally, including during boot self-test.
    pub fn request(&mut self, line: &[u8]) -> Result<Value, PvhError> {
        self.live.as_mut().ok_or(PvhError::Binding)?.handle(line)
    }
}

struct Peer {
    tls: UnbufferedServerConnection,
    input: Vec<u8>,
    output: Vec<u8>,
    plain: Zeroizing<Vec<u8>>,
    deadline: u64,
    unauth_requests: u8,
    last_authenticated: Option<u64>,
    closing: bool,
    shutdown: bool,
}
impl Peer {
    fn new(live: &Live, ns: u64) -> Result<Self, PvhError> {
        Ok(Self {
            tls: UnbufferedServerConnection::new(live.config.clone()).map_err(|_| Network)?,
            input: Vec::with_capacity(WIRE),
            output: Vec::with_capacity(WIRE),
            plain: Zeroizing::new(Vec::with_capacity(WIRE)),
            deadline: ns.saturating_add(UNAUTH_SESSION_DEADLINE_NS),
            unauth_requests: 0,
            last_authenticated: None,
            closing: false,
            shutdown: false,
        })
    }
    fn expired(&self, ns: u64) -> bool {
        ns >= self.deadline
    }
    fn step(&mut self, live: &mut Live, ns: u64) -> Result<(), PvhError> {
        use ConnectionState::*;
        if self.expired(ns) {
            return Err(Network);
        }
        let mut fatal = false;
        for _ in 0..64 {
            let status = self.tls.process_tls_records(&mut self.input);
            let mut discard = status.discard;
            let mut stop = false;
            match status.state {
                Err(_) if !fatal => {
                    fatal = true;
                    self.closing = true;
                } // Poll again to encode the queued fatal alert.
                Ok(EncodeTlsData(mut data)) => {
                    let start = self.output.len();
                    self.output.resize(WIRE, 0);
                    let n = data
                        .encode(&mut self.output[start..])
                        .map_err(|_| Network)?;
                    self.output.truncate(start + n);
                }
                Ok(TransmitTlsData(tx)) => {
                    tx.done();
                    stop = true;
                }
                Ok(BlockedHandshake) => stop = true,
                Ok(ReadTraffic(mut traffic)) => {
                    while let Some(record) = traffic.next_record() {
                        let record = record.map_err(|_| Network)?;
                        discard += record.discard;
                        if self.plain.len() + record.payload.len() > WIRE {
                            return Err(Request);
                        }
                        self.plain.extend_from_slice(record.payload);
                    }
                }
                Ok(WriteTraffic(mut writer)) => {
                    if let Some(end) = self.plain.iter().position(|b| *b == b'\n') {
                        // Only a verified signature can advance the replay counter.
                        let previous = live.last_seq;
                        let response = live.handle(&self.plain[..end])?;
                        if live.last_seq > previous {
                            self.deadline = ns.saturating_add(REQUEST_DEADLINE_NS);
                            self.last_authenticated = Some(ns);
                        } else {
                            self.unauth_requests += 1;
                        }
                        self.plain.drain(..=end);
                        let mut bytes = serde_json::to_vec(&response).map_err(|_| Request)?;
                        bytes.push(b'\n');
                        // Full exports span several TLS records and TCP windows.
                        self.output
                            .resize(bytes.len() + bytes.len().div_ceil(16384) * 64 + 128, 0);
                        let mut n = writer
                            .encrypt(&bytes, &mut self.output)
                            .map_err(|_| Network)?;
                        self.shutdown = response["shutting_down"] == true;
                        if self.shutdown || self.unauth_requests >= MAX_UNAUTH_REQUESTS_PER_CONN {
                            n += writer
                                .queue_close_notify(&mut self.output[n..])
                                .map_err(|_| Network)?;
                            self.closing = true;
                        }
                        self.output.truncate(n);
                    } else if self.plain.len() > MAX_REQUEST_BYTES {
                        return Err(Request);
                    }
                    stop = true;
                }
                Ok(PeerClosed | Closed) => {
                    self.closing = true;
                    stop = true
                }
                _ => return Err(Network),
            }
            self.input.drain(..discard);
            if stop {
                return Ok(());
            }
        }
        Err(Network)
    }
}

/// Single listener borrowing the appliance exclusively until all TLS state drops.
pub struct PvhNetServer<'a, B: MmioBus> {
    live: &'a mut Live,
    phy: VirtioNetPhy<'a, B>,
    iface: Interface,
    sockets: SocketSet<'static>,
    handle: SocketHandle,
    port: u16,
    peer: Option<Peer>,
    last_activity: Option<u64>,
}
impl<'a, B: MmioBus> PvhNetServer<'a, B> {
    /// Configure one IPv4 /24 and a default gateway.
    pub fn new(
        appliance: &'a mut ApplianceLifecycle,
        device: &'a mut VirtioNetDevice<B>,
        ip: Ipv4Address,
        gw: Ipv4Address,
        port: u16,
    ) -> Result<Self, PvhError> {
        let live = appliance.live.as_mut().ok_or(PvhError::Binding)?;
        if !live.reseeded {
            return Err(PvhError::Binding);
        }
        let mac = EthernetAddress(device.mac());
        if !mac.is_unicast()
            || mac.0 == [0; 6]
            || !IpAddress::from(ip).is_unicast()
            || !IpAddress::from(gw).is_unicast()
            || port == 0
        {
            return Err(Network);
        }
        let mut config = Config::new(mac.into());
        let mut seed = [0; 8];
        live.gate.fill_bytes(&mut seed)?;
        config.random_seed = u64::from_le_bytes(seed);
        let mut phy = VirtioNetPhy {
            device,
            failed: false,
        };
        let mut iface = Interface::new(config, &mut phy, Instant::ZERO);
        iface.update_ip_addrs(|ips| {
            let _ = ips.push(IpCidr::new(ip.into(), 24));
        });
        iface
            .routes_mut()
            .add_default_ipv4_route(gw)
            .map_err(|_| Network)?;
        let mut sockets = SocketSet::new(vec![]);
        let ring = || tcp::SocketBuffer::new(vec![0; 16384]);
        let mut socket = tcp::Socket::new(ring(), ring());
        socket.set_timeout(Some(Duration::from_secs(10)));
        socket.listen(port).map_err(|_| Network)?;
        let handle = sockets.add(socket);
        Ok(Self {
            live,
            phy,
            iface,
            sockets,
            handle,
            port,
            peer: None,
            last_activity: None,
        })
    }
    /// Time since the first poll or the last authenticated request.
    pub fn idle_ns(&mut self, ns: u64) -> u64 {
        ns.saturating_sub(*self.last_activity.get_or_insert(ns))
    }
    /// Poll with VerifiedClock nanoseconds. An authenticated shutdown survives peer reset.
    pub fn poll(&mut self, ns: u64) -> Result<bool, PvhError> {
        self.live.maybe_rotate_tls_cert()?;
        self.last_activity.get_or_insert(ns);
        let now = Instant::from_millis((ns / 1_000_000) as i64);
        self.iface.poll(now, &mut self.phy, &mut self.sockets);
        if self.phy.failed {
            return Err(Network);
        }
        let s = self.sockets.get_mut::<tcp::Socket>(self.handle);
        // Keep the deadline through FIN-WAIT and LAST-ACK. A peer may withhold its ACK.
        if self.peer.as_ref().is_some_and(|p| p.expired(ns)) {
            let shutdown = self.peer.as_ref().is_some_and(|p| p.shutdown);
            s.abort();
            self.peer = None;
            self.iface.poll(now, &mut self.phy, &mut self.sockets);
            if self.phy.failed {
                return Err(Network);
            }
            return Ok(shutdown);
        }
        if !s.may_send() {
            if matches!(
                s.state(),
                tcp::State::Closed | tcp::State::TimeWait | tcp::State::FinWait2
            ) {
                if self.peer.take().is_some_and(|p| p.shutdown) {
                    return Ok(true);
                }
                s.abort();
                s.listen(self.port).map_err(|_| Network)?;
            }
            return Ok(false);
        }
        if self.peer.is_none() {
            self.peer = Some(Peer::new(self.live, ns)?)
        }
        let p = self.peer.as_mut().ok_or(Network)?;
        if p.output.is_empty() && !p.closing {
            if s.can_recv() {
                let start = p.input.len();
                p.input.resize(WIRE, 0);
                let n = s.recv_slice(&mut p.input[start..]).map_err(|_| Network)?;
                p.input.truncate(start + n);
            }
            if (!p.input.is_empty() || p.plain.contains(&b'\n'))
                && (p.step(self.live, ns).is_err() || p.input.len() == WIRE)
            {
                p.output.clear();
                p.closing = true;
            }
            if let Some(at) = p.last_authenticated.take() {
                self.last_activity = Some(at);
            }
            if !s.may_recv() && !s.can_recv() {
                p.closing = true
            }
        }
        if s.can_send() && !p.output.is_empty() {
            let n = s.send_slice(&p.output).map_err(|_| Network)?;
            p.output.drain(..n);
        }
        if p.closing && p.output.is_empty() && s.send_queue() == 0 {
            s.close();
            self.iface.poll(now, &mut self.phy, &mut self.sockets);
            if self.phy.failed {
                return Err(Network);
            }
            if p.shutdown {
                return Ok(true);
            }
        }
        Ok(false)
    }
}
macro_rules! debug_transport {
    ($name:ident) => {
        impl<B: MmioBus> core::fmt::Debug for $name<'_, B> {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str(stringify!($name))
            }
        }
    };
}
debug_transport!(VirtioNetPhy);
debug_transport!(Tx);
debug_transport!(PvhNetServer);

#[cfg(test)]
enum PeerCase {
    Oversize,
    Status,
    Authenticated,
}

#[test]
fn pinned_loopback_rejects_oversize_across_records() {
    exercise_peer(PeerCase::Oversize);
}
#[test]
fn two_status_requests_close_without_renewal() {
    exercise_peer(PeerCase::Status);
}
#[test]
fn authenticated_request_renews_both_deadlines() {
    exercise_peer(PeerCase::Authenticated);
}
#[cfg(test)]
#[allow(clippy::unwrap_used)]
fn exercise_peer(case: PeerCase) {
    use neuronedge_os_crypto_fips::{tls, FipsPolicy};
    use std::io::Write;
    let mut appliance = crate::tests::app();
    let live = appliance.live.as_mut().unwrap();
    let mut roots = rustls::RootCertStore::empty();
    let field = |key: &str| hex::decode(live.summary[key].as_str().unwrap()).unwrap();
    roots.add(field("tls_cert_der_hex").into()).unwrap();
    let pin = field("tls_spki_sha256_hex").try_into().unwrap();
    let mut config = tls::client_config(
        FipsPolicy::BestEffort,
        roots,
        tls::SpkiPinSet::new(vec![pin]).unwrap(),
    )
    .unwrap();
    config.time_provider = live.config.time_provider.clone();
    let mut client = rustls::ClientConnection::new(
        alloc::sync::Arc::new(config),
        "neuronedge-os-pvh.local".try_into().unwrap(),
    )
    .unwrap();
    let mut peer = Peer::new(live, 0).unwrap();
    for _ in 0..10 {
        client.write_tls(&mut peer.input).unwrap();
        peer.step(live, 1).unwrap();
        client.read_tls(&mut peer.output.as_slice()).unwrap();
        peer.output.clear();
        client.process_new_packets().unwrap();
        if !client.is_handshaking() && !client.wants_write() {
            break;
        }
    }
    assert_eq!(
        client.protocol_version(),
        Some(rustls::ProtocolVersion::TLSv1_3)
    );
    if matches!(case, PeerCase::Authenticated) {
        use neuronedge_os_crypto_traits::Ed25519Signer;
        let signer =
            neuronedge_os_crypto_nostd::NoStdEd25519Signer::from_seed("", &[1; 32]).unwrap();
        let msg = request_message(&live.nonce, 1, "export_receipts", &json!({})).unwrap();
        let request = json!({"op":"export_receipts","client_seq":1,"client_sig_hex":hex::encode(signer.sign(&msg).unwrap())});
        writeln!(client.writer(), "{request}").unwrap();
        client.write_tls(&mut peer.input).unwrap();
        peer.step(live, 3_000_000_000).unwrap();
        assert_eq!(peer.last_authenticated.take(), Some(3_000_000_000));
        assert!(!peer.expired(7_999_999_999));
        assert!(peer.expired(8_000_000_000));
        return;
    }
    if matches!(case, PeerCase::Status) {
        for i in 1..=2 {
            client.writer().write_all(b"{\"op\":\"status\"}\n").unwrap();
            client.write_tls(&mut peer.input).unwrap();
            peer.step(live, i * 1_000_000_000).unwrap();
            client.read_tls(&mut peer.output.as_slice()).unwrap();
            peer.output.clear();
            let state = client.process_new_packets().unwrap();
            assert_eq!(state.peer_has_closed(), i == 2);
            assert_eq!(peer.closing, i == 2);
            assert!(peer.expired(5_000_000_000));
            assert_eq!(peer.last_authenticated, None);
        }
        return;
    }
    for size in [MAX_REQUEST_BYTES, 1] {
        client.writer().write_all(&vec![b'a'; size]).unwrap();
        client.write_tls(&mut peer.input).unwrap();
        assert_eq!(
            peer.step(live, 1),
            if size == 1 { Err(Request) } else { Ok(()) }
        );
    }
    assert_eq!(live.ledger.count(), 0);
}

#[test]
fn tx_timeout_is_recoverable() {
    assert!(!fatal_tx(Err(HalError::Timeout)));
    assert!(fatal_tx(Err(HalError::Device)));
    assert!(fatal_tx(Err(HalError::Descriptor)));
}
#[test]
#[allow(clippy::unwrap_used)]
fn trickle_does_not_renew_deadline() {
    let mut a = crate::tests::app();
    let live = a.live.as_mut().unwrap();
    let mut p = Peer::new(live, 10).unwrap();
    p.input.push(22);
    p.step(live, 5_000_000_009).unwrap();
    assert_eq!(p.step(live, 5_000_000_010), Err(Network));
}
