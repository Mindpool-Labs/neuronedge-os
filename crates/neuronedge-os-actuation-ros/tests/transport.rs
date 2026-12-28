//! Exercise the process boundary and the receiver's independent state transitions.
#![allow(clippy::unwrap_used)]
use neuronedge_os_actuation_ros::*;
use std::{
    os::unix::net::UnixListener,
    process::Command,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
};
use task_runtime_core::{ed25519::SigningKey, motion::*};
use task_runtime_runtime::motion::SimReceiver;

fn key(n: u8) -> SigningKey {
    SigningKey::from_bytes(&[n; 32])
}
struct Plant {
    rx: Arc<SimMotionReceiver>,
    clock: Arc<AtomicU64>,
    control: Arc<DirectControl>,
    open: EnvelopeOpenV1,
}
impl Plant {
    async fn new() -> Self {
        let clock = Arc::new(AtomicU64::default());
        let time = clock.clone();
        let cfg = pins(key(2).verifying_key().to_bytes());
        let rx = Arc::new(
            SimMotionReceiver::new(
                cfg.clone(),
                key(1).verifying_key().to_bytes(),
                key(2),
                "1".into(),
                Arc::new(move || time.load(Ordering::SeqCst)),
            )
            .unwrap(),
        );
        let control = rx.direct_control().unwrap();
        let challenge = control.challenge(&"a".repeat(64)).await.unwrap();
        let c = challenge.verify(key(2).verifying_key().as_bytes()).unwrap();
        assert_eq!(c.host_request_nonce_hex, "a".repeat(64));
        let open = opening(c, cfg);
        Self {
            rx,
            clock,
            control,
            open,
        }
    }
    fn set(&self, ms: u64) {
        self.clock.store(ms, Ordering::SeqCst)
    }
    async fn admit(&self) -> bool {
        self.control
            .open(SignedEnvelope::sign(self.open.clone(), &key(1)).unwrap())
            .await
            .is_ok()
    }
    fn status(&self) -> ReceiverSessionStatus {
        let o = &self.open;
        let query = query(o, &key(1));
        let reply = self.rx.handle_status_query(&query).unwrap();
        let r = reply.verify(key(2).verifying_key().as_bytes()).unwrap();
        assert_eq!(r.query_nonce_hex, query.payload.query_nonce_hex);
        r.status
    }
    fn command(&self, stop: bool) -> SignedEnvelope<SignedMotionCommandV1> {
        let o = &self.open;
        command(o, stop, &key(1))
    }
}
#[tokio::test]
async fn private_process_relay_and_independent_stop() {
    use ReceiverSessionStatus::*;
    let p = Plant::new().await;
    assert!(p.admit().await);
    assert_eq!(p.status(), Open);
    let dir = tempfile::tempdir().unwrap();
    let a = dir.path().join("a");
    let b = dir.path().join("b");
    let host = UnixListener::bind(&a).unwrap();
    let router = UnixListener::bind(&b).unwrap();
    let mut relay = Command::new(env!("CARGO_BIN_EXE_cap-actuation-ros"));
    relay.arg(a).arg(b);
    #[cfg(target_os = "linux")]
    for gid in rustix::process::getgroups().unwrap() {
        relay.arg(format!("--allow-gid={}", gid.as_raw()));
    }
    let mut child = relay.spawn().unwrap();
    let server = IsolatedSimRouter::new(p.rx.clone());
    server
        .serve_publisher(
            router.accept().unwrap().0,
            rustix::process::geteuid().as_raw(),
            Some(child.id()),
        )
        .unwrap();
    let peer = RouterPeerHandle::receive(host.accept().unwrap().0).unwrap();
    assert_eq!(peer.authenticated_peer_id(), "relay");
    let mut c = p.command(false);
    c.payload.linear_mm_s = 300;
    assert!(peer
        .publish(&p.open.topic, &serde_json::to_vec(&c).unwrap())
        .is_err());
    assert_eq!(p.rx.velocity().unwrap(), (0, 0));
    peer.publish(
        &p.open.topic,
        &serde_json::to_vec(&p.command(false)).unwrap(),
    )
    .unwrap();
    assert_eq!(p.rx.velocity().unwrap(), (400, 500));
    child.kill().unwrap();
    child.wait().unwrap();
    p.set(400);
    p.control.stop(&p.command(true));
    p.control.challenge(&"d".repeat(64)).await.unwrap();
    assert_eq!(p.status(), ClosedDecelerating);
    assert!(p.rx.stop_ack("attempt").unwrap().is_none());
    p.set(500);
    assert_eq!(p.status(), ClosedStationary);
    assert!(
        p.rx.stop_ack("attempt")
            .unwrap()
            .unwrap()
            .payload
            .observed_stationary
    );
    let pose = p.rx.sample_pose(&p.open.receiver_nonce_hex).unwrap();
    assert_eq!((pose.payload.x_mm, pose.payload.y_mm), (178, 20));
}
#[tokio::test]
async fn challenge_retirement_expiry_and_out_of_order_delivery() {
    let p = Plant::new().await;
    assert_eq!(p.status(), ReceiverSessionStatus::NeverOpenedStationary);
    assert_eq!(p.status(), ReceiverSessionStatus::NeverOpenedStationary);
    assert!(!p.admit().await);
    let p = Plant::new().await;
    p.set(1000);
    assert!(!p.admit().await);
    p.control.stop(&p.command(true));
    p.control.challenge(&"d".repeat(64)).await.unwrap();
    assert!(p.rx.stop_ack("attempt").unwrap().is_some());
    let mut p = Plant::new().await;
    p.open.boot_generation = "2".into();
    assert!(!p.admit().await);
    p.open.boot_generation = "1".into();
    p.open.max_linear_mm_s = 501;
    assert!(!p.admit().await);
    p.open.max_linear_mm_s = 400;
    assert!(p.admit().await);
    let peer = IsolatedSimRouter::new(p.rx.clone()).publisher().unwrap();
    p.set(51);
    assert!(peer
        .publish(
            &p.open.topic,
            &serde_json::to_vec(&p.command(false)).unwrap()
        )
        .is_err());
    assert_eq!(p.rx.velocity().unwrap(), (0, 0));
    p.set(800);
    assert_eq!(p.status(), ReceiverSessionStatus::ClosedStationary);
    p.open.attempt_id = "new".into();
    assert!(!p.admit().await);
}

#[tokio::test]
async fn stalled_publisher_does_not_block_control_or_leave_a_reusable_stream() {
    use std::{io::Write, os::unix::net::UnixStream, time::Duration};
    let p = Plant::new().await;
    assert!(p.admit().await);
    let cmd = serde_json::to_vec(&p.command(false)).unwrap();
    IsolatedSimRouter::new(p.rx.clone())
        .publisher()
        .unwrap()
        .publish(&p.open.topic, &cmd)
        .unwrap();
    let (client, mut stalled) = UnixStream::pair().unwrap();
    stalled.write_all(b"\x00\x00\x00\x05relay").unwrap();
    let peer = Arc::new(RouterPeerHandle::receive(client).unwrap());
    let publish = peer.publish_async(p.open.topic.clone(), cmd.clone());
    tokio::pin!(publish);
    tokio::select! {_ = tokio::time::sleep(Duration::from_millis(5))=>{},r=&mut publish=>unreachable!("early response {r:?}")}
    p.control.stop(&p.command(true));
    p.control.challenge(&"f".repeat(64)).await.unwrap();
    assert_eq!(p.status(), ReceiverSessionStatus::ClosedDecelerating);
    p.set(100);
    assert_eq!(p.rx.velocity().unwrap(), (0, 0));
    assert!(tokio::time::timeout(Duration::from_secs(1), publish)
        .await
        .unwrap()
        .is_err());
    assert!(stalled.write_all(b"late").is_err());
    assert!(peer.publish(&p.open.topic, &cmd).is_err());
}

fn pins(receiver: [u8; 32]) -> PinnedSimActuatorConfig {
    PinnedSimActuatorConfig {
        robot_id: "rover".into(),
        isolated_sim_domain_id: "sim://lab".into(),
        direct_control_socket: "control.sock".into(),
        receiver_pubkey_ed25519: receiver,
        authorized_publisher_id: "relay".into(),
        coordinate_frame_id: "map".into(),
        sim_hard_linear_mm_s: 500,
        sim_hard_angular_mrad_s: 500,
        sim_t_stop_max_ms: 100,
        sim_footprint_radius_mm: 10,
        sim_min_pose_uncertainty_mm: 5,
        link_margin_ms: 50,
    }
}
fn opening(c: &ReceiverChallengeV1, cfg: PinnedSimActuatorConfig) -> EnvelopeOpenV1 {
    EnvelopeOpenV1 {
        receiver_session_id: c.receiver_session_id.clone(),
        receiver_nonce_hex: c.receiver_nonce_hex.clone(),
        envelope_id: "envelope".into(),
        attempt_id: "attempt".into(),
        task_id: "task".into(),
        run_epoch: 1,
        actuator_id: cfg.actuator_id(),
        boot_generation: "1".into(),
        topic: cfg.derived_topic(),
        publisher_id: cfg.authorized_publisher_id,
        max_linear_mm_s: 400,
        max_angular_mrad_s: 500,
        max_hold_ms: 500,
        envelope_deadline_offset_ms: 1000,
        stop_trigger_offset_ms: 800,
        t_stop_max_ms: 100,
        link_margin_ms: 50,
    }
}
fn query(o: &EnvelopeOpenV1, signer: &SigningKey) -> SignedEnvelope<ReceiverStatusQueryV1> {
    SignedEnvelope::sign(
        ReceiverStatusQueryV1 {
            query_nonce_hex: "b".repeat(64),
            actuator_id: o.actuator_id.clone(),
            envelope_id: o.envelope_id.clone(),
            attempt_id: o.attempt_id.clone(),
            expected_receiver_session_id: o.receiver_session_id.clone(),
            expected_receiver_nonce_hex: o.receiver_nonce_hex.clone(),
        },
        signer,
    )
    .unwrap()
}
fn command(
    o: &EnvelopeOpenV1,
    stop: bool,
    signer: &SigningKey,
) -> SignedEnvelope<SignedMotionCommandV1> {
    SignedEnvelope::sign(
        SignedMotionCommandV1 {
            receiver_session_id: o.receiver_session_id.clone(),
            receiver_nonce_hex: o.receiver_nonce_hex.clone(),
            envelope_id: o.envelope_id.clone(),
            attempt_id: o.attempt_id.clone(),
            task_id: o.task_id.clone(),
            run_epoch: 1,
            actuator_id: o.actuator_id.clone(),
            topic: o.topic.clone(),
            publisher_id: o.publisher_id.clone(),
            seq: if stop { 2 } else { 1 },
            apply_by_offset_ms: 50,
            hold_until_offset_ms: 500,
            linear_mm_s: if stop { 0 } else { 400 },
            angular_mrad_s: if stop { 0 } else { 500 },
            safe_stop: stop,
            stop_reason: stop.then_some(StopReason::Cancelled),
        },
        signer,
    )
    .unwrap()
}

fn fresh_key() -> SigningKey {
    let mut seed = [0; 32];
    hex::decode_to_slice(task_runtime_runtime::ids::nonce(), &mut seed).unwrap();
    SigningKey::from_bytes(&seed)
}
#[tokio::test]
async fn separate_receiver_without_bridge() {
    use std::io::{BufRead, BufReader, Read};
    use std::process::Stdio;
    if let Ok(path) = std::env::var("TEST_RECEIVER_SOCKET") {
        let mut host = [0; 32];
        hex::decode_to_slice(std::env::var("TEST_HOST_PUBLIC").unwrap(), &mut host).unwrap();
        let signer = fresh_key();
        let public = signer.verifying_key().to_bytes();
        let mut cfg = pins(public);
        cfg.direct_control_socket = path.clone();
        let listener = UnixListener::bind(path).unwrap();
        let start = std::time::Instant::now();
        let rx = Arc::new(
            SimMotionReceiver::new(
                cfg,
                host,
                signer,
                "1".into(),
                Arc::new(move || start.elapsed().as_millis() as u64),
            )
            .unwrap(),
        );
        let server = DirectControlServer::new(listener, rx).unwrap();
        // Only the public installation pin leaves this process.
        println!("receiver-key={}", hex::encode(public));
        tokio::task::spawn_blocking(move || server.serve())
            .await
            .unwrap()
            .unwrap();
        return;
    }
    let host = fresh_key();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ctrl");
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "separate_receiver_without_bridge", "--nocapture"])
        .env("TEST_RECEIVER_SOCKET", &path)
        .env(
            "TEST_HOST_PUBLIC",
            hex::encode(host.verifying_key().to_bytes()),
        )
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut output = BufReader::new(child.stdout.take().unwrap());
    let pin = output
        .by_ref()
        .lines()
        .find_map(|line| {
            line.unwrap()
                .split_once("receiver-key=")
                .map(|(_, s)| s.to_owned())
        })
        .unwrap();
    let mut public = [0; 32];
    hex::decode_to_slice(pin, &mut public).unwrap();
    let mut cfg = pins(public);
    cfg.direct_control_socket = path.to_str().unwrap().into();
    let client = DirectControlClient::connect(cfg.clone()).unwrap();
    let nonce = task_runtime_runtime::ids::nonce();
    let challenge = client.challenge(&nonce).await.unwrap();
    let c = challenge.verify(&public).unwrap();
    assert_eq!(c.host_request_nonce_hex, nonce);
    let o = opening(c, cfg);
    let ack = client
        .open(SignedEnvelope::sign(o.clone(), &host).unwrap())
        .await
        .unwrap();
    assert!(ack.verify(&public).unwrap().accepted);
    let pose = client.pose(&o.receiver_nonce_hex).await.unwrap();
    assert_eq!(
        pose.verify(&public).unwrap().receiver_nonce_hex,
        o.receiver_nonce_hex
    );
    let stop = client
        .safe_stop(&command(&o, true, &host))
        .await
        .unwrap()
        .unwrap();
    assert!(stop.verify(&public).unwrap().observed_stationary);
    assert_eq!(stop.payload.attempt_id, o.attempt_id);
    let q = query(&o, &host);
    let status = client.status(&q).await.unwrap();
    assert_eq!(
        status.verify(&public).unwrap().status,
        ReceiverSessionStatus::ClosedStationary
    );
    assert_eq!(status.payload.query_nonce_hex, q.payload.query_nonce_hex);
    drop(client);
    assert!(tokio::task::spawn_blocking(move || child.wait())
        .await
        .unwrap()
        .unwrap()
        .success());
}

#[tokio::test]
async fn delayed_open_reply_cannot_consume_a_stop_retry() {
    use std::{
        io::{Read, Write},
        os::unix::net::UnixStream,
        time::Duration,
    };
    let p = Plant::new().await;
    let (host, mut server) = UnixStream::pair().unwrap();
    let control =
        DirectControlClient::from_stream(host, pins(key(2).verifying_key().to_bytes())).unwrap();
    fn request(stream: &mut UnixStream, op: u8) -> Vec<u8> {
        let mut size = [0; 4];
        stream.read_exact(&mut size).unwrap();
        let mut frame = vec![0; u32::from_be_bytes(size) as usize];
        stream.read_exact(&mut frame).unwrap();
        assert_eq!(frame[8], op);
        frame
    }
    fn reply(stream: &mut UnixStream, id: &[u8], data: &[u8]) {
        stream
            .write_all(&((8 + data.len()) as u32).to_be_bytes())
            .unwrap();
        stream.write_all(&id[..8]).unwrap();
        stream.write_all(data).unwrap();
    }
    let receiver = p.rx.clone();
    let worker = std::thread::spawn(move || {
        let open = request(&mut server, 1);
        let first = request(&mut server, 2);
        receiver.stop(&SignedEnvelope::decode(&first[9..]).unwrap());
        let ack = receiver.stop_ack("attempt").unwrap().unwrap();
        reply(&mut server, &open, b"late");
        let retry = request(&mut server, 2);
        reply(&mut server, &retry, &serde_json::to_vec(&ack).unwrap());
    });
    let open = control.open(SignedEnvelope::sign(p.open.clone(), &key(1)).unwrap());
    let stop = p.command(true);
    let retry = async {
        tokio::time::sleep(Duration::from_millis(120)).await;
        control.stop(&stop);
        control.safe_stop(&stop).await.unwrap().unwrap()
    };
    let (result, ack) = tokio::join!(open, retry);
    assert_eq!(
        result.unwrap_err(),
        task_runtime_core::reason::ReasonCode::DependencyUnavailable
    );
    assert!(
        ack.verify(key(2).verifying_key().as_bytes())
            .unwrap()
            .observed_stationary
    );
    worker.join().unwrap();
}

#[tokio::test]
async fn stop_bindings_unused_nonce_and_trigger_limit() {
    let mut p = Plant::new().await;
    let stop = p.command(true);
    assert!(p.control.safe_stop(&stop).await.unwrap().is_some());
    for field in 0..4 {
        let mut bad = stop.payload.clone();
        match field {
            0 => bad.receiver_session_id.push('a'),
            1 => bad.receiver_nonce_hex = "b".repeat(64),
            2 => bad.envelope_id.push('x'),
            _ => bad.attempt_id.push('x'),
        }
        assert!(p
            .control
            .safe_stop(&SignedEnvelope::sign(bad, &key(1)).unwrap())
            .await
            .is_err());
    }
    let unused = p.control.challenge(&"f".repeat(64)).await.unwrap();
    let active = p.control.challenge(&"e".repeat(64)).await.unwrap();
    p.open.receiver_nonce_hex = active.payload.receiver_nonce_hex;
    p.open.attempt_id = "active".into();
    assert!(p.admit().await);
    let peer = IsolatedSimRouter::new(p.rx.clone()).publisher().unwrap();
    peer.publish(
        &p.open.topic,
        &serde_json::to_vec(&p.command(false)).unwrap(),
    )
    .unwrap();
    let mut other = stop.payload;
    other.attempt_id = "unused".into();
    other.receiver_nonce_hex = unused.payload.receiver_nonce_hex;
    let other = SignedEnvelope::sign(other, &key(1)).unwrap();
    assert!(p.control.safe_stop(&other).await.unwrap().is_none());
    assert_eq!(p.rx.velocity().unwrap(), (400, 500));
    assert_eq!(p.rx.active_nonce().unwrap(), p.open.receiver_nonce_hex);
    p.set(400);
    let mut bad = p.command(false).payload;
    bad.seq = 2;
    bad.apply_by_offset_ms = 450;
    bad.hold_until_offset_ms = 801;
    let bad = SignedEnvelope::sign(bad, &key(1)).unwrap();
    assert_eq!(
        peer.publish(&p.open.topic, &serde_json::to_vec(&bad).unwrap()),
        Err(task_runtime_core::reason::ReasonCode::EnvelopeBoundsExceeded)
    );
    p.set(500);
    assert!(p.control.safe_stop(&other).await.unwrap().is_some());
}

#[tokio::test]
async fn publisher_identity_requires_kernel_uid_and_pid() {
    let p = Plant::new().await;
    let router = IsolatedSimRouter::new(p.rx);
    let uid = rustix::process::geteuid().as_raw();
    for (expected, pid) in [
        (uid.wrapping_add(1), None),
        (uid, Some(std::process::id() + 1)),
    ] {
        let (_peer, server) = std::os::unix::net::UnixStream::pair().unwrap();
        assert_eq!(
            router.serve_publisher(server, expected, pid),
            Err(task_runtime_core::reason::ReasonCode::AuthorityDenied)
        );
    }
}

#[tokio::test]
async fn challenge_and_settled_history_limits_preserve_the_open_attempt() {
    let p = Plant::new().await;
    assert!(p.admit().await);
    let mut nonces = Vec::new();
    for _ in 0..64 {
        nonces.push(
            p.control
                .challenge(&task_runtime_runtime::ids::nonce())
                .await
                .unwrap()
                .payload
                .receiver_nonce_hex,
        );
    }
    assert!(p.control.challenge(&"a".repeat(64)).await.is_err());
    let mut first = None;
    for index in 0..257 {
        let mut o = p.open.clone();
        o.attempt_id = format!("retired-{index}");
        o.receiver_nonce_hex = match nonces.pop() {
            Some(n) => n,
            None => {
                p.control
                    .challenge(&task_runtime_runtime::ids::nonce())
                    .await
                    .unwrap()
                    .payload
                    .receiver_nonce_hex
            }
        };
        let c = command(&o, true, &key(1));
        assert!(p.control.safe_stop(&c).await.unwrap().is_some());
        first.get_or_insert(c);
    }
    assert!(p.control.safe_stop(&first.unwrap()).await.is_err());
    assert_eq!(p.rx.active_nonce().unwrap(), p.open.receiver_nonce_hex);
}

#[tokio::test]
async fn blocked_control_write_retires_the_incomplete_stream() {
    use std::{
        io::{ErrorKind, Read, Write},
        os::unix::net::UnixStream,
        time::Duration,
    };
    let (mut host, mut stalled) = UnixStream::pair().unwrap();
    stalled
        .set_read_timeout(Some(Duration::from_secs(1)))
        .unwrap();
    host.set_nonblocking(true).unwrap();
    let mut sent = 0;
    loop {
        match host.write(&[0; 4096]) {
            Ok(n) => {
                assert!(n > 0);
                sent += n;
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => break,
            Err(e) => unreachable!("{e}"),
        }
    }
    let client =
        DirectControlClient::from_stream(host, pins(key(2).verifying_key().to_bytes())).unwrap();
    assert!(client.challenge(&"b".repeat(64)).await.is_err());
    tokio::time::sleep(Duration::from_millis(25)).await;
    let bytes = tokio::task::spawn_blocking(move || {
        let mut bytes = Vec::new();
        stalled.read_to_end(&mut bytes).unwrap();
        bytes
    })
    .await
    .unwrap();
    assert!(bytes.len() >= sent);
    assert!(client.challenge(&"c".repeat(64)).await.is_err());
}
