//! Signed sensor admission, pipe isolation, storage and live stop gates.
#![cfg(target_os = "linux")]
#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]
#[allow(dead_code)]
mod edge;
use edge::*;
use neuronedge_os_actuation_ros::*;
use neuronedge_os_crypto_fips::FipsHasher;
use neuronedge_os_crypto_traits::Hasher;
use neuronedge_os_sensor_ingest::*;
use neuronedge_os_types::{
    CapabilityAbiVersion, CapabilityPackId, CapabilityPackManifest, CapabilityRiskClass,
    Sha256Digest,
};
use neuronedge_osd::CapabilityHost;
use serde_json::{json, Value};
use std::{
    fs,
    io::{self, Read},
    net::{TcpListener, TcpStream},
    os::unix::fs::PermissionsExt,
    path::Path,
    sync::{
        atomic::{AtomicU8, Ordering},
        Arc,
    },
};
use task_runtime_core::{
    digest::Digest,
    ed25519::{Signer, SigningKey},
    ids::Id,
    motion::*,
    reason::ReasonCode,
    state::TaskState,
};
use task_runtime_runtime::runtime::Principal;

const PACK: &str = "cap-sensor-ingest";
const GOOD: &str = env!("CARGO_BIN_EXE_sensor-test-worker");
const BAD: &str = env!("CARGO_BIN_EXE_sensor-invalid-worker");

fn manifest(path: &Path, risk: CapabilityRiskClass) -> CapabilityPackManifest {
    let digest = Sha256Digest::from_bytes(FipsHasher.sha256(&fs::read(path).unwrap()));
    let build = |sig| {
        CapabilityPackManifest::new(
            CapabilityPackId::parse(PACK).unwrap(),
            "1.0.0".into(),
            CapabilityAbiVersion { major: 1, minor: 0 },
            risk,
            digest,
            "publisher".into(),
            sig,
        )
        .unwrap()
    };
    let bytes = build("00".repeat(64)).signing_bytes().unwrap();
    build(hex::encode(key(7).sign(&bytes).to_bytes()))
}
fn install(host: &CapabilityHost, root: &Path, source: &str) -> std::path::PathBuf {
    let path = root.join("sensor");
    fs::copy(source, &path).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
    let signed = manifest(&path, CapabilityRiskClass::ReadOnlyAdvisory);
    host.register_with_path(signed, path.clone(), true, true, true)
        .unwrap();
    path
}
fn registry(source: &str) -> (tempfile::TempDir, CapabilityHost) {
    let dir = tempfile::tempdir().unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    fs::create_dir(dir.path().join("state")).unwrap();
    let host = approval::registry(dir.path());
    install(&host, dir.path(), source);
    (dir, host)
}
fn launcher(dir: &Path) -> SensorLauncher {
    let path = dir.join("sensor");
    let pin = Sha256Digest::from_bytes(FipsHasher.sha256(&fs::read(&path).unwrap()));
    SensorLauncher::start(
        Path::new(GOOD),
        &path,
        pin,
        &rustix::process::getgroups()
            .unwrap()
            .iter()
            .map(|g| g.as_raw())
            .collect(),
    )
    .unwrap()
}
#[test]
fn confined_daemon_launch_ingest_disable() {
    let dir = tempfile::tempdir().unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let root = dir.path();
    let path = root.join("sensor");
    fs::copy(GOOD, &path).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
    let signed = manifest(&path, CapabilityRiskClass::ReadOnlyAdvisory);
    let private = |name: &str, bytes: &[u8]| {
        fs::write(root.join(name), bytes).unwrap();
        fs::set_permissions(root.join(name), fs::Permissions::from_mode(0o600)).unwrap();
    };
    private("writer", &[30; 32]);
    private("checkpoint", &[31; 32]);
    private("role-map.toml", b"entries=[]\n");
    let settings = json!({
        "state_dir":root.join("state"),"checkpoint_path":root.join("anchor"),"sources_dir":root,
        "writer_seed":root.join("writer"),"checkpoint_seed":root.join("checkpoint"),
        "writer_key_id":"writer","checkpoint_key_id":"checkpoint",
        "expected_uid":rustix::process::getuid().as_raw(),"expected_gid":rustix::process::getgid().as_raw(),
        "supplementary_gids":rustix::process::getgroups().unwrap().iter().map(|g|g.as_raw()).collect::<Vec<_>>(),
        "read_only_paths":["/proc/sys/kernel/random/boot_id"],"read_write_paths":[root],"rp_id":"runtime.example","expected_origin":"https://runtime.example",
        "hardware_keys":[{"credential_id":"issue","owner_subject":"local:issuer","algorithm":"ed25519","public_key_hex":hex::encode(public(8)),"allowed_roles":["issuer"]},{"credential_id":"approve","owner_subject":"local:operator-4","algorithm":"ed25519","public_key_hex":hex::encode(public(9)),"allowed_roles":["approver","runtime_administrator"]}],
        "pack_roots":{"publisher":hex::encode(public(7))},
        "packs":[{"pack_id":PACK,"version":"1.0.0","abi_major":1,"abi_minor":0,"risk_class":"read_only_advisory",
        "binary_sha256":signed.binary_sha256().to_oags_string(),"signer_key_id":"publisher","signature_hex":signed.ed25519_sig_hex(),
        "artifact":path,"entitled":true,"console_enabled":true,"local_allowed":true}]
    });
    private("config", &serde_json::to_vec(&settings).unwrap());
    assert!(std::process::Command::new(GOOD)
        .arg("--confined")
        .arg(dir.path())
        .status()
        .unwrap()
        .success());
}
#[derive(Debug)]
struct Idle;
impl ExecutionHaltHook for Idle {
    fn halt_side_effects(&self, _: StopReason) {
        unreachable!("no execution")
    }
}
fn frame(seq: u64, bytes: Vec<u8>) -> LocalSensorFrame {
    LocalSensorFrame::new(SensorModality::VisionFrame, 5, seq, 11, bytes).unwrap()
}
fn guard(dir: &Path) -> AuditStorageGuard {
    AuditStorageGuard::new(dir.into(), None, 1).unwrap()
}

#[test]
fn gate1_capture_every_wire_byte() {
    let (dir, host) = registry(GOOD);
    host.enable(PACK, None).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let wire = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (mut receiver, _) = listener.accept().unwrap();
    let mut s = SensorIngestSupervisor::new(
        host.live_gate(),
        wire,
        guard(dir.path()),
        Idle,
        launcher(dir.path()),
    );
    let mut markers = vec![];
    let mut expected = vec![];
    for (i, header) in [
        b"\xff\xd8\xff\xe0JFIF".as_slice(),
        b"DESCRIBE rtsp://camera/private RTSP/1.0\r\n",
        b"PCM16LE!",
    ]
    .into_iter()
    .enumerate()
    {
        let marker = hex::encode(FipsHasher.sha256(header)).into_bytes();
        assert_eq!(marker.len(), 64);
        let mut raw = header.to_vec();
        raw.extend(&marker);
        for n in 0u32..1024 {
            raw.extend(FipsHasher.sha256(&n.to_le_bytes()));
        }
        if i == 2 {
            raw.resize(65536, 0);
        }
        markers.extend([header.to_vec(), marker, raw.clone()]);
        let modality = if i == 2 {
            SensorModality::AudioChunk
        } else {
            SensorModality::VisionFrame
        };
        let f = LocalSensorFrame::new(modality, 7, i as u64, 13, raw).unwrap();
        let event = s.ingest(&f, 42).unwrap();
        assert_eq!(
            (
                event.frame_seq,
                event.zone_id,
                event.modality,
                event.recorded_at_ms
            ),
            (i as u64, 7, modality, 42)
        );
        expected.extend(event.canonical_bytes().unwrap());
        expected.push(b'\n');
    }
    drop(s);
    let mut bytes = vec![];
    receiver.read_to_end(&mut bytes).unwrap();
    assert_eq!(bytes, expected);
    for marker in markers {
        assert!(!bytes.windows(marker.len()).any(|w| w == marker));
    }
    let lines = bytes.split_inclusive(|&b| b == b'\n').collect::<Vec<_>>();
    assert_eq!(lines.len(), 3);
    for line in lines {
        let event: SensorObservationEventV1 = serde_json::from_slice(line).unwrap();
        event.validate().unwrap();
        let mut v: Value = serde_json::from_slice(line).unwrap();
        assert_eq!(v.as_object().unwrap().len(), 8);
        v["extra"] = json!("smuggled");
        assert!(serde_json::from_value::<SensorObservationEventV1>(v).is_err());
    }
}
#[test]
fn gate2_invalid_worker_is_terminated() {
    let (dir, host) = registry(BAD);
    host.enable(PACK, None).unwrap();
    let valid = json!({"nonce":1,"alert_class":"nominal","severity":"info","confidence_bps":10000});
    let mut replies = vec![
        b"{\n".to_vec(),
        b"not json\n".to_vec(),
        vec![b'x'; 257],
        b"[]\n".to_vec(),
        b"eof".to_vec(),
        format!("{valid}\n{valid}\n").into_bytes(),
        format!("{{\"nonce\":1,{}\n", &valid.to_string()[1..]).into_bytes(),
        vec![b'{', 0xff, b'}', b'\n'],
        br#"{"nonce":1,"alert_class":"ingest_halted","severity":"warning","confidence_bps":0}
"#
        .to_vec(),
    ];
    for (key, value) in [
        ("extra", json!("smuggled")),
        ("severity", json!("bad")),
        ("severity", json!({"info":null})),
        ("alert_class", json!("bad")),
        ("confidence_bps", json!(10001)),
        ("confidence_bps", json!(4999)),
        ("severity", json!("warning")),
        ("alert_class", json!("zone_intrusion")),
        ("nonce", json!(2)),
    ] {
        let mut bad = valid.clone();
        bad[key] = value;
        replies.push(format!("{bad}\n").into_bytes());
    }
    for reply in replies {
        let mut bytes = vec![];
        let mut s = SensorIngestSupervisor::new(
            host.live_gate(),
            &mut bytes,
            guard(dir.path()),
            Idle,
            launcher(dir.path()),
        );
        assert_eq!(
            s.ingest(&frame(1, reply), 1).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert!(s.worker_id().is_none());
        assert_eq!(
            s.ingest(&frame(2, vec![1]), 2).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        drop(s);
        assert!(bytes.is_empty());
    }
}
#[derive(Debug, Default)]
struct Space(AtomicU8);
impl HeadroomProbe for Space {
    fn available_bytes(&self, dir: &Path) -> io::Result<u64> {
        let which = if dir == Path::new("ledger") { 1 } else { 2 };
        Ok(if self.0.load(Ordering::SeqCst) == which {
            0
        } else {
            u64::MAX
        })
    }
}
#[tokio::test]
async fn gate3_storage_and_motion() {
    for which in [1, 2] {
        let probe = Arc::new(Space::default());
        let storage = AuditStorageGuard::with_probe(
            "ledger".into(),
            Some("external".into()),
            100,
            probe.clone(),
        )
        .unwrap();
        let k = Kit::with_storage("sim://private", Some(Arc::new(storage.clone())));
        approval::approve(&k.host);
        let root = k.dir.path();
        install(&k.host, root, GOOD);
        k.host.enable(PACK, None).unwrap();
        wait_space(&storage, true);
        let mut s = SensorIngestSupervisor::new(
            k.host.live_gate(),
            io::sink(),
            storage.clone(),
            k.rt.clone(),
            launcher(root),
        );
        let mut ring = DisposableTelemetryRing::new(4).unwrap();
        for n in 0..20 {
            ring.push(s.ingest(&frame(n, vec![1]), n).unwrap());
        }
        assert_eq!(
            ring.entries()
                .iter()
                .map(|e| e.frame_seq)
                .collect::<Vec<_>>(),
            [16, 17, 18, 19]
        );
        k.start(1, false, false).await;
        k.start(2, true, false).await;
        k.observe(1, 1).await;
        let o = k.open(2, action()).await;
        k.drive(2, 100).await;
        let db = rusqlite::Connection::open(root.join("store.db")).unwrap();
        db.execute_batch("BEGIN IMMEDIATE").unwrap();
        probe.0.store(which, Ordering::SeqCst);
        wait_space(&storage, false);
        // The runtime watchdog must stop motion even without a supervisor tick.
        k.wait_closed().await;
        assert_eq!(s.check_execution(), Err(ReasonCode::DependencyUnavailable));
        // The receiver has accepted the stop. Its brake ramp takes 100 ms.
        k.set(100);
        assert_eq!(k.rx.velocity().unwrap(), (0, 0));
        db.execute_batch("ROLLBACK").unwrap();
        k.settle(2, &o, StopReason::AuditStorageExhausted, 1).await;
        let prior = receipts(&db);
        s.ingest(&frame(21, vec![1]), 21).unwrap();
        assert_eq!(receipts(&db), prior);
        assert_eq!(k.state(1), TaskState::Running);
        // Even a stationary observation needs storage when it requests a receipt.
        let raw = json!({"node_id":"station","channel":"light","seq":2,"reading_digest":Digest::sha256(b"light")});
        let proposal =
            k.rt.propose_action(&task(1), 1, raw, EDGE_OBSERVE_ADAPTER, "reading-2")
                .await
                .unwrap();
        let refusal =
            k.rt.dispatch(&task(1), &proposal.action_id)
                .await
                .unwrap_err();
        assert_eq!(refusal.reason_code, ReasonCode::DependencyUnavailable);
        assert_eq!(receipts(&db)[..prior.len()], prior);
    }
}
#[test]
fn gate4_disable_and_live_revoke() {
    let (dir, host) = registry(GOOD);
    let mut s = SensorIngestSupervisor::new(
        host.live_gate(),
        io::sink(),
        guard(dir.path()),
        Idle,
        launcher(dir.path()),
    );
    let f = frame(1, vec![1]);
    assert!(host.sensor_ingest_artifact().is_none());
    assert!(s.ingest(&f, 1).is_err());
    assert!(s.worker_id().is_none());
    host.enable(PACK, None).unwrap();
    let (path, _) = host.sensor_ingest_artifact().unwrap();
    let signed = manifest(&path, CapabilityRiskClass::ReadOnlyAdvisory);
    assert!(host
        .register_with_path(signed.clone(), path.clone(), true, true, true)
        .is_err());
    s.ingest(&f, 2).unwrap();
    let pid = rustix::process::Pid::from_raw(s.worker_id().unwrap() as i32).unwrap();
    rustix::process::test_kill_process(pid).unwrap();
    host.disable(PACK).unwrap();
    assert_eq!(
        rustix::process::test_kill_process(pid),
        Err(rustix::io::Errno::SRCH)
    );
    assert!(host.sensor_ingest_artifact().is_none());
    assert!(s.ingest(&f, 3).is_err());
    assert!(host
        .register_with_path(
            manifest(&path, CapabilityRiskClass::SideEffecting),
            path.clone(),
            true,
            true,
            true
        )
        .is_err());
    for flags in [
        (false, true, true),
        (true, false, true),
        (true, true, false),
    ] {
        host.register_with_path(signed.clone(), path.clone(), flags.0, flags.1, flags.2)
            .unwrap();
        assert!(host.enable(PACK, None).is_err());
        assert!(host.sensor_ingest_artifact().is_none());
    }
    host.register_with_path(signed.clone(), path.clone(), true, true, true)
        .unwrap();
    host.enable(PACK, None).unwrap();
    let pinned = launcher(dir.path());
    let other = fs::read(BAD).unwrap();
    assert!(other.starts_with(b"\x7fELF"));
    assert_ne!(
        FipsHasher.sha256(&other),
        *signed.binary_sha256().as_bytes()
    );
    fs::write(&path, other).unwrap();
    let mut fresh = SensorIngestSupervisor::new(
        host.live_gate(),
        io::sink(),
        guard(dir.path()),
        Idle,
        pinned,
    );
    let error = fresh.ingest(&f, 4).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    assert_eq!(error.to_string(), "sensor SHA-256 mismatch");
    assert!(fresh.worker_id().is_none());
    host.disable(PACK).unwrap();
    assert!(host
        .register_with_path(signed, path, true, true, true)
        .is_err());
}

#[tokio::test]
async fn runtime_rejects_motion_before_intent_on_either_store() {
    let probe = Arc::new(Space::default());
    let guard =
        AuditStorageGuard::with_probe("ledger".into(), Some("external".into()), 100, probe.clone())
            .unwrap();
    let k = Kit::with_storage("sim://private", Some(Arc::new(guard.clone())));
    approval::approve(&k.host);
    k.start(1, true, false).await;
    let proposal =
        k.rt.propose_action(&task(1), 1, action(), EDGE_MOTION_ADAPTER, "motion")
            .await
            .unwrap();
    for which in [1, 2] {
        probe.0.store(0, Ordering::SeqCst);
        wait_space(&guard, true);
        probe.0.store(which, Ordering::SeqCst);
        wait_space(&guard, false);
        let refusal =
            k.rt.open_motion_envelope(&task(1), &proposal.action_id, k.control.clone(), key(1))
                .await
                .unwrap_err();
        assert_eq!(refusal.reason_code, ReasonCode::DependencyUnavailable);
        assert_eq!(k.db.read(|tx| tx.count_unsettled_attempts()).unwrap(), 0);
        assert!(k.rx.active_nonce().is_err());
    }
}

#[test]
fn concurrent_disables_kill_before_waiting_for_inflight_publication() {
    use std::{sync::mpsc, thread, time::Duration};
    struct Paused(Option<mpsc::Sender<()>>, mpsc::Receiver<()>, bool);
    impl ObservationWire for Paused {
        fn try_write(&mut self, data: &[u8]) -> io::Result<usize> {
            if !self.2 {
                self.2 = true;
                return Ok(data.len());
            }
            if let Some(start) = self.0.take() {
                start.send(()).unwrap();
            }
            self.1
                .try_recv()
                .map(|()| data.len())
                .map_err(|_| io::ErrorKind::WouldBlock.into())
        }
    }
    let (dir, host) = registry(GOOD);
    host.enable(PACK, None).unwrap();
    let (started, receiving) = mpsc::channel();
    let (release, blocked) = mpsc::channel();
    let (done, finished) = mpsc::channel();
    let mut s = SensorIngestSupervisor::new(
        host.live_gate(),
        Paused(Some(started), blocked, false),
        guard(dir.path()),
        Idle,
        launcher(dir.path()),
    );
    s.ingest(&frame(0, vec![1]), 0).unwrap();
    let pid = rustix::process::Pid::from_raw(s.worker_id().unwrap() as i32).unwrap();
    rustix::process::test_kill_process(pid).unwrap();
    thread::scope(|scope| {
        scope.spawn(|| s.ingest(&frame(1, vec![1]), 1).unwrap());
        receiving.recv_timeout(Duration::from_secs(5)).unwrap();
        for _ in 0..2 {
            let sender = done.clone();
            let registry = &host;
            scope.spawn(move || {
                registry.disable(PACK).unwrap();
                sender.send(()).unwrap();
            });
            assert_eq!(
                finished.recv_timeout(Duration::from_millis(100)),
                Err(mpsc::RecvTimeoutError::Timeout)
            );
            assert!(host.sensor_ingest_artifact().is_none());
        }
        assert_eq!(
            rustix::process::test_kill_process(pid),
            Err(rustix::io::Errno::SRCH)
        );
        assert!(
            fs::read_to_string(dir.path().join("counts.capability-audit.jsonl"))
                .unwrap()
                .contains("capability_disable")
        );
        release.send(()).unwrap();
    });
    assert_eq!(finished.try_iter().count(), 2);
    assert!(s.worker_id().is_none());
}

fn wait_space(guard: &AuditStorageGuard, healthy: bool) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    while guard.check_headroom().is_ok() != healthy {
        assert!(std::time::Instant::now() < deadline);
        std::thread::sleep(std::time::Duration::from_millis(2));
    }
}
#[test]
fn missing_newline_and_delayed_duplicate() {
    let (dir, host) = registry(BAD);
    host.enable(PACK, None).unwrap();
    let make = || {
        SensorIngestSupervisor::new(
            host.live_gate(),
            io::sink(),
            guard(dir.path()),
            Idle,
            launcher(dir.path()),
        )
    };
    let mut s = make();
    assert_eq!(
        s.ingest(&frame(1, b"{}".to_vec()), 1).unwrap_err().kind(),
        io::ErrorKind::TimedOut
    );
    assert!(s.worker_id().is_none());
    let mut s = make();
    s.ingest(&frame(1, b"delayed".to_vec()), 1).unwrap();
    assert_eq!(
        s.ingest(&frame(1, vec![1]), 2).unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
    assert!(s.worker_id().is_none());
}

fn receipts(db: &rusqlite::Connection) -> Vec<Vec<u8>> {
    db.prepare("SELECT record FROM receipts ORDER BY seq")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}
#[tokio::test]
async fn runtime_denies_class_1_to_3_before_intent_on_either_volume() {
    // The runtime binds methods, not numeric classes. Exercise a reversible
    // label, externally visible publication, and a repository merge.
    for method in effects::METHODS {
        for volume in [0, 1, 2] {
            let probe = Arc::new(Space::default());
            let guard = AuditStorageGuard::with_probe(
                "ledger".into(),
                Some("external".into()),
                100,
                probe.clone(),
            )
            .unwrap();
            let (k, effects) = Kit::with_effects("sim://private", Some(Arc::new(guard.clone())));
            wait_space(&guard, true);
            k.start(2, false, false).await;
            k.observe(2, 1).await;
            let id = k.propose_effect(method).await;
            let db = rusqlite::Connection::open(k.dir.path().join("store.db")).unwrap();
            let prior = receipts(&db);
            assert!(!prior.is_empty());
            let intents = || {
                db.query_row("SELECT COUNT(*) FROM evidence WHERE instr(CAST(entry AS TEXT), 'action.intent-recorded') > 0",[],|r|r.get::<_,i64>(0)).unwrap()
            };
            let before = intents();
            assert!(before > 0);
            probe.0.store(volume, Ordering::SeqCst);
            wait_space(&guard, volume == 0);
            let result = k.rt.dispatch(&task(1), &id).await;
            let calls = effects.0.load(Ordering::SeqCst);
            if volume == 0 {
                assert_eq!(calls, 1, "{method}: {result:?}");
                assert_eq!(intents(), before + 1);
            } else {
                assert_eq!(
                    result.unwrap_err().reason_code,
                    ReasonCode::DependencyUnavailable
                );
                assert_eq!(calls, 0);
                assert_eq!(intents(), before);
                assert_eq!(receipts(&db)[..prior.len()], prior);
            }
        }
    }
}

#[test]
fn disable_between_subscription_and_launch() {
    struct Race<'a>(&'a CapabilityHost);
    impl CapabilityGate for Race<'_> {
        fn subscribe(
            &self,
            worker: std::sync::Weak<WorkerControl>,
        ) -> Option<(std::path::PathBuf, Sha256Digest)> {
            let admission = self.0.live_gate().subscribe(worker)?;
            self.0.disable(PACK).unwrap();
            Some(admission)
        }
    }
    let (dir, host) = registry(GOOD);
    host.enable(PACK, None).unwrap();
    let mut s = SensorIngestSupervisor::new(
        Race(&host),
        io::sink(),
        guard(dir.path()),
        Idle,
        launcher(dir.path()),
    );
    assert_eq!(
        s.ingest(&frame(1, vec![1]), 1).unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );
    assert!(s.worker_id().is_none());
}

#[test]
fn partial_and_stalled_writes_end_publication() {
    struct Broken(bool, io::ErrorKind);
    impl ObservationWire for Broken {
        fn try_write(&mut self, _: &[u8]) -> io::Result<usize> {
            if std::mem::take(&mut self.0) {
                Ok(1)
            } else {
                Err(self.1.into())
            }
        }
    }
    let (dir, host) = registry(GOOD);
    host.enable(PACK, None).unwrap();
    use io::ErrorKind::*;
    for (cause, expected) in [(BrokenPipe, BrokenPipe), (WouldBlock, TimedOut)] {
        let mut s = SensorIngestSupervisor::new(
            host.live_gate(),
            Broken(true, cause),
            guard(dir.path()),
            Idle,
            launcher(dir.path()),
        );
        assert_eq!(
            s.ingest(&frame(1, vec![1]), 1).unwrap_err().kind(),
            expected
        );
        assert!(s.worker_id().is_none());
        assert_eq!(
            s.ingest(&frame(2, vec![1]), 2).unwrap_err().kind(),
            PermissionDenied
        );
    }
}

#[test]
fn rate_limit_uses_host_time() {
    let (dir, host) = registry(GOOD);
    host.enable(PACK, None).unwrap();
    let mut s = SensorIngestSupervisor::new(
        host.live_gate(),
        io::sink(),
        guard(dir.path()),
        Idle,
        launcher(dir.path()),
    );
    for i in 0..64 {
        s.ingest(&frame(i, vec![1]), i * 10000).unwrap();
    }
    assert_eq!(
        s.ingest(&frame(65, vec![1]), u64::MAX).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
}
impl Kit {
    pub async fn propose_effect(&self, method: &str) -> Id {
        let input: Value =
            serde_json::from_slice(&fixture("workflows/change-review-input.json")).unwrap();
        self.start_with(
            1,
            false,
            (
                "change-review",
                "merge_change",
                method,
                effects::TARGET,
                "review_operations",
                input.clone(),
            ),
        )
        .await;
        let raw = json!({"repository":input["repository"],"change_number":input["change_number"],"head_revision":input["head_revision"],"merge_method":input["merge_method"],"operation":method});
        self.rt
            .propose_action(&task(1), 1, raw, "merge_change", method)
            .await
            .unwrap()
            .action_id
    }
}
