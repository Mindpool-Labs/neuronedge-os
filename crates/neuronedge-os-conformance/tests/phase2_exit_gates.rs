//! Path 1 checks use a separate Cargo process and only public wire evidence.
#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used)]
use neuronedge_os_crypto_fips::FipsEd25519Signer;
use neuronedge_os_crypto_fips::{tls, FipsEd25519Verifier, FipsHasher, FipsPolicy};
use neuronedge_os_crypto_traits::{Ed25519Signer, Hasher};
fn authorities() -> &'static (FipsEd25519Signer, FipsEd25519Signer) {
    static PAIR: OnceLock<(FipsEd25519Signer, FipsEd25519Signer)> = OnceLock::new();
    PAIR.get_or_init(|| {
        (
            FipsEd25519Signer::generate("client").unwrap().0,
            FipsEd25519Signer::generate("issuer").unwrap().0,
        )
    })
}
fn signed(ready: &Value, seq: u64, op: &str, mut payload: Value) -> Value {
    payload.sort_all_objects();
    let mut msg = b"neuronedge-os:pvh:req:v1\0".to_vec();
    msg.extend(bytes::<16>(&ready["boot_nonce_hex"]));
    msg.extend(seq.to_be_bytes());
    msg.extend(op.as_bytes());
    msg.push(0);
    msg.extend(FipsHasher.sha256(&serde_json::to_vec(&payload).unwrap()));
    payload["op"] = op.into();
    payload["client_seq"] = seq.into();
    payload["client_sig_hex"] = hex::encode(authorities().0.sign(&msg).unwrap()).into();
    payload
}
fn evaluation(i: u64, kind: &str, expiry: u64) -> Value {
    let tenant = "org_11111111111111111111111111111111";
    let grant = "grt_22222222222222222222222222222222";
    let mut msg = b"neuronedge-os:pvh:grant:v1\0".to_vec();
    let field = |m: &mut Vec<u8>, v: &[u8]| {
        m.extend((v.len() as u32).to_be_bytes());
        m.extend(v);
    };
    for v in [grant, tenant, "reader"] {
        field(&mut msg, v.as_bytes())
    }
    msg.extend(1u32.to_be_bytes());
    field(&mut msg, b"/sample");
    field(&mut msg, &10u64.to_be_bytes());
    field(&mut msg, &expiry.to_be_bytes());
    field(&mut msg, kind.as_bytes());
    json!({"signed_grant":{"grant_id":grant,"tenant_id":tenant,"subject":"reader","allowed_resources":["/sample"],
        "max_cost_micro_units":10,"expires_at_unix":expiry,"allowed_action_kind":kind,
        "issuer_sig_hex":hex::encode(authorities().1.sign(&msg).unwrap())},
        "action_request":{"tenant_id":tenant,"subject":"reader","action_id":format!("act_{i:032x}"),
        "action_kind":kind,"resource":"/sample","data_class":"local_only","requested_cost_micro_units":1}})
}
use neuronedge_os_receipts::*;
use neuronedge_os_types::*;
use rustls::{ClientConnection, ProtocolVersion, RootCertStore, StreamOwned};
use serde_json::{json, Value};
use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::{TcpListener, TcpStream},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{Arc, Mutex, OnceLock},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

fn cargo_build() -> Command {
    let mut cargo = Command::new(env!("CARGO"));
    cargo.arg("build");
    if let Some(config) = std::env::var_os("CARGO_TEST_CONFIG") {
        cargo.arg("--config").arg(config);
    }
    cargo
}

fn image() -> &'static Path {
    static ELF: OnceLock<PathBuf> = OnceLock::new();
    ELF.get_or_init(|| {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../neuronedge-os-pvh");
        let target = dir.join("target");
        assert!(cargo_build()
            .current_dir(&dir)
            .args([
                "--locked",
                "--release",
                "--target",
                "x86_64-unknown-none",
                "--target-dir"
            ])
            .arg(&target)
            .status()
            .unwrap()
            .success());
        target.join("x86_64-unknown-none/release/neuronedge-os-pvh")
    })
}
fn word(bytes: &[u8], at: usize, len: usize) -> usize {
    let mut buf = [0; 8];
    buf[..len].copy_from_slice(&bytes[at..at + len]);
    u64::from_le_bytes(buf) as usize
}
#[test]
fn elf_layout() {
    let b = fs::read(image()).unwrap();
    assert_eq!(&b[..6], b"\x7fELF\x02\x01");
    assert_eq!(word(&b, 18, 2), 62);
    let table = |offset, size, count| {
        let start = word(&b, offset, 8);
        let stride = word(&b, size, 2);
        (0..word(&b, count, 2)).map(move |i| start + i * stride)
    };
    let mut total = 0;
    let mut note = None;
    let mut executable = vec![];
    for p in table(32, 54, 56) {
        let len = word(&b, p + 32, 8);
        let flags = word(&b, p + 4, 4);
        let start = word(&b, p + 8, 8);
        let addr = word(&b, p + 24, 8);
        match word(&b, p, 4) {
            1 => {
                assert_ne!(flags & 3, 3);
                total += len;
                assert!(start + len <= b.len());
                if flags & 1 != 0 {
                    executable.push(addr..addr + len)
                }
                println!(
                    "PT_LOAD {addr:#x} flags={flags} file={len} memory={}",
                    word(&b, p + 40, 8)
                );
            }
            4 => {
                let mut i = start;
                while i < start + len {
                    let n = word(&b, i, 4);
                    let d = word(&b, i + 4, 4);
                    let desc = i + 12 + n.next_multiple_of(4);
                    if word(&b, i + 8, 4) == 18 && &b[i + 12..i + 12 + n] == b"Xen\0" {
                        assert_eq!(d, 4);
                        assert!(note.replace(word(&b, desc, 4)).is_none())
                    }
                    i = desc + d.next_multiple_of(4);
                    assert!(i <= start + len);
                }
            }
            _ => {}
        }
    }
    let entry = note.unwrap();
    assert_eq!(entry, word(&b, 24, 8));
    assert!(executable.iter().any(|r| r.contains(&entry)));
    let names = table(40, 58, 60).nth(word(&b, 62, 2)).unwrap();
    let names = word(&b, names + 24, 8);
    for s in table(40, 58, 60) {
        let name = b[names + word(&b, s, 4)..]
            .split(|x| *x == 0)
            .next()
            .unwrap();
        if word(&b, s + 8, 8) & 2 != 0 {
            println!(
                "{} {} bytes",
                std::str::from_utf8(name).unwrap(),
                word(&b, s + 32, 8)
            )
        }
    }
    println!("ELF {} bytes, PT_LOAD total {total} bytes", b.len());
    assert!((1..=4 * 1024 * 1024).contains(&total));
}
const QEMU: &str = "qemu-system-x86_64";
// TCG filters invtsc by default. Expose the simulated invariant TSC only
// for the positive test CPU. The guest must still measure its rate.
const CPU: &str = "max,+invtsc,x-force-features=on,tsc-frequency=1000000000";
static VM_LOCK: Mutex<()> = Mutex::new(());
fn available() -> bool {
    match Command::new(QEMU).arg("--version").output() {
        Ok(out) => {
            assert!(out.status.success());
            true
        }
        Err(e) => {
            assert_eq!(e.kind(), std::io::ErrorKind::NotFound);
            assert_ne!(
                std::env::var("NEURONEDGE_OS_REQUIRE_QEMU").as_deref(),
                Ok("1"),
                "QEMU required"
            );
            eprintln!("QEMU absent, skipping live gate");
            false
        }
    }
}
fn epoch() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}
struct Vm {
    child: Child,
    serial: tempfile::NamedTempFile,
    start: Instant,
}
impl Drop for Vm {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
impl Vm {
    fn boot(cpu: &str, rng: bool, port: Option<u16>, epoch: u64) -> Self {
        Self::boot_image(cpu, rng, port, epoch, image(), None)
    }
    fn boot_image(
        cpu: &str,
        rng: bool,
        port: Option<u16>,
        epoch: u64,
        elf: &Path,
        override_args: Option<&str>,
    ) -> Self {
        let serial = tempfile::NamedTempFile::new().unwrap();
        let mut cmd = Command::new(QEMU);
        // SeaBIOS needs the PVH option ROM. Disable synthesized Linux arguments.
        cmd.args([
            "-machine",
            "microvm,x-option-roms=on,isa-serial=on,rtc=off,pit=on,auto-kernel-cmdline=off",
            "-cpu",
            cpu,
            "-m",
            "64M",
            "-nographic",
            "-monitor",
            "none",
            "-no-reboot",
            "-device",
            "isa-debug-exit,iobase=0xf4,iosize=4",
        ]);
        if rng {
            cmd.args(["-device", "virtio-rng-device"]);
        }
        if let Some(port) = port {
            cmd.args([
                "-netdev",
                &format!("user,id=net0,hostfwd=tcp:127.0.0.1:{port}-10.0.2.15:8443"),
                "-device",
                "virtio-net-device,netdev=net0",
            ]);
        }
        let mode = if port.is_some() { "serve" } else { "selftest" };
        let pins = if port.is_some() {
            format!(
                " neuronedge-os.client_pk={} neuronedge-os.issuer_pk={} neuronedge-os.idle_timeout_secs=30",
                hex::encode(authorities().0.public_key()),
                hex::encode(authorities().1.public_key())
            )
        } else {
            String::new()
        };
        cmd.arg("-kernel")
            .arg(elf)
            .arg("-append")
            .arg(override_args.map(str::to_owned).unwrap_or_else(|| {
                format!("neuronedge-os.mode={mode} neuronedge-os.epoch={epoch}{pins}")
            }))
            .stdin(Stdio::piped())
            .stdout(serial.reopen().unwrap());
        let start = Instant::now();
        let child = cmd.spawn().unwrap();
        Self {
            child,
            serial,
            start,
        }
    }
    fn log(&self) -> String {
        fs::read_to_string(self.serial.path()).unwrap()
    }
    fn ready(&mut self) -> Value {
        loop {
            let log = self.log();
            if log
                .split_once("NEURONEDGE_OS_PVH_READY ")
                .is_some_and(|(_, rest)| rest.contains('\n'))
            {
                println!("PVH ready in {} ms", self.start.elapsed().as_millis());
                return record(&log, "READY");
            }
            assert!(
                self.child.try_wait().unwrap().is_none()
                    && self.start.elapsed() < Duration::from_secs(20),
                "{}",
                self.log()
            );
            thread::sleep(Duration::from_millis(5));
        }
    }
    fn finish(&mut self, code: i32) -> String {
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                let log = self.log();
                // isa-debug-exit maps the guest value to (value << 1) | 1.
                assert_eq!(status.code(), Some((code << 1) | 1), "{log}");
                assert_eq!(log.contains("NEURONEDGE_OS_PVH_PASS"), code == 0, "{log}");
                assert_eq!(log.contains("NEURONEDGE_OS_PVH_FAIL"), code != 0, "{log}");
                return log;
            }
            assert!(
                self.start.elapsed() < Duration::from_secs(40),
                "{}",
                self.log()
            );
            thread::sleep(Duration::from_millis(10));
        }
    }
}
fn record(log: &str, tag: &str) -> Value {
    let marker = format!("NEURONEDGE_OS_PVH_{tag} ");
    assert_eq!(log.matches(&marker).count(), 1, "{log}");
    serde_json::from_str(log.split_once(&marker).unwrap().1.lines().next().unwrap()).unwrap()
}
#[test]
fn negative_boot() {
    if !available() {
        return;
    }
    let _guard = VM_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    for args in [
        "neuronedge-os.mode=serve",
        "neuronedge-os.mode=serve neuronedge-os.client_pk=ff neuronedge-os.issuer_pk=xx",
    ] {
        let log = Vm::boot_image(CPU, true, None, epoch(), image(), Some(args)).finish(4);
        assert_eq!(record(&log, "FAIL")["reason"], "boot_info");
    }
    for (cpu, rng, time, code, reason) in [
        (
            "qemu64,-rdrand,-rdseed",
            false,
            epoch(),
            2,
            "entropy_unavailable",
        ),
        (
            "max,+invtsc,x-force-features=on,tsc-frequency=1000000000,-rdseed,-rdrand",
            true,
            epoch(),
            4,
            "provision",
        ),
        ("qemu64,-invtsc", true, epoch(), 3, "clock_unavailable"),
        (CPU, true, 0, 3, "clock_unavailable"),
    ] {
        let log = Vm::boot(cpu, rng, None, time).finish(code);
        assert!(!log.contains("NEURONEDGE_OS_PVH_READY"));
        assert_eq!(record(&log, "FAIL")["reason"], reason);
    }
}
fn string(v: &Value) -> &str {
    v.as_str().unwrap()
}
fn number(v: &Value) -> u64 {
    v.as_u64().unwrap()
}
fn bytes<const N: usize>(v: &Value) -> [u8; N] {
    hex::decode(string(v)).unwrap().try_into().unwrap()
}
fn digest(v: &Value) -> Sha256Digest {
    Sha256Digest::from_bytes(bytes(v))
}
fn verify(ready: &Value, results: &[Value]) {
    let nonce = string(&ready["boot_nonce_hex"]);
    let ledger = LedgerId::parse(&format!("ldg_{nonce}")).unwrap();
    let epoch = DatabaseEpoch::parse(&format!("ep_{nonce}")).unwrap();
    let keys = TrustKeys {
        writer: TrustedKey {
            id: &format!("pvh-node-{}", &nonce[..16]),
            public_key: &bytes(&ready["node_pubkey_hex"]),
        },
        checkpoint: TrustedKey {
            id: &format!("pvh-ckpt-{}", &nonce[..16]),
            public_key: &bytes(&ready["checkpoint_pubkey_hex"]),
        },
    };
    assert_ne!(keys.writer.public_key, keys.checkpoint.public_key);
    let mut entries = vec![];
    let mut anchor = None;
    for result in results {
        for field in ["node_pubkey_hex", "checkpoint_pubkey_hex"] {
            assert_eq!(result[field], ready[field]);
        }
        let e = &result["receipt_entry"];
        let c = &result["checkpoint"];
        assert_eq!(e["kind"], "intent_recorded");
        assert!(e["consumed_nonce"].is_null() && c["epoch_link"].is_null());
        entries.push(ReceiptEntry {
            seq: number(&e["seq"]),
            ledger_id: LedgerId::parse(string(&e["ledger_id"])).unwrap(),
            database_epoch: DatabaseEpoch::parse(string(&e["database_epoch"])).unwrap(),
            action_id: ActionId::parse(string(&e["action_id"])).unwrap(),
            kind: ReceiptKind::IntentRecorded,
            timestamp_ms: TimestampMs::new(number(&e["timestamp_ms"])).unwrap(),
            payload_digest: digest(&e["payload_digest"]),
            consumed_nonce: None,
            prev_hash: digest(&e["prev_hash"]),
            entry_hash: digest(&e["entry_hash"]),
            signer_key_id: string(&e["signer_key_id"]).into(),
            signature: bytes(&e["signature"]),
        });
        let prev = &c["previous_confirmed"];
        let cp = ExternalCheckpoint {
            ledger_id: LedgerId::parse(string(&c["ledger_id"])).unwrap(),
            database_epoch: DatabaseEpoch::parse(string(&c["database_epoch"])).unwrap(),
            confirmed_seq: number(&c["confirmed_seq"]),
            head_hash: digest(&c["head_hash"]),
            previous_confirmed: (!prev.is_null()).then(|| CheckpointAnchor {
                seq: number(&prev["seq"]),
                head_hash: digest(&prev["head_hash"]),
            }),
            consumed_approvals_digest: digest(&c["consumed_approvals_digest"]),
            active_reservations_digest: digest(&c["active_reservations_digest"]),
            checkpointed_at: TimestampMs::new(number(&c["checkpointed_at"])).unwrap(),
            checkpoint_key_id: string(&c["checkpoint_key_id"]).into(),
            sink_challenge: bytes(&c["sink_challenge"]),
            epoch_link: None,
            signature: bytes(&c["signature"]),
        };
        let report = verify_receipt_chain(
            &entries,
            Some(&cp),
            &ledger,
            &epoch,
            anchor.as_ref(),
            None,
            None,
            keys,
            &FipsHasher,
            &FipsEd25519Verifier,
        );
        assert_eq!(report.status, VerificationStatus::Verified);
        assert_eq!(report.confirmed_checkpoint_seq, Some(entries.len() as u64));
        anchor = Some(CheckpointAnchor {
            seq: cp.confirmed_seq,
            head_hash: cp.head_hash,
        });
    }
}
#[test]
fn independent_boots() {
    if !available() {
        return;
    }
    let _guard = VM_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let boot = || {
        let mut vm = Vm::boot(CPU, true, None, epoch());
        let ready = vm.ready();
        let data = record(&vm.finish(0), "SELFTEST");
        assert_eq!(data["read"]["decision"], "allow");
        assert_eq!(data["write"]["reason"], "denied_no_durable_ledger");
        assert_eq!(data["infer"]["infer_ok"], true);
        verify(&ready, &[data["read"].clone(), data["write"].clone()]);
        ready
    };
    let a = boot();
    let b = boot();
    for field in [
        "boot_nonce_hex",
        "node_pubkey_hex",
        "checkpoint_pubkey_hex",
        "tls_spki_sha256_hex",
    ] {
        assert_ne!(a[field], b[field], "{field}");
    }
}
fn tcp(port: u16) -> TcpStream {
    let stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(8)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(8)))
        .unwrap();
    stream
}
fn reject_tls12(port: u16) {
    // TLS 1.2 ClientHello with ECDHE-ECDSA-AES128-GCM, P-256 and SHA256.
    let mut hello = vec![3, 3];
    hello.extend([42; 32]);
    hello.extend([
        0, 0, 2, 0xc0, 0x2b, 1, 0, 0, 18, 0, 10, 0, 4, 0, 2, 0, 23, 0, 13, 0, 6, 0, 4, 4, 3, 8, 7,
    ]);
    let mut wire = vec![
        22,
        3,
        1,
        0,
        (hello.len() + 4) as u8,
        1,
        0,
        0,
        hello.len() as u8,
    ];
    wire.extend(hello);
    let mut raw = tcp(port);
    raw.write_all(&wire).unwrap();
    let mut alert = [0; 7];
    raw.read_exact(&mut alert).unwrap();
    assert_eq!(alert[0], 21);
    assert_eq!(&alert[3..7], &[0, 2, 2, 70]);
    let mut b = [0];
    assert_eq!(raw.read(&mut b).unwrap(), 0);
}
#[test]
fn live_tls_and_receipts() {
    if !available() {
        return;
    }
    let _guard = VM_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let port = TcpListener::bind(("127.0.0.1", 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let mut vm = Vm::boot(CPU, true, Some(port), epoch());
    let ready = vm.ready();
    reject_tls12(port);
    assert!(vm.child.try_wait().unwrap().is_none());
    let mut stream = connect_tls(&ready, port);
    let mut unsigned = 0;
    let mut request = |v: Value| {
        writeln!(stream.get_mut(), "{v}").unwrap();
        stream.get_mut().flush().unwrap();
        let mut line = String::new();
        assert!(stream.read_line(&mut line).unwrap() > 0);
        assert_eq!(
            stream.get_ref().conn.protocol_version(),
            Some(ProtocolVersion::TLSv1_3)
        );
        let response = serde_json::from_str::<Value>(&line).unwrap();
        if v["op"] == "status" || response["reason"] == "unauthorized_client" {
            unsigned += 1;
            if unsigned == 2 {
                assert_eq!(stream.read(&mut [0]).unwrap(), 0);
                // TLS close_notify precedes TCP FIN. Wait for the listener to close.
                assert_eq!(stream.get_mut().sock.read(&mut [0]).unwrap(), 0);
                stream = connect_tls(&ready, port);
                unsigned = 0;
            }
        }
        response
    };
    let status = request(json!({"op":"status"}));
    assert_eq!(status["path"], "pvh-v0.3");
    assert_eq!(status["receipt_count"], 0);
    assert_eq!(status["wx_enforced"], true);
    assert_eq!(status["vault_stack_isolated"], true);
    assert_eq!(status["side_effect_dispatch_enabled"], false);
    for key in [
        "node_pubkey_hex",
        "checkpoint_pubkey_hex",
        "tls_spki_sha256_hex",
        "boot_nonce_hex",
    ] {
        assert_eq!(status[key], ready[key]);
    }
    assert_eq!(status["vault_signing_keys_isolated"], true);
    assert_eq!(
        status["checkpoint_scope"],
        "local_appliance_only_no_anti_rollback"
    );
    assert_eq!(
        request(json!({"op":"shutdown"}))["reason"],
        "unauthorized_client"
    );
    let mut results = vec![];
    for (i, kind, expiry, decision, reason) in [
        (1, "read", epoch() + 300, "allow", "allowed"),
        (
            2,
            "write",
            epoch() + 300,
            "deny",
            "denied_no_durable_ledger",
        ),
        (3, "read", epoch() - 60, "deny", "Expired"),
    ] {
        let mut grant = evaluation(i, kind, expiry);
        let envelope = signed(&ready, i, "evaluate_grant", grant.clone());
        let r = request(envelope.clone());
        assert_eq!(request(envelope)["reason"], "unauthorized_client");
        assert_eq!(r["decision"], decision);
        assert_eq!(r["reason"], reason);
        let e = &r["receipt_entry"];
        assert!(e.get("tenant_id").is_none());
        assert_eq!(r["tenant_id"], grant["action_request"]["tenant_id"]);
        assert_eq!(e["action_id"], grant["action_request"]["action_id"]);
        grant.sort_all_objects();
        let request_hash =
            Sha256Digest::from_bytes(FipsHasher.sha256(&serde_json::to_vec(&grant).unwrap()));
        assert_eq!(digest(&r["request_digest_hex"]), request_hash);
        let payload = object([
            ("domain", "pvh.grant.v1".into()),
            ("request", request_hash.into()),
            ("decision", decision.into()),
            ("reason", reason.into()),
        ])
        .canonical_bytes()
        .unwrap();
        assert_eq!(
            bytes::<32>(&e["payload_digest"]),
            FipsHasher.sha256(&payload)
        );
        results.push(r);
    }
    verify(&ready, &results);
    let log = request(signed(&ready, 4, "export_receipts", json!({})));
    assert_eq!(log["checkpoint"], results[2]["checkpoint"]);
    assert_eq!(
        log["entries"],
        json!(results
            .iter()
            .map(|r| &r["receipt_entry"])
            .collect::<Vec<_>>())
    );
    let infer = request(signed(
        &ready,
        5,
        "infer_local",
        json!({"data_class":"local_only","prompt_tokens":4}),
    ));
    assert_eq!(infer["route"], "local");
    assert_eq!(infer["local_only_enforced"], true);
    assert_eq!(infer["infer_ok"], true);
    // Exercise a multi-record TLS export at the actual capacity limit.
    for seq in 6..=258 {
        let response = request(signed(
            &ready,
            seq,
            "evaluate_grant",
            evaluation(seq, "read", epoch() + 300),
        ));
        assert_eq!(response["receipt_entry"]["seq"], seq - 2);
    }
    let full = request(signed(
        &ready,
        259,
        "evaluate_grant",
        evaluation(259, "read", epoch() + 300),
    ));
    assert_eq!(full["reason"], "receipt_log_full");
    let export = request(signed(&ready, 260, "export_receipts", json!({})));
    assert_eq!(export["entries"].as_array().unwrap().len(), 256);
    assert_eq!(export["entries"][0], results[0]["receipt_entry"]);
    assert_eq!(
        export["entries"][255]["entry_hash"],
        export["checkpoint"]["head_hash"]
    );
    println!("verified full 256-entry TLS export");
    assert_eq!(
        request(signed(&ready, 261, "shutdown", json!({}))),
        json!({"shutting_down":true,"ok":true})
    );
    assert_eq!(stream.read(&mut [0]).unwrap(), 0);
    vm.finish(0);
}

#[cfg(unix)]
#[test]
fn two_restores_from_one_unprovisioned_snapshot() {
    use std::os::unix::net::UnixStream;
    if !available() {
        return;
    }
    let _guard = VM_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let dir = tempfile::tempdir().unwrap();
    let snap = dir.path().join("template");
    let socket = |gen: u64| dir.path().join(format!("q{gen}"));
    let launch = |gen: u64| {
        let socket = socket(gen);
        let serial = tempfile::NamedTempFile::new().unwrap();
        let mut cmd = Command::new(QEMU);
        cmd.args([
            "-machine",
            "microvm,x-option-roms=on,isa-serial=on,rtc=off,pit=on,auto-kernel-cmdline=off",
            "-cpu",
            CPU,
            "-m",
            "64M",
            "-display",
            "none",
            "-monitor",
            "none",
            "-serial",
            "stdio",
            "-no-reboot",
            "-device",
            "isa-debug-exit,iobase=0xf4,iosize=4",
            "-device",
            "virtio-rng-device",
            "-kernel",
        ])
        .arg(image())
        .args(["-append", "neuronedge-os.mode=preprovision"]);
        if gen != 0 {
            cmd.args(["-incoming", &format!("file:{}", snap.display())]);
        }
        {
            cmd.args([
                "-qmp",
                &format!("unix:{},server=on,wait=off", socket.display()),
            ]);
        }
        let child = cmd
            .stdin(Stdio::piped())
            .stdout(serial.reopen().unwrap())
            .spawn()
            .unwrap();
        Vm {
            child,
            serial,
            start: Instant::now(),
        }
    };
    let mut source = launch(0);
    let marker="NEURONEDGE_OS_PVH_UNPROVISIONED {\"provisioned\":false,\"keys_present\":false,\"generation\":0}\n";
    while !source.log().contains(marker) {
        assert!(
            source.start.elapsed() < Duration::from_secs(10)
                && source.child.try_wait().unwrap().is_none(),
            "{}",
            source.log()
        );
        thread::sleep(Duration::from_millis(10));
    }
    let monitor = |gen: u64| {
        let socket = socket(gen);
        let start = Instant::now();
        while !socket.exists() {
            assert!(start.elapsed() < Duration::from_secs(5));
            thread::sleep(Duration::from_millis(5))
        }
        let mut qmp = BufReader::new(UnixStream::connect(socket.as_path()).unwrap());
        qmp.get_ref()
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let mut greeting = String::new();
        qmp.read_line(&mut greeting).unwrap();
        assert!(greeting.contains("QMP"));
        move |cmd: Value| {
            writeln!(qmp.get_mut(), "{cmd}").unwrap();
            loop {
                let mut line = String::new();
                assert!(qmp.read_line(&mut line).unwrap() > 0);
                let v: Value = serde_json::from_str(&line).unwrap();
                assert!(v.get("error").is_none(), "{v}");
                if let Some(r) = v.get("return") {
                    break r.clone();
                }
            }
        }
    };
    let mut execute = monitor(0);
    execute(json!({"execute":"qmp_capabilities"}));
    execute(json!({"execute":"stop"}));
    execute(json!({"execute":"migrate","arguments":{"uri":format!("file:{}",snap.display())}}));
    loop {
        let state = execute(json!({"execute":"query-migrate"}));
        if state["status"] == "completed" {
            break;
        }
        assert!(
            state["status"] != "failed" && source.start.elapsed() < Duration::from_secs(20),
            "{state}"
        );
        thread::sleep(Duration::from_millis(10));
    }
    drop(execute);
    drop(source);
    let saved = fs::read(&snap).unwrap();
    assert!(!saved.is_empty());
    println!("microvm migration saved {} bytes", saved.len());
    let restore = |generation: u64| {
        assert_eq!(fs::read(&snap).unwrap(), saved);
        let mut vm = launch(generation);
        let mut control = monitor(generation);
        control(json!({"execute":"qmp_capabilities"}));
        loop {
            let status = control(json!({"execute":"query-status"}));
            if status["status"] == "paused" || status["status"] == "prelaunch" {
                println!("resuming generation {generation} from {status}");
                control(json!({"execute":"cont"}));
                break;
            }
            if status["running"] == true {
                break;
            }
            assert!(vm.start.elapsed() < Duration::from_secs(10), "{status}");
            thread::sleep(Duration::from_millis(10));
        }
        writeln!(
            vm.child.stdin.as_mut().unwrap(),
            "PROVISION gen={generation} epoch={}",
            epoch()
        )
        .unwrap();
        let ready = vm.ready();
        assert_eq!(ready["generation"], generation);
        let log = vm.finish(0);
        assert!(!log.contains("NEURONEDGE_OS_PVH_UNPROVISIONED"));
        let data = record(&log, "SELFTEST");
        verify(&ready, &[data["read"].clone(), data["write"].clone()]);
        println!("restore {generation} verified both receipts");
        ready
    };
    let a = restore(1);
    let b = restore(2);
    for field in [
        "boot_nonce_hex",
        "node_pubkey_hex",
        "checkpoint_pubkey_hex",
        "tls_spki_sha256_hex",
    ] {
        assert_ne!(a[field], b[field], "{field}");
    }
}

#[test]
fn terminal_wipe_after_vault_fault_and_panic() {
    if !available() {
        return;
    }
    let _guard = VM_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../neuronedge-os-pvh");
    // A separate feature build must not replace the release ELF used by other gates.
    let target = dir.join("target/fault-test");
    assert!(cargo_build()
        .current_dir(&dir)
        .args([
            "--locked",
            "--release",
            "--target",
            "x86_64-unknown-none",
            "--features",
            "fault-injection",
            "--target-dir"
        ])
        .arg(&target)
        .status()
        .unwrap()
        .success());
    let elf = target.join("x86_64-unknown-none/release/neuronedge-os-pvh");
    for (time, code, marker) in [
        (1800000000, 3, "NEURONEDGE_OS_HAL_FAULT vector=6"),
        (
            1800000001,
            4,
            "NEURONEDGE_OS_PVH_FAIL {\"reason\":\"panic\"}",
        ),
    ] {
        let mut vm = Vm::boot_image(CPU, true, None, time, &elf, None);
        loop {
            if let Some(status) = vm.child.try_wait().unwrap() {
                // Terminal assembly substitutes 127 if the page or stack readback fails.
                assert_eq!(status.code(), Some(2 * code + 1), "{}", vm.log());
                assert!(
                    vm.log().contains("NEURONEDGE_OS_VAULT_ENTROPY_PASS"),
                    "{}",
                    vm.log()
                );
                assert!(vm.log().contains(marker), "{}", vm.log());
                break;
            }
            assert!(vm.start.elapsed() < Duration::from_secs(10), "{}", vm.log());
            thread::sleep(Duration::from_millis(10));
        }
    }
}

fn connect_tls(ready: &Value, port: u16) -> BufReader<StreamOwned<ClientConnection, TcpStream>> {
    let cert = rustls::pki_types::CertificateDer::from(
        hex::decode(string(&ready["tls_cert_der_hex"])).unwrap(),
    );
    let pin = bytes(&ready["tls_spki_sha256_hex"]);
    assert_eq!(FipsHasher.sha256(&tls::spki_der(&cert).unwrap()), pin);
    let mut roots = RootCertStore::empty();
    roots.add(cert).unwrap();
    let cfg = tls::client_config(
        FipsPolicy::BestEffort,
        roots,
        tls::SpkiPinSet::new(vec![pin]).unwrap(),
    )
    .unwrap();
    let client =
        ClientConnection::new(Arc::new(cfg), "neuronedge-os-pvh.local".try_into().unwrap())
            .unwrap();
    BufReader::new(StreamOwned::new(client, tcp(port)))
}
#[test]
fn absolute_deadlines_and_peer_close() {
    if !available() {
        return;
    }
    let _guard = VM_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let port = TcpListener::bind(("127.0.0.1", 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let mut vm = Vm::boot(CPU, true, Some(port), epoch());
    let ready = vm.ready();
    let closed = |s: &mut TcpStream, start: Instant| {
        match s.read(&mut [0]) {
            Ok(n) => assert_eq!(n, 0),
            Err(e) => assert_eq!(e.kind(), std::io::ErrorKind::ConnectionReset),
        }
        assert!(
            (4..7).contains(&start.elapsed().as_secs()),
            "{:?}",
            start.elapsed()
        );
    };
    let mut raw = tcp(port);
    let start = Instant::now();
    raw.write_all(&[22]).unwrap();
    thread::sleep(Duration::from_secs(3));
    raw.write_all(&[3]).unwrap();
    closed(&mut raw, start);
    let mut stream = connect_tls(&ready, port);
    writeln!(stream.get_mut(), "{}", json!({"op":"status"})).unwrap();
    stream.get_mut().flush().unwrap();
    let mut line = String::new();
    assert!(stream.read_line(&mut line).unwrap() > 0);
    let start = Instant::now();
    for _ in 0..2 {
        thread::sleep(Duration::from_millis(1500));
        stream.get_mut().write_all(b" ").unwrap();
        stream.get_mut().flush().unwrap();
    }
    closed(&mut stream.get_mut().sock, start);
    let mut stream = connect_tls(&ready, port);
    writeln!(
        stream.get_mut(),
        "{}",
        signed(&ready, 1, "shutdown", json!({}))
    )
    .unwrap();
    stream.get_mut().flush().unwrap();
    line.clear();
    assert!(stream.read_line(&mut line).unwrap() > 0);
    assert_eq!(
        serde_json::from_str::<Value>(&line).unwrap()["shutting_down"],
        true
    );
    // Close without reading the TLS close_notify.
    drop(stream);
    vm.finish(0);
}
#[test]
fn idle_timeout_is_opt_in() {
    if !available() {
        return;
    }
    let _guard = VM_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let port = TcpListener::bind(("127.0.0.1", 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let args=format!("neuronedge-os.mode=serve neuronedge-os.epoch={} neuronedge-os.client_pk={} neuronedge-os.issuer_pk={} neuronedge-os.idle_timeout_secs=1",epoch(),hex::encode(authorities().0.public_key()),hex::encode(authorities().1.public_key()));
    let mut vm = Vm::boot_image(CPU, true, Some(port), epoch(), image(), Some(&args));
    let ready = vm.ready();
    let mut stream = connect_tls(&ready, port);
    writeln!(stream.get_mut(), "{}", json!({"op":"status"})).unwrap();
    stream.get_mut().flush().unwrap();
    assert!(stream.read_line(&mut String::new()).unwrap() > 0);
    assert_eq!(record(&vm.finish(4), "FAIL")["reason"], "timeout");
    assert!(vm.start.elapsed() < Duration::from_secs(4));
}

#[test]
fn preprovision_with_pins_serves_authenticated_tls() {
    if !available() {
        return;
    }
    let _guard = VM_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let port = TcpListener::bind(("127.0.0.1", 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let args = format!(
        "neuronedge-os.mode=preprovision neuronedge-os.client_pk={} neuronedge-os.issuer_pk={}",
        hex::encode(authorities().0.public_key()),
        hex::encode(authorities().1.public_key())
    );
    let mut vm = Vm::boot_image(CPU, true, Some(port), epoch(), image(), Some(&args));
    while !vm.log().contains("NEURONEDGE_OS_PVH_UNPROVISIONED") {
        assert!(
            vm.child.try_wait().unwrap().is_none() && vm.start.elapsed() < Duration::from_secs(20),
            "{}",
            vm.log()
        );
        thread::sleep(Duration::from_millis(10));
    }
    writeln!(
        vm.child.stdin.as_mut().unwrap(),
        "PROVISION gen=7 epoch={}",
        epoch()
    )
    .unwrap();
    let ready = vm.ready();
    assert_eq!(ready["generation"], 7);
    let mut stream = connect_tls(&ready, port);
    writeln!(
        stream.get_mut(),
        "{}",
        signed(&ready, 1, "shutdown", json!({}))
    )
    .unwrap();
    stream.get_mut().flush().unwrap();
    let mut line = String::new();
    stream.read_line(&mut line).unwrap();
    assert_eq!(
        serde_json::from_str::<Value>(&line).unwrap()["shutting_down"],
        true
    );
    assert!(!vm.finish(0).contains("NEURONEDGE_OS_PVH_SELFTEST"));
}
