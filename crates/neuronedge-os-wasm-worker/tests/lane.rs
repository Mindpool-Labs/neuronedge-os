//! End-to-end tests using the operator CLI and real private pipes.
#![cfg(feature = "precompile")]
#![allow(clippy::unwrap_used)]
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use neuronedge_os_crypto_fips::FipsEd25519Signer;
use neuronedge_os_crypto_traits::Ed25519Signer;
use neuronedge_os_lane_wasm::{wire::*, WasmLaneError::*, *};
use neuronedge_os_types::{SessionId, TenantId};
use std::{
    fs,
    process::{Command, Stdio},
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    time::Duration,
};
use tokio::sync::Notify;
const BIN: &str = env!("CARGO_BIN_EXE_neuronedge-os-wasm-worker");
// Exercise a separately built compiler-free binary with the same fixtures.
fn runtime() -> std::path::PathBuf {
    std::env::var_os("NEURONEDGE_OS_TEST_RUNTIME_WORKER")
        .map(Into::into)
        .unwrap_or_else(|| BIN.into())
}
const OK: &str = r#"(module (func (export "run")))"#;
const CALL: &str = r#"(module
(import "neuronedge_os_host" "read_input" (func $in (param i32 i32)(result i32)))
(import "neuronedge_os_host" "host_call" (func $call (param i32 i32 i32 i32 i32 i32)(result i32)))
(import "neuronedge_os_host" "write_output" (func $out (param i32 i32)(result i32)))
(import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32)(result i32)))
(memory (export "memory") 1)(data (i32.const 0) "echo")
(func (export "_start")
(i32.store (i32.const 32) (i32.const 8))
(i32.store (i32.const 36) (call $in (i32.const 8)(i32.const 8)))
(drop (call $write (i32.const 1)(i32.const 32)(i32.const 1)(i32.const 40)))
(drop (call $out (i32.const 16)
(call $call (i32.const 0)(i32.const 4)(i32.const 8)(i32.const 2)(i32.const 16)(i32.const 8))))))"#;

#[derive(Default)]
struct Handler {
    block: bool,
    started: Notify,
    calls: AtomicUsize,
}
#[async_trait::async_trait]
impl HostImportHandler for Handler {
    async fn call(&self, op: &str, data: &[u8]) -> Result<Vec<u8>, WasmLaneError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.started.notify_one();
        if self.block {
            std::future::pending::<()>().await
        }
        if op != "echo" || data != b"hi" {
            return Err(HostDenied);
        }
        Ok(b"there".to_vec())
    }
}
struct Fixture {
    _dir: tempfile::TempDir,
    key: FipsEd25519Signer,
    req: WasmExecutionRequest,
    policy: WasmLanePolicy,
    roots: TrustRoots,
}
impl Fixture {
    fn new(wat: &str) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("test.wat");
        let path = dir.path().canonicalize().unwrap().join("test.cwasm");
        fs::write(&src, wat).unwrap();
        let output = with_spawn_lock(|| {
            Command::new(env!("CARGO_BIN_EXE_neuronedge-os-wasm-precompile"))
                .arg("--in")
                .arg(src)
                .arg("--out")
                .arg(&path)
                .stdout(Stdio::piped())
                .spawn()
        })
        .unwrap()
        .wait_with_output()
        .unwrap();
        assert!(output.status.success(), "{output:?}");
        let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        let digest = sha256(&fs::read(&path).unwrap());
        assert_eq!(json["cwasm_sha256"], digest.to_oags_string());
        assert_eq!(json["target_triple"], current_target_triple());
        assert_eq!(
            json["engine_config_digest"],
            expected_engine_config_digest().to_oags_string()
        );
        let (key, _) = FipsEd25519Signer::generate("compiler").unwrap();
        let roots = TrustRoots::from([("compiler".into(), key.public_key())]);
        let limits = ExecutionLimits {
            fuel: 100000,
            memory_bytes: 65536,
            output_bytes: 64,
            wall_ms: 5000,
        };
        let manifest = WasmModuleManifest {
            module_id: "tool".into(),
            version: "1".into(),
            target_triple: current_target_triple().into(),
            engine_config_digest: expected_engine_config_digest(),
            cwasm_sha256: digest,
            allowed_host_imports: vec!["echo".into()],
            max_fuel: limits.fuel,
            max_memory_bytes: limits.memory_bytes,
            max_output_bytes: limits.output_bytes,
            max_wall_ms: limits.wall_ms,
            signer_key_id: "compiler".into(),
            ed25519_sig_hex: String::new(),
        };
        let req = WasmExecutionRequest {
            handle_id: ExecutionHandleId(1),
            tenant: TenantId::parse(&format!("ten_{:032x}", 1)).unwrap(),
            session: SessionId::parse(&format!("sess_{:032x}", 2)).unwrap(),
            path,
            manifest,
            limits,
            allowed_host_imports: vec!["echo".into()],
            input: b"hi".to_vec().into(),
        };
        let policy = WasmLanePolicy {
            max_concurrent_executions: 1,
            max_concurrent_per_tenant: 1,
            max_revoked_sessions_per_tenant: 256,
            wasm_module_root: Some(dir.path().canonicalize().unwrap()),
            allowed_modules_by_tenant: Default::default(),
            limits,
            max_host_calls: 1,
            max_host_call_bytes: 16,
        };
        let mut f = Self {
            _dir: dir,
            key,
            req,
            policy,
            roots,
        };
        f.sign();
        f
    }
    fn sign(&mut self) {
        let m = &mut self.req.manifest;
        m.ed25519_sig_hex = hex::encode(self.key.sign(&m.signing_bytes().unwrap()).unwrap());
    }
    fn lane(&self) -> WasmLaneSupervisor {
        WasmLaneSupervisor::with_config(
            runtime(),
            self.roots.clone(),
            self.policy.clone(),
            WasmSupervisorConfig {
                allow_dev_confinement: true,
                ..Default::default()
            },
        )
        .unwrap()
    }
    async fn run(self) -> Result<WasmExecutionReport, WasmLaneError> {
        self.lane()
            .execute(self.req, Arc::new(Handler::default()))
            .await
    }
    async fn rejects(self, err: WasmLaneError) {
        let mut child = with_spawn_lock(|| {
            Command::new(runtime())
                .args(["--worker", "--allow-dev-confinement"])
                .env_clear()
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
        })
        .unwrap();
        let msg = BrokerToWorker::Init {
            manifest: Box::new(self.req.manifest.clone()),
            trusted_signer_key_id: "compiler".into(),
            trusted_root_hex: hex::encode(self.roots["compiler"]),
            cwasm_bytes_b64: B64.encode(fs::read(&self.req.path).unwrap()).into(),
            input_bytes_b64: String::new().into(),
            effective_limits: self.req.limits,
            policy_limits: self.policy.limits,
            max_host_call_bytes: 16,
        };
        assert!(matches!(
            read_frame::<WorkerToBroker>(child.stdout.as_mut().unwrap()).unwrap(),
            WorkerToBroker::Ready { .. }
        ));
        write_frame(child.stdin.take().unwrap(), &msg).unwrap();
        let event: WorkerToBroker = read_frame(child.stdout.take().unwrap()).unwrap();
        assert!(child.wait().unwrap().success());
        assert!(
            matches!(event,WorkerToBroker::Failed(e) if e==err),
            "{event:?}"
        );
        self.before_spawn(err).await;
    }
    async fn before_spawn(self, err: WasmLaneError) {
        let lane =
            WasmLaneSupervisor::new(self._dir.path().join("missing"), self.roots, self.policy)
                .unwrap();
        assert_eq!(
            lane.execute(self.req, Arc::new(Handler::default()))
                .await
                .unwrap_err(),
            err
        );
    }
}
#[tokio::test]
async fn round_trip() {
    let r = Fixture::new(CALL).run().await.unwrap();
    assert_eq!(r.stdout.as_slice(), b"hithere");
    assert_eq!((r.output_bytes, r.host_calls_used, r.exit_code), (7, 1, 0));
    assert!(r.fuel_consumed > 0);
}
#[tokio::test]
async fn signatures() {
    for sig in [String::new(), "00".repeat(64)] {
        let mut f = Fixture::new(OK);
        f.req.manifest.ed25519_sig_hex = sig;
        f.rejects(InvalidManifest).await;
    }
    let mut f = Fixture::new(OK);
    f.req.manifest.signer_key_id = "unknown".into();
    f.sign();
    f.rejects(UntrustedSigner).await;
    let mut f = Fixture::new(OK);
    f.roots.insert(
        "compiler".into(),
        FipsEd25519Signer::generate("other").unwrap().0.public_key(),
    );
    f.rejects(InvalidManifest).await;
}
#[tokio::test]
async fn tamper() {
    let f = Fixture::new(OK);
    let mut data = fs::read(&f.req.path).unwrap();
    data[100] ^= 1;
    fs::write(&f.req.path, data).unwrap();
    f.rejects(InvalidArtifact).await;
}
#[tokio::test]
async fn engine_and_target() {
    let mut f = Fixture::new(OK);
    f.req.manifest.engine_config_digest = sha256(b"other");
    f.sign();
    f.rejects(IncompatibleEngine).await;
    let mut f = Fixture::new(OK);
    f.req.manifest.target_triple = "other".into();
    f.sign();
    f.rejects(IncompatibleEngine).await;
}
#[tokio::test]
async fn signed_and_local_limits() {
    let mut f = Fixture::new(OK);
    f.policy.limits.fuel -= 1;
    f.rejects(LimitExceeded).await;
    let mut f = Fixture::new(OK);
    f.req.manifest.max_wall_ms -= 1;
    f.sign();
    f.rejects(LimitExceeded).await;
}
#[tokio::test]
async fn no_symlinks_or_raw_code() {
    let mut f = Fixture::new(OK);
    let link = f._dir.path().join("link.cwasm");
    std::os::unix::fs::symlink(&f.req.path, &link).unwrap();
    f.req.path = link;
    f.before_spawn(InvalidArtifact).await;
    let mut f = Fixture::new(OK);
    fs::write(&f.req.path, b"\0asm\x01\0\0\0").unwrap();
    f.req.manifest.cwasm_sha256 = sha256(b"\0asm\x01\0\0\0");
    f.sign();
    f.rejects(InvalidArtifact).await;
}
#[tokio::test]
async fn fuel() {
    assert_eq!(
        Fixture::new(r#"(module (func (export "run") (loop br 0)))"#)
            .run()
            .await
            .unwrap_err(),
        FuelExhausted
    );
}
#[tokio::test]
async fn memory() {
    assert_eq!(
        Fixture::new(
            r#"(module (memory 1)(func (export "run") (drop (memory.grow (i32.const 1)))))"#
        )
        .run()
        .await
        .unwrap_err(),
        MemoryExceeded
    );
}
#[tokio::test]
async fn output() {
    for n in [1, 6] {
        let mut f = Fixture::new(CALL);
        f.req.limits.output_bytes = n;
        assert_eq!(f.run().await.unwrap_err(), OutputExceeded);
    }
}
#[tokio::test]
async fn broker_grants_and_budgets() {
    for i in 0..4 {
        let mut f = Fixture::new(CALL);
        match i {
            0 => f.req.allowed_host_imports.clear(),
            1 => {
                f.req.manifest.allowed_host_imports.clear();
                f.sign();
            }
            2 => f.policy.max_host_calls = 0,
            _ => f.policy.max_host_call_bytes = 1,
        }
        let handler = Arc::new(Handler::default());
        assert_eq!(
            f.lane().execute(f.req, handler.clone()).await.unwrap_err(),
            HostDenied
        );
        assert_eq!(handler.calls.load(Ordering::SeqCst), 0);
    }
}
#[tokio::test]
async fn no_ambient_io() {
    for op in ["path_open", "sock_open"] {
        let wat = format!(
            r#"(module (import "wasi_snapshot_preview1" "{op}" (func))(func (export "run")))"#
        );
        assert_eq!(Fixture::new(&wat).run().await.unwrap_err(), GuestFailed);
    }
    let r = Fixture::new(
        r#"(module
    (import "wasi_snapshot_preview1" "environ_sizes_get" (func $env (param i32 i32)(result i32)))
    (import "wasi_snapshot_preview1" "fd_prestat_get" (func $pre (param i32 i32)(result i32)))
    (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
    (memory (export "memory") 1)(data (i32.const 0) "XXXXXXXX")
    (func (export "run")
    (if (call $env (i32.const 0)(i32.const 4))(then unreachable))
    (if (i32.or (i32.load (i32.const 0))(i32.load (i32.const 4)))(then unreachable))
    (call $exit (call $pre (i32.const 3)(i32.const 0)))))"#,
    )
    .run()
    .await
    .unwrap();
    assert_eq!(r.exit_code, 8);
}
#[tokio::test]
async fn deadline() {
    let mut f = Fixture::new(CALL);
    f.req.limits.wall_ms = 1500;
    let handler = Arc::new(Handler {
        block: true,
        ..Default::default()
    });
    assert_eq!(
        f.lane().execute(f.req, handler.clone()).await.unwrap_err(),
        DeadlineExceeded
    );
    assert_eq!(handler.calls.load(Ordering::SeqCst), 1);
}
async fn cancel(session: bool) {
    let f = Fixture::new(CALL);
    let lane = f.lane();
    let handler = Arc::new(Handler {
        block: true,
        ..Default::default()
    });
    let other = lane.clone();
    let h = handler.clone();
    let mut next = f.req.clone();
    let mut busy = next.clone();
    let task = tokio::spawn(async move { other.execute(f.req, h).await });
    tokio::time::timeout(Duration::from_secs(3), handler.started.notified())
        .await
        .unwrap();

    next.handle_id = ExecutionHandleId(2);

    busy.handle_id = ExecutionHandleId(3);
    assert_eq!(
        lane.execute(busy, handler.clone()).await.unwrap_err(),
        Saturated
    );
    if session {
        lane.revoke_session(&next.tenant, &next.session).await
    } else {
        lane.revoke_handle(&next.tenant, &next.session, ExecutionHandleId(1))
            .await;
        next.handle_id = ExecutionHandleId(1);
    }
    assert_eq!(task.await.unwrap().unwrap_err(), Revoked);
    assert_eq!(
        lane.execute(next, handler.clone()).await.unwrap_err(),
        Revoked
    );
    assert_eq!(handler.calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn revoke_session_and_saturation() {
    cancel(true).await
}
#[tokio::test]
async fn revoke_handle_and_saturation() {
    cancel(false).await
}

struct Panics;
#[async_trait::async_trait]
impl HostImportHandler for Panics {
    async fn call(&self, _: &str, _: &[u8]) -> Result<Vec<u8>, WasmLaneError> {
        std::panic::resume_unwind(Box::new("broken callback"))
    }
}
#[tokio::test]
async fn panicking_handler_releases_slot_and_handle() {
    let f = Fixture::new(CALL);
    let lane = f.lane();
    assert_eq!(
        lane.execute(f.req.clone(), Arc::new(Panics))
            .await
            .unwrap_err(),
        WorkerFailed
    );
    assert_eq!(
        lane.execute(f.req, Arc::new(Handler::default()))
            .await
            .unwrap_err(),
        Revoked
    );
}
struct Revoker(WasmLaneSupervisor, TenantId, SessionId);
#[async_trait::async_trait]
impl HostImportHandler for Revoker {
    async fn call(&self, _: &str, _: &[u8]) -> Result<Vec<u8>, WasmLaneError> {
        self.0
            .revoke_handle(&self.1, &self.2, ExecutionHandleId(1))
            .await;
        Ok(b"ok".to_vec())
    }
}
#[tokio::test]
async fn callback_can_revoke_another_execution() {
    let mut f = Fixture::new(CALL);
    f.policy.max_concurrent_per_tenant = 2;
    f.policy.max_concurrent_executions = 2;
    let lane = f.lane();
    let handler = Arc::new(Handler {
        block: true,
        ..Default::default()
    });
    let other = lane.clone();
    let h = handler.clone();
    let first = f.req.clone();
    let task = tokio::spawn(async move { other.execute(first, h).await });
    tokio::time::timeout(Duration::from_secs(3), handler.started.notified())
        .await
        .unwrap();
    f.req.handle_id = ExecutionHandleId(2);
    let r = lane
        .execute(
            f.req.clone(),
            Arc::new(Revoker(lane.clone(), f.req.tenant, f.req.session)),
        )
        .await
        .unwrap();
    assert_eq!(r.stdout.as_slice(), b"hiok");
    assert_eq!(task.await.unwrap().unwrap_err(), Revoked);
}

#[tokio::test]
async fn deadline_reaps_unresponsive_process_and_removes_private_directory() {
    use rustix::process::{test_kill_process, Pid};
    use std::os::unix::fs::PermissionsExt;
    let mut f = Fixture::new(OK);
    let script = f._dir.path().join("unresponsive");
    let record = f._dir.path().join("record");
    // This worker never reads stdin and ignores graceful termination.
    fs::write(
        &script,
        format!(
            "#!/bin/sh\ntrap '' TERM\necho \"$$ $PWD\" > '{}'\nexec /bin/sleep 30\n",
            record.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o700)).unwrap();
    f.req.limits.wall_ms = 1500;
    let lane = WasmLaneSupervisor::new(script, f.roots, f.policy).unwrap();
    let task = tokio::spawn(async move { lane.execute(f.req, Arc::new(Handler::default())).await });
    let info = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if let Ok(info) = fs::read_to_string(&record) {
                if info.contains(' ') {
                    break info;
                }
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    let (pid, cwd) = info.trim().split_once(' ').unwrap();
    let pid = Pid::from_raw(pid.parse().unwrap()).unwrap();
    assert!(test_kill_process(pid).is_ok());
    assert_eq!(
        fs::metadata(cwd).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(task.await.unwrap().unwrap_err(), DeadlineExceeded);
    assert_eq!(test_kill_process(pid), Err(rustix::io::Errno::SRCH));
    assert!(!std::path::Path::new(cwd).exists());
}
#[test]
fn canonical_manifest_requires_unique_sorted_operations() {
    let mut f = Fixture::new(OK);
    let m = &mut f.req.manifest;
    let bytes = m.signing_bytes().unwrap();
    assert!(String::from_utf8(bytes)
        .unwrap()
        .contains("neuronedge-os.wasm-module-manifest.v1"));
    for list in [
        vec!["echo", "echo"],
        vec!["z", "a"],
        vec!["../escape"],
        vec!["x"; 65],
    ] {
        m.allowed_host_imports = list.into_iter().map(str::to_owned).collect();
        assert_eq!(m.signing_bytes(), Err(InvalidManifest));
    }
}

#[tokio::test]
async fn diagnostics_are_scrubbed_truncated_and_charged() {
    let mut f = Fixture::new(
        r#"(module
        (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32)(result i32)))
        (memory (export "memory") 1)
        (data (i32.const 32) "a\1b\0a")
        (func (export "run")
            (i32.store (i32.const 0) (i32.const 32))
            (i32.store (i32.const 4) (i32.const 20000))
            (drop (call $write (i32.const 2)(i32.const 0)(i32.const 1)(i32.const 8)))))"#,
    );
    f.req.limits.output_bytes = 20000;
    f.policy.limits.output_bytes = 20000;
    f.req.manifest.max_output_bytes = 20000;
    f.sign();
    let report = f.run().await.unwrap();
    assert_eq!(report.output_bytes, 20000);
    assert!(report.stdout.is_empty());
    assert_eq!(report.stderr_summary.len(), MAX_STDERR);
    assert!(report.stderr_summary.starts_with("a??"));
}

#[tokio::test]
async fn ordinary_trap() {
    assert_eq!(
        Fixture::new(
            r#"(module (memory 1)(func (export "run")(drop (i32.load (i32.const 65536)))))"#
        )
        .run()
        .await
        .unwrap_err(),
        GuestFailed
    );
}

#[tokio::test]
async fn pre_revocation_is_scoped_to_tenant_and_session() {
    let f = Fixture::new(OK);
    let lane = f.lane();
    lane.revoke_handle(&f.req.tenant, &f.req.session, f.req.handle_id)
        .await;
    let mut tenant = f.req.clone();
    tenant.tenant = TenantId::parse(&format!("ten_{:032x}", 3)).unwrap();
    let mut session = f.req.clone();
    session.session = SessionId::parse(&format!("sess_{:032x}", 4)).unwrap();
    for request in [tenant, session] {
        lane.execute(request, Arc::new(Handler::default()))
            .await
            .unwrap();
    }
    assert_eq!(
        lane.execute(f.req, Arc::new(Handler::default()))
            .await
            .unwrap_err(),
        Revoked
    );
}

struct SlowPoll {
    started: Notify,
    release: std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
}
#[async_trait::async_trait]
impl HostImportHandler for SlowPoll {
    async fn call(&self, _: &str, _: &[u8]) -> Result<Vec<u8>, WasmLaneError> {
        self.started.notify_one();
        self.release
            .lock()
            .unwrap()
            .recv_timeout(Duration::from_secs(4))
            .map_err(|_| WorkerFailed)?;
        Ok(vec![])
    }
}
struct PendingDrop(Notify, Arc<AtomicUsize>);
struct CountDrop(Arc<AtomicUsize>);
impl Drop for CountDrop {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}
#[async_trait::async_trait]
impl HostImportHandler for PendingDrop {
    async fn call(&self, _: &str, _: &[u8]) -> Result<Vec<u8>, WasmLaneError> {
        let _guard = CountDrop(self.1.clone());
        self.0.notify_one();
        std::future::pending().await
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn same_id_slow_tenant_cannot_block_revocation_or_callback_drop() {
    let mut f = Fixture::new(CALL);
    f.policy.max_concurrent_executions = 2;
    let lane = f.lane();
    let pending = Arc::new(PendingDrop(Notify::new(), Arc::default()));
    let (tx, rx) = std::sync::mpsc::channel();
    let slow = Arc::new(SlowPoll {
        started: Notify::new(),
        release: std::sync::Mutex::new(rx),
    });
    let spawn = |req, handler: Arc<dyn HostImportHandler>| {
        let lane = lane.clone();
        tokio::spawn(async move { lane.execute(req, handler).await })
    };
    let a = spawn(f.req.clone(), pending.clone());
    tokio::time::timeout(Duration::from_secs(3), pending.0.notified())
        .await
        .unwrap();
    let mut other = f.req.clone();
    other.tenant = TenantId::parse(&format!("ten_{:032x}", 3)).unwrap();
    let b = spawn(other, slow.clone());
    tokio::time::timeout(Duration::from_secs(3), slow.started.notified())
        .await
        .unwrap();
    let start = std::time::Instant::now();
    lane.revoke_handle(&f.req.tenant, &f.req.session, f.req.handle_id)
        .await;
    assert!(start.elapsed() < Duration::from_secs(2));
    assert_eq!(pending.1.load(Ordering::SeqCst), 1);
    tx.send(()).unwrap();
    assert_eq!(a.await.unwrap().unwrap_err(), Revoked);
    b.await.unwrap().unwrap();
}

#[tokio::test]
async fn host_copies_consume_fuel_before_work() {
    for (module, name) in [
        ("wasi_snapshot_preview1", "random_get"),
        ("neuronedge_os_host", "read_input"),
        ("neuronedge_os_host", "write_output"),
    ] {
        let mut f = Fixture::new(&format!(
            r#"(module (import "{module}" "{name}" (func $copy (param i32 i32)(result i32)))
        (memory (export "memory") 1)(func (export "run")(drop(call $copy(i32.const 0)(i32.const 4096)))))"#
        ));
        f.req.input = vec![0; 4096].into();
        f.req.limits.fuel = 32;
        assert_eq!(f.run().await.unwrap_err(), FuelExhausted, "{name}");
    }
    for (count, len) in [(64, 0), (1, 4096)] {
        let mut f = Fixture::new(&format!(
            r#"(module
        (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32)(result i32)))
        (memory (export "memory") 1)(func (export "run")
        (i32.store (i32.const 4)(i32.const {len}))
        (drop(call $write(i32.const 1)(i32.const 0)(i32.const {count})(i32.const 512)))))"#
        ));
        f.req.limits.fuel = 32;
        assert_eq!(f.run().await.unwrap_err(), FuelExhausted);
    }
    let mut f = Fixture::new(
        r#"(module
    (import "neuronedge_os_host" "host_call" (func $call (param i32 i32 i32 i32 i32 i32)(result i32)))
    (memory (export "memory") 1)(data(i32.const 0)"echo")
    (func (export "run")(drop(call $call(i32.const 0)(i32.const 4)(i32.const 8)(i32.const 4096)(i32.const 0)(i32.const 0)))))"#,
    );
    f.policy.max_host_call_bytes = 4096;
    f.req.limits.fuel = 32;
    assert_eq!(f.run().await.unwrap_err(), FuelExhausted);
}

#[tokio::test]
async fn secrets_are_masked_in_both_streams_and_debug() {
    use neuronedge_os_crypto_traits::SecretBytes;
    let text = "private-value ghp_ABCDEF1234 github_pat_ABCDEF1234 sk-ABCDEF1234 AKIAABCDEF1234 xoxb-ABCDEF1234 -----BEGIN RSA PRIVATE KEY-----ABC-----END RSA PRIVATE KEY-----";
    let n = text.len();
    let mut f = Fixture::new(&format!(
        r#"(module
    (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32)(result i32)))
    (memory (export "memory") 1)(data(i32.const 32)"{text}")
    (func (export "run")
    (i32.store(i32.const 0)(i32.const 32))(i32.store(i32.const 4)(i32.const {n}))
    (drop(call $write(i32.const 1)(i32.const 0)(i32.const 1)(i32.const 8)))
    (drop(call $write(i32.const 2)(i32.const 0)(i32.const 1)(i32.const 8)))))"#
    ));
    f.req.limits.output_bytes = 2 * n;
    f.policy.limits.output_bytes = 2 * n;
    f.req.manifest.max_output_bytes = 2 * n;
    f.sign();
    let lane = WasmLaneSupervisor::with_config(
        runtime(),
        f.roots,
        f.policy,
        WasmSupervisorConfig {
            allow_dev_confinement: true,
            known_secrets: vec![SecretBytes::new(b"private-value".to_vec())],
            ..Default::default()
        },
    )
    .unwrap();
    assert!(!format!("{:?}", f.req).contains("input"));
    let r = lane
        .execute(f.req, Arc::new(Handler::default()))
        .await
        .unwrap();
    assert_eq!(r.output_bytes, 2 * n);
    assert_eq!(r.stdout.as_slice(), r.stderr_summary.as_bytes());
    assert!(r.stdout.iter().all(|b| matches!(b, b'*' | b' ')));
    assert!(!format!("{r:?}").contains("stdout"));
    let reply = BrokerToWorker::HostCallResult {
        payload: text.to_owned().into(),
    };
    let event = WorkerToBroker::HostCall {
        op: "echo".into(),
        payload: text.to_owned().into(),
    };
    assert!(!format!("{reply:?}{event:?}").contains("private-value"));
}

#[tokio::test]
async fn combined_init_budget_rejects_excess_before_spawn() {
    let mut f = Fixture::new(OK);
    let n = MAX_ARTIFACT_BYTES - fs::metadata(&f.req.path).unwrap().len() as usize;
    f.req.input = vec![0; n].into();
    f.lane()
        .execute(f.req.clone(), Arc::new(Handler::default()))
        .await
        .unwrap();
    f.req.input.push(0);
    f.before_spawn(LimitExceeded).await;
}

#[tokio::test]
async fn strict_supervisor_rejects_dev_ready_before_init() {
    use std::os::unix::fs::PermissionsExt;
    let f = Fixture::new(OK);
    let script = f._dir.path().join("dev-worker");
    let received = f._dir.path().join("received");
    let mut frame = Vec::new();
    write_frame(
        &mut frame,
        &WorkerToBroker::Ready {
            confinement_level: ConfinementLevel::LinuxDevNoLandlock,
            fips_active: false,
        },
    )
    .unwrap();
    let escaped = frame
        .iter()
        .map(|b| format!("\\{b:03o}"))
        .collect::<String>();
    fs::write(&script,format!("#!/bin/sh\nprintf '{escaped}'\nif /bin/dd bs=1 count=1 2>/dev/null | /usr/bin/grep -q .; then echo data > '{}'; fi\n",received.display())).unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o700)).unwrap();
    let lane = WasmLaneSupervisor::new(script, f.roots, f.policy).unwrap();
    assert_eq!(
        lane.execute(f.req, Arc::new(Handler::default()))
            .await
            .unwrap_err(),
        WorkerFailed
    );
    assert!(!received.exists());
}

#[tokio::test]
async fn module_root_and_tenant_grants_fail_closed() {
    use std::os::unix::fs::{symlink, PermissionsExt};
    let mut f = Fixture::new(OK);
    let root = f.policy.wasm_module_root.take().unwrap();
    let run = |lane: WasmLaneSupervisor, req| async move {
        lane.execute(req, Arc::new(Handler::default()))
            .await
            .unwrap_err()
    };
    assert_eq!(run(f.lane(), f.req.clone()).await, InvalidArtifact);
    f.policy.wasm_module_root = Some(root.clone());
    for path in [
        root.join("../test.cwasm"),
        root.join("alias/test.cwasm"),
        root.join("shared/test.cwasm"),
    ] {
        if !root.join("alias").exists() {
            symlink(&root, root.join("alias")).unwrap();
            fs::create_dir(root.join("shared")).unwrap();
            fs::set_permissions(root.join("shared"), fs::Permissions::from_mode(0o777)).unwrap();
            fs::copy(&f.req.path, root.join("shared/test.cwasm")).unwrap();
        }
        let mut req = f.req.clone();
        req.path = path;
        assert_eq!(run(f.lane(), req).await, InvalidArtifact);
    }
    f.policy
        .allowed_modules_by_tenant
        .insert(f.req.tenant.clone(), Default::default());
    assert_eq!(run(f.lane(), f.req.clone()).await, HostDenied);
    f.policy
        .allowed_modules_by_tenant
        .insert(f.req.tenant.clone(), ["other".into()].into());
    assert_eq!(run(f.lane(), f.req.clone()).await, HostDenied);
    let mut other = f.req.clone();
    other.tenant = TenantId::parse(&format!("ten_{:032x}", 9)).unwrap();
    assert_eq!(run(f.lane(), other).await, HostDenied);
}
#[tokio::test]
async fn tenant_slots_and_revocation_budget_are_isolated() {
    let mut f = Fixture::new(CALL);
    f.policy.max_concurrent_executions = 2;
    f.policy.max_revoked_sessions_per_tenant = 2;
    let lane = f.lane();
    let handler = Arc::new(Handler {
        block: true,
        ..Default::default()
    });
    let job = tokio::spawn({
        let lane = lane.clone();
        let h = handler.clone();
        let req = f.req.clone();
        async move { lane.execute(req, h).await }
    });
    tokio::time::timeout(Duration::from_secs(3), handler.started.notified())
        .await
        .unwrap();
    let mut next = f.req.clone();
    next.handle_id = ExecutionHandleId(2);
    assert_eq!(
        lane.execute(next.clone(), handler.clone())
            .await
            .unwrap_err(),
        Saturated
    );
    let mut other = next.clone();
    other.tenant = TenantId::parse(&format!("ten_{:032x}", 8)).unwrap();
    lane.execute(other.clone(), Arc::new(Handler::default()))
        .await
        .unwrap();
    for n in 10..20 {
        lane.revoke_session(
            &next.tenant,
            &SessionId::parse(&format!("sess_{n:032x}")).unwrap(),
        )
        .await;
    }
    assert_eq!(job.await.unwrap().unwrap_err(), Revoked);
    assert_eq!(lane.execute(next, handler).await.unwrap_err(), Revoked);
    other.handle_id = ExecutionHandleId(3);
    lane.execute(other, Arc::new(Handler::default()))
        .await
        .unwrap();
}
#[test]
fn queued_preparation_obeys_deadline_and_retains_revocation() {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(1)
        .build()
        .unwrap()
        .block_on(async {
            let mut f = Fixture::new(OK);
            let lane = f.lane();
            let (release, wait) = std::sync::mpsc::channel();
            let (started, ready) = tokio::sync::oneshot::channel();
            let blocker = tokio::task::spawn_blocking(move || {
                started.send(()).unwrap();
                let _ = wait.recv_timeout(Duration::from_secs(5));
            });
            ready.await.unwrap();
            let mut short = f.req.clone();
            short.limits.wall_ms = 25;
            assert_eq!(
                f.lane()
                    .execute(short, Arc::new(Handler::default()))
                    .await
                    .unwrap_err(),
                DeadlineExceeded
            );
            let task = tokio::spawn({
                let lane = lane.clone();
                let req = f.req.clone();
                async move { lane.execute(req, Arc::new(Handler::default())).await }
            });
            tokio::time::sleep(Duration::from_millis(20)).await;
            lane.revoke_handle(&f.req.tenant, &f.req.session, f.req.handle_id)
                .await;
            assert_eq!(task.await.unwrap().unwrap_err(), Revoked);
            release.send(()).unwrap();
            blocker.await.unwrap();
            tokio::task::spawn_blocking(|| {}).await.unwrap();
            assert_eq!(
                lane.execute(f.req.clone(), Arc::new(Handler::default()))
                    .await
                    .unwrap_err(),
                Revoked
            );
            f.req.handle_id = ExecutionHandleId(2);
            lane.execute(f.req, Arc::new(Handler::default()))
                .await
                .unwrap();
        });
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn launcher_rejects_wrong_pin_and_survives_path_replacement() {
    let f = Fixture::new(OK);
    let image = f._dir.path().join("neuronedge-os-wasm-worker");
    fs::copy(runtime(), &image).unwrap();
    let make = |pin| {
        WasmLaneSupervisor::with_config(
            image.clone(),
            f.roots.clone(),
            f.policy.clone(),
            WasmSupervisorConfig {
                allow_dev_confinement: true,
                worker_sha256: Some(pin),
                ..Default::default()
            },
        )
        .unwrap()
    };
    let mut wrong = make(sha256(b"wrong"));
    assert!(wrong.prepare_launcher().is_err());
    assert!(!wrong.available());
    let mut lane = make(sha256(&fs::read(&image).unwrap()));
    assert!(!lane.available());
    assert!(lane.prepare_launcher().unwrap() > 2);
    assert!(lane.available());
    fs::write(&image, b"replaced").unwrap();
    lane.execute(f.req, Arc::new(Handler::default()))
        .await
        .unwrap();
}
