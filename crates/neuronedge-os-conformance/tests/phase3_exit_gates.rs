//! Phase 3 tests use real IPC, signed compiler artifacts and disposable guest processes.
#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "support/agent.rs"]
mod agent;
use neuronedge_os_crypto_fips::{FipsEd25519Signer, FipsHasher};
use neuronedge_os_crypto_traits::{Ed25519Signer, Hasher};
use neuronedge_os_infer::{writer::tiny_llama, GgmlType, LlamaModel, SealedWeights};

use neuronedge_os_lane_wasm::*;
use neuronedge_os_types::*;
use neuronedge_osd::{ipc::*, *};
use serde_json::json;
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Command,
    sync::Arc,
    time::Duration,
};
use task_runtime_core::ed25519::SigningKey;
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::UnixStream,
};

// Run the same real UDS and native VZ probes as the standalone lane suite.
#[path = "../../neuronedge-os-lane-posix/tests/containment.rs"]
mod gate2;

fn public(n: u8) -> String {
    hex::encode(SigningKey::from_bytes(&[n; 32]).verifying_key().to_bytes())
}
fn private(path: &Path, bytes: &[u8]) {
    fs::write(path, bytes).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap()
}
fn uid() -> u32 {
    rustix::process::geteuid().as_raw()
}
fn config(root: &Path, worker: &Path, key: &FipsEd25519Signer) {
    fs::set_permissions(root, fs::Permissions::from_mode(0o700)).unwrap();
    for (name, n) in [("writer", 30), ("checkpoint", 31)] {
        private(&root.join(name), &[n; 32]);
    }
    let mut settings = json!({
    "wasm_lane":{"worker":worker,"worker_sha256":sha256(&fs::read(worker).unwrap()).to_oags_string(),"compiler_roots":{"compiler":hex::encode(key.public_key())},
    "wasm_module_root":root,"allow_dev_confinement":true,"max_concurrent_executions":1,"max_host_calls":4,"max_host_call_bytes":128,
    "limits":{"fuel":1_000_000_000_000u64,"memory_bytes":65536,"output_bytes":4096,"wall_ms":15000}},
    "operator_gid":agent::operator_gid(),"state_dir":root.join("state"),"checkpoint_path":root.join("anchor"),"sources_dir":root,
    "writer_seed":root.join("writer"),"checkpoint_seed":root.join("checkpoint"),
    "writer_key_id":"writer","checkpoint_key_id":"checkpoint",
    "expected_uid":uid(),"expected_gid":rustix::process::getegid().as_raw(),"read_write_paths":[root],
    "rp_id":"runtime.example","expected_origin":"https://runtime.example","pack_roots":{"customer":public(7)},
    "hardware_keys":[{"credential_id":"issue","owner_subject":"local:issuer","algorithm":"ed25519","public_key_hex":public(8),"allowed_roles":["issuer"]},
    {"credential_id":"approve","owner_subject":"local:operator-4","algorithm":"ed25519","public_key_hex":public(9),"allowed_roles":["approver"]}],
    "approval_scopes":{uid().to_string():{"methods":["merge"],"targets":["https://changes.example.com/group/project/42"]}}
    });
    if cfg!(target_os = "linux") {
        settings["supplementary_gids"] = json!(fs::read_to_string("/proc/self/status")
            .unwrap()
            .lines()
            .find_map(|l| l.strip_prefix("Groups:"))
            .unwrap()
            .split_whitespace()
            .map(|s| s.parse::<u32>().unwrap())
            .collect::<Vec<_>>());
        settings["read_only_paths"] = json!(["/proc/sys/kernel/random"]);
    }
    private(
        &root.join("config"),
        &serde_json::to_vec(&settings).unwrap(),
    );
}
async fn wire(path: &Path, bytes: Vec<u8>) -> DaemonResponse {
    let mut client = UnixStream::connect(path).await.unwrap();
    client.write_all(&bytes).await.unwrap();
    let mut response = vec![];
    BufReader::new(client)
        .read_until(b'\n', &mut response)
        .await
        .unwrap();
    serde_json::from_slice(&response).unwrap()
}
async fn request(path: &Path, r: DaemonRequest) -> DaemonResponse {
    let mut bytes = serde_json::to_vec(&r).unwrap();
    bytes.push(b'\n');
    wire(path, bytes).await
}

fn tenant(n: u32) -> TenantId {
    TenantId::parse(&format!("org_{n:032x}")).unwrap()
}
fn session() -> SessionId {
    SessionId::parse(&format!("sess_{:032x}", 1)).unwrap()
}
fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}
fn bin(name: &str) -> PathBuf {
    std::env::current_exe()
        .unwrap()
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join(name)
}
fn build(args: &[&str]) {
    let mut cargo = Command::new(env!("CARGO"));
    cargo.arg("build");
    if let Some(config) = std::env::var_os("CARGO_TEST_CONFIG") {
        cargo.arg("--config").arg(config);
    }
    let status = cargo
        .arg("--locked")
        .args(args)
        .arg("--manifest-path")
        .arg(root().join("Cargo.toml"))
        .arg("--target-dir")
        .arg(bin("").parent().unwrap())
        .status()
        .unwrap();
    assert!(status.success());
}
struct Daemon(std::process::Child);
impl Drop for Daemon {
    fn drop(&mut self) {
        drop(self.0.stdin.take());
        let status = self.0.wait().unwrap();
        assert!(status.success());
    }
}
fn start(dir: &Path, worker: PathBuf, key: &FipsEd25519Signer, role: &str) -> Daemon {
    use std::{io::BufRead, process::Stdio};
    config(dir, &worker, key);
    private(
        &dir.join("role-map.toml"),
        format!(
            "[[entries]]\nuid={}\nroles=[\"{role}\"]\nperson_subject=\"local:operator-4\"\norg_ids=[\"{}\"]\n",
            uid(),
            tenant(1).as_str()
        )
        .as_bytes(),
    );
    let mut child = Command::new(env!("CARGO_BIN_EXE_neuronedge-os-conformance"))
        .arg("--fixture-daemon")
        .current_dir(dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    std::io::BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    assert_eq!(line, "ready\n");
    Daemon(child)
}
fn compile(
    session_id: &SessionId,
    dir: &Path,
    key: &FipsEd25519Signer,
    wat: &str,
    fuel: u64,
) -> DaemonRequest {
    let src = dir.join("module.wat");
    let path = dir.join("module.cwasm");
    fs::write(&src, wat).unwrap();
    if path.exists() {
        fs::remove_file(&path).unwrap();
    }
    let output = Command::new(bin("neuronedge-os-wasm-precompile"))
        .arg("--in")
        .arg(src)
        .arg("--out")
        .arg(&path)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let mut manifest = WasmModuleManifest {
        module_id: "tool".into(),
        version: "1".into(),
        target_triple: current_target_triple().into(),
        engine_config_digest: expected_engine_config_digest(),
        cwasm_sha256: sha256(&fs::read(&path).unwrap()),
        allowed_host_imports: vec!["echo".into()],
        max_fuel: fuel,
        max_memory_bytes: 65536,
        max_output_bytes: 4096,
        max_wall_ms: 15000,
        signer_key_id: "compiler".into(),
        ed25519_sig_hex: String::new(),
    };
    manifest.ed25519_sig_hex = hex::encode(key.sign(&manifest.signing_bytes().unwrap()).unwrap());
    DaemonRequest::RunWasmTool {
        tenant_id: tenant(1),
        session_id: session_id.clone(),
        manifest: json!(manifest),
        cwasm_path: path.to_str().unwrap().into(),
        input_b64: "aGk=".into(),
        allowed_host_imports: vec![],
        max_fuel: fuel,
        max_memory_bytes: 65536,
        max_output_bytes: 4096,
        max_wall_ms: 15000,
    }
}
fn denied(r: DaemonResponse) {
    assert!(
        matches!(r,DaemonResponse::Err{ref code,..} if code=="request_denied"),
        "{r:?}"
    )
}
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

fn runtime_worker() -> PathBuf {
    static WORKER: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    WORKER
        .get_or_init(|| {
            std::env::var_os("NEURONEDGE_OS_TEST_RUNTIME_WORKER")
                .map(PathBuf::from)
                .unwrap_or_else(|| {
                    if cfg!(feature = "fips") {
                        build(&[
                            "-p",
                            "neuronedge-os-wasm-worker",
                            "--features",
                            "fips",
                            "--bin",
                            "neuronedge-os-wasm-worker",
                        ]);
                    } else {
                        build(&[
                            "-p",
                            "neuronedge-os-wasm-worker",
                            "--bin",
                            "neuronedge-os-wasm-worker",
                        ]);
                    }
                    bin("neuronedge-os-wasm-worker")
                })
        })
        .clone()
}
#[tokio::test]
async fn gate1_signed_worker_and_tenant_revocation() {
    let worker = runtime_worker();
    build(&[
        "-p",
        "neuronedge-os-wasm-worker",
        "--features",
        "precompile",
        "--bin",
        "neuronedge-os-wasm-precompile",
    ]);
    let tmp = tempfile::tempdir().unwrap();
    let canonical = tmp.path().canonicalize().unwrap();
    let dir = canonical.as_path();
    let socket = dir.join("agent");
    let (key, _) = FipsEd25519Signer::generate("compiler").unwrap();
    let _daemon = start(dir, worker, &key, "harness_bridge");
    agent::seed_tasks(dir, &tenant(1), 141);
    let session_id = agent::open(dir, tenant(1), 1);
    const GOOD_MODULE: &str = r#"(module (import "neuronedge_os_host" "write_output" (func $out (param i32 i32)(result i32))) (memory (export "memory") 1)(data (i32.const 0) "hi")(func (export "run")(drop(call $out(i32.const 0)(i32.const 2)))))"#;
    let good = compile(&session_id, dir, &key, GOOD_MODULE, 100000);
    let revoke = |n| DaemonRequest::RevokeLaneSession {
        tenant_id: tenant(n),
        session_id: session_id.clone(),
    };
    denied(request(&socket, revoke(2)).await);
    {
        assert!(
            matches!(request(&socket,good.clone()).await,DaemonResponse::Ok{payload:ResponsePayload::WasmToolResult(r)} if r.exit_code==0)
        );
        let roles = dir.join("role-map.toml");
        let harness = fs::read(&roles).unwrap();
        private(
            &roles,
            format!(
                "[[entries]]\nuid={}\nroles=[\"approver\"]\norg_ids=[\"{}\"]\n",
                uid(),
                tenant(1).as_str()
            )
            .as_bytes(),
        );
        denied(request(&socket, revoke(1)).await);
        denied(request(&socket, good.clone()).await);
        private(&roles, &harness);
    }
    let res = request(&socket, good.clone()).await;
    assert!(!format!("{res:?}").contains("aGk="));
    let DaemonResponse::Ok {
        payload: ResponsePayload::WasmToolResult(r),
    } = res
    else {
        unreachable!("{res:?}")
    };
    assert_eq!(
        (r.exit_code, r.stdout_b64.as_ref(), r.output_bytes),
        (0, "aGk=", 2)
    );
    assert!(r.fuel_consumed > 0);
    // Completed tools must not exhaust the UID's 128 live session slots.
    for i in 2..=141 {
        let mut tool = good.clone();
        let DaemonRequest::RunWasmTool { session_id, .. } = &mut tool else {
            unreachable!()
        };
        *session_id = agent::open(dir, tenant(1), i);
        assert!(
            matches!(request(&socket, tool).await, DaemonResponse::Ok {
            payload: ResponsePayload::WasmToolResult(result)
        } if result.exit_code == 0),
            "session {i}"
        );
    }
    for mode in ["unsigned", "unknown", "tenant", "relative", "nul"] {
        let mut bad = good.clone();
        if let DaemonRequest::RunWasmTool {
            manifest,
            cwasm_path,
            tenant_id,
            ..
        } = &mut bad
        {
            match mode {
                "unsigned" => manifest["ed25519_sig_hex"] = json!(""),
                "unknown" => manifest["extra"] = json!(true),
                "tenant" => *tenant_id = tenant(2),
                "relative" => *cwasm_path = "module.cwasm".into(),
                _ => cwasm_path.push('\0'),
            }
        }
        denied(request(&socket, bad).await);
    }
    fs::write(dir.join("module.cwasm"), b"tampered").unwrap();
    denied(request(&socket, good).await);
    const SPIN: &str = r#"(module (func (export "run") (loop br 0)))"#;
    for wat in [
        SPIN,
        r#"(module (memory 1)(func (export "run")(drop(memory.grow(i32.const 1)))))"#,
        r#"(module (import "wasi_snapshot_preview1" "path_open" (func $open)) (func (export "run") call $open))"#,
        CALL,
    ] {
        denied(request(&socket, compile(&session_id, dir, &key, wat, 100000)).await);
    }
    let spin = compile(&session_id, dir, &key, SPIN, 1_000_000_000_000);
    // With only one execution slot, a second long-running request can
    // start only after the disconnected client's child has been reaped.
    let mut abandoned = UnixStream::connect(&socket).await.unwrap();
    let mut frame = serde_json::to_vec(&spin).unwrap();
    frame.push(b'\n');
    abandoned.write_all(&frame).await.unwrap();
    tokio::time::sleep(Duration::from_millis(250)).await;
    denied(request(&socket, spin.clone()).await);
    drop(abandoned);
    tokio::time::sleep(Duration::from_millis(250)).await;
    let path = socket.clone();
    let job = tokio::spawn(async move { request(&path, spin).await });
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert!(!job.is_finished());
    assert!(matches!(
        request(&socket, revoke(1)).await,
        DaemonResponse::Ok {
            payload: ResponsePayload::LaneSessionRevoked { .. }
        }
    ));
    denied(
        tokio::time::timeout(Duration::from_secs(2), job)
            .await
            .unwrap()
            .unwrap(),
    );
}
#[tokio::test]
async fn gate6_native_launch_remains_disabled() {
    let dir = tempfile::tempdir().unwrap();
    let (key, _) = FipsEd25519Signer::generate("compiler").unwrap();
    let _daemon = start(
        &dir.path().canonicalize().unwrap(),
        runtime_worker(),
        &key,
        "runtime_administrator",
    );
    let socket = dir.path().join("ipc");
    assert!(matches!(
        request(&socket, DaemonRequest::Status {}).await,
        DaemonResponse::Ok {
            payload: ResponsePayload::Status(StatusPayload {
                lane_a_available: true,
                lane_b_available: false,
                ..
            })
        }
    ));
    assert!(
        matches!(request(&socket,DaemonRequest::LaunchUntrustedTool{command:"/bin/sh".into(),args:vec![]}).await,DaemonResponse::Err{code,..} if code=="untrusted_tool_launch_disabled_in_phase0")
    );
}
#[test]
fn gate5_smp_exact_parity() {
    fn cpu_limit() -> usize {
        std::thread::available_parallelism()
            .map(usize::from)
            .unwrap_or(1)
            .min(neuronedge_os_infer::quant::MAX_SMP_THREADS)
    }
    for kind in [GgmlType::F32, GgmlType::Q4_0, GgmlType::Q8_0] {
        let bytes = tiny_llama(kind, 42);
        let pin = Sha256Digest::from_bytes(FipsHasher.sha256(&bytes));
        let w = Arc::new(SealedWeights::from_owned_bytes(bytes, &FipsHasher, Some(pin)).unwrap());
        let run = |threads| {
            let m = LlamaModel::load(w.clone()).unwrap().with_threads(threads);
            let (t, s) = (tenant(1), session());
            let tokens = m.tokenizer().encode("Hello", true).unwrap();
            let kv = || m.new_session(t.clone(), s.clone(), 1 << 20).unwrap();
            let mut cache = kv();
            let mut bits = Vec::new();
            for (i, &id) in tokens.iter().enumerate() {
                bits.extend(
                    m.eval_token(&t, &s, id, i, &mut cache)
                        .unwrap()
                        .iter()
                        .map(|x| x.to_bits()),
                )
            }
            let greedy = m.generate_greedy(&t, &s, &tokens, 8, &mut kv()).unwrap().0;
            let local = LocalInferenceEngine::new(
                w.clone(),
                LocalInferenceConfig {
                    infer_threads: threads,
                    ..Default::default()
                },
            )
            .unwrap();
            assert_eq!(local.infer_threads(), threads.min(cpu_limit()));
            let result = local
                .infer(&t, uid(), &s, "Hello", 8, true, &false.into())
                .unwrap();
            (
                bits,
                greedy,
                result.output_text.clone(),
                result.tokens_generated,
            )
        };
        assert_eq!(run(1), run(4));
        for (requested, effective) in [
            (0, 1),
            (usize::MAX, neuronedge_os_infer::quant::MAX_SMP_THREADS),
        ] {
            let local = LocalInferenceEngine::new(
                w.clone(),
                LocalInferenceConfig {
                    infer_threads: requested,
                    ..Default::default()
                },
            )
            .unwrap();
            assert_eq!(local.infer_threads(), effective.min(cpu_limit()));
        }
    }
}

// The connector resolver is compiled only in the broker's cfg(test) build.
// Link the real lane and daemon to that same broker for the pinned TLS exchange.
#[test]
fn gate3_browser_and_gate4_governed_push_and_offline_verification() {
    build(&["-p", "neuronedge-os-cli"]);
    let status = Command::new("python3")
        .arg(root().join("crates/neuronedge-osd/src/test_permit_tls.py"))
        .env("NEURONEDGE_OS_TEST_ROOT", root())
        .env("CARGO_TARGET_DIR", bin("").parent().unwrap())
        .env("NEURONEDGE_OS_TEST_CLI", bin("neuronedge-os-cli"))
        .status()
        .unwrap();
    assert!(status.success());
}
