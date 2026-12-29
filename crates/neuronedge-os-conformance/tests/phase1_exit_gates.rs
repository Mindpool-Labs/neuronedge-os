//! Phase 1 exit gates, with real sealed files, Unix IPC and pinned TLS.
#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "support/agent.rs"]
mod agent;
use neuronedge_os_crypto_fips::{FipsEd25519Signer, FipsEd25519Verifier, FipsHasher};
use neuronedge_os_crypto_traits::{Ed25519Signer, Ed25519Verifier, Hasher};
use neuronedge_os_infer::{
    bench::run_cpu_benchmark, writer::tiny_llama, GgmlType, LlamaModel, SealedWeights,
};
use neuronedge_os_types::{DataClass, SessionId, Sha256Digest, TenantId};
use neuronedge_osd::{ipc::*, LocalInferenceConfig, LocalInferenceEngine};
use serde_json::{json, Value};
use std::{
    fs,
    io::{BufRead, BufReader, Write},
    os::unix::{
        fs::{MetadataExt, PermissionsExt},
        net::UnixStream,
    },
    path::Path,
    process::{Command, Stdio},
    sync::Arc,
};

fn tenant(n: u32) -> TenantId {
    TenantId::parse(&format!("org_{n:032x}")).unwrap()
}
fn session(n: u32) -> SessionId {
    SessionId::parse(&format!("sess_{n:032x}")).unwrap()
}
fn weights(kind: GgmlType) -> Arc<SealedWeights> {
    let bytes = tiny_llama(kind, 42);
    let pin = Sha256Digest::from_bytes(FipsHasher.sha256(&bytes));
    Arc::new(SealedWeights::from_owned_bytes(bytes, &FipsHasher, Some(pin)).unwrap())
}
fn local() -> Arc<LocalInferenceEngine> {
    Arc::new(
        LocalInferenceEngine::new(
            weights(GgmlType::Q4_0),
            LocalInferenceConfig {
                max_sessions: 1,
                max_kv_bytes_per_session: 1 << 20,
                max_seq_len: 64,
                ..Default::default()
            },
        )
        .unwrap(),
    )
}
fn greedy(model: &LlamaModel) -> Vec<u32> {
    let ids = model.tokenizer().encode("Hello", true).unwrap();
    let mut kv = model.new_session(tenant(1), session(1), 1 << 20).unwrap();
    model
        .generate_greedy(&tenant(1), &session(1), &ids, 8, &mut kv)
        .unwrap()
        .0
}
fn check_kernels(w: &SealedWeights, kind: GgmlType) {
    use neuronedge_os_infer_simd::*;
    let mut checked = 0;
    for tensor in w
        .parsed()
        .tensors
        .values()
        .filter(|t| t.kind == kind && t.dims.len() == 2)
    {
        let width = tensor.dims[0];
        let x: Vec<_> = (0..width).map(|i| ((i % 17) as f32 - 8.) / 16.).collect();
        let data = &w.bytes()[tensor.range.clone()];
        for row in data.chunks_exact(data.len() / tensor.dims[1]) {
            let (scalar, simd) = match kind {
                GgmlType::Q4_0 => (dot_q4_0_f32_scalar(row, &x), dot_q4_0_f32(row, &x)),
                GgmlType::Q8_0 => (dot_q8_0_f32_scalar(row, &x), dot_q8_0_f32(row, &x)),
                _ => return,
            };
            assert!((scalar.unwrap() - simd.unwrap()).abs() < 1e-5);
            checked += 1;
        }
    }
    if matches!(kind, GgmlType::Q4_0 | GgmlType::Q8_0) {
        assert!(checked > 0)
    }
}
#[test]
fn gate1_sealed_gguf_immutability_and_greedy_cpu_parity() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("model.gguf");
    let bin = std::env::var_os("LLAMA_CPP_BIN").unwrap_or_else(|| "llama-completion".into());
    for kind in [GgmlType::F32, GgmlType::F16, GgmlType::Q8_0, GgmlType::Q4_0] {
        let bytes = tiny_llama(kind, 42);
        fs::write(&path, &bytes).unwrap();
        let pin = Sha256Digest::from_bytes(FipsHasher.sha256(&bytes));
        let w = Arc::new(
            SealedWeights::load_from_file(&path, bytes.len(), &FipsHasher, Some(pin)).unwrap(),
        );
        assert!(w.is_pinned());
        check_kernels(&w, kind);
        let model = LlamaModel::load(w.clone()).unwrap();
        let tokens = greedy(&model);
        assert_eq!(tokens.len(), 8);
        let output = Command::new(&bin)
            .arg("-m")
            .arg(&path)
            .args([
                "--seed",
                "42",
                "-ngl",
                "0",
                "--device",
                "none",
                "--no-op-offload",
                "--cache-type-k",
                "f32",
                "--cache-type-v",
                "f32",
                "--flash-attn",
                "off",
                "--fit",
                "off",
                "--temp",
                "0",
                "-n",
                "8",
                "-p",
                "Hello",
                "--no-display-prompt",
                "--no-conversation",
                "--no-warmup",
                "--color",
                "off",
            ])
            .output();
        match output {
            Err(e)
                if e.kind() == std::io::ErrorKind::NotFound
                    && std::env::var_os("NEURONEDGE_OS_REQUIRE_PARITY").as_deref()
                        != Some("1".as_ref())
                    && std::env::var_os("LLAMA_CPP_BIN").is_none() =>
            {
                eprintln!("llama-completion unavailable")
            }
            result => {
                let o = result.unwrap();
                assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
                let text = String::from_utf8(o.stdout).unwrap();
                assert_eq!(
                    text.trim_end_matches('\n'),
                    model.tokenizer().decode(&tokens, false).unwrap()
                );
                assert_eq!(
                    text.trim_end_matches('\n')
                        .bytes()
                        .map(|b| u32::from(b) - 29)
                        .collect::<Vec<_>>(),
                    tokens
                );
                eprintln!("{kind:?} llama-completion parity {tokens:?}");
            }
        }
        fs::write(&path, b"replaced").unwrap();
        assert_eq!(w.bytes(), bytes);
        assert_eq!(w.sha256(), pin);
        assert_eq!(greedy(&model), tokens);
        assert!(SealedWeights::load_from_file(&path, bytes.len(), &FipsHasher, Some(pin)).is_err());
    }
}
#[test]
fn gate3_cpu_ttft_and_decode_benchmarks() {
    for kind in [GgmlType::Q4_0, GgmlType::Q8_0] {
        let model = LlamaModel::load(weights(kind)).unwrap();
        let ids = model.tokenizer().encode("Hello", true).unwrap();
        let r = run_cpu_benchmark(&model, tenant(1), session(1), &ids, 32).unwrap();
        assert!(!r.backend.is_empty());
        assert!(r.ttft_ms.is_finite() && r.ttft_ms > 0.);
        assert!(r.decode_tok_per_sec.is_finite() && r.decode_tok_per_sec > 0.);
        eprintln!("{r:?}");
    }
}
fn ipc(root: &Path, r: DaemonRequest) -> DaemonResponse {
    let mut socket = UnixStream::connect(root.join(if matches!(&r, DaemonRequest::Infer { .. }) {
        "agent"
    } else {
        "ipc"
    }))
    .unwrap();
    socket
        .set_read_timeout(Some(std::time::Duration::from_secs(10)))
        .unwrap();
    serde_json::to_writer(&mut socket, &r).unwrap();
    socket.write_all(b"\n").unwrap();
    let mut line = String::new();
    BufReader::new(socket).read_line(&mut line).unwrap();
    serde_json::from_str(&line).unwrap()
}
fn start(root: &Path) -> std::process::Child {
    use task_runtime_core::ed25519::SigningKey;
    fs::set_permissions(root, fs::Permissions::from_mode(0o700)).unwrap();
    let public = |n| hex::encode(SigningKey::from_bytes(&[n; 32]).verifying_key().to_bytes());
    let meta = fs::metadata(root).unwrap();
    let uid = meta.uid();
    let write = |name: &str, data: &[u8]| {
        fs::write(root.join(name), data).unwrap();
        fs::set_permissions(root.join(name), fs::Permissions::from_mode(0o600)).unwrap();
    };
    write("writer", &[30; 32]);
    write("checkpoint", &[31; 32]);
    let w = weights(GgmlType::Q4_0);
    write("model.gguf", w.bytes());
    let mut settings = json!({
    "operator_gid":agent::operator_gid(),"state_dir":root.join("state"),"checkpoint_path":root.join("anchor"),"sources_dir":root,
    "writer_seed":root.join("writer"),"checkpoint_seed":root.join("checkpoint"),
    "writer_key_id":"writer","checkpoint_key_id":"checkpoint",
    "expected_uid":uid,"expected_gid":meta.gid(),"read_write_paths":[root],
    "rp_id":"runtime.example","expected_origin":"https://runtime.example","pack_roots":{"customer":public(7)},
    "hardware_keys":[{"credential_id":"issue","owner_subject":"local:issuer","algorithm":"ed25519","public_key_hex":public(8),"allowed_roles":["issuer"]},
    {"credential_id":"approve","owner_subject":"local:operator-4","algorithm":"ed25519","public_key_hex":public(9),"allowed_roles":["approver"]}],
    "approval_scopes":{uid.to_string():{"methods":["merge"],"targets":["https://changes.example.com/group/project/42"]}},
    "local_model":{"path":root.join("model.gguf"),"expected_sha256":hex::encode(w.sha256().as_bytes()),"max_sessions":1,"max_kv_bytes_per_session":1048576,"max_seq_len":64}
    });
    if cfg!(target_os = "linux") {
        let status = fs::read_to_string("/proc/self/status").unwrap();
        settings["supplementary_gids"] = json!(status
            .lines()
            .find_map(|l| l.strip_prefix("Groups:"))
            .unwrap()
            .split_whitespace()
            .map(|s| s.parse::<u32>().unwrap())
            .collect::<Vec<_>>());
        settings["read_only_paths"] = json!(["/proc/sys/kernel/random"]);
    }
    write("config", &serde_json::to_vec(&settings).unwrap());
    write(
        "role-map.toml",
        format!(
            "[[entries]]\nuid={uid}\nroles=[\"harness_bridge\"]\nperson_subject=\"local:operator-4\"\norg_ids=[\"{}\"]\n",
            tenant(1).as_str()
        )
        .as_bytes(),
    );
    let mut child = Command::new(env!("CARGO_BIN_EXE_neuronedge-os-conformance"))
        .current_dir(root)
        .arg("--fixture-daemon")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    assert_eq!(line, "ready\n");
    child
}
#[test]
fn gate2_kv_cache_zeroization_and_session_isolation() {
    let (t, s) = (tenant(1), session(1));
    let model = LlamaModel::load(weights(GgmlType::Q4_0)).unwrap();
    let mut kv = model.new_session(t.clone(), s.clone(), 1 << 20).unwrap();
    assert!(kv.assert_zeroed_backing());
    let ids = model.tokenizer().encode("Hello", true).unwrap();
    model.generate_greedy(&t, &s, &ids, 4, &mut kv).unwrap();
    assert!(!kv.assert_zeroed_backing());
    assert!(kv.verify_owner(&tenant(2), &s, &model.sha256()).is_err());
    assert!(kv.verify_owner(&t, &session(2), &model.sha256()).is_err());
    assert!(kv
        .verify_owner(&t, &s, &Sha256Digest::from_bytes([0; 32]))
        .is_err());
    kv.wipe();
    assert!(kv.assert_zeroed_backing());
    let engine = local();
    let limited = LocalInferenceEngine::new(
        weights(GgmlType::Q4_0),
        LocalInferenceConfig {
            max_sessions: 1,
            max_kv_bytes_per_session: 1,
            max_seq_len: 64,
            ..Default::default()
        },
    )
    .unwrap();
    assert!(limited
        .infer(&t, 11, &s, "Hello", 1, false, &false.into())
        .is_err());
    assert_eq!(limited.status().active_sessions, 0);
    // The second turn must see every token returned in the first turn.
    let generated = model.generate_greedy(&t, &s, &ids, 4, &mut kv).unwrap().0;
    let mut next = vec![*generated.last().unwrap()];
    next.extend(model.tokenizer().encode("Hi", false).unwrap());
    let expected = model.generate_greedy(&t, &s, &next, 8, &mut kv).unwrap().0;
    engine
        .infer(&t, 11, &s, "Hello", 4, false, &false.into())
        .unwrap();
    assert_eq!(
        engine
            .infer(&t, 11, &s, "Hi", 8, true, &false.into())
            .unwrap()
            .output_text,
        model.tokenizer().decode(&expected, false).unwrap()
    );
    let first = engine
        .infer(&t, 11, &s, "Hello", 4, false, &false.into())
        .unwrap();
    assert_eq!(engine.status().active_sessions, 1);
    assert!(engine
        .infer(&tenant(2), 11, &s, "Hello", 4, false, &false.into())
        .is_err());
    assert!(engine
        .infer(&t, 11, &session(2), "Hello", 4, false, &false.into())
        .is_err());
    assert!(!engine.wipe_session(&tenant(2), 11, &s));
    assert!(engine.wipe_session(&t, 11, &s));
    assert_eq!(
        first.output_text,
        engine
            .infer(&t, 11, &s, "Hello", 4, true, &false.into())
            .unwrap()
            .output_text
    );
    assert_eq!(engine.status().active_sessions, 0);
    for (prompt, count) in [
        ("".into(), 1),
        ("x".repeat(65537), 1),
        ("Hello".into(), 0),
        ("Hello".into(), 513),
        ("Hello".into(), 65),
    ] {
        engine
            .infer(&t, 11, &s, "Hello", 1, false, &false.into())
            .unwrap();
        assert!(engine
            .infer(&t, 11, &s, &prompt, count, false, &false.into())
            .is_err());
        assert_eq!(engine.status().active_sessions, 0);
    }
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let mut child = start(root);
    let roles = root.join("role-map.toml");
    let admin = fs::read_to_string(&roles)
        .unwrap()
        .replace("harness_bridge", "runtime_administrator");
    agent::seed_tasks(root, &t, 1);
    let s = agent::open(root, t.clone(), 1);
    let send = |r| ipc(root, r);
    let infer = |tenant_id| DaemonRequest::Infer {
        tenant_id,
        session_id: s.clone(),
        prompt: "Hello".into(),
        max_new_tokens: 4,
        close_session: false,
        data_class: DataClass::LocalOnly,
    };
    assert!(matches!(send(infer(tenant(2))), DaemonResponse::Err { .. }));
    assert!(
        matches!(send(infer(t.clone())),DaemonResponse::Ok{payload:ResponsePayload::Infer(r)} if r.output_text==first.output_text)
    );
    fs::write(&roles, admin).unwrap();
    assert!(
        matches!(send(DaemonRequest::ModelStatus {}),DaemonResponse::Ok{payload:ResponsePayload::ModelStatus(m)} if m.loaded&&m.pinned&&m.active_sessions==1)
    );
    let wipe = DaemonRequest::WipeSession {
        tenant_id: t.clone(),
        session_id: s.clone(),
    };
    assert!(matches!(
        send(wipe.clone()),
        DaemonResponse::Ok {
            payload: ResponsePayload::SessionWiped { wiped: true }
        }
    ));
    fs::write(
        root.join("role-map.toml"),
        "[[entries]]\nuid=4000000000\nroles=[\"runtime_administrator\"]\nperson_subject=\"local:operator-4\"\n",
    )
    .unwrap();
    for req in [DaemonRequest::ModelStatus {}, wipe, infer(t)] {
        assert!(matches!(send(req), DaemonResponse::Err { .. }));
    }
    drop(child.stdin.take());
    assert!(child.wait().unwrap().success());
}

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use neuronedge_os_conformance::policy;
use neuronedge_os_crypto_fips::{open_once, seal_once, tls, RecipientKeypair, SpkiPinSet};
use neuronedge_os_crypto_traits::{
    channel_key_binding_digest, SecretBytes, TlsSpkiSha256, HPKE_INFO_V1,
};
use neuronedge_os_egress::*;
use neuronedge_os_oips::*;
use neuronedge_os_types::{EndpointId, TimestampMs};
use neuronedge_osd::{DaemonError, InferenceRouter, PlacementSource};
use std::{
    collections::BTreeMap,
    sync::atomic::{AtomicUsize, Ordering::SeqCst},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    time::timeout,
};
use tokio_rustls::TlsAcceptor;
const PROMPT: &str = "sensitive inference text 9bcb6c";
fn hash(n: u8) -> Sha256Digest {
    Sha256Digest::from_bytes([n; 32])
}
fn time(ms: u64) -> TimestampMs {
    TimestampMs::new(ms).unwrap()
}
#[derive(Debug)]
struct Clock(u64);
impl BrokerClock for Clock {
    fn now_ms(&self) -> Result<TimestampMs, EgressError> {
        Ok(time(self.0))
    }
}
struct Verify([u8; 32]);
impl AttestationVerifier for Verify {
    fn verify(&self, digest: &[u8; 32], evidence: &[u8]) -> bool {
        evidence
            .try_into()
            .is_ok_and(|sig| FipsEd25519Verifier.verify(&self.0, digest, sig).is_ok())
    }
}
type Reports = BTreeMap<EndpointId, RemoteAttestationEvidence>;
#[derive(Debug)]
struct Source(PlacementInput, Reports, AtomicUsize);
#[async_trait::async_trait]
impl PlacementSource for Source {
    async fn placement(
        &self,
        _: &TenantId,
        _: &SessionId,
        _: DataClass,
    ) -> Result<(PlacementInput, Reports), DaemonError> {
        self.2.fetch_add(1, SeqCst);
        Ok((self.0.clone(), self.1.clone()))
    }
}
struct Server {
    ep: RemoteInferenceEndpoint,
    listener: TcpListener,
    acceptor: TlsAcceptor,
    cert: rustls::pki_types::CertificateDer<'static>,
    key: RecipientKeypair,
    requests: AtomicUsize,
    previous: std::sync::Mutex<Option<(Vec<u8>, String)>>,
}
impl Server {
    async fn new(id: &str) -> Self {
        let cert = rcgen::generate_simple_self_signed(vec!["example.org".into()]).unwrap();
        let pin = FipsHasher.sha256(&cert.key_pair.public_key_der());
        let cfg = tls::server_config(
            policy(),
            vec![cert.cert.der().clone()],
            &SecretBytes::new(cert.key_pair.serialize_der()),
        )
        .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        Self {
            ep: RemoteInferenceEndpoint {
                id: EndpointId::parse(id).unwrap(),
                canonical_host: "example.org".into(),
                port: addr.port(),
                owner: "owner".into(),
                deployment_id: "deployment".into(),
                route: "/v1/infer".into(),
                tls_pins: SpkiPinSet::new(vec![pin]).unwrap(),
                protocol: Protocol::Responses,
                available: true,
                quality_bps: 9000,
                cost_micro_usd: Some(1),
                expected_workload_digest: hash(1),
                loopback_addr: Some(addr),
            },
            listener,
            acceptor: TlsAcceptor::from(Arc::new(cfg)),
            cert: cert.cert.der().clone(),
            key: RecipientKeypair::generate().unwrap(),
            requests: AtomicUsize::new(0),
            previous: Default::default(),
        }
    }
    fn evidence(
        &self,
        signer: &FipsEd25519Signer,
        nonce: u8,
        expires: u64,
    ) -> RemoteAttestationEvidence {
        let hpke_public_key = self.key.public_key().public_key();
        let spki =
            TlsSpkiSha256::from_bytes(FipsHasher.sha256(&tls::spki_der(&self.cert).unwrap()));
        let binding = AttestationBinding {
            endpoint_id: self.ep.id.clone(),
            deployment_owner: self.ep.owner.clone(),
            workload_digest: self.ep.expected_workload_digest,
            bound_channel_key_digest: Sha256Digest::from_bytes(channel_key_binding_digest(
                &FipsHasher,
                &spki,
                &hpke_public_key,
            )),
            fresh_nonce: hash(nonce),
            attested_at_ms: time(10),
            expires_at_ms: time(expires),
        };
        let evidence = signer
            .sign(&FipsHasher.sha256(&binding.canonical_bytes(&self.ep.deployment_id).unwrap()))
            .unwrap()
            .to_vec();
        RemoteAttestationEvidence {
            binding,
            evidence,
            hpke_public_key,
        }
    }
    // A single application byte is a request, even if framing or HPKE fails.
    async fn serve(&self, expected: Option<u8>) {
        let expect_request = expected.is_some();
        let (tcp, _) = self.listener.accept().await.unwrap();
        let handshake = self.acceptor.accept(tcp).await;
        if !expect_request && handshake.is_err() {
            return;
        }
        let mut stream = handshake.unwrap();
        assert_eq!(
            stream.get_ref().1.protocol_version(),
            Some(rustls::ProtocolVersion::TLSv1_3)
        );
        let Ok(byte) = stream.read_u8().await else {
            assert!(!expect_request);
            return;
        };
        self.requests.fetch_add(1, SeqCst);
        assert!(expect_request, "unexpected application bytes");
        let mut head = vec![byte];
        while !head.ends_with(b"\r\n\r\n") {
            assert!(head.len() < 4096);
            head.push(stream.read_u8().await.unwrap());
        }
        let head = String::from_utf8(head).unwrap();
        assert!(head.starts_with(&format!(
            "POST /v1/infer HTTP/1.1\r\nHost: example.org:{}\r\n",
            self.ep.port
        )));
        assert!(!head.contains(PROMPT));
        let n: usize = head
            .lines()
            .find_map(|l| l.strip_prefix("Content-Length: "))
            .unwrap()
            .parse()
            .unwrap();
        assert!(n < 4096);
        let mut body = vec![0; n];
        stream.read_exact(&mut body).await.unwrap();
        assert!(!body.windows(PROMPT.len()).any(|w| w == PROMPT.as_bytes()));
        let wire: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(wire.as_object().unwrap().len(), 6);
        let decode = |k: &str| B64.decode(wire[k].as_str().unwrap()).unwrap();
        assert_eq!(decode("tenant_id"), tenant(1).as_str().as_bytes());
        assert_eq!(decode("session_id"), session(1).as_str().as_bytes());
        let nonce = hash(expected.unwrap());
        assert_eq!(decode("fresh_nonce"), nonce.as_bytes());
        let enc = decode("enc");
        let pk = decode("reply_pk");
        let aad = build_request_aad(&self.ep, &nonce, &tenant(1), &session(1), &pk);
        let plain = open_once(&self.key, &enc, HPKE_INFO_V1, &aad, &decode("ciphertext")).unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(plain.as_slice()).unwrap(),
            json!({"prompt":PROMPT,"max_new_tokens":4})
        );
        let aad = build_response_aad(&self.ep, &nonce, &tenant(1), &session(1), &enc);
        let req_enc = enc;
        let (enc, ct) = seal_once(
            &pk,
            HPKE_INFO_V1,
            &aad,
            br#"{"output_text":"answer","tokens_generated":2}"#,
        )
        .unwrap();
        let body = json!({"enc":B64.encode(enc),"ciphertext":B64.encode(ct)}).to_string();
        let body = {
            let mut previous = self.previous.lock().unwrap();
            match expected {
                Some(8) => previous.as_ref().unwrap().1.clone(),
                Some(9) => {
                    // Isolate req_enc from both the nonce and the ephemeral reply key.
                    let old = &previous.as_ref().unwrap().0;
                    assert_ne!(old, &req_enc);
                    let swapped =
                        build_response_aad(&self.ep, &nonce, &tenant(1), &session(1), old);
                    let (enc, ct) = seal_once(
                        &pk,
                        HPKE_INFO_V1,
                        &swapped,
                        br#"{"output_text":"answer","tokens_generated":2}"#,
                    )
                    .unwrap();
                    json!({"enc":B64.encode(enc),"ciphertext":B64.encode(ct)}).to_string()
                }
                Some(10 | 11) => "invalid".into(),
                _ => {
                    *previous = Some((req_enc, body.clone()));
                    body
                }
            }
        };
        stream
            .write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        stream.flush().await.unwrap();
    }
    async fn idle(&self) {
        assert!(timeout(Duration::from_millis(30), self.listener.accept())
            .await
            .is_err());
        assert_eq!(self.requests.load(SeqCst), 0);
    }
}
fn request(id: &EndpointId) -> RemoteInferenceRequest {
    let placement_input = PlacementInput {
        request: PlacementRequestV1 {
            schema_version: 1,
            workload: Default::default(),
            protocol: Protocol::Responses,
            declared_task_class: Some(TaskClass::Mechanical),
            est_input_tokens: 8,
            est_output_tokens: 4,
            stage: None,
        },
        decision_id: hash(4),
        policy_digest: hash(5),
        registry_digest: hash(6),
        data_class: DataClass::Confidential,
        floor_bps: 8000,
        now_ms: time(20),
        fresh_nonce: hash(3),
    };
    RemoteInferenceRequest {
        tenant_id: tenant(1),
        session_id: session(1),
        data_class: DataClass::Confidential,
        placement_input,
        prompt: zeroize::Zeroizing::new(PROMPT.into()),
        max_new_tokens: 4,
        target_endpoint_id: Some(id.clone()),
    }
}
#[tokio::test]
async fn gate4_attestation_bound_remote_relay_and_negative_endpoint_binding() {
    let a = Server::new("A").await;
    let b = Server::new("B").await;
    let signer = FipsEd25519Signer::generate("gate4").unwrap().0;
    let mut roots = rustls::RootCertStore::empty();
    for server in [&a, &b] {
        roots.add(server.cert.clone()).unwrap();
    }
    let relay = |ep: RemoteInferenceEndpoint, now| {
        let custody = CustodyPolicy {
            remote_rules: vec![RemoteRule {
                owner: ep.owner.clone(),
                deployment_id: ep.deployment_id.clone(),
                data_class: DataClass::Confidential,
                workload_digest: ep.expected_workload_digest,
            }],
        };
        Arc::new(
            AttestedInferenceRelay::new(
                [ep],
                custody,
                Arc::new(Verify(signer.public_key())),
                Arc::new(Clock(now)),
                policy(),
                roots.clone(),
            )
            .unwrap(),
        )
    };
    let evidence = a.evidence(&signer, 3, 21);
    let reports = Reports::from([(a.ep.id.clone(), evidence.clone())]);
    let r = request(&a.ep.id);
    assert!(!format!("{r:?}").contains(PROMPT));
    let good = relay(a.ep.clone(), 20);
    let denied = |result: Result<RemoteInferenceResponse, EgressError>| {
        assert!(
            matches!(result, Err(EgressError::AttestationRequired)),
            "{result:?}"
        )
    };
    let b_reports = Reports::from([(b.ep.id.clone(), evidence.clone())]);
    denied(
        relay(b.ep.clone(), 20)
            .execute_remote_inference(&request(&b.ep.id), &b_reports)
            .await,
    );
    b.idle().await;
    let mut wrong = request(&a.ep.id);
    wrong.placement_input.fresh_nonce = hash(7);
    denied(good.execute_remote_inference(&wrong, &reports).await);
    let mut stale = request(&a.ep.id);
    stale.placement_input.now_ms = time(21);
    denied(good.execute_remote_inference(&stale, &reports).await);
    let mut invalid = reports.clone();
    invalid.get_mut(&a.ep.id).unwrap().evidence[0] ^= 1;
    denied(good.execute_remote_inference(&r, &invalid).await);
    let mut target = request(&b.ep.id);
    denied(good.execute_remote_inference(&target, &reports).await);
    target.data_class = DataClass::LocalOnly;
    assert!(matches!(
        good.execute_remote_inference(&target, &reports).await,
        Err(EgressError::RequestDenied)
    ));
    for field in 0..3 {
        let mut ep = a.ep.clone();
        match field {
            0 => ep.owner = "wrong".into(),
            1 => ep.deployment_id = "wrong".into(),
            _ => ep.expected_workload_digest = hash(7),
        }
        denied(relay(ep, 20).execute_remote_inference(&r, &reports).await);
    }
    let mut second = r.placement_input.clone();
    second.fresh_nonce = hash(4);
    let source = Arc::new(Source(
        second,
        Reports::from([(a.ep.id.clone(), a.evidence(&signer, 4, 21))]),
        AtomicUsize::new(0),
    ));
    let engine = local();
    let router = InferenceRouter::new(
        Some(engine.clone()),
        Some(good.clone()),
        Some(source.clone()),
    );
    engine
        .infer(
            &tenant(1),
            11,
            &session(1),
            "Hello",
            1,
            false,
            &false.into(),
        )
        .unwrap();
    router.local_available.store(false, SeqCst);
    assert!(matches!(
        router
            .infer(
                &tenant(1),
                11,
                &session(1),
                DataClass::LocalOnly,
                PROMPT,
                4,
                false
            )
            .await,
        Err(DaemonError::Denied)
    ));
    assert_eq!(engine.status().active_sessions, 0);
    assert_eq!(source.2.load(SeqCst), 0);
    a.idle().await;

    // Complete both halves before checking the counter. Every case here must
    // reach TCP, including expiry between placement and the live clock read.
    let mut swapped = reports.clone();
    swapped.get_mut(&a.ep.id).unwrap().hpke_public_key = b.key.public_key().public_key();
    let mut wrong_pin = a.ep.clone();
    wrong_pin.tls_pins = b.ep.tls_pins.clone();
    let mut changed_leaf = b.ep.clone();
    changed_leaf.id = a.ep.id.clone();
    let too_long = Reports::from([(a.ep.id.clone(), a.evidence(&signer, 3, 86_400_011))]);
    for (server, ep, now, ev) in [
        (&a, a.ep.clone(), 20, &too_long),
        (&a, a.ep.clone(), 20, &swapped),
        (&a, wrong_pin, 20, &reports),
        (&b, changed_leaf, 20, &reports),
        (&a, a.ep.clone(), 21, &reports),
    ] {
        let client = relay(ep, now);
        let (result, ()) = timeout(Duration::from_secs(5), async {
            tokio::join!(client.execute_remote_inference(&r, ev), server.serve(None))
        })
        .await
        .unwrap();
        denied(result);
        assert_eq!(server.requests.load(SeqCst), 0);
    }
    let (result, ()) = timeout(Duration::from_secs(5), async {
        tokio::join!(
            good.execute_remote_inference(&r, &reports),
            a.serve(Some(3))
        )
    })
    .await
    .unwrap();
    let response = result.unwrap();
    assert_eq!(response.endpoint_id, a.ep.id);
    assert_eq!(
        response.bound_channel_key_digest,
        evidence.binding.bound_channel_key_digest
    );
    assert_eq!(response.output_text, "answer");
    assert_eq!(response.tokens_generated, 2);
    assert!(!format!("{response:?}").contains("answer"));
    assert_eq!(a.requests.load(SeqCst), 1);
    let (replayed, ()) = timeout(Duration::from_secs(5), async {
        tokio::join!(good.execute_remote_inference(&r, &reports), a.serve(None))
    })
    .await
    .unwrap();
    denied(replayed);
    assert_eq!(a.requests.load(SeqCst), 1);
    let (result, ()) = timeout(Duration::from_secs(5), async {
        let t = tenant(1);
        let s = session(1);
        tokio::join!(
            router.infer(&t, 11, &s, DataClass::Confidential, PROMPT, 4, true),
            a.serve(Some(4))
        )
    })
    .await
    .unwrap();
    assert_eq!(result.unwrap().endpoint_id, Some(a.ep.id.clone()));
    assert_eq!(source.2.load(SeqCst), 1);
    assert_eq!(a.requests.load(SeqCst), 2);
    for nonce in [8, 9, 10] {
        let mut req = request(&a.ep.id);
        req.placement_input.fresh_nonce = hash(nonce);
        let reports = Reports::from([(a.ep.id.clone(), a.evidence(&signer, nonce, 21))]);
        let (result, ()) = timeout(Duration::from_secs(5), async {
            tokio::join!(
                good.execute_remote_inference(&req, &reports),
                a.serve(Some(nonce))
            )
        })
        .await
        .unwrap();
        assert!(matches!(result, Err(EgressError::OutcomeUnknownAfterSend)));
    }
    // A malformed response must retain the ambiguous outcome across daemon IPC.
    let mut input = r.placement_input.clone();
    input.fresh_nonce = hash(11);
    let reports = Reports::from([(a.ep.id.clone(), a.evidence(&signer, 11, 21))]);
    let router = InferenceRouter::new(
        None,
        Some(good),
        Some(Arc::new(Source(input, reports, AtomicUsize::new(0)))),
    );
    let (result, ()) = timeout(Duration::from_secs(5), async {
        let (t, s) = (tenant(1), session(1));
        tokio::join!(
            router.infer(&t, 11, &s, DataClass::Confidential, PROMPT, 4, true),
            a.serve(Some(11))
        )
    })
    .await
    .unwrap();
    assert!(
        matches!(DaemonResponse::from(result.unwrap_err()),DaemonResponse::Err{code,..} if code=="outcome_unknown_after_send")
    );
    assert_eq!(a.requests.load(SeqCst), 6);
    assert_eq!(b.requests.load(SeqCst), 0);
}
