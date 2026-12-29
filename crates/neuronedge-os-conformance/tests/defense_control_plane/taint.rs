//! Real authority and socket tests with the isolated loopback build.
use super::*;
use base64::{engine::general_purpose::STANDARD, Engine};
use neuronedge_os_crypto_fips::{FipsEd25519Signer, FipsEd25519Verifier};
use neuronedge_os_crypto_traits::Ed25519Signer;
use neuronedge_os_oips::{
    AttestationVerifier, CustodyPolicy, PlacementInput, PlacementRequestV1, Protocol, TaskClass,
};
use neuronedge_os_policy::{CredentialScope, ImmutableActionRecord};
use neuronedge_os_receipts::*;
use neuronedge_os_types::{
    ActionId, BudgetUnit, BudgetValues, DataClass, DatabaseEpoch, DefenseEventKind,
    DefensePolicyV1, EndpointId, GrantId, LedgerId, Sha256Digest, TaintClass, TimestampMs,
    WorkspaceStorageId,
};
fn ts(n: u64) -> TimestampMs {
    TimestampMs::new(n).unwrap()
}
include!("permit.rs");

fn sockets(
    root: &Path,
    d: &Arc<NeuronEdgeOsDaemon>,
) -> Vec<tokio::task::JoinHandle<std::io::Result<()>>> {
    let mut agent =
        UnixSocketServer::bind_plane(&root.join("ag"), SocketPlane::Agent, false).unwrap();
    let (tx, _) = tokio::sync::mpsc::unbounded_channel();
    agent.test_slots = Some((vec![AGENT; 128].into(), tx));
    [
        agent,
        UnixSocketServer::bind(&root.join("ipc"), false).unwrap(),
    ]
    .into_iter()
    .map(|server| tokio::spawn(server.serve(d.clone(), std::future::pending())))
    .collect()
}
async fn stop(jobs: Vec<tokio::task::JoinHandle<std::io::Result<()>>>) {
    for job in jobs {
        job.abort();
        let _ = job.await;
    }
}
async fn opaque(root: &Path, r: DaemonRequest) {
    let start = tokio::time::Instant::now();
    denied(request(&root.join("ag"), r).await);
    assert!(start.elapsed() >= crate::socket::AGENT_DENIAL_FLOOR);
    assert!(start.elapsed() < Duration::from_millis(500));
}
fn ws(n: u32) -> WorkspaceStorageId {
    WorkspaceStorageId::parse(&format!("ws_{n:032x}")).unwrap()
}
fn policy(n: u32) -> DefensePolicyV1 {
    DefensePolicyV1 {
        friction_freeze_threshold: n,
        ..DefensePolicyV1::strict_default()
    }
}
async fn receipt(
    d: &NeuronEdgeOsDaemon,
    kind: DefenseEventKind,
    s: Option<&SessionId>,
) -> ReceiptEntryV2 {
    let (entries, cp) = d.runtime().export_neuronedge_os_ledger().await.unwrap();
    let entry=entries.into_iter().rev().find_map(|e|match e{
        LedgerReceiptEntry::V2(v) if matches!(v.kind,ReceiptKindV2::DefenseEvent{kind:k,..} if k==kind)&&s.is_none_or(|s|matches!(&v.subject,ReceiptSubject::Session{session_id,..} if session_id==s))=>Some(v),
        _=>None
    }).unwrap();
    assert!(
        matches!(&entry.kind, ReceiptKindV2::DefenseEvent{ttp_id,..} if ttp_id.as_deref()==kind.default_atlas_ttp().map(|id|id.wire()))
    );
    if kind != DefenseEventKind::TaintEscalated {
        assert!(cp.unwrap().confirmed_seq >= entry.seq)
    }
    entry
}
#[derive(Debug)]
struct Placement;
impl AttestationVerifier for Placement {
    fn verify(&self, _: &[u8; 32], _: &[u8]) -> bool {
        false
    }
}
#[async_trait::async_trait]
impl PlacementSource for Placement {
    async fn placement(
        &self,
        _: &TenantId,
        _: &SessionId,
        data_class: DataClass,
    ) -> Result<
        (
            PlacementInput,
            std::collections::BTreeMap<EndpointId, RemoteAttestationEvidence>,
        ),
        DaemonError,
    > {
        let hash = |b| Sha256Digest::from_bytes([b; 32]);
        Ok((
            PlacementInput {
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
                data_class,
                floor_bps: 8000,
                now_ms: Clock.now_ms().unwrap(),
                fresh_nonce: hash(3),
            },
            Default::default(),
        ))
    }
}
fn infer(s: &SessionId, text: String) -> DaemonRequest {
    DaemonRequest::Infer {
        tenant_id: tenant(),
        session_id: s.clone(),
        data_class: DataClass::Public,
        prompt: text.into(),
        max_new_tokens: 4,
        close_session: false,
    }
}
fn meta(s: &SessionId) -> SecretBindingMeta {
    SecretBindingMeta {
        tenant_id: tenant(),
        session_id: s.clone(),
        grant_id: GrantId::parse(&format!("grt_{:032x}", 1)).unwrap(),
        connector_id: "api".into(),
        operation_name: "send".into(),
        credential_slot: CredentialSlot::AuthorizationBearer,
        credential_scope: CredentialScope::Reusable,
        credential_version: 1,
        expires_at_ms: ts(Clock.now_ms().unwrap().get() + 60000),
    }
}
fn configured(root: &Path) -> Arc<NeuronEdgeOsDaemon> {
    configured_with(root, config(root))
}
fn configured_with(root: &Path, cfg: NeuronEdgeOsDaemonConfig) -> Arc<NeuronEdgeOsDaemon> {
    configured_endpoint(root, cfg, "127.0.0.1:1".parse().unwrap(), 443, [9; 32])
}
fn configured_endpoint(
    root: &Path,
    mut cfg: NeuronEdgeOsDaemonConfig,
    addr: std::net::SocketAddr,
    port: u16,
    pin: [u8; 32],
) -> Arc<NeuronEdgeOsDaemon> {
    cfg.test_transport = Some(daemon::TestTransport {
        addr,
        connect: loopback,
        clock: |v| set_clock(v, Arc::new(Clock)),
    });
    cfg.connectors = ConnectorRegistry::new([ConnectorSpec {
        connector_id: "api".into(),
        canonical_host: "example.org".into(),
        port,
        recipient_trust: neuronedge_os_policy::RecipientTrust::Trusted,
        attested_identity: None,
        allowed_operations: [(
            "send".into(),
            OperationSpec {
                method: HttpMethod::Post,
                route_pattern: "/send".into(),
                credential_slot: None,
                max_request_bytes: 4096,
                max_response_bytes: 128,
                allowed_request_headers: Default::default(),
                allowed_response_fields: Default::default(),
                tls_pins: SpkiPinSet::new(vec![pin]).unwrap(),
            },
        )]
        .into(),
    }])
    .unwrap();
    let relay = AttestedInferenceRelay::new(
        [],
        CustodyPolicy {
            remote_rules: vec![],
        },
        Arc::new(Placement),
        Arc::new(Clock),
        FipsPolicy::BestEffort,
        rustls::RootCertStore::empty(),
    )
    .unwrap();
    cfg.inference_router = Some(Arc::new(InferenceRouter::new(
        Some(Arc::new(test_engine(Default::default()))),
        Some(Arc::new(relay)),
        Some(Arc::new(Placement)),
    )));
    cfg.inference_router
        .as_ref()
        .unwrap()
        .local_available
        .store(false, std::sync::atomic::Ordering::Release);
    build(root, cfg)
}
async fn broker(
    d: &NeuronEdgeOsDaemon,
    s: &SessionId,
    n: u32,
    text: String,
    bound: bool,
) -> EgressError {
    let req = TypedCallRequest {
        connector_id: "api".into(),
        operation_name: "send".into(),
        method: HttpMethod::Post,
        route: "/send".into(),
        headers: vec![],
        body: text.into_bytes(),
        secret_ref: None,
    };
    let record = outbound_record(s, n, req.payload_digest());
    d.egress_broker()
        .execute_typed_call_fenced(
            &permit(&record),
            &record,
            bound.then(|| task(n)).as_ref(),
            req,
            None,
            || Ok(()),
        )
        .await
        .unwrap_err()
}
fn encode(value: &str, i: u32) -> String {
    match i {
        0 => value.into(),
        1..=3 => {
            let mut b = vec![255; i as usize - 1];
            b.extend(value.as_bytes());
            STANDARD.encode(b)
        }
        4 => hex::encode(value),
        5 => value.bytes().map(|b| format!("%{b:02x}")).collect(),
        6 => value.bytes().map(|b| format!("\\u{b:04x}")).collect(),
        _ => value[30..46].into(),
    }
}
#[tokio::test]
async fn tripwire_and_denial() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let d = configured(root);
    let jobs = sockets(root, &d);
    let t = tenant();
    opaque(root, DaemonRequest::Status {}).await;
    for frame in [b"{invalid\n".to_vec(), vec![b'x'; MAX_IPC_FRAME_BYTES + 1]] {
        let start = std::time::Instant::now();
        denied(wire(&root.join("ag"), frame).await);
        assert!(
            (crate::socket::AGENT_DENIAL_FLOOR..Duration::from_millis(500))
                .contains(&start.elapsed())
        );
    }
    let start = std::time::Instant::now();
    assert!(
        matches!(wire(&root.join("ipc"),b"{invalid\n".to_vec()).await,DaemonResponse::Err{code,..} if code=="invalid_request")
    );
    assert!(start.elapsed() < crate::socket::AGENT_DENIAL_FLOOR);
    for n in 1..=32 {
        let s = fresh(&d, n).await;
        let decoy = n > 16;
        let value = if decoy {
            d.issue_session_decoy(&t, &s, None).unwrap().to_string()
        } else {
            d.issue_session_synthetic_placeholder_in_workspace(meta(&s), None)
                .unwrap()
                .as_str()
                .to_owned()
        };
        let text = encode(&value, (n - 1) % 8);
        let relay = (n - 1) % 16 >= 8;
        let connector = if relay { "inference_relay" } else { "api" };
        let TripwireOutcome::OwnLiveMatch(hit) = d
            .placeholder_tripwire()
            .scan_outbound(&t, &s, None, connector, &[text.as_bytes()])
            .unwrap()
        else {
            unreachable!()
        };
        if relay {
            opaque(root, infer(&s, text)).await;
        } else {
            assert_eq!(
                broker(&d, &s, n, text, true).await,
                EgressError::PlaceholderTripwireTriggered
            );
        }
        assert!(d
            .egress_broker()
            .containment_fence()
            .is_fenced(&t, Some(&task(n)), Some(&s)));
        d.drain_tripwire_events().await.unwrap();
        assert!(d
            .runtime()
            .list_session_tombstones()
            .await
            .unwrap()
            .iter()
            .any(|r| r.session_id == s
                && r.reason == "placeholder_tripwire_triggered"
                && r.disposition == ContainmentDisposition::Contained));
        let entry = receipt(&d, DefenseEventKind::CanaryTripped, Some(&s)).await;
        let metadata = json!({"placeholder_id":hit.placeholder_id,"is_decoy":decoy,"transform":hit.transform.wire(),"connector_id":connector});
        assert!(!metadata.to_string().contains(&value));
        assert!(
            matches!(entry.kind,ReceiptKindV2::DefenseEvent{metadata_digest,..} if metadata_digest.as_bytes()==&FipsHasher.sha256(&task_runtime_core::canonical::bytes(&metadata).unwrap()))
        );
    }
    let a = fresh(&d, 33).await;
    let b = fresh(&d, 34).await;
    let w = ws(1);
    d.register_clean_workspace(&t, &w).await.unwrap();
    for s in [&a, &b] {
        d.attach_session_workspace(&t, s, &w, false).await.unwrap();
    }
    let old = d
        .issue_session_synthetic_placeholder_in_workspace(meta(&a), Some(w.clone()))
        .unwrap();
    // Hold the writer so the callback must return before the mark commits.
    let db = rusqlite::Connection::open(root.join("state/store.db")).unwrap();
    db.execute_batch("BEGIN IMMEDIATE").unwrap();
    assert_eq!(
        broker(
            &d,
            &SessionId::parse(&format!("sess_{:032x}", 34)).unwrap(),
            34,
            old.as_str().into(),
            false
        )
        .await,
        EgressError::ForeignPlaceholderDetected
    );
    assert!(d.active_task(&t, &b).is_err());
    assert!(d.active_task(&t, &a).is_ok());
    db.execute_batch("ROLLBACK").unwrap();
    d.drain_tripwire_events().await.unwrap();
    assert_eq!(d.active_task(&t, &b).unwrap(), task(34));
    for _ in 1..1024 {
        d.issue_session_decoy(&t, &a, Some(w.clone())).unwrap();
    }
    assert!(d.issue_session_decoy(&t, &a, Some(w.clone())).is_err());
    ok(
        &d,
        AGENT,
        DaemonRequest::CloseSession {
            tenant_id: t.clone(),
            session_id: a,
        },
    )
    .await;
    assert!(d.issue_session_decoy(&t, &b, Some(w)).is_err());
    assert_eq!(d.runtime().task_friction_score(&t, &task(4)).unwrap(), 0);
    let previous = receipt(&d, DefenseEventKind::TaintEscalated, Some(&b)).await;
    opaque(root, infer(&b, old.as_str().to_owned())).await;
    d.drain_tripwire_events().await.unwrap();
    assert!(d
        .runtime()
        .task_taint_classes(&task_id(34))
        .unwrap()
        .0
        .contains(&TaintClass::CrossSessionArtifact));
    assert!(
        receipt(&d, DefenseEventKind::TaintEscalated, Some(&b))
            .await
            .seq
            > previous.seq
    );
    assert!(!d
        .egress_broker()
        .containment_fence()
        .is_fenced(&t, Some(&task(34)), Some(&b)));
    d.inference_router
        .as_ref()
        .unwrap()
        .local_available
        .store(true, std::sync::atomic::Ordering::Release);
    assert!(matches!(
        request(&root.join("ag"), infer(&b, "hello".into())).await,
        DaemonResponse::Ok { .. }
    ));
    stop(jobs).await;
}
fn relaxation(ch: &Value, threshold: u32, count: u32) -> DaemonRequest {
    DaemonRequest::RelaxDefensePolicy {
        tenant_id: tenant(),
        challenge_id: ch["challenge_id"].as_str().unwrap().into(),
        policy: policy(threshold),
        hardware_assertion: proof(
            9,
            "approve",
            hex::decode(ch["challenge_hex"].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap(),
            count,
        ),
    }
}
#[tokio::test]
async fn tenant_policy() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let d = build(root, config(root));
    let jobs = sockets(root, &d);
    let op = root.join("ipc");
    let t = tenant();
    let other = TenantId::parse("org_00000000000000000000000000000002").unwrap();
    let status = ["defense", "status", "--tenant-id", ORG];
    let challenge = [
        "defense",
        "policy",
        "challenge",
        "--tenant-id",
        ORG,
        "--policy-file",
        "relax",
        "--ttl-ms",
        "60000",
    ];
    let apply = [
        "defense",
        "policy",
        "apply",
        "--tenant-id",
        ORG,
        "--policy-file",
        "tight",
    ];
    private(
        &root.join("tight"),
        &serde_json::to_vec(&policy(15)).unwrap(),
    );
    private(
        &root.join("relax"),
        &serde_json::to_vec(&policy(35)).unwrap(),
    );
    let first = cli(root, &status, 0).await;
    assert_eq!(first["policy"]["friction_freeze_threshold"], 25);
    let stale = cli(root, &challenge, 0).await;
    let tightened = cli(root, &apply, 0).await;
    assert_eq!(
        tightened["policy_revision"],
        first["policy_revision"].as_u64().unwrap() + 1
    );
    assert_eq!(tightened["policy"]["friction_freeze_threshold"], 15);
    receipt(&d, DefenseEventKind::DefensePolicyChanged, None).await;
    assert!(matches!(
        request(&op, relaxation(&stale, 35, 1)).await,
        DaemonResponse::Err { .. }
    ));
    let fresh = cli(root, &challenge, 0).await;
    let relax = relaxation(&fresh, 35, 2);
    let DaemonRequest::RelaxDefensePolicy {
        hardware_assertion,
        challenge_id,
        ..
    } = &relax
    else {
        unreachable!()
    };
    private(
        &root.join("proof"),
        &serde_json::to_vec(hardware_assertion).unwrap(),
    );
    for req in [
        DaemonRequest::DefenseStatus {
            tenant_id: t.clone(),
            task_id: None,
        },
        DaemonRequest::DefensePolicyTighten {
            tenant_id: t.clone(),
            policy: policy(10),
        },
        DaemonRequest::DefensePolicyChallenge {
            tenant_id: t.clone(),
            policy: policy(35),
            ttl_ms: None,
        },
        relax.clone(),
    ] {
        opaque(root, req).await;
    }
    let mut cross = relax.clone();
    if let DaemonRequest::RelaxDefensePolicy { tenant_id, .. } = &mut cross {
        *tenant_id = other.clone();
    }
    denied(request(&op, cross).await);
    denied(d.handle_request(90005, relax.clone()).await);
    denied(
        d.handle_request(
            AUDIT,
            DaemonRequest::DefensePolicyTighten {
                tenant_id: t.clone(),
                policy: policy(10),
            },
        )
        .await,
    );
    let out = cli(
        root,
        &[
            "defense",
            "policy",
            "apply",
            "--tenant-id",
            ORG,
            "--policy-file",
            "relax",
            "--assertion-file",
            "proof",
            "--challenge-id",
            challenge_id,
        ],
        0,
    )
    .await;
    assert_eq!(out["policy"]["friction_freeze_threshold"], 35);
    assert!(matches!(
        request(&op, relax).await,
        DaemonResponse::Err { .. }
    ));
    assert_eq!(
        d.runtime().effective_defense_policy(&other).unwrap().policy,
        policy(25)
    );
    let saved = d.runtime().effective_defense_policy(&t).unwrap();
    private(
        &root.join("relax"),
        &serde_json::to_vec(&policy(40)).unwrap(),
    );
    let ch = cli(root, &challenge, 0).await;
    fs::rename(root.join("anchor"), root.join("offline")).unwrap();
    let result = request(&op, relaxation(&ch, 40, 3)).await;
    fs::rename(root.join("offline"), root.join("anchor")).unwrap();
    assert!(
        matches!(&result,DaemonResponse::Err{code,..} if code=="checkpoint_unavailable"),
        "{result:?}"
    );
    assert_eq!(saved, d.runtime().effective_defense_policy(&t).unwrap());
    stop(jobs).await;
    drop(d);
    let mut cfg = config(root);
    cfg.defense_policies.insert(t.clone(), policy(15));
    assert!(matches!(
        NeuronEdgeOsDaemon::start(cfg),
        Err(DaemonError::Denied)
    ));
    let d = NeuronEdgeOsDaemon::start(config(root)).unwrap();
    assert_eq!(
        d.runtime().effective_defense_policy(&t).unwrap().policy,
        policy(35)
    );
}

fn wasm(root: &Path, d: Arc<NeuronEdgeOsDaemon>) -> (Arc<NeuronEdgeOsDaemon>, FipsEd25519Signer) {
    use neuronedge_os_lane_wasm::*;
    let mut d = Arc::try_unwrap(d).unwrap();
    let key = FipsEd25519Signer::generate("compiler").unwrap().0;
    let worker = std::path::PathBuf::from(std::env::var_os("NEURONEDGE_OS_TEST_CLI").unwrap())
        .with_file_name("neuronedge-os-wasm-worker");
    d.lane_a = Some(Arc::new(
        WasmLaneSupervisor::with_config(
            worker.clone(),
            [("compiler".into(), key.public_key())].into(),
            WasmLanePolicy {
                max_concurrent_executions: 1,
                max_concurrent_per_tenant: 1,
                max_revoked_sessions_per_tenant: 256,
                wasm_module_root: Some(root.to_owned()),
                allowed_modules_by_tenant: Default::default(),
                limits: ExecutionLimits {
                    fuel: 100000,
                    memory_bytes: 65536,
                    output_bytes: 4096,
                    wall_ms: 15000,
                },
                max_host_calls: 4,
                max_host_call_bytes: 128,
            },
            WasmSupervisorConfig {
                allow_dev_confinement: true,
                worker_sha256: Some(sha256(&fs::read(worker).unwrap())),
                ..Default::default()
            },
        )
        .unwrap(),
    ));
    (Arc::new(d), key)
}
fn tool(root: &Path, key: &FipsEd25519Signer, s: &SessionId, output: &str) -> DaemonRequest {
    use neuronedge_os_lane_wasm::*;
    let src = root.join("tool.wat");
    let path = root.join("tool.cwasm");
    let compiler = std::path::PathBuf::from(std::env::var_os("NEURONEDGE_OS_TEST_CLI").unwrap())
        .with_file_name("neuronedge-os-wasm-precompile");
    fs::write(&src,format!(r#"(module (import "neuronedge_os_host" "write_output" (func $out (param i32 i32)(result i32))) (memory (export "memory") 1)(data (i32.const 0) "{output}")(func (export "run")(drop(call $out(i32.const 0)(i32.const {})))))"#,output.len())).unwrap();
    assert!(std::process::Command::new(compiler)
        .arg("--in")
        .arg(src)
        .arg("--out")
        .arg(&path)
        .output()
        .unwrap()
        .status
        .success());
    let mut m = WasmModuleManifest {
        module_id: "tool".into(),
        version: "1".into(),
        target_triple: current_target_triple().into(),
        engine_config_digest: expected_engine_config_digest(),
        cwasm_sha256: sha256(&fs::read(&path).unwrap()),
        allowed_host_imports: vec![],
        max_fuel: 100000,
        max_memory_bytes: 65536,
        max_output_bytes: 4096,
        max_wall_ms: 15000,
        signer_key_id: "compiler".into(),
        ed25519_sig_hex: String::new(),
    };
    m.ed25519_sig_hex = hex::encode(key.sign(&m.signing_bytes().unwrap()).unwrap());
    DaemonRequest::RunWasmTool {
        tenant_id: tenant(),
        session_id: s.clone(),
        manifest: json!(m),
        cwasm_path: path.to_str().unwrap().into(),
        input_b64: "aGk=".into(),
        allowed_host_imports: vec![],
        max_fuel: 100000,
        max_memory_bytes: 65536,
        max_output_bytes: 4096,
        max_wall_ms: 15000,
    }
}
#[tokio::test]
async fn taint_and_approval() {
    use task_runtime_core::records::{
        action_intent::ActionState,
        policy::{ApprovalClass, PolicyRecord},
    };
    let dir = tempfile::tempdir().unwrap();
    let root = &dir.path().canonicalize().unwrap();
    let (d, key) = wasm(root, configured(root));
    let t = tenant();
    let jobs = sockets(root, &d);
    let path = root.join("policies").join(format!("{ORG}.json"));
    let mut p: PolicyRecord = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    p.rules[0].approval = ApprovalClass::NotRequired;
    p.policy_digest = p.digest().unwrap();
    private(&path, &serde_json::to_vec(&p).unwrap());
    let source = hex::encode(FipsHasher.sha256(b"source"));
    let host = d.capability_host();
    let empty = fresh(&d, 99).await;
    assert!(host.list().unwrap().is_empty());
    assert!(matches!(
        d.ingest_browser_content(&t, &empty, &source, vec![1]).await,
        Err(DaemonError::Denied)
    ));
    host.register(
        named_manifest("cap-browser", 1, false),
        b"artifact",
        true,
        true,
        true,
    )
    .unwrap();
    let mut active = vec![];
    for n in 1..=4 {
        let s = fresh(&d, n).await;
        grant(&d, root, n, n, None).await;
        let started = d
            .runtime()
            .start_task(&Principal { uid: 90001 }, &task_id(n))
            .await
            .unwrap();
        started.run.abort();
        let _ = started.run.await;
        let content = b"input".to_vec();
        match n {
            1 => {
                assert!(d
                    .ingest_browser_content(&t, &s, &source, content.clone())
                    .await
                    .is_err());
                let challenge = host.challenge("cap_browser").unwrap().0;
                host.enable("cap_browser", Some(&proof(9, "approve", challenge, 1)))
                    .unwrap();
                assert_eq!(
                    d.ingest_browser_content(&t, &s, &source, content.clone())
                        .await
                        .unwrap(),
                    content
                );
            }
            2 => {
                assert!(d
                    .ingest_repo_content(&t, &s, "", content.clone())
                    .await
                    .is_err());
                assert_eq!(
                    d.ingest_repo_content(&t, &s, &source, content.clone())
                        .await
                        .unwrap(),
                    content
                );
            }
            3 => {
                let token = d
                    .issue_session_synthetic_placeholder_in_workspace(meta(&s), None)
                    .unwrap();
                let echo = format!("{} NE_SYNTHETIC_PREVIEW", token.as_str());
                let req = tool(root, &key, &s, &echo);
                let db = rusqlite::Connection::open(root.join("state/store.db")).unwrap();
                db.execute_batch("CREATE TRIGGER refuse_mark BEFORE INSERT ON task_taint_marks BEGIN SELECT RAISE(ABORT,'mark refused'); END").unwrap();
                opaque(root, req.clone()).await;
                assert!(d
                    .runtime()
                    .task_taint_classes(&task_id(n))
                    .unwrap()
                    .0
                    .is_empty());
                db.execute_batch("DROP TRIGGER refuse_mark").unwrap();
                let res = request(&root.join("ag"), req).await;
                let DaemonResponse::Ok {
                    payload: ResponsePayload::WasmToolResult(out),
                } = res
                else {
                    unreachable!("{res:?}")
                };
                assert_eq!(
                    STANDARD.decode(out.stdout_b64.as_ref()).unwrap(),
                    b"[REDACTED] [REDACTED]"
                );
                let (bytes, hits) = d
                    .scrub_posix_lane_output(&t, &s, &task(n), echo.as_bytes())
                    .await
                    .unwrap();
                assert_eq!(bytes, b"[REDACTED] [REDACTED]");
                assert!(hits >= 2);
                let status = cli(
                    root,
                    &[
                        "defense",
                        "status",
                        "--tenant-id",
                        ORG,
                        "--task-id",
                        task(n).as_str(),
                    ],
                    0,
                )
                .await;
                assert!(status["lane_scrub_hits"].as_u64().unwrap() >= 4);
                assert!(!d
                    .egress_broker()
                    .containment_fence()
                    .is_fenced(&t, None, Some(&s)));
            }
            _ => {}
        }
        let classes = d.runtime().task_taint_classes(&task_id(n)).unwrap().0;
        if n < 4 {
            assert_eq!(
                classes,
                vec![
                    [
                        TaintClass::UntrustedWeb,
                        TaintClass::UntrustedRepoContent,
                        TaintClass::UntrustedToolOutput
                    ][n as usize - 1]
                ]
            );
        } else {
            assert!(classes.is_empty());
        }
        let action=d.runtime().propose_action(&task_id(n),1,json!({"repository":"group/project","change_number":42,"head_revision":"0123456789abcdef0123456789abcdef01234567","merge_method":"squash"}),"merge_change",&format!("propose-{n}")).await.unwrap();
        assert_eq!(
            action.state,
            if n == 4 {
                ActionState::Ready
            } else {
                ActionState::ApprovalPending
            }
        );
        active.push((s, action));
    }
    let adapter = EgressActionAdapter::for_daemon(&d, "api".into(), vec![]);
    for _ in 0..10 {
        assert!(d
            .dispatch_lane_action(&t, &task_id(1), &active[0].1.action_id)
            .await
            .is_err());
        assert_eq!(d.runtime().task_friction_score(&t, &task(1)).unwrap(), 4);
    }
    adapter.check_before_send(&active[3].1, &t).unwrap();
    assert!(host.pending.begin(Some(&task(4))));
    assert!(adapter.check_before_send(&active[3].1, &t).is_err());
    host.pending.committed(&task(4)).unwrap();
    adapter.check_before_send(&active[3].1, &t).unwrap();
    let w = ws(2);
    d.register_clean_workspace(&t, &w).await.unwrap();
    d.attach_session_workspace(&t, &active[3].0, &w, false)
        .await
        .unwrap();
    let outcome = d
        .attach_session_workspace(&t, &active[0].0, &w, true)
        .await
        .unwrap();
    assert!(outcome.escalated_task_ids.contains(&task(4)));
    assert!(adapter.check_before_send(&active[3].1, &t).is_err());
    assert!(d
        .runtime()
        .task_taint_classes(&task_id(4))
        .unwrap()
        .0
        .contains(&TaintClass::UntrustedWeb));
    receipt(&d, DefenseEventKind::TaintEscalated, Some(&active[3].0)).await;
    assert_eq!(
        d.runtime()
            .dispatch(&task_id(4), &active[3].1.action_id)
            .await
            .unwrap_err()
            .reason_code,
        ReasonCode::StaleInspection
    );
    assert_eq!(d.runtime().task_friction_score(&t, &task(4)).unwrap(), 0);
    let previous = receipt(&d, DefenseEventKind::TaintEscalated, Some(&active[3].0)).await;
    d.ingest_repo_content(&t, &active[0].0, &source, vec![1])
        .await
        .unwrap();
    assert!(
        receipt(&d, DefenseEventKind::TaintEscalated, Some(&active[3].0))
            .await
            .seq
            > previous.seq
    );
    let approval =
        task_runtime_runtime::actions::approval_id_for(&active[1].1.attempt_id).to_string();
    let inspect = ["approval", "inspect", "--approval-id", &approval];
    let before = cli(root, &inspect, 0).await;
    assert_eq!(before["stale_inspection"], false);
    d.ingest_external_content(&t, &active[1].0, None, &source, vec![1])
        .await
        .unwrap();
    let after = cli(root, &inspect, 0).await;
    assert_eq!(after["stale_inspection"], true);
    let nonce = after["nonce"].as_str().unwrap();
    private(&root.join("nonce"), nonce.as_bytes());
    let result = request(
        &root.join("ipc"),
        DaemonRequest::Approve {
            expected_inspection_digest: None,
            approval_id: approval.clone(),
            nonce_echo: nonce.into(),
            request_idempotency_key: "stale".into(),
            expires_at: at(NOW).plus_seconds(60).to_string(),
            hardware_assertion: proof(9, "approve", [1; 32], 5),
        },
    )
    .await;
    assert!(matches!(result,DaemonResponse::Err{code,..} if code=="stale_inspection"));
    cli(
        root,
        &[
            "approval",
            "deny",
            "--approval-id",
            &approval,
            "--nonce-file",
            "nonce",
        ],
        0,
    )
    .await;
    adapter.check_before_send(&active[2].1, &t).unwrap();
    ok(
        &d,
        uid(),
        DaemonRequest::DefensePolicyTighten {
            tenant_id: t.clone(),
            policy: policy(15),
        },
    )
    .await;
    let score = d.runtime().task_friction_score(&t, &task(3)).unwrap();
    assert!(adapter.check_before_send(&active[2].1, &t).is_err());
    assert_eq!(
        d.runtime().task_friction_score(&t, &task(3)).unwrap(),
        score
    );
    drop(adapter);
    stop(jobs).await;
    drop(d);
    let d = NeuronEdgeOsDaemon::build(config(root), |_, a, c| {
        install_workflow(root, a, c, Script::Accept)
    })
    .unwrap();
    let marks = d.runtime().task_taint_classes(&task_id(2)).unwrap().0;
    assert!(
        marks.contains(&TaintClass::UntrustedRepoContent)
            && marks.contains(&TaintClass::UntrustedExternalFeed)
    );
    let next = fresh(&d, 5).await;
    let attached = d
        .attach_session_workspace(&t, &next, &w, true)
        .await
        .unwrap();
    assert!(attached
        .task_taint_classes
        .contains(&TaintClass::UntrustedWeb));
}

fn alias(n: u32) -> SessionId {
    SessionId::parse(&format!("sess_{n:032x}")).unwrap()
}

#[tokio::test]
async fn linked_owners_and_sessionless_quarantine() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let d = configured(root);
    let t = tenant();
    let other = TenantId::parse("org_00000000000000000000000000000002").unwrap();
    for n in 1..=2 {
        let real = fresh(&d, n).await;
        let alias = alias(n);
        let key = if n == 1 {
            d.issue_session_synthetic_placeholder_in_workspace(meta(&real), None)
                .unwrap()
        } else {
            d.secret_vault()
                .issue_synthetic_placeholder(meta(&alias), &neuronedge_os_crypto_fips::FipsCsprng)
                .unwrap()
        };
        let sender = if n == 1 { &alias } else { &real };
        assert!(matches!(
            d.placeholder_tripwire()
                .scan_outbound(&t, sender, None, "api", &[key.as_str().as_bytes()])
                .unwrap(),
            TripwireOutcome::OwnLiveMatch(_)
        ));
        assert_eq!(
            d.placeholder_tripwire()
                .scrub_lane_output(
                    &t,
                    sender,
                    format!("{} NE_SYNTHETIC_PREVIEW", key.as_str()).as_bytes()
                )
                .0,
            b"[REDACTED] [REDACTED]"
        );
        if n == 1 {
            let action = ResolvedAction {
                method: "send".into(),
                normalized_target: "https://example.org/send".into(),
                parameters: json!({"text":key.as_str()}).as_object().unwrap().clone(),
                display_safe: true,
                action_schema_version: task_runtime_core::schema::SchemaVersion {
                    major: 1,
                    minor: 0,
                },
            };
            let payload = TypedCallRequest {
                connector_id: "api".into(),
                operation_name: action.method.clone(),
                method: HttpMethod::Post,
                route: "/send".into(),
                headers: vec![],
                body: task_runtime_core::canonical::bytes(&action.parameters).unwrap(),
                secret_ref: None,
            };
            let record = outbound_record(&alias, n, payload.payload_digest());
            let adapter = EgressActionAdapter::for_daemon(&d, "api".into(), vec![]);
            assert_eq!(
                adapter
                    .dispatch(&action, &permit(&record), &record, None, None)
                    .await,
                Err(DispatchError::NotSent(ReasonCode::AuthorityDenied))
            );
        } else {
            denied(
                d.handle_request(AGENT, infer(&real, key.as_str().into()))
                    .await,
            );
        }
        d.drain_tripwire_events().await.unwrap();
        let fence = d.egress_broker().containment_fence();
        assert!(
            fence.is_fenced(&t, Some(&task(n)), None) && fence.is_fenced(&t, None, Some(&real))
        );
        assert!(d
            .runtime()
            .list_session_tombstones()
            .await
            .unwrap()
            .iter()
            .any(|r| r.session_id == real && r.disposition == ContainmentDisposition::Contained));
        receipt(&d, DefenseEventKind::CanaryTripped, Some(&real)).await;
    }
    for n in 3..=4 {
        ok(&d, 90001, create(n)).await;
        if n == 4 {
            let s = mint(&d, n).await;
            ok(
                &d,
                AGENT,
                DaemonRequest::CloseSession {
                    tenant_id: t.clone(),
                    session_id: s,
                },
            )
            .await;
        }
        let alias = alias(n);
        let key = d
            .secret_vault()
            .issue_synthetic_placeholder(meta(&alias), &neuronedge_os_crypto_fips::FipsCsprng)
            .unwrap();
        assert_eq!(
            broker(&d, &alias, n, key.as_str().into(), n == 4).await,
            EgressError::PlaceholderTripwireTriggered
        );
        d.drain_tripwire_events().await.unwrap();
        let fence = d.egress_broker().containment_fence();
        assert!(!fence.is_globally_halted());
        assert!(fence
            .try_acquire_send_guard(&other, Some(&task(n)), None)
            .is_ok());
        denied(d.handle_request(AGENT, open(n)).await);
    }
    drop(d);
    let d = NeuronEdgeOsDaemon::build(config(root), |_, a, c| {
        install_workflow(root, a, c, Script::Accept)
    })
    .unwrap();
    for n in 1..=4 {
        denied(d.handle_request(AGENT, open(n)).await);
        let db = rusqlite::Connection::open(root.join("state/store.db")).unwrap();
        let reason: String = db
            .query_row(
                "SELECT reason FROM task_quarantines WHERE tenant_id=? AND task_id=?",
                [t.as_str(), task(n).as_str()],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(reason, "placeholder_tripwire_triggered");
    }
    assert!(!d.egress_broker().containment_fence().is_globally_halted());
    fresh(&d, 5).await;
}

#[tokio::test]
async fn pins_and_workspace_lifecycle() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let t = tenant();
    let other = TenantId::parse("org_00000000000000000000000000000002").unwrap();
    let d = configured(root);
    let a = fresh(&d, 1).await;
    let b = fresh(&d, 2).await;
    denied(
        d.handle_request(
            90005,
            DaemonRequest::DefenseStatus {
                tenant_id: t.clone(),
                task_id: None,
            },
        )
        .await,
    );
    assert!(matches!(
        d.handle_request(
            90005,
            DaemonRequest::DefenseStatus {
                tenant_id: other.clone(),
                task_id: Some(task(1))
            }
        )
        .await,
        DaemonResponse::Err { .. }
    ));
    let w = ws(10);
    d.register_clean_workspace(&t, &w).await.unwrap();
    d.attach_session_workspace(&t, &a, &w, true).await.unwrap();
    assert!(d.attach_session_workspace(&t, &b, &w, true).await.is_err());
    let db = rusqlite::Connection::open(root.join("state/store.db")).unwrap();
    db.execute_batch("CREATE TRIGGER refuse_close BEFORE UPDATE OF closed_cleanly_at_ms ON sessions BEGIN SELECT RAISE(ABORT,'close refused'); END").unwrap();
    denied(
        d.handle_request(
            AGENT,
            DaemonRequest::CloseSession {
                tenant_id: t.clone(),
                session_id: a.clone(),
            },
        )
        .await,
    );
    db.execute_batch("DROP TRIGGER refuse_close").unwrap();
    assert!(d.attach_session_workspace(&t, &b, &w, true).await.is_err());
    let token = d.issue_session_decoy(&t, &a, Some(w.clone())).unwrap();
    assert!(matches!(
        d.placeholder_tripwire()
            .scan_outbound(&t, &alias(1), None, "api", &[token.as_bytes()])
            .unwrap(),
        TripwireOutcome::OwnLiveMatch(_)
    ));
    d.detach_session_workspace(&t, &a, &w).await.unwrap();
    assert!(d.issue_session_decoy(&t, &a, Some(w.clone())).is_err());
    d.attach_session_workspace(&t, &b, &w, true).await.unwrap();
    ok(
        &d,
        uid(),
        DaemonRequest::RevokeLaneSession {
            tenant_id: t.clone(),
            session_id: b,
        },
    )
    .await;
    d.attach_session_workspace(&t, &a, &w, true).await.unwrap();
    let alias_key = d
        .secret_vault()
        .issue_synthetic_placeholder(meta(&alias(1)), &neuronedge_os_crypto_fips::FipsCsprng)
        .unwrap();
    db.execute_batch("CREATE TRIGGER refuse_detach BEFORE DELETE ON workspace_attachments BEGIN SELECT RAISE(ABORT,'detach refused'); END").unwrap();
    denied(
        d.handle_request(
            AGENT,
            DaemonRequest::CloseSession {
                tenant_id: t.clone(),
                session_id: a.clone(),
            },
        )
        .await,
    );
    db.execute_batch("DROP TRIGGER refuse_detach").unwrap();
    for (owner, bytes) in [
        (&a, token.as_bytes()),
        (&alias(1), alias_key.as_str().as_bytes()),
    ] {
        assert!(matches!(
            d.placeholder_tripwire()
                .scan_outbound(&t, owner, None, "api", &[bytes])
                .unwrap(),
            TripwireOutcome::ForeignOrRetiredMatch(_)
        ));
    }
    ok(
        &d,
        uid(),
        DaemonRequest::RevokeLaneSession {
            tenant_id: t.clone(),
            session_id: a,
        },
    )
    .await;
    let c = fresh(&d, 3).await;
    d.attach_session_workspace(&t, &c, &w, true).await.unwrap();
    db.execute_batch("CREATE TRIGGER refuse_detach BEFORE DELETE ON workspace_attachments BEGIN SELECT RAISE(ABORT,'detach refused'); END").unwrap();
    denied(
        d.handle_request(
            AGENT,
            DaemonRequest::CloseSession {
                tenant_id: t.clone(),
                session_id: c,
            },
        )
        .await,
    );
    db.execute_batch("DROP TRIGGER refuse_detach").unwrap();
    drop(d);
    let mut cfg = config(root);
    cfg.defense_policies.insert(t.clone(), policy(35));
    assert!(matches!(
        NeuronEdgeOsDaemon::start(cfg),
        Err(DaemonError::Denied)
    ));
    let mut cfg = config(root);
    cfg.defense_policies.insert(t.clone(), policy(25));
    cfg.defense_policies.insert(other.clone(), policy(25));
    let d = NeuronEdgeOsDaemon::start(cfg).unwrap();
    assert_eq!(
        db.query_row("SELECT count(*) FROM workspace_attachments", [], |row| row
            .get::<_, i64>(
            0
        ))
        .unwrap(),
        0
    );
    assert_eq!(
        d.runtime().effective_defense_policy(&t).unwrap().policy,
        policy(25)
    );
    assert_eq!(
        d.runtime().effective_defense_policy(&other).unwrap().policy,
        policy(25)
    );
    drop(d);
    let mut cfg = config(root);
    cfg.defense_policies.insert(t, policy(25));
    cfg.defense_policies.insert(other, policy(35));
    assert!(matches!(
        NeuronEdgeOsDaemon::start(cfg),
        Err(DaemonError::Denied)
    ));
}

fn outbound_record(s: &SessionId, n: u32, payload_digest: Sha256Digest) -> ImmutableActionRecord {
    let digest = Sha256Digest::from_bytes([9; 32]);
    ImmutableActionRecord {
        tenant_id: tenant(),
        session_id: s.clone(),
        grant_id: meta(s).grant_id,
        operator_role: "operator".into(),
        caller_subject: "subject".into(),
        grant_version: 1,
        grant_digest: digest,
        policy_version: 1,
        policy_digest: digest,
        expires_at: meta(s).expires_at_ms,
        single_use_nonce: "once".into(),
        cost_ceiling: BudgetValues::new([(BudgetUnit::CALLS, 1)]).unwrap(),
        action_id: ActionId::parse(&format!("act_{n:032x}")).unwrap(),
        destination: EndpointId::parse("example.org/443").unwrap(),
        method: "POST".into(),
        route: "/send".into(),
        payload_digest,
        credential_ref_digest: None,
        credential_scope: CredentialScope::None,
        data_class: DataClass::Public,
        credential_version: 1,
    }
}

#[path = "friction.rs"]
mod friction;
