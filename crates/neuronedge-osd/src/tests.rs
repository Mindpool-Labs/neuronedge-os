#![allow(clippy::unwrap_used, clippy::expect_used)]
use super::*;
use ipc::*;
use neuronedge_os_crypto_fips::{FipsEd25519Verifier, FipsHasher};
use neuronedge_os_crypto_traits::Hasher;
use neuronedge_os_types::*;
use serde_json::{json, Value};
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::Arc,
};
use task_runtime_core::{
    base64::url_encode,
    ed25519::{Signer, SigningKey},
};
use task_runtime_runtime::HardwareKeySubmission;
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::UnixStream,
};

fn public(n: u8) -> String {
    hex::encode(SigningKey::from_bytes(&[n; 32]).verifying_key().to_bytes())
}
pub(super) fn proof(n: u8, id: &str, challenge: [u8; 32], count: u32) -> HardwareKeySubmission {
    let client_data_json=serde_json::to_vec(&json!({"type":"webauthn.get","origin":"https://runtime.example","challenge":url_encode(&challenge)})).unwrap();
    let mut authenticator_data = FipsHasher.sha256(b"runtime.example").to_vec();
    authenticator_data.push(5);
    authenticator_data.extend(count.to_be_bytes());
    let signed = [
        authenticator_data.as_slice(),
        &FipsHasher.sha256(&client_data_json),
    ]
    .concat();
    let signature = SigningKey::from_bytes(&[n; 32])
        .sign(&signed)
        .to_bytes()
        .to_vec();
    HardwareKeySubmission {
        credential_id: id.into(),
        authenticator_data,
        client_data_json,
        signature,
    }
}
pub(super) fn private(path: &Path, bytes: &[u8]) {
    fs::write(path, bytes).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap()
}
pub(super) fn uid() -> u32 {
    rustix::process::geteuid().as_raw()
}
pub(super) fn config(root: &Path) -> NeuronEdgeOsDaemonConfig {
    fs::set_permissions(root, fs::Permissions::from_mode(0o700)).unwrap();
    for (name, n) in [("writer", 30), ("checkpoint", 31)] {
        private(&root.join(name), &[n; 32]);
    }
    if !root.join("role-map.toml").exists() {
        private(&root.join("role-map.toml"), b"entries=[]\n");
    }
    let settings = json!({
    "operator_gid":65533,
    "state_dir":root.join("state"),"checkpoint_path":root.join("anchor"),"sources_dir":root,
    "writer_seed":root.join("writer"),"checkpoint_seed":root.join("checkpoint"),
    "writer_key_id":"writer","checkpoint_key_id":"checkpoint",
    "expected_uid":uid(),"expected_gid":rustix::process::getegid().as_raw(),"read_write_paths":[root],
    "rp_id":"runtime.example","expected_origin":"https://runtime.example","pack_roots":{"customer":public(7)},
    "hardware_keys":[{"credential_id":"issue","owner_subject":"local:issuer","algorithm":"ed25519","public_key_hex":public(8),"allowed_roles":["issuer"]},
    {"credential_id":"approve","owner_subject":"local:operator-4","algorithm":"ed25519","public_key_hex":public(9),"allowed_roles":["approver","runtime_administrator"]}],
    "approval_scopes":{uid().to_string():{"methods":["merge"],"targets":["https://changes.example.com/group/project/42"]}}
    });
    private(
        &root.join("config"),
        &serde_json::to_vec(&settings).unwrap(),
    );
    let mut cfg = NeuronEdgeOsDaemonConfig::load(&root.join("config")).unwrap();
    // Other parallel tests can own Tokio descriptors in the same test process.
    cfg.confinement_policy.allowed_fds = (0..256).collect();
    cfg
}
pub(super) fn manifest(major: u16, bad: bool) -> CapabilityPackManifest {
    named_manifest("cap-1-a", major, bad)
}
pub(super) fn named_manifest(id: &str, major: u16, bad: bool) -> CapabilityPackManifest {
    let build = |sig| {
        CapabilityPackManifest::new(
            CapabilityPackId::parse(id).unwrap(),
            "1.0.0".into(),
            CapabilityAbiVersion { major, minor: 0 },
            CapabilityRiskClass::SideEffecting,
            Sha256Digest::from_bytes(FipsHasher.sha256(b"artifact")),
            "customer".into(),
            sig,
        )
        .unwrap()
    };
    let mut sig = SigningKey::from_bytes(&[7; 32])
        .sign(&build("00".repeat(64)).signing_bytes().unwrap())
        .to_bytes();
    if bad {
        sig[0] ^= 1
    }
    build(hex::encode(sig))
}
#[test]
fn response_bound_includes_newline() {
    let wire = socket::encode(&DaemonResponse::Err {
        code: "bad".into(),
        message: "x".repeat(MAX_IPC_FRAME_BYTES),
    })
    .unwrap();
    assert!(wire.len() <= MAX_IPC_FRAME_BYTES);
    assert!(
        matches!(serde_json::from_slice(&wire).unwrap(),DaemonResponse::Err{code,..} if code=="frame_too_large")
    );
}
#[tokio::test]
async fn refuses_unsafe_socket_paths() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ipc");
    std::os::unix::fs::symlink("missing", &path).unwrap();
    assert!(UnixSocketServer::bind(&path, false).is_err());
    let parent = dir.path().join("link");
    std::os::unix::fs::symlink(dir.path(), &parent).unwrap();
    assert!(UnixSocketServer::bind(&parent.join("socket"), false).is_err());
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o770)).unwrap();
    assert!(UnixSocketServer::bind(&dir.path().join("socket"), false).is_err());
}
#[test]
fn capability_checks_and_durable_counter() {
    let dir = tempfile::tempdir().unwrap();
    let d = NeuronEdgeOsDaemon::start(config(dir.path())).unwrap();
    let host = d.capability_host();
    let id = "cap-1-a";
    let register = |m, bytes| host.register(m, bytes, true, true, true);
    assert!(register(manifest(2, false), b"artifact").is_err());
    assert!(register(manifest(1, true), b"artifact").is_err());
    assert!(register(manifest(1, false), b"modified").is_err());
    let mut valid = proof(9, "approve", [0; 32], 1);
    for (a, b, e) in [
        (true, true, false),
        (true, false, true),
        (false, true, true),
    ] {
        host.register(manifest(1, false), b"artifact", a, b, e)
            .unwrap();
        valid = proof(9, "approve", host.challenge(id).unwrap().0, 1);
        assert!(host.enable(id, Some(&valid)).is_err());
    }
    assert_eq!(
        fs::read(dir.path().join("anchor.capability-counts")).unwrap(),
        b"{}"
    );
    register(manifest(1, false), b"artifact").unwrap();
    // Only an authorized enable establishes the replay floor.
    let first = proof(9, "approve", host.challenge(id).unwrap().0, 1);
    assert!(host.enable(id, Some(&first)).unwrap().enabled);
    assert!(!host.disable(id).unwrap().enabled);
    let c = host.challenge(id).unwrap().0;
    assert!(host.enable(id, None).is_err());
    assert!(host.enable(id, Some(&proof(8, "issue", c, 1))).is_err());
    let _challenge = host.challenge(id).unwrap();
    assert!(host
        .enable(id, Some(&proof(9, "approve", [1; 32], 1)))
        .is_err());
    assert!(host.enable(id, Some(&valid)).is_err());
    let c = host.challenge(id).unwrap().0;
    assert!(host.enable(id, Some(&proof(9, "approve", c, 1))).is_err());
    let valid = proof(9, "approve", c, 2);
    assert!(host.enable(id, Some(&valid)).unwrap().enabled);
    assert!(!host.disable(id).unwrap().enabled);
    assert!(host.enable(id, Some(&valid)).is_err());
    drop(d);
    let reopened = NeuronEdgeOsDaemon::start(config(dir.path())).unwrap();
    let host = reopened.capability_host();
    host.register(manifest(1, false), b"artifact", true, true, true)
        .unwrap();
    assert!(host.enable(id, Some(&valid)).is_err());
    let c = host.challenge(id).unwrap().0;
    assert!(host.enable(id, Some(&proof(9, "approve", c, 2))).is_err());
    assert!(
        host.enable(id, Some(&proof(9, "approve", c, 3)))
            .unwrap()
            .enabled
    );
}
pub(super) async fn wire(path: &Path, bytes: Vec<u8>) -> DaemonResponse {
    let mut client = UnixStream::connect(path).await.unwrap();
    client.write_all(&bytes).await.unwrap();
    let mut response = vec![];
    BufReader::new(client)
        .read_until(b'\n', &mut response)
        .await
        .unwrap();
    serde_json::from_slice(&response).unwrap()
}
pub(super) async fn request(path: &Path, r: DaemonRequest) -> DaemonResponse {
    let mut bytes = serde_json::to_vec(&r).unwrap();
    bytes.push(b'\n');
    wire(path, bytes).await
}
#[tokio::test]
async fn socket_posture_launch_and_frame_limit() {
    let dir = tempfile::tempdir().unwrap();
    let d = Arc::new(NeuronEdgeOsDaemon::start(config(dir.path())).unwrap());
    private(
        &dir.path().join("role-map.toml"),
        format!("[[entries]]\nuid={}\nroles=[\"audit_consumer\"]\n", uid()).as_bytes(),
    );
    let path = dir.path().join("ipc");
    drop(std::os::unix::net::UnixListener::bind(&path).unwrap());
    let server = UnixSocketServer::bind(&path, false).unwrap();
    assert!(UnixSocketServer::bind(&path, false).is_err());
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let task = tokio::spawn(server.serve(d.clone(), async {
        let _ = rx.await;
    }));
    assert!(
        matches!(wire(&path,vec![b'x';MAX_IPC_FRAME_BYTES+1]).await,DaemonResponse::Err{code,..} if code=="frame_too_large")
    );
    assert!(
        matches!(request(&path,DaemonRequest::LaunchUntrustedTool{command:"tool".into(),args:vec![]}).await,DaemonResponse::Err{code,..} if code=="untrusted_tool_launch_disabled_in_phase0")
    );
    let response = request(&path, DaemonRequest::Status {}).await;
    let DaemonResponse::Ok {
        payload: ResponsePayload::Status(s),
    } = response
    else {
        unreachable!()
    };
    assert_eq!(s.caller_uid, uid());
    assert_eq!(s.receipt_writer_key_id, d.writer.0);
    assert_eq!(s.receipt_writer_public_key_hex, hex::encode(d.writer.1));
    assert_eq!(s.daemon_uid, uid());
    assert_eq!(s.fips_label, d.fips_status().label());
    assert_eq!(s.fips_active, cfg!(feature = "fips"));
    assert!(s.untrusted_tool_launch_disabled);
    let mut held = Vec::new();
    for _ in 0..8 {
        held.push(UnixStream::connect(&path).await.unwrap());
    }
    // An audit consumer cannot hold even an idle control connection.
    let ninth = UnixStream::connect(&path).await.unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(1), ninth.readable())
        .await
        .unwrap()
        .unwrap();
    let mut buf = [0; 1];
    assert!(matches!(ninth.try_read(&mut buf), Ok(0) | Err(_)));
    drop(held);
    tx.send(()).unwrap();
    task.await.unwrap().unwrap();
    assert!(!path.exists());
}
#[test]
fn https_targets_normalize_default_port() {
    let implicit = adapter::destination(TARGET).unwrap();
    assert_eq!(implicit.0.as_str(), "changes.example.com/443");
    assert_eq!(
        implicit,
        adapter::destination("https://changes.example.com:443/group/project/42").unwrap()
    );
    for bad in [
        "http://changes.example.com/a",
        "https://user@changes.example.com/a",
        "https://changes.example.com:0443/a",
    ] {
        assert!(adapter::destination(bad).is_err());
    }
}
#[test]
fn unknown_send_requires_reconciliation() {
    assert!(matches!(
        adapter::dispatch_error(neuronedge_os_egress::EgressError::OutcomeUnknownAfterSend),
        task_runtime_adapters::traits::DispatchError::Transport
    ));
}
#[test]
fn rejects_writable_ancestors_and_redirected_state() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    fs::set_permissions(root, fs::Permissions::from_mode(0o700)).unwrap();
    let state = root.join("state");
    config::state_directory(&state).unwrap();
    fs::set_permissions(root, fs::Permissions::from_mode(0o777)).unwrap();
    assert!(config::state_directory(&state).is_err());
    assert!(config::protected_directory(&state).is_err());
    fs::set_permissions(root, fs::Permissions::from_mode(0o700)).unwrap();
    std::os::unix::fs::symlink("missing", state.join("lock")).unwrap();
    assert!(config::state_directory(&state).is_err());
    fs::set_permissions(&state, fs::Permissions::from_mode(0o770)).unwrap();
    assert!(config::state_directory(&state).is_err());
}

// The public Task Runtime conformance fixtures supply the signed profile,
// workflow and policy used to reach a real pending approval.
use task_runtime_adapters::{
    config::{MergeChangeConfig, PlacementConfig},
    fakes::{
        clock::TestClock,
        inference::FakeInference,
        target::{FakeTarget, Script},
        workspace::ScriptedWorkspace,
    },
    reference::{
        placement_static::StaticPlacement, policy::FilePolicySource, secrets::FileSecretSource,
    },
    traits::PolicySource,
};
use task_runtime_core::{
    digest::Digest, ids::Id, instant::Instant, profile::*, records::admission::ComponentIdentity,
    roles::Role,
};
use task_runtime_runtime::{
    config::RuntimeConfig,
    runtime::{Adapters, Principal},
};
use task_runtime_store::{DecisionRequest, IdempotencyScope, Peer, Store};
pub(super) const ORG: &str = "org_00000000000000000000000000000001";
pub(super) const PROFILE_ID: &str = "prof_00000000000000000000000000000001";
const TARGET: &str = "https://changes.example.com/group/project/42";
pub(super) const NOW: &str = "2026-10-31T12:00:00.000+00:00";
pub(super) fn at(s: &str) -> Instant {
    Instant::parse(s).unwrap()
}
pub(super) fn id(s: &str) -> Id {
    Id::parse(s).unwrap()
}
pub(super) fn fixture(name: &str) -> PathBuf {
    std::env::var_os("TASK_RUNTIME_FIXTURES")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../task-runtime/fixtures")
        })
        .join(name)
}
pub(super) fn configure_workflow(
    root: &Path,
    store: &Store,
    adapters: &mut Adapters,
    cfg: &mut RuntimeConfig,
    script: Script,
) {
    use std::os::unix::fs::DirBuilderExt;
    accept_profile(
        root,
        store,
        PROFILE_ID,
        "profiles/conformance-process-1.json",
        1,
    );
    let policies = root.join("policies");
    fs::DirBuilder::new().mode(0o700).create(&policies).unwrap();
    private(
        &policies.join(format!("{ORG}.json")),
        &fs::read(fixture("config/policy-change-review-1.json")).unwrap(),
    );
    for name in ["observations.json", "revocation.json"] {
        private(
            &root.join(name),
            &fs::read(fixture(&format!("config/{name}"))).unwrap(),
        );
    }
    private(
        &root.join("lifecycle.json"),
        br#"{"status_ref":"lifecycle/1","generation":4,"compatible":true,"drain_requested":false}"#,
    );
    private(
        &root.join("role-map.toml"),
        format!(
            r#"
[[entries]]
uid = 90001
roles = ["issuer"]
person_subject = "local:operator-1"
org_ids = ["{ORG}"]
[[entries]]
uid = 90002
roles = ["issuer"]
person_subject = "local:issuer"
org_ids = ["{ORG}"]
[[entries]]
uid = {}
roles = ["approver","audit_consumer","runtime_administrator"]
person_subject = "local:operator-4"
org_ids = ["{ORG}"]
"#,
            uid()
        )
        .as_bytes(),
    );
    install_workflow(root, adapters, cfg, script)
}
pub(super) fn install_workflow(
    root: &Path,
    adapters: &mut Adapters,
    cfg: &mut RuntimeConfig,
    script: Script,
) {
    cfg.workflows.push(
        serde_json::from_slice(&fs::read(fixture("workflows/change-review-1.json")).unwrap())
            .unwrap(),
    );
    cfg.workflow_profiles
        .insert("change-review".into(), (id(PROFILE_ID), "1.0.0".into()));
    cfg.harness_command = vec!["test-harness".into()];
    cfg.action_credential_refs
        .insert("merge_change".into(), "merge-change-token".into());
    cfg.inference_credential_ref = "inference-token".into();
    for name in ["merge-change-token", "inference-token"] {
        private(&root.join(name), b"synthetic");
    }
    adapters.secrets = Arc::new(FileSecretSource {
        dir: root.to_owned(),
    });
    adapters.time = Arc::new(TestClock::new(at(NOW), 1000));
    adapters.workspace = Arc::new(ScriptedWorkspace::new(boot_instance(), vec![]));
    adapters.inference = Arc::new(FakeInference::new(
        "inference/local-1",
        "answered",
        3,
        4,
        false,
    ));
    adapters.placement = Arc::new(StaticPlacement::new(PlacementConfig {
        endpoint_ref: "inference/local-1".into(),
        model_ref: "model/local-1".into(),
        placement_source_revision: "1".into(),
    }));
    let target = Arc::new(
        FakeTarget::new(
            MergeChangeConfig {
                origin: task_runtime_adapters::transport::Origin::parse(
                    "https://changes.example.com",
                )
                .unwrap(),
                merge_methods: vec!["merge".into(), "squash".into()],
                timeout_ms: 10000,
                credential_ref: "merge-change-token".into(),
            },
            script,
        )
        .unwrap(),
    );
    adapters
        .actions
        .insert("merge_change".into(), target.clone());
    adapters.target_status.insert("merge_change".into(), target);
}
/// The task identifier for the test number `n`.
pub(super) fn task_id(n: u32) -> Id {
    id(&format!("task_{n:032x}"))
}

/// A context reference identifier for the test number `n` and the slot `k` of the input.
fn context_id(n: u32, slot: u32) -> Id {
    id(&format!("ctx_{:032x}", n * 10 + slot))
}

/// The input bytes of the change review, bound to the task and its context identifiers.
pub(super) fn input_bytes(n: u32) -> Vec<u8> {
    let mut value: Value = serde_json::from_slice(
        &fs::read(fixture("workflows/change-review-input.json")).expect("the input fixture exists"),
    )
    .expect("the input fixture is JSON");
    for (member, slot) in [("diff_ref", 1), ("policy_ref", 2)] {
        value[member]["task_id"] = json!(task_id(n).as_str());
        value[member]["context_ref_id"] = json!(context_id(n, slot).as_str());
    }
    serde_json::to_vec(&value).expect("the input serializes")
}
pub(super) fn create_request(n: u32) -> task_runtime_runtime::tasks::CreateTaskRequest {
    task_runtime_runtime::tasks::CreateTaskRequest {
        task_id: task_id(n),
        org_id: id(ORG),
        workflow_id: "change-review".to_owned(),
        workflow_version: 1,
        input: input_bytes(n),
        context_refs: Vec::new(),
        trigger_kind: task_runtime_core::records::task_run::TriggerKind::Person,
        trigger_ref: "person:operator-1".to_owned(),
        retention_class: "default".to_owned(),
        external_refs: Vec::new(),
    }
}
pub(super) fn grant_request(n: u32, grant_seq: u32) -> task_runtime_runtime::tasks::GrantRequest {
    use task_runtime_core::records::grant::{BudgetValue, BudgetValues, Delegation};
    task_runtime_runtime::tasks::GrantRequest {
        grant_id: id(&format!("grt_{:032x}", 0x100 + grant_seq)),
        grant_version: 1,
        org_unit_id: None,
        org_id: id(ORG),
        task_id: task_id(n),
        subject: "local:operator-1".to_owned(),
        audience: "merge_change".to_owned(),
        actions: vec!["merge".to_owned()],
        targets: vec![TARGET.to_owned()],
        context_limits: Vec::new(),
        budget_limits: BudgetValues::new(vec![
            BudgetValue {
                unit: "operations".to_owned(),
                amount: 1,
            },
            BudgetValue {
                unit: "tokens".to_owned(),
                amount: 1000,
            },
        ])
        .expect("the budget values are unique"),
        required_approval_class: "required".to_owned(),
        not_before: at(NOW),
        expires_at: at("2026-10-31T13:00:00.000+00:00"),
        delegation: Delegation::None,
    }
}
pub(super) fn boot_instance() -> InstanceIdentity {
    let component = |id: &str| ComponentIdentity {
        id: id.to_owned(),
        version: "1.0.0".to_owned(),
        digest: Digest::sha256(id.as_bytes()),
    };
    InstanceIdentity {
        host_subject: "host-a".to_owned(),
        workspace_subject: "workspace-a".to_owned(),
        boot_generation: 1,
        configuration_generation: 1,
        runtime_identity: component("runtime-a"),
        model_identity: None,
        adapter_identities: vec![component("adapter-a")],
    }
}
#[tokio::test]
async fn hardware_approval_and_signed_export_over_socket() {
    exercise_dispatch(false, |_| {}).await;
}
#[tokio::test]
async fn unknown_dispatch_projects_freeze_and_holds_budget() {
    exercise_dispatch(true, |_| {}).await;
}
pub(super) async fn exercise_dispatch(
    drop_response: bool,
    setup: impl FnOnce(&mut NeuronEdgeOsDaemonConfig),
) {
    exercise_with_lane(drop_response, setup, None).await
}
#[allow(
    dead_code,
    reason = "Consumed by the standalone pinned transport test."
)]
pub(super) struct LaneAttempt {
    pub daemon: Arc<NeuronEdgeOsDaemon>,
    pub task: Id,
    pub action: Id,
    pub grant: Id,
    pub body: Vec<u8>,
    pub socket: PathBuf,
    pub approved: bool,
}
pub(super) async fn exercise_with_lane(
    drop_response: bool,
    setup: impl FnOnce(&mut NeuronEdgeOsDaemonConfig),
    lane: Option<Arc<dyn Fn(LaneAttempt) + Send + Sync>>,
) {
    use neuronedge_os_receipts::{verify_receipt_chain, TrustKeys, TrustedKey, VerificationStatus};
    use task_runtime_runtime::{
        actions::approval_id_for, approval_hardware_challenge, grant_hardware_challenge,
    };
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let mut cfg = config(root);
    setup(&mut cfg);
    let saturated = cfg.defense_telemetry_opt_in_tenant.is_some();
    let egress = !cfg.bindings.is_empty();
    let target = cfg.settings.approval_scopes[&uid()].targets[0].clone();
    let daemon = Arc::new(
        NeuronEdgeOsDaemon::build(cfg, |store, a, c| {
            let secrets = a.secrets.clone();
            configure_workflow(
                root,
                store,
                a,
                c,
                if drop_response {
                    Script::LostResponseAfterAccept
                } else {
                    Script::Accept
                },
            );
            if egress {
                let path = root.join("policies").join(format!("{ORG}.json"));
                let mut policy: task_runtime_core::records::policy::PolicyRecord =
                    serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
                policy.rules[0].targets = vec![target.clone()];
                if lane.is_some() {
                    policy.rules[0].methods = vec!["push".into()];
                }
                policy.policy_digest = policy.digest().unwrap();
                fs::write(path, serde_json::to_vec(&policy).unwrap()).unwrap();
                a.secrets = secrets;
                c.action_credential_refs.clear();
                a.actions.clear();
                a.target_status.clear();
            }
        })
        .unwrap(),
    );
    let rt = daemon.runtime();
    let held = saturated.then(|| daemon.hold_telemetry_capacity().unwrap());
    use task_runtime_adapters::{
        fakes::transport::ScriptedTransport,
        reference::coordinator::{CoordinatorConfig, HttpCoordinatorClient},
        transport::{HttpResponse, Origin},
    };
    let allowed = HttpResponse {
        reconnect_sync: false,
        status: 200,
        body: br#"{"ok":true,"data":{"decision":"allow","reason_code":"ok","retryable":false}}"#
            .to_vec(),
    };
    rt.attach_coordinator(Arc::new(
        HttpCoordinatorClient::new(
            CoordinatorConfig {
                coordinator_id: "coord".into(),
                origin: Origin::parse("https://coord.example.com").unwrap(),
                keyid: "test".into(),
                timeout_ms: 1000,
            },
            &[41; 32],
            Some(Arc::new(ScriptedTransport::new(vec![Ok(allowed)]))),
        )
        .unwrap(),
    ))
    .unwrap();
    let operator = Principal { uid: 90001 };
    let (ledger, epoch) = rt.hardware_identity().unwrap();
    let mut create = create_request(401);
    create
        .external_refs
        .push(task_runtime_core::records::task_run::ExternalRef {
            kind: "test".into(),
            coordinator_id: Some("coord".into()),
            proposal_ref: None,
        });
    rt.create_task(&operator, create).await.unwrap();
    if saturated {
        let tenant = TenantId::parse(ORG).unwrap();
        daemon.saturate_bursts(&tenant).unwrap();
        let task = TaskId::parse(task_id(401).as_str()).unwrap();
        assert!(daemon.capability_host().pending.signal(
            ORG,
            task.as_str(),
            FrictionSignalKind::DeniedTargetProbe
        ));
        assert_eq!(rt.task_friction_score(&tenant, &task).unwrap(), 3);
    }
    let mut grant = grant_request(401, 401);
    grant.targets = vec![target];
    if lane.is_some() {
        grant.actions = vec!["push".into()];
    }
    let policy = FilePolicySource {
        dir: root.join("policies"),
    }
    .current(&grant.org_id)
    .await
    .unwrap();
    let c =
        grant_hardware_challenge(&grant, &policy.policy_digest, &ledger, &epoch, "first").unwrap();
    rt.issue_grant_with_hardware_key(
        &Principal { uid: 90002 },
        grant.clone(),
        "first",
        &proof(8, "issue", c, 1),
    )
    .await
    .unwrap();
    let started = rt.start_task(&operator, &grant.task_id).await.unwrap();
    // No harness input or external service may run in this test.
    started.run.abort();
    let raw = json!({"repository":"group/project","change_number":42,"head_revision":"0123456789abcdef0123456789abcdef01234567","merge_method":"squash"});
    let attempt = rt
        .propose_action(&grant.task_id, 1, raw.clone(), "merge_change", "proposal")
        .await
        .unwrap();
    let id = approval_id_for(&attempt.attempt_id);
    let view = rt
        .get_approval_request(&Principal { uid: uid() }, &id)
        .await
        .unwrap();
    let expires = at(NOW).plus_seconds(60);
    let challenge = approval_hardware_challenge(
        &view.core_digest,
        &id,
        &view.nonce,
        expires,
        &ledger,
        &epoch,
    )
    .unwrap();
    let valid = proof(9, "approve", challenge, 1);
    let mut bad = valid.clone();
    bad.signature[0] ^= 1;
    let approve = |hardware_assertion| DaemonRequest::Approve {
        expected_inspection_digest: None,
        approval_id: id.to_string(),
        nonce_echo: view.nonce.clone(),
        request_idempotency_key: "approve".into(),
        expires_at: expires.to_string(),
        hardware_assertion,
    };
    let path = root.join("ipc");
    let server = UnixSocketServer::bind(&path, false).unwrap();
    let task = tokio::spawn(server.serve(daemon.clone(), std::future::pending()));
    let run_lane = |approved| {
        let attempt = LaneAttempt {
            daemon: daemon.clone(),
            task: grant.task_id.clone(),
            action: attempt.action_id.clone(),
            grant: grant.grant_id.clone(),
            body: task_runtime_core::canonical::bytes(&raw).unwrap(),
            socket: path.clone(),
            approved,
        };
        let run = lane.clone().unwrap();
        tokio::task::spawn_blocking(move || run(attempt))
    };
    if lane.is_some() {
        run_lane(false).await.unwrap();
    }
    assert!(matches!(
        request(&path, approve(bad)).await,
        DaemonResponse::Err { .. }
    ));
    assert!(matches!(
        request(&path, approve(valid.clone())).await,
        DaemonResponse::Ok {
            payload: ResponsePayload::Approved(_)
        }
    ));
    assert!(matches!(
        request(&path, approve(valid)).await,
        DaemonResponse::Err { .. }
    ));
    if lane.is_some() {
        run_lane(true).await.unwrap();
        assert!(rt
            .dispatch(&grant.task_id, &attempt.action_id)
            .await
            .is_err());
        let (log, cp) = rt.export_neuronedge_os_receipts().await.unwrap();
        assert_eq!(log[3].payload_digest, log[4].payload_digest);
        assert_eq!(cp.unwrap().confirmed_seq, log[4].seq);
        assert_eq!(
            log.last().unwrap().kind,
            if drop_response {
                neuronedge_os_receipts::ReceiptKind::DispatchOutcomeUnknown
            } else {
                neuronedge_os_receipts::ReceiptKind::DispatchOutcomeKnown
            }
        );
        if drop_response {
            let stored = daemon
                .reader
                .read(|tx| tx.get_reservation(&attempt.budget_reservation_id))
                .unwrap()
                .unwrap();
            assert_eq!(stored.held.get("operations"), 1);
        }
        task.abort();
        return;
    }
    let receipt = rt
        .dispatch(&grant.task_id, &attempt.action_id)
        .await
        .unwrap();
    if egress {
        use task_runtime_core::records::action_receipt::OutcomeState;
        assert_eq!(
            receipt.outcome_state,
            if drop_response {
                OutcomeState::Unknown
            } else {
                OutcomeState::Succeeded
            }
        );
        let (log, cp) = rt.export_neuronedge_os_receipts().await.unwrap();
        assert_eq!(log[3].payload_digest, log[4].payload_digest);
        assert_eq!(cp.unwrap().confirmed_seq, log[4].seq);
        assert!(rt
            .dispatch(&grant.task_id, &attempt.action_id)
            .await
            .is_err());
    }
    let rows = daemon
        .reader
        .read(|tx| tx.queued_projection_events("coord", 10))
        .unwrap();
    assert_eq!(rows.len(), 1);
    let event = serde_json::from_slice(&rows[0].event_json).unwrap();
    let batch = task_runtime_core::coordinator::ProjectionBatch::new(vec![event]).unwrap();
    let safe = coordinator::projection(&batch).unwrap();
    let projected = &safe.events[0];
    assert_eq!(projected.event_id, receipt.receipt_id.to_string());
    assert_eq!(
        projected.reconciliation_state,
        batch.events[0].reconciliation_state
    );
    assert_eq!(rows[0].freeze, drop_response);
    if drop_response {
        assert_eq!(projected.event_type, "action_uncertain");
        assert_eq!(
            projected.reconciliation_state.as_deref(),
            Some("ReconcileNeeded")
        );
        let stored = daemon
            .reader
            .read(|tx| tx.get_reservation(&attempt.budget_reservation_id))
            .unwrap()
            .unwrap();
        assert_eq!(stored.held.get("operations"), 1);
        assert!(rt
            .dispatch(&grant.task_id, &attempt.action_id)
            .await
            .is_err());
        task.abort();
        return;
    }
    assert_eq!(projected.event_type, "action_dispatched");
    if egress {
        task.abort();
        return;
    }
    assert!(daemon
        .export(
            None,
            None,
            &[task_runtime_core::ids::Id::parse("org_00000000000000000000000000000002").unwrap()],
            None,
            None,
        )
        .await
        .is_err());
    assert!(matches!(
        daemon
            .handle_request(
                90001,
                DaemonRequest::ExportReceipts {
                    auditor_nonce_hex: None,
                    snapshot_head_seq: None,
                    after_seq: None,
                    limit: None
                }
            )
            .await,
        DaemonResponse::Err { .. }
    ));
    let inspect = DaemonRequest::GrantInspect {
        org_id: ORG.into(),
        grant_id: grant.grant_id.to_string(),
        grant_version: 1,
    };
    assert!(matches!(
        daemon.handle_request(42, inspect.clone()).await,
        DaemonResponse::Err { .. }
    ));
    assert!(matches!(
        request(&path, inspect).await,
        DaemonResponse::Ok {
            payload: ResponsePayload::Grant(GrantInspectPayload {
                budget_usage: Some(_),
                ..
            })
        }
    ));
    let DaemonResponse::Ok {
        payload: ResponsePayload::ReceiptExport(bundle),
    } = request(
        &path,
        DaemonRequest::ExportReceipts {
            auditor_nonce_hex: None,
            snapshot_head_seq: None,
            after_seq: None,
            limit: None,
        },
    )
    .await
    else {
        unreachable!()
    };
    // Decode only bytes returned by IPC, independently of the exporter.
    use neuronedge_os_receipts::{ExternalCheckpoint, ReceiptEntry, ReceiptKind};
    let digest = |value: &str| Sha256Digest::parse_oags(value).unwrap();
    let entries: Vec<_> = bundle
        .entries
        .iter()
        .map(|e| ReceiptEntry {
            seq: e.seq,
            ledger_id: LedgerId::parse(&e.ledger_id).unwrap(),
            database_epoch: DatabaseEpoch::parse(&e.database_epoch).unwrap(),
            action_id: ActionId::parse(&e.action_id).unwrap(),
            kind: match e.kind.as_str() {
                "grant_issued" => ReceiptKind::GrantIssued,
                "intent_recorded" => ReceiptKind::IntentRecorded,
                "budget_reserved" => ReceiptKind::BudgetReserved,
                "approval_consumed" => ReceiptKind::ApprovalConsumed,
                "dispatch_started" => ReceiptKind::DispatchStarted,
                "dispatch_outcome_known" => ReceiptKind::DispatchOutcomeKnown,
                _ => unreachable!(),
            },
            timestamp_ms: TimestampMs::new(e.timestamp_ms).unwrap(),
            payload_digest: digest(&e.payload_digest),
            consumed_nonce: e.consumed_nonce.clone(),
            prev_hash: digest(&e.prev_hash),
            entry_hash: digest(&e.entry_hash),
            signer_key_id: e.signer_key_id.clone(),
            signature: hex::decode(&e.signature_hex).unwrap().try_into().unwrap(),
        })
        .collect();
    let c = bundle.checkpoint.as_ref().unwrap();
    assert!(c.previous_confirmed.is_none() && c.epoch_link.is_none());
    assert!(bundle.expected_previous_confirmed.is_none() && bundle.expected_epoch_link.is_none());
    let cp = ExternalCheckpoint {
        ledger_id: LedgerId::parse(&c.ledger_id).unwrap(),
        database_epoch: DatabaseEpoch::parse(&c.database_epoch).unwrap(),
        confirmed_seq: c.confirmed_seq,
        head_hash: digest(&c.head_hash),
        previous_confirmed: None,
        epoch_link: None,
        consumed_approvals_digest: digest(&c.consumed_approvals_digest),
        active_reservations_digest: digest(&c.active_reservations_digest),
        checkpointed_at: TimestampMs::new(c.checkpointed_at).unwrap(),
        checkpoint_key_id: c.checkpoint_key_id.clone(),
        sink_challenge: hex::decode(&c.sink_challenge_hex)
            .unwrap()
            .try_into()
            .unwrap(),
        signature: hex::decode(&c.signature_hex).unwrap().try_into().unwrap(),
    };
    assert_eq!(bundle.writer_public_key_hex, public(30));
    assert_eq!(bundle.checkpoint_public_key_hex, public(31));
    let mut oversized = bundle.clone();
    oversized.entries = oversized.entries.into_iter().cycle().take(600).collect();
    let frame = socket::encode(&DaemonResponse::Ok {
        payload: ResponsePayload::ReceiptExport(oversized),
    })
    .unwrap();
    assert!(frame.len() <= MAX_IPC_FRAME_BYTES);
    assert!(
        matches!(serde_json::from_slice(&frame).unwrap(),DaemonResponse::Err{code,..} if code=="frame_too_large")
    );
    let writer = hex::decode(bundle.writer_public_key_hex)
        .unwrap()
        .try_into()
        .unwrap();
    let signer = hex::decode(bundle.checkpoint_public_key_hex)
        .unwrap()
        .try_into()
        .unwrap();
    let keys = TrustKeys {
        writer: TrustedKey {
            id: &bundle.writer_key_id,
            public_key: &writer,
        },
        checkpoint: TrustedKey {
            id: &bundle.checkpoint_key_id,
            public_key: &signer,
        },
    };
    let verified = verify_receipt_chain(
        &entries,
        Some(&cp),
        &LedgerId::parse(&bundle.ledger_id).unwrap(),
        &DatabaseEpoch::parse(&bundle.database_epoch).unwrap(),
        None,
        None,
        None,
        keys,
        &FipsHasher,
        &FipsEd25519Verifier,
    );
    assert_eq!(
        verified.status,
        VerificationStatus::VerifiedWithUnconfirmedSuffix
    );
    assert_eq!(verified.confirmed_checkpoint_seq, Some(cp.confirmed_seq));
    let signer = task_runtime_core::ed25519::import_seed("writer", &[30; 32]).unwrap();
    let mut last = entries.last().unwrap().clone();
    daemon.reader.immediate(|tx|{
        for seq in last.seq+1..=451 {
            last.seq=seq;
            last.prev_hash=last.entry_hash;
            last.action_id=ActionId::parse(&format!("act_{seq:032x}")).unwrap();
            last.kind=ReceiptKind::IntentRecorded;
            last=last.clone().sign(&FipsHasher,&signer).unwrap();
            let bytes=serde_json::to_vec(&json!({"seq":seq,"ledger_id":last.ledger_id,"database_epoch":last.database_epoch,
                "action_id":last.action_id,"kind":"intent_recorded","timestamp_ms":last.timestamp_ms,
                "payload_digest":hex::encode(last.payload_digest.as_bytes()),"consumed_nonce":null,
                "prev_hash":hex::encode(last.prev_hash.as_bytes()),"entry_hash":hex::encode(last.entry_hash.as_bytes()),
                "signer_key_id":last.signer_key_id,"signature":hex::encode(last.signature)})).unwrap();
            tx.append_neuron_receipt(seq,&bytes)?;
        }
        Ok(())
    }).unwrap();
    let mut cursor = 0;
    let mut pages = 0;
    loop {
        let req = if cursor == 0 {
            serde_json::from_str(r#"{"method":"export_receipts"}"#).unwrap()
        } else {
            DaemonRequest::ExportReceipts {
                auditor_nonce_hex: None,
                snapshot_head_seq: None,
                after_seq: Some(cursor),
                limit: Some(u32::MAX),
            }
        };
        let response = request(&path, req).await;
        assert!(serde_json::to_vec(&response).unwrap().len() < MAX_IPC_FRAME_BYTES);
        let DaemonResponse::Ok {
            payload: ResponsePayload::ReceiptExport(page),
        } = response
        else {
            unreachable!()
        };
        assert_eq!(page.total_entries, 451);
        assert_eq!(page.checkpoint.as_ref(), Some(c));
        assert_eq!(page.writer_public_key_hex, public(30));
        assert_eq!(page.checkpoint_public_key_hex, public(31));
        assert!(!page.entries.is_empty() && page.entries.len() <= 150);
        for entry in page.entries {
            cursor += 1;
            assert_eq!(entry.seq, cursor);
        }
        pages += 1;
        if !page.has_more {
            break;
        }
    }
    assert_eq!((cursor, pages), (451, 4));
    task.abort();
    let _ = task.await;
    let backup = root.join("backup");
    rt.backup(&Principal { uid: uid() }, &backup).await.unwrap();
    drop(held);
    drop(daemon);
    task_runtime_runtime::restore::restore_state(&backup, &root.join("state")).unwrap();
    for _ in 0..2 {
        let reopened = NeuronEdgeOsDaemon::start(config(root)).unwrap();
        let page = reopened
            .export(
                None,
                None,
                &[task_runtime_core::ids::Id::parse(ORG).unwrap()],
                None,
                None,
            )
            .await
            .unwrap();
        assert!(page.entries.is_empty());
        assert_ne!(page.database_epoch, epoch);
        assert_eq!(page.expected_epoch_link.unwrap().previous_epoch, epoch);
        assert_eq!(page.checkpoint.unwrap().confirmed_seq, cp.confirmed_seq);
    }
}

#[test]
fn projections_drop_free_text_and_reject_untyped_ids() {
    use task_runtime_core::coordinator::{ProjectionBatch, ProjectionEvent};
    let mut batch = ProjectionBatch::new(vec![ProjectionEvent {
        event_id: "event-42".into(),
        unit_id: task_id(2).to_string(),
        event_type: "action_uncertain".into(),
        summary: "private".into(),
        action_id: None,
        reconciliation_state: Some("ReconcileNeeded".into()),
        content_digest: Some("private".into()),
        metadata: Some([("body".into(), json!("private"))].into_iter().collect()),
        recorded_at: 42,
    }])
    .unwrap();
    let safe = coordinator::projection(&batch).unwrap();
    assert!(!serde_json::to_string(&safe).unwrap().contains("private"));
    assert_eq!(safe.events[0].event_id, "event-42");
    assert_eq!(safe.events[0].event_type, "action_uncertain");
    assert_eq!(
        safe.events[0].reconciliation_state,
        batch.events[0].reconciliation_state
    );
    batch.events[0].event_id = format!("rcpt_{:032x}-reconciled", 31);
    batch.events[0].event_type = "action_reconciled".into();
    batch.events[0].reconciliation_state = Some("KnownNoEffect".into());
    assert!(coordinator::projection(&batch).is_ok());
    batch.events[0].event_type = "private".into();
    assert!(coordinator::projection(&batch).is_err());
    batch.events[0].event_type = "action_reconciled".into();
    batch.events[0].unit_id = "private".into();
    assert!(coordinator::projection(&batch).is_err());
}
#[test]
fn startup_rejects_key_reuse_local_anchor_and_missing_anchor() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let mut cfg = config(root);
    cfg.settings.checkpoint_seed = cfg.settings.writer_seed.clone();
    assert!(NeuronEdgeOsDaemon::start(cfg).is_err());
    let mut cfg = config(root);
    cfg.settings.checkpoint_path = root.join("state/anchor");
    assert!(NeuronEdgeOsDaemon::start(cfg).is_err());
    drop(NeuronEdgeOsDaemon::start(config(root)).unwrap());
    fs::rename(root.join("anchor"), root.join("retained")).unwrap();
    assert!(NeuronEdgeOsDaemon::start(config(root)).is_err());
    assert!(!root.join("anchor").exists());
}
#[tokio::test]
async fn capability_mutations_need_admin_and_assertion() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let d = NeuronEdgeOsDaemon::start(config(root)).unwrap();
    let m = manifest(1, false);
    let id = m.pack_id().as_str().to_owned();
    d.capability_host()
        .register(m, b"artifact", true, true, true)
        .unwrap();
    let c = d.capability_host().challenge(&id).unwrap().0;
    let enable = |hardware_assertion| DaemonRequest::CapabilityEnable {
        pack_id: id.clone(),
        hardware_assertion,
    };
    let disable = DaemonRequest::CapabilityDisable {
        pack_id: id.clone(),
    };
    private(&root.join("role-map.toml"),b"[[entries]]\nuid=11\nroles=[\"runtime_administrator\"]\nperson_subject=\"local:operator-4\"\n[[entries]]\nuid=12\nroles=[\"approver\"]\n");
    let valid = proof(9, "approve", c, 1);
    assert!(matches!(
        d.handle_request(12, enable(Some(valid.clone()))).await,
        DaemonResponse::Err { .. }
    ));
    let audit_path = root.join("anchor.capability-audit.jsonl");
    assert!(!audit_path.exists());
    // A mapped administrator's invalid proof is a durable denial.
    assert!(matches!(
        d.handle_request(11, enable(Some(proof(9, "approve", [0; 32], 1))))
            .await,
        DaemonResponse::Err { .. }
    ));
    assert!(matches!(
        d.handle_request(11, enable(None)).await,
        DaemonResponse::Err { .. }
    ));
    assert!(matches!(
        d.handle_request(11, enable(Some(valid))).await,
        DaemonResponse::Ok { .. }
    ));
    assert!(matches!(
        d.handle_request(12, disable.clone()).await,
        DaemonResponse::Err { .. }
    ));
    assert_eq!(fs::read_to_string(&audit_path).unwrap().lines().count(), 3);
    assert!(matches!(
        d.handle_request(
            11,
            DaemonRequest::CapabilityDisable {
                pack_id: "missing".into()
            }
        )
        .await,
        DaemonResponse::Err { .. }
    ));
    assert!(matches!(
        d.handle_request(11, disable).await,
        DaemonResponse::Ok { .. }
    ));
    let audit = fs::read_to_string(root.join("anchor.capability-audit.jsonl")).unwrap();
    let records: Vec<Value> = audit
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(records.len(), 5);
    assert!(records[0]["credential_id"].is_null());
    assert_eq!(records[2]["credential_id"], "approve");
    assert_eq!(records[2]["outcome"], "enabled");
    assert_eq!(records[4]["outcome"], "disabled");
}

#[test]
fn defense_policy_config_is_strict_in_both_formats() {
    use neuronedge_os_types::{DefensePolicyV1, TenantId};
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    assert!(config(root).defense_policies.is_empty());
    let mut settings: serde_json::Value =
        serde_json::from_slice(&fs::read(root.join("config")).unwrap()).unwrap();
    let policy = DefensePolicyV1::strict_default();
    settings["defense_policies"] = json!({(ORG): policy});
    for invalid in [false, true] {
        if invalid {
            settings["defense_policies"][ORG]["unknown"] = json!(true);
        }
        for (name, bytes) in [
            ("config.json", serde_json::to_vec(&settings).unwrap()),
            (
                "config.toml",
                toml::to_string(&settings).unwrap().into_bytes(),
            ),
        ] {
            let path = root.join(name);
            private(&path, &bytes);
            let result = NeuronEdgeOsDaemonConfig::load(&path);
            if invalid {
                assert!(result.is_err(), "{name}");
            } else {
                let cfg = result.expect(name);
                assert_eq!(cfg.defense_policies[&TenantId::parse(ORG).unwrap()], policy);
                assert!(cfg.settings.approval_scopes.contains_key(&uid()));
            }
        }
    }
}

#[test]
fn configuration_refuses_symlinks_and_untrusted_writes() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let _ = config(root);
    let file = root.join("config");
    let link = root.join("link");
    std::os::unix::fs::symlink(&file, &link).unwrap();
    assert!(NeuronEdgeOsDaemonConfig::load(&link).is_err());
    fs::set_permissions(&file, fs::Permissions::from_mode(0o620)).unwrap();
    assert!(NeuronEdgeOsDaemonConfig::load(&file).is_err());
}

#[tokio::test]
async fn local_sources_recheck_permissions_on_every_read() {
    use std::os::unix::fs::symlink;
    use task_runtime_core::reason::ReasonCode::AuthorityDenied;
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let a = config::adapters(root, config(root).settings.roles().unwrap(), None).unwrap();
    fs::create_dir_all(root.join("profiles").join(PROFILE_ID)).unwrap();
    fs::create_dir(root.join("policies")).unwrap();
    for path in [
        root.join("observations.json"),
        root.join("role-map.toml"),
        root.join("lifecycle.json"),
        root.join("revocation.json"),
        root.join("trust.json"),
        root.join("policies").join(format!("{ORG}.json")),
        root.join("profiles").join(PROFILE_ID).join("1.0.0.json"),
    ] {
        fs::write(&path, b"{}").unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o666)).unwrap();
    }
    assert_eq!(a.lifecycle.current().await.err(), Some(AuthorityDenied));
    assert_eq!(a.identity.role_map().await.err(), Some(AuthorityDenied));
    assert_eq!(
        a.observations.observations(&boot_instance()).await.err(),
        Some(AuthorityDenied)
    );
    assert_eq!(
        a.revocation.version(&id(ORG)).await.err(),
        Some(AuthorityDenied)
    );
    assert_eq!(
        a.policy.current(&id(ORG)).await.err(),
        Some(AuthorityDenied)
    );
    assert_eq!(
        a.profile_source.trust_source().await.err(),
        Some(AuthorityDenied)
    );
    assert_eq!(
        a.profile_source.load(&id(PROFILE_ID), "1.0.0").await.err(),
        Some(AuthorityDenied)
    );
    fs::rename(root.join("policies"), root.join("other")).unwrap();
    symlink("other", root.join("policies")).unwrap();
    fs::set_permissions(
        root.join("other").join(format!("{ORG}.json")),
        fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    assert_eq!(
        a.policy.current(&id(ORG)).await.err(),
        Some(AuthorityDenied)
    );
}

pub(super) fn test_engine(config: LocalInferenceConfig) -> LocalInferenceEngine {
    let bytes = neuronedge_os_infer::writer::tiny_llama(neuronedge_os_infer::GgmlType::Q4_0, 42);
    let weights =
        neuronedge_os_infer::SealedWeights::from_owned_bytes(bytes, &FipsHasher, None).unwrap();
    LocalInferenceEngine::new(Arc::new(weights), config).unwrap()
}

#[test]
fn busy_infer_does_not_block_control_requests() {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(check_busy_infer());
}

async fn check_busy_infer() {
    use std::{
        sync::{
            atomic::{AtomicBool, Ordering},
            mpsc, Mutex,
        },
        time::Duration,
    };

    let dir = tempfile::tempdir().unwrap();
    let mut cfg = config(dir.path());
    let mut engine = test_engine(Default::default());
    let (started, mut ready) = tokio::sync::mpsc::unbounded_channel();
    let (release, wait) = mpsc::channel();
    let wait = Mutex::new(wait);
    let first = AtomicBool::new(true);
    engine.on_token = Some(Box::new(move |_| {
        if first.swap(false, Ordering::SeqCst) {
            started.send(()).unwrap();
            wait.lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(5))
                .unwrap();
        }
    }));
    cfg.inference_router = Some(Arc::new(InferenceRouter::new(
        Some(Arc::new(engine)),
        None,
        None,
    )));
    let d = Arc::new(session_daemon(cfg, dir.path(), &[0, 1], &[13]));
    let tenant_id = TenantId::parse(ORG).unwrap();
    let session_id = open_test_session(&d, 0, 1).await;
    let second = open_test_session(&d, 1, 2).await;
    let m = manifest(1, false);
    let pack_id = m.pack_id().as_str().to_owned();
    d.capability_host()
        .register(m, b"artifact", true, true, true)
        .unwrap();
    let req = DaemonRequest::Infer {
        tenant_id: tenant_id.clone(),
        session_id: session_id.clone(),
        data_class: DataClass::LocalOnly,
        prompt: "Hello".into(),
        max_new_tokens: 4,
        close_session: false,
    };
    let worker = tokio::spawn({
        let d = d.clone();
        let req = req.clone();
        async move { d.handle_request(0, req).await }
    });
    tokio::time::timeout(Duration::from_secs(2), ready.recv())
        .await
        .unwrap()
        .unwrap();
    let before = std::time::Instant::now();
    for cmd in [
        DaemonRequest::ModelStatus {},
        DaemonRequest::Status {},
        DaemonRequest::CapabilityDisable { pack_id },
    ] {
        assert!(matches!(
            d.handle_request(13, cmd).await,
            DaemonResponse::Ok { .. }
        ));
    }
    assert!(before.elapsed() < Duration::from_secs(1));
    assert!(!worker.is_finished());
    // The wipe must wait for the active KV slot, even with another UID as admin.
    let wipe = DaemonRequest::WipeSession {
        tenant_id,
        session_id,
    };
    let pending = d.handle_request(13, wipe.clone());
    tokio::pin!(pending);
    assert!(
        tokio::time::timeout(Duration::from_millis(50), &mut pending)
            .await
            .is_err()
    );
    release.send(()).unwrap();
    let output = |response| match response {
        DaemonResponse::Ok {
            payload: ResponsePayload::Infer(r),
        } => Some(r.output_text.clone()),
        _ => None,
    };
    let a = output(worker.await.unwrap()).expect("first inference");
    // An administrator can erase a different UID's state. A repeat is a no-op.
    assert!(matches!(
        pending.await,
        DaemonResponse::Ok {
            payload: ResponsePayload::SessionWiped { wiped: true }
        }
    ));
    assert!(matches!(
        d.handle_request(13, wipe.clone()).await,
        DaemonResponse::Ok {
            payload: ResponsePayload::SessionWiped { wiped: false }
        }
    ));
    let mut next = req.clone();
    if let DaemonRequest::Infer { session_id, .. } = &mut next {
        *session_id = second.clone();
    }
    let b = output(d.handle_request(1, next).await).expect("second principal");
    assert_eq!(a, b);
    for uid in [1, 0] {
        if uid == 0 {
            assert_eq!(
                output(d.handle_request(uid, req.clone()).await),
                Some(a.clone())
            );
        }
        assert!(matches!(
            d.handle_request(
                uid,
                if uid == 1 {
                    DaemonRequest::WipeSession {
                        tenant_id: TenantId::parse(ORG).unwrap(),
                        session_id: second.clone(),
                    }
                } else {
                    wipe.clone()
                }
            )
            .await,
            DaemonResponse::Ok {
                payload: ResponsePayload::SessionWiped { wiped: true }
            }
        ));
    }
}

#[test]
fn session_limits_expiry_and_cancellation() {
    use std::time::Duration;
    let t = TenantId::parse("org_00000000000000000000000000000001").unwrap();
    let other = TenantId::parse("org_00000000000000000000000000000002").unwrap();
    let s = SessionId::parse("sess_00000000000000000000000000000001").unwrap();
    let config = LocalInferenceConfig {
        max_sessions: 2,
        max_sessions_per_tenant: 1,
        ..Default::default()
    };
    let engine = test_engine(config);
    let infer =
        |e: &LocalInferenceEngine, t, uid| e.infer(t, uid, &s, "Hello", 1, false, &false.into());
    infer(&engine, &t, 1).unwrap();
    assert!(infer(&engine, &t, 2).is_err());
    infer(&engine, &other, 2).unwrap();
    assert_eq!(engine.status().active_sessions, 2);
    let engine = test_engine(LocalInferenceConfig {
        session_idle_ttl: Duration::ZERO,
        ..config
    });
    infer(&engine, &t, 1).unwrap();
    infer(&engine, &t, 2).unwrap();
    assert_eq!(engine.status().active_sessions, 1);
    assert!(!engine.wipe_session(&t, 1, &s));
    let engine = test_engine(LocalInferenceConfig {
        max_infer_duration: Duration::ZERO,
        ..config
    });
    assert!(infer(&engine, &t, 1).is_err());
    let mut engine = test_engine(config);
    let flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let cancel = flag.clone();
    engine.on_token = Some(Box::new(move |_| {
        cancel.store(true, std::sync::atomic::Ordering::Release)
    }));
    assert!(engine.infer(&t, 1, &s, "Hello", 4, false, &flag).is_err());
    assert_eq!(engine.status().active_sessions, 0);
}

#[tokio::test]
async fn disconnect_and_shutdown_cancel_live_inference() {
    use std::{sync::atomic::Ordering, time::Duration};
    for disconnect in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = config(dir.path());
        let mut engine = test_engine(Default::default());
        let (started, mut ready) = tokio::sync::mpsc::unbounded_channel();
        engine.on_token = Some(Box::new(move |flag| {
            started.send(()).unwrap();
            let start = std::time::Instant::now();
            while !flag.load(Ordering::Acquire) && start.elapsed() < Duration::from_secs(3) {
                std::thread::sleep(Duration::from_millis(1));
            }
        }));
        let engine = Arc::new(engine);
        cfg.inference_router = Some(Arc::new(InferenceRouter::new(
            Some(engine.clone()),
            None,
            None,
        )));
        let daemon = Arc::new(session_daemon(cfg, dir.path(), &[uid()], &[]));
        let tenant_id = TenantId::parse(ORG).unwrap();
        let session_id = open_test_session(&daemon, uid(), 1).await;
        let path = dir.path().join("ipc");
        let server = UnixSocketServer::bind_plane(&path, SocketPlane::Agent, false).unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let task = tokio::spawn(server.serve(daemon, async {
            let _ = rx.await;
        }));
        let mut stream = UnixStream::connect(&path).await.unwrap();
        let mut frame = serde_json::to_vec(&DaemonRequest::Infer {
            tenant_id,
            session_id,
            data_class: DataClass::LocalOnly,
            prompt: "Hello".into(),
            max_new_tokens: 4,
            close_session: false,
        })
        .unwrap();
        frame.push(b'\n');
        stream.write_all(&frame).await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), ready.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(engine.status().active_sessions, 1);
        let mut stop = Some(tx);
        if disconnect {
            drop(stream);
        } else {
            drop(stop.take());
        }
        tokio::time::timeout(Duration::from_secs(1), async {
            while engine.status().active_sessions != 0 {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .unwrap();
        drop(stop);
        task.await.unwrap().unwrap();
    }
}

#[test]
fn daemon_loads_and_enforces_simulator_pins() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    assert!(config(root).pinned_sim_actuators.is_empty());
    let mut settings: Value =
        serde_json::from_slice(&fs::read(root.join("config")).unwrap()).unwrap();
    let pins = task_runtime_core::motion::PinnedSimActuatorConfig {
        robot_id: "rover".into(),
        isolated_sim_domain_id: "sim://lab".into(),
        direct_control_socket: "ctrl".into(),
        receiver_pubkey_ed25519: SigningKey::from_bytes(&[2; 32]).verifying_key().to_bytes(),
        authorized_publisher_id: "relay".into(),
        coordinate_frame_id: "map".into(),
        sim_hard_linear_mm_s: 500,
        sim_hard_angular_mrad_s: 500,
        sim_t_stop_max_ms: 100,
        sim_footprint_radius_mm: 10,
        sim_min_pose_uncertainty_mm: 5,
        link_margin_ms: 50,
    };
    settings["pinned_sim_actuators"] = json!({"rover":pins});
    let mut cfg =
        NeuronEdgeOsDaemonConfig::from_json(&serde_json::to_vec(&settings).unwrap()).unwrap();
    assert_eq!(cfg.pinned_sim_actuators["rover"], pins);
    cfg.confinement_policy.allowed_fds = (0..256).collect();
    let daemon = NeuronEdgeOsDaemon::build(cfg, |_, _, config| {
        assert_eq!(config.pinned_sim_actuators["rover"], pins);
        assert!(config.motion_activation_gate.is_some());
    })
    .unwrap();
    assert!(daemon
        .capability_host()
        .challenge("cap-actuation-ros")
        .is_err());

    struct DenyReceiver;
    #[async_trait::async_trait]
    impl task_runtime_runtime::motion::SimReceiver for DenyReceiver {
        fn isolated_sim_domain_id(&self) -> &str {
            "sim://lab"
        }
        fn direct_control_socket(&self) -> &str {
            "ctrl"
        }
        async fn challenge(
            &self,
            _: &str,
        ) -> Result<
            task_runtime_core::motion::SignedEnvelope<
                task_runtime_core::motion::ReceiverChallengeV1,
            >,
            task_runtime_core::reason::ReasonCode,
        > {
            unreachable!("activation gate must deny before receiver challenge")
        }
        async fn open(
            &self,
            _: task_runtime_core::motion::SignedEnvelope<task_runtime_core::motion::EnvelopeOpenV1>,
        ) -> Result<
            task_runtime_core::motion::SignedEnvelope<task_runtime_core::motion::EnvelopeOpenAckV1>,
            task_runtime_core::reason::ReasonCode,
        > {
            unreachable!("activation gate must deny before receiver open")
        }
        fn stop(
            &self,
            _: &task_runtime_core::motion::SignedEnvelope<
                task_runtime_core::motion::SignedMotionCommandV1,
            >,
        ) {
        }
    }

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let err = rt
        .block_on(daemon.runtime().open_motion_envelope(
            &Id::parse("task_00000000000000000000000000000001").unwrap(),
            &Id::parse("act_00000000000000000000000000000001").unwrap(),
            Arc::new(DenyReceiver),
            SigningKey::from_bytes(&[1; 32]),
        ))
        .unwrap_err();
    assert_eq!(
        err.reason_code,
        task_runtime_core::reason::ReasonCode::PolicyChanged
    );
}

#[test]
fn strict_empty_requests_and_private_debug() {
    let io = DaemonError::Io(std::io::Error::other("private-path"));
    assert_eq!(
        serde_json::to_value(DaemonResponse::from(io)).unwrap(),
        serde_json::to_value(DaemonResponse::from(DaemonError::Denied)).unwrap()
    );
    for method in ["status", "model_status", "capability_list"] {
        assert!(serde_json::from_value::<DaemonRequest>(json!({"method":method,"x":1})).is_err());
    }
    let a = proof(9, "private-id", [0; 32], 1);
    for req in [
        DaemonRequest::CapabilityEnable {
            pack_id: "cap-browser".into(),
            hardware_assertion: Some(a.clone()),
        },
        DaemonRequest::Approve {
            expected_inspection_digest: None,
            approval_id: "approval".into(),
            nonce_echo: "nonce".into(),
            request_idempotency_key: "key".into(),
            expires_at: "date".into(),
            hardware_assertion: a,
        },
    ] {
        assert!(!format!("{req:?}").contains("private-id"));
    }
}

#[tokio::test]
async fn operator_and_session_boundaries() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = config(dir.path());
    cfg.inference_router = Some(Arc::new(InferenceRouter::new(
        Some(Arc::new(test_engine(Default::default()))),
        None,
        None,
    )));
    let d = session_daemon(cfg, dir.path(), &[0, 1], &[13]);
    for req in [DaemonRequest::Status {}, DaemonRequest::CapabilityList {}] {
        for uid in [0, 99] {
            assert!(matches!(
                d.handle_request(uid, req.clone()).await,
                DaemonResponse::Err { .. }
            ));
        }
        for uid in [13, 14] {
            assert!(matches!(
                d.handle_request(uid, req.clone()).await,
                DaemonResponse::Ok { .. }
            ));
        }
    }
    let tenant_id = TenantId::parse(ORG).unwrap();
    let session_id = open_test_session(&d, 0, 1).await;
    let revoke = DaemonRequest::RevokeLaneSession {
        tenant_id: tenant_id.clone(),
        session_id: session_id.clone(),
    };
    let wipe = DaemonRequest::WipeSession {
        tenant_id: tenant_id.clone(),
        session_id: session_id.clone(),
    };
    let infer = DaemonRequest::Infer {
        tenant_id,
        session_id,
        data_class: DataClass::LocalOnly,
        prompt: "Hello".into(),
        max_new_tokens: 1,
        close_session: false,
    };
    assert!(matches!(
        d.handle_request(0, revoke.clone()).await,
        DaemonResponse::Err { .. }
    ));
    assert!(matches!(
        d.handle_request(0, infer.clone()).await,
        DaemonResponse::Ok { .. }
    ));
    for req in [revoke.clone(), wipe.clone(), infer.clone()] {
        assert!(matches!(
            d.handle_request(1, req).await,
            DaemonResponse::Err { .. }
        ));
    }
    assert!(matches!(
        d.handle_request(13, wipe).await,
        DaemonResponse::Ok {
            payload: ResponsePayload::SessionWiped { wiped: true }
        }
    ));
    assert!(matches!(
        d.handle_request(0, revoke.clone()).await,
        DaemonResponse::Err { .. }
    ));
    let second = open_test_session(&d, 1, 2).await;
    let mut infer = infer;
    if let DaemonRequest::Infer { session_id, .. } = &mut infer {
        *session_id = second.clone();
    }
    let revoke = DaemonRequest::RevokeLaneSession {
        tenant_id: TenantId::parse(ORG).unwrap(),
        session_id: second,
    };
    assert!(matches!(
        d.handle_request(1, infer.clone()).await,
        DaemonResponse::Ok { .. }
    ));
    assert!(matches!(
        d.handle_request(1, revoke.clone()).await,
        DaemonResponse::Ok { .. }
    ));
    assert!(matches!(
        d.handle_request(13, revoke).await,
        DaemonResponse::Ok { .. }
    ));
    for uid in [0, 1, 13] {
        assert!(matches!(
            d.handle_request(uid, infer.clone()).await,
            DaemonResponse::Err { .. }
        ));
    }
}

#[tokio::test]
async fn browser_disable_drains_on_audit_failure() {
    let dir = tempfile::tempdir().unwrap();
    let d = NeuronEdgeOsDaemon::start(config(dir.path())).unwrap();
    let host = d.capability_host();
    let id = "cap-browser";
    host.register(named_manifest(id, 1, false), b"artifact", true, true, true)
        .unwrap();
    let a = proof(9, "approve", host.challenge(id).unwrap().0, 1);
    assert!(host.enable(id, Some(&a)).unwrap().enabled);
    let audit = dir.path().join("anchor.capability-audit.jsonl");
    fs::set_permissions(audit, fs::Permissions::from_mode(0o666)).unwrap();
    let mut drained = false;
    let result = d
        .disable_capability(id, 11, async {
            assert!(!host.list().unwrap()[0].enabled);
            drained = true;
            Ok(())
        })
        .await;
    assert!(result.is_err());
    assert!(drained);
}

#[test]
fn approver_only_proof_preserves_challenge_and_counter() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = config(dir.path());
    cfg.settings.hardware_keys.push(serde_json::from_value(json!({"credential_id":"only","owner_subject":"local:operator-5","algorithm":"ed25519","public_key_hex":public(10),"allowed_roles":["approver"]})).unwrap());
    let d = NeuronEdgeOsDaemon::start(cfg).unwrap();
    let host = d.capability_host();
    host.register(manifest(1, false), b"artifact", true, true, true)
        .unwrap();
    let c = host.challenge("cap-1-a").unwrap().0;
    assert!(host
        .enable("cap-1-a", Some(&proof(10, "only", c, 1)))
        .is_err());
    assert_eq!(
        fs::read(dir.path().join("anchor.capability-counts")).unwrap(),
        b"{}"
    );
    assert!(
        host.enable("cap-1-a", Some(&proof(9, "approve", c, 1)))
            .unwrap()
            .enabled
    );
}

#[test]
fn counter_refuses_oversize_links_and_shared_files() {
    let dir = tempfile::tempdir().unwrap();
    let start = || NeuronEdgeOsDaemon::start(config(dir.path()));
    drop(start().unwrap());
    let path = dir.path().join("anchor.capability-counts");
    let mut bytes = vec![b' '; 1024 * 1024 + 1];
    bytes[..2].copy_from_slice(b"{}");
    fs::write(&path, bytes).unwrap();
    assert!(start().is_err());
    fs::write(&path, b"{}").unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
    assert!(start().is_err());
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    let link = dir.path().join("other");
    fs::hard_link(&path, &link).unwrap();
    assert!(start().is_err());
    fs::remove_file(&path).unwrap();
    std::os::unix::fs::symlink(link, path).unwrap();
    assert!(start().is_err());
}

#[test]
fn artifact_metadata_precedes_bounded_streaming() {
    use std::io::Read;
    let dir = tempfile::tempdir().unwrap();
    let d = NeuronEdgeOsDaemon::start(config(dir.path())).unwrap();
    let host = d.capability_host();
    let mut bytes = std::io::repeat(0).take(256 * 1024 * 1024 + 2);
    for m in [manifest(2, false), manifest(1, true)] {
        assert!(host
            .register_reader(m, &mut bytes, true, true, true)
            .is_err());
        assert_eq!(bytes.limit(), 256 * 1024 * 1024 + 2);
    }
    assert!(host
        .register_reader(manifest(1, false), &mut bytes, true, true, true)
        .is_err());
    assert_eq!(bytes.limit(), 1);
}

#[tokio::test]
async fn retired_sessions_release_ownership_and_admin_wipes_untracked_cache() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = config(dir.path());
    let engine = Arc::new(test_engine(LocalInferenceConfig {
        max_sessions: 150,
        max_sessions_per_tenant: 150,
        ..Default::default()
    }));
    cfg.inference_router = Some(Arc::new(InferenceRouter::new(
        Some(engine.clone()),
        None,
        None,
    )));
    let d = session_daemon(cfg, dir.path(), &[0], &[13]);
    let tenant_id = TenantId::parse(ORG).unwrap();
    let session = |i| SessionId::parse(&format!("sess_{i:032x}")).unwrap();
    for i in 1..=130 {
        let req = DaemonRequest::Infer {
            tenant_id: tenant_id.clone(),
            session_id: open_test_session(&d, 0, i).await,
            data_class: DataClass::LocalOnly,
            prompt: "Hello".into(),
            max_new_tokens: 1,
            close_session: false,
        };
        if i == 129 {
            assert_eq!(engine.status().active_sessions, 128);
            assert!(matches!(
                d.handle_request(0, req.clone()).await,
                DaemonResponse::Err { .. }
            ));
            engine.expire_test_sessions();
        }
        assert!(
            matches!(d.handle_request(0, req).await, DaemonResponse::Ok { .. }),
            "session {i}"
        );
    }
    assert_eq!(engine.status().active_sessions, 2);
    engine.expire_test_sessions();
    // A worker may commit its cache just before its waiting request is dropped.
    engine
        .infer(
            &tenant_id,
            0,
            &session(200),
            "Hello",
            1,
            false,
            &false.into(),
        )
        .unwrap();
    assert!(matches!(
        d.handle_request(
            13,
            DaemonRequest::WipeSession {
                tenant_id,
                session_id: session(200)
            }
        )
        .await,
        DaemonResponse::Ok {
            payload: ResponsePayload::SessionWiped { wiped: true }
        }
    ));
    assert_eq!(engine.status().active_sessions, 0);
}

#[tokio::test]
async fn ipc_decisions_do_not_include_payloads() {
    // Tracing caches callsite interest across threads. Isolate the subscriber
    // from other tests that concurrently emit the same IPC event.
    const CHILD: &str = "NEURONEDGE_ISOLATED_IPC_LOG_TEST";
    if std::env::var_os(CHILD).is_none() {
        let result = std::process::Command::new(std::env::current_exe().unwrap())
            .env(CHILD, "1")
            .args(["--exact", "tests::ipc_decisions_do_not_include_payloads"])
            .output()
            .unwrap();
        assert!(
            result.status.success() && String::from_utf8_lossy(&result.stdout).contains("1 passed"),
            "{result:?}"
        );
        return;
    }
    #[derive(Clone, Default)]
    struct Capture(Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for Capture {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let dir = tempfile::tempdir().unwrap();
    let d = NeuronEdgeOsDaemon::start(config(dir.path())).unwrap();
    private(
        &dir.path().join("role-map.toml"),
        b"[[entries]]\nuid=11\nroles=[\"audit_consumer\"]\n",
    );
    let capture = Capture::default();
    let writer = capture.clone();
    let subscriber = tracing_subscriber::fmt()
        .json()
        .with_writer(move || writer.clone())
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);
    tracing::callsite::rebuild_interest_cache();
    let request = DaemonRequest::CapabilityEnable {
        pack_id: "secret-pack".into(),
        hardware_assertion: Some(proof(9, "secret-key", [0; 32], 1)),
    };
    assert!(matches!(
        d.handle_request(11, request).await,
        DaemonResponse::Err { .. }
    ));
    assert!(matches!(
        d.handle_request(11, DaemonRequest::CapabilityList {}).await,
        DaemonResponse::Ok { .. }
    ));
    let log = String::from_utf8(capture.0.lock().unwrap().clone()).unwrap();
    assert!(!log.contains("secret-"));
    let events: Vec<Value> = log
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap()["fields"].clone())
        .filter(|v| v["message"] == "IPC decision")
        .collect();
    assert_eq!(events.len(), 2);
    for (event, (method, outcome)) in events
        .iter()
        .zip([("CapabilityEnable", "denied"), ("CapabilityList", "ok")])
    {
        assert_eq!(event["caller_uid"], 11);
        assert_eq!(event["method"], method);
        assert_eq!(event["outcome"], outcome);
    }
}

#[tokio::test]
async fn admin_revocation_blocks_supervisor_and_vault_readmission() {
    use neuronedge_os_egress::{CredentialSlot, SecretBindingMeta};
    let dir = tempfile::tempdir().unwrap();
    let d = NeuronEdgeOsDaemon::start(config(dir.path())).unwrap();
    private(
        &dir.path().join("role-map.toml"),
        format!("[[entries]]\nuid=13\nroles=[\"runtime_administrator\"]\nperson_subject=\"local:operator-4\"\norg_ids=[\"{ORG}\"]\n")
            .as_bytes(),
    );
    let tenant_id = TenantId::parse(ORG).unwrap();
    let session_id = SessionId::parse(&format!("sess_{:032x}", 7)).unwrap();
    let meta = || SecretBindingMeta {
        tenant_id: tenant_id.clone(),
        session_id: session_id.clone(),
        grant_id: GrantId::parse(&format!("grt_{:032x}", 1)).unwrap(),
        connector_id: "api".into(),
        operation_name: "send".into(),
        credential_slot: CredentialSlot::AuthorizationBearer,
        credential_scope: neuronedge_os_policy::CredentialScope::Reusable,
        credential_version: 1,
        expires_at_ms: TimestampMs::new(4_000_000_000_000).unwrap(),
    };
    let admission = d.admit_lane_b(&tenant_id, &session_id).unwrap();
    assert!(d.issue_placeholder(meta(), None).is_ok());
    assert!(matches!(
        d.handle_request(
            13,
            DaemonRequest::RevokeLaneSession {
                tenant_id: tenant_id.clone(),
                session_id: session_id.clone()
            }
        )
        .await,
        DaemonResponse::Ok { .. }
    ));
    drop(admission);
    assert!(d.admit_lane_b(&tenant_id, &session_id).is_err());
    assert!(d.issue_placeholder(meta(), None).is_err());
    assert!(matches!(
        d.handle_request(
            13,
            DaemonRequest::WipeSession {
                tenant_id,
                session_id
            }
        )
        .await,
        DaemonResponse::Ok {
            payload: ResponsePayload::SessionWiped { wiped: false }
        }
    ));
}

#[tokio::test]
async fn harness_quota_denies_persistence_but_clears_vault() {
    use neuronedge_os_egress::{CredentialSlot, SecretBindingMeta};
    let dir = tempfile::tempdir().unwrap();
    let d = NeuronEdgeOsDaemon::start(config(dir.path())).unwrap();
    let caller = uid();
    private(
        &dir.path().join("role-map.toml"),
        format!("[[entries]]\nuid={caller}\nroles=[\"harness_bridge\"]\norg_ids=[\"{ORG}\"]\n")
            .as_bytes(),
    );
    let tenant_id = TenantId::parse(ORG).unwrap();
    let session = |i| SessionId::parse(&format!("sess_{i:032x}")).unwrap();
    let revoke = |i| DaemonRequest::RevokeLaneSession {
        tenant_id: tenant_id.clone(),
        session_id: session(i),
    };
    for i in 1..=128 {
        let _active = d.admit_lane_b(&tenant_id, &session(i)).unwrap();
        assert!(matches!(
            d.handle_request(caller, revoke(i)).await,
            DaemonResponse::Ok { .. }
        ));
    }
    let active = d.admit_lane_b(&tenant_id, &session(129)).unwrap();
    let concurrent = d.admit_lane_b(&tenant_id, &session(129)).unwrap();
    drop(active);
    let meta = || SecretBindingMeta {
        tenant_id: tenant_id.clone(),
        session_id: session(129),
        grant_id: GrantId::parse(&format!("grt_{:032x}", 1)).unwrap(),
        connector_id: "api".into(),
        operation_name: "send".into(),
        credential_slot: CredentialSlot::AuthorizationBearer,
        credential_scope: neuronedge_os_policy::CredentialScope::Reusable,
        credential_version: 1,
        expires_at_ms: TimestampMs::new(4_000_000_000_000).unwrap(),
    };
    for _ in 0..256 {
        d.issue_placeholder(meta(), None).unwrap();
    }
    assert!(d.issue_placeholder(meta(), None).is_err());
    assert!(matches!(
        d.handle_request(caller, revoke(129)).await,
        DaemonResponse::Err { .. }
    ));
    assert!(d.issue_placeholder(meta(), None).is_ok());
    drop(concurrent);
}

pub(super) fn session_daemon(
    cfg: NeuronEdgeOsDaemonConfig,
    root: &Path,
    agents: &[u32],
    admins: &[u32],
) -> NeuronEdgeOsDaemon {
    let d = NeuronEdgeOsDaemon::build(cfg, |store, a, c| {
        configure_workflow(root, store, a, c, Script::Accept)
    })
    .unwrap();
    let mut map=format!("[[entries]]\nuid=90001\nroles=[\"issuer\"]\nperson_subject=\"local:operator-1\"\norg_ids=[\"{ORG}\"]\n");
    for (uid, role) in agents
        .iter()
        .map(|u| (*u, "harness_bridge"))
        .chain(admins.iter().map(|u| (*u, "runtime_administrator")))
        .chain([(14, "audit_consumer")])
    {
        map+=&format!("[[entries]]\nuid={uid}\nroles=[\"{role}\"]\nperson_subject=\"local:operator-1\"\norg_ids=[\"{ORG}\"]\n");
    }
    private(&root.join("role-map.toml"), map.as_bytes());
    d
}
pub(super) async fn open_test_session(d: &NeuronEdgeOsDaemon, uid: u32, n: u32) -> SessionId {
    d.runtime()
        .create_task(&Principal { uid: 90001 }, create_request(n))
        .await
        .unwrap();
    let s = d
        .runtime()
        .open_session(
            &Principal { uid },
            &TenantId::parse(ORG).unwrap(),
            &TaskId::parse(task_id(n).as_str()).unwrap(),
            d.runtime().boot_session_epoch(),
        )
        .await
        .unwrap();
    s.session_id
}

pub(super) fn accept_profile(
    root: &Path,
    store: &Store,
    profile_id: &str,
    filename: &str,
    number: u32,
) {
    let profiles = root.join("profiles").join(profile_id);
    use std::os::unix::fs::DirBuilderExt;
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&profiles)
        .unwrap();
    let bytes = fs::read(fixture(filename)).unwrap();
    private(&profiles.join("1.0.0.json"), &bytes);
    let profile = parse_profile(&bytes, at(NOW)).unwrap();
    let trust = fs::read(fixture("trust/reference-1.json")).unwrap();
    private(&root.join("trust.json"), &trust);
    let trust = load_trust_source(&trust).unwrap();
    let actor = "local:operator-3".to_string();
    let decision = decide_acceptance(
        &profile,
        Some(&trust),
        ProvenanceDecision::AdministratorAccepted {
            principal: actor.clone(),
        },
        None,
        None,
        at(NOW),
        id(&format!("acc_{number:032x}")),
    )
    .unwrap();
    let method = "AcceptExecutionProfile";
    store
        .accept_profile(&DecisionRequest {
            profile,
            decision,
            expected_version: None,
            scope: IdempotencyScope {
                org_id: id(ORG),
                method: method.into(),
                principal: "uid:1003".into(),
            },
            key: format!("accept-{number}"),
            request_digest: Digest::sha256(b"accept"),
            peer: Peer {
                uid: 1003,
                role: Some(Role::ProfileAdministrator),
                method: method.into(),
            },
            actor,
            now: at(NOW),
        })
        .unwrap();
}

#[test]
fn queued_inference_cannot_recreate_drained_state() {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(1)
        .build()
        .unwrap()
        .block_on(async {
            let engine = Arc::new(test_engine(Default::default()));
            let router = InferenceRouter::new(Some(engine.clone()), None, None);
            let fence = Arc::new(neuronedge_os_egress::ContainmentFence::new());
            let tenant = TenantId::parse(ORG).unwrap();
            let session = SessionId::parse("sess_00000000000000000000000000000001").unwrap();
            let task = TaskId::parse(task_id(2).as_str()).unwrap();
            let (release, wait) = std::sync::mpsc::channel();
            let (entered, ready) = tokio::sync::oneshot::channel();
            let worker = tokio::task::spawn_blocking(move || {
                entered.send(()).unwrap();
                wait.recv_timeout(std::time::Duration::from_secs(5))
                    .unwrap();
            });
            ready.await.unwrap();
            let queued = router.infer_for_task(
                Some(&task),
                Some(fence.clone()),
                &tenant,
                11,
                &session,
                DataClass::LocalOnly,
                "Hello",
                2,
                false,
            );
            tokio::pin!(queued);
            tokio::select! {
                biased;
                _ = &mut queued => unreachable!(),
                _ = tokio::task::yield_now() => {}
            }
            fence.fence_task(tenant.clone(), task.clone());
            assert!(engine.drain_for_admin(&tenant, &session));
            release.send(()).unwrap();
            worker.await.unwrap();
            assert!(queued.await.is_err());
            assert_eq!(engine.status().active_sessions, 0);
        });
}

#[tokio::test]
async fn saturated_buffers_do_not_halt_dispatch() {
    let dir = tempfile::tempdir().unwrap();
    let t = TenantId::parse(ORG).unwrap();
    let mut cfg = config(dir.path());
    cfg.defense_telemetry_opt_in_tenant = Some(t.clone());
    let d = session_daemon(cfg, dir.path(), &[0], &[13]);
    let _held = d.hold_telemetry_capacity().unwrap();
    d.saturate_bursts(&t).unwrap();
    let s = open_test_session(&d, 0, 1).await;
    let task = TaskId::parse(task_id(1).as_str()).unwrap();
    for _ in 0..3 {
        assert!(d.capability_host().pending.signal(
            t.as_str(),
            task.as_str(),
            neuronedge_os_types::FrictionSignalKind::DeniedTargetProbe
        ));
    }
    assert_eq!(d.runtime().task_friction_score(&t, &task).unwrap(), 9);
    let fence = d.egress_broker().containment_fence();
    let guard = fence
        .try_acquire_send_guard(&t, Some(&task), Some(&s))
        .unwrap();
    assert_eq!(fence.in_flight_sends(&t, Some(&task), Some(&s)), 1);
    drop(guard);
    assert!(!d.egress_broker().containment_fence().is_globally_halted());
    exercise_dispatch(false, |cfg| cfg.defense_telemetry_opt_in_tenant = Some(t)).await;
}

#[tokio::test]
async fn recovery_keeps_draining_until_checkpoint_available() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let d = session_daemon(config(root), root, &[0], &[13]);
    assert_eq!(d.session_counts(), (0, 0, 0));
    let session = open_test_session(&d, 0, 1).await;
    let tenant = TenantId::parse(ORG).unwrap();
    let task = TaskId::parse(task_id(1).as_str()).unwrap();
    let runtime = d.runtime();
    runtime
        .commit_session_tombstone(
            &tenant,
            &task,
            &session,
            "stop",
            "uid:13",
            runtime.boot_session_epoch(),
        )
        .await
        .unwrap();
    fs::rename(root.join("anchor"), root.join("held")).unwrap();
    assert!(d.recover_sessions().await.is_err());
    assert_eq!(
        runtime.list_session_tombstones().await.unwrap()[0].disposition,
        ContainmentDisposition::Draining
    );
    fs::rename(root.join("held"), root.join("anchor")).unwrap();
    d.recover_sessions().await.unwrap();
    assert_eq!(
        runtime.list_session_tombstones().await.unwrap()[0].disposition,
        ContainmentDisposition::Contained
    );
    let (entries, cp) = runtime.export_neuronedge_os_ledger().await.unwrap();
    assert!(!entries.is_empty());
    assert_eq!(cp.unwrap().confirmed_seq, entries.len() as u64);
}

#[tokio::test]
async fn dual_listener_applies_configured_operator_group() {
    use std::os::unix::fs::MetadataExt;
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let mut cfg = config(root);
    let primary = rustix::process::getegid().as_raw();
    let gid = rustix::process::getgroups()
        .unwrap()
        .into_iter()
        .map(|group| group.as_raw())
        .find(|&group| group != primary)
        .unwrap_or(primary);
    cfg.settings.operator_gid = Some(gid);
    let d = Arc::new(NeuronEdgeOsDaemon::start(cfg).unwrap());
    let op = root.join("op");
    let agent = root.join("agent");
    let server = DualSocketServer::bind(&op, &agent).unwrap();
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let serving = tokio::spawn(server.serve(d, async {
        let _ = rx.await;
    }));
    let _ = request(&op, DaemonRequest::Status {}).await;
    let m = fs::metadata(&op).unwrap();
    assert_eq!(m.gid(), gid);
    assert_eq!(m.mode() & 0o777, 0o660);
    assert_eq!(fs::metadata(&agent).unwrap().mode() & 0o777, 0o660);
    tx.send(()).unwrap();
    serving.await.unwrap().unwrap();
    assert!(!op.exists() && !agent.exists());
}

#[test]
fn missing_role_map_and_unidentified_administrator_are_denied() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = config(dir.path());
    let path = dir.path().join("role-map.toml");
    if path.exists() {
        fs::remove_file(&path).unwrap();
    }
    assert!(NeuronEdgeOsDaemon::start(cfg).is_err());
    let cfg = config(dir.path());
    private(
        &path,
        b"[[entries]]\nuid=13\nroles=[\"runtime_administrator\"]\n",
    );
    assert!(NeuronEdgeOsDaemon::start(cfg).is_err());
}

#[test]
fn dispatch_error_distinguishes_pre_send_denial_from_response_echo() {
    use neuronedge_os_egress::EgressError::*;
    use task_runtime_adapters::traits::DispatchError;
    for error in [PlaceholderTripwireTriggered, ForeignPlaceholderDetected] {
        assert_eq!(
            crate::adapter::dispatch_error(error),
            DispatchError::NotSent(task_runtime_core::reason::ReasonCode::AuthorityDenied)
        );
    }
    assert_eq!(
        crate::adapter::dispatch_error(SecretEchoDetected),
        DispatchError::Transport
    );
}

#[test]
fn completed_taint_during_send_check_invalidates_the_snapshot() {
    let pending = crate::daemon::PendingTaint::default();
    let task = neuronedge_os_types::TaskId::parse(task_id(1).as_str()).unwrap();
    assert!(!pending.permits_snapshot(task.as_str(), || {
        assert!(pending.begin(Some(&task)));
        pending.committed(&task).unwrap();
        true
    }));
    assert!(pending.permits_snapshot(task.as_str(), || true));
}

#[tokio::test]
async fn motion_retransmission_counts_one_fault() {
    use task_runtime_core::motion::StopReason;
    let dir = tempfile::tempdir().unwrap();
    let d = session_daemon(config(dir.path()), dir.path(), &[0], &[13]);
    open_test_session(&d, 0, 1).await;
    let reported = Default::default();
    let task = TaskId::parse(task_id(1).as_str()).unwrap();
    for _ in 0..10 {
        d.capability_host().pending.motion_stop(
            ORG,
            task.as_str(),
            Some(StopReason::BoundsViolation),
            &reported,
        );
    }
    assert_eq!(
        d.runtime()
            .task_friction_score(&TenantId::parse(ORG).unwrap(), &task)
            .unwrap(),
        5
    );
}

pub(crate) async fn negotiate_test_capabilities(
    d: &NeuronEdgeOsDaemon,
    root: &Path,
    capabilities: &[&str],
) -> Arc<task_runtime_adapters::fakes::transport::ScriptedTransport> {
    use task_runtime_adapters::fakes::coordinator::{scripted_client, success};
    use task_runtime_core::{coordinator::AuthorityQuery, records::task_run::ExternalRef};
    let path = root.join("role-map.toml");
    private(
        &path,
        format!(
            "{}\n[[entries]]\nuid=90006\nroles=[\"coordinator_adapter\"]\norg_ids=[\"{ORG}\"]\n",
            fs::read_to_string(&path).unwrap()
        )
        .as_bytes(),
    );
    let (client, http) = scripted_client(vec![
        success(json!({"decision":"allow","reason_code":"OK","retryable":false,"capabilities":capabilities})),
        success(json!({"accepted":1,"deduplicated":0})),
        success(json!({"accepted":1,"deduplicated":0})),
        success(json!({"accepted":1,"deduplicated":0})),
    ]).unwrap();
    let rt = d.runtime();
    rt.attach_coordinator(Arc::new(crate::coordinator::Client::from(client)))
        .unwrap();
    let mut request = create_request(3);
    request.external_refs.push(ExternalRef {
        kind: "coordination".into(),
        coordinator_id: Some("coordinator-1".into()),
        proposal_ref: None,
    });
    rt.create_task(&Principal { uid: 90001 }, request)
        .await
        .unwrap();
    rt.coordinator()
        .unwrap()
        .preflight_authority(
            &Principal { uid: 90006 },
            &task_id(3),
            &AuthorityQuery {
                unit_id: task_id(3).to_string(),
                approval_id: None,
                grant_request_id: None,
                core_digest: None,
            },
        )
        .await
        .unwrap();
    http
}

#[tokio::test(start_paused = true)]
async fn receipt_anchor_timer_obeys_startup_consent_and_shutdown() {
    use std::time::Duration;
    use task_runtime_adapters::fakes::coordinator::{rejection, scripted_client};
    let mut servers = Vec::new();
    for enabled in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let default = config(root);
        assert!(default.export_head_anchor_opt_in_tenant.is_none());
        assert_eq!(
            config::anchor_interval(default.export_head_anchor_interval_secs).unwrap(),
            Duration::from_secs(300)
        );
        let mut v: Value = serde_json::from_slice(&fs::read(root.join("config")).unwrap()).unwrap();
        if enabled {
            v["export_head_anchor_opt_in_tenant"] = json!(ORG);
        }
        v["operator_gid"] = Value::Null;
        for seconds in [10, 59, 86_401] {
            v["export_head_anchor_interval_secs"] = json!(seconds);
            assert!(NeuronEdgeOsDaemonConfig::from_json(&serde_json::to_vec(&v).unwrap()).is_err());
        }
        assert!(config::anchor_interval(Some(86_400)).is_ok());
        v["export_head_anchor_interval_secs"] = json!(60);
        let mut cfg =
            NeuronEdgeOsDaemonConfig::from_json(&serde_json::to_vec(&v).unwrap()).unwrap();
        cfg.confinement_policy.allowed_fds = default.confinement_policy.allowed_fds;
        let d = Arc::new(session_daemon(cfg, root, &[1], &[13]));
        let (client, http) = scripted_client(vec![rejection(404, "NOT_FOUND")]).unwrap();
        d.runtime()
            .attach_coordinator(Arc::new(crate::coordinator::Client::from(client)))
            .unwrap();
        let server = DualSocketServer::bind(&root.join("op"), &root.join("agent")).unwrap();
        let (stop, rx) = tokio::sync::oneshot::channel();
        let job = tokio::spawn(server.serve(d, async {
            let _ = rx.await;
        }));
        servers.push((dir, stop, job, http));
    }
    tokio::time::timeout(Duration::from_secs(61), async {
        while servers[1].3.requests().is_empty() {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap();
    for (i, (dir, stop, job, http)) in servers.into_iter().enumerate() {
        stop.send(()).unwrap();
        job.await.unwrap().unwrap();
        assert!(!dir.path().join("op").exists());
        assert_eq!(http.requests().len(), i);
    }
}

mod anchor_tests {
    use super::*;
    use std::time::Duration;
    use task_runtime_adapters::{
        reference::coordinator::{CoordinatorConfig, HttpCoordinatorClient},
        transport::{HttpRequest, HttpResponse, HttpTransport, Origin, TransportError},
    };
    use tokio::sync::{mpsc, oneshot};
    use tokio::time::timeout;

    struct PausedTransport(mpsc::UnboundedSender<oneshot::Receiver<()>>);

    #[async_trait::async_trait]
    impl HttpTransport for PausedTransport {
        async fn send(&self, _: HttpRequest) -> Result<HttpResponse, TransportError> {
            let (mut tx, rx) = oneshot::channel();
            self.0.send(rx).map_err(|_| TransportError::Transport)?;
            // The receiver observes cancellation when the request future drops tx.
            tx.closed().await;
            Err(TransportError::Transport)
        }
    }

    fn anchor() -> DaemonRequest {
        DaemonRequest::AnchorReceiptHead {
            tenant_id: TenantId::parse(ORG).unwrap(),
        }
    }

    fn setup(
        root: &Path,
    ) -> (
        Arc<NeuronEdgeOsDaemon>,
        mpsc::UnboundedReceiver<oneshot::Receiver<()>>,
    ) {
        let mut cfg = config(root);
        cfg.settings.operator_gid = None;
        cfg.export_head_anchor_opt_in_tenant = Some(TenantId::parse(ORG).unwrap());
        cfg.export_head_anchor_interval_secs = Some(60);
        let d = Arc::new(session_daemon(cfg, root, &[], &[uid()]));
        let (tx, rx) = mpsc::unbounded_channel();
        let client = HttpCoordinatorClient::new(
            CoordinatorConfig {
                coordinator_id: "coord".into(),
                origin: Origin::parse("https://coord.example.com").unwrap(),
                keyid: "test".into(),
                timeout_ms: 120_000,
            },
            &[41; 32],
            Some(Arc::new(PausedTransport(tx))),
        )
        .unwrap();
        d.runtime()
            .attach_coordinator(Arc::new(crate::coordinator::Client::from(client)))
            .unwrap();
        (d, rx)
    }

    #[tokio::test]
    async fn anchor_cancellation_and_operator_capacity() {
        let limit = Duration::from_secs(1);
        for (background, disconnect) in [(false, true), (false, false), (true, false)] {
            let dir = tempfile::tempdir().unwrap();
            let root = dir.path();
            let (d, mut started) = setup(root);
            let path = root.join("op");
            let server = DualSocketServer::bind(&path, &root.join("agent")).unwrap();
            let (stop, rx) = oneshot::channel::<()>();
            let job = tokio::spawn(server.serve(d, async {
                let _ = rx.await;
            }));
            let mut client = None;
            if background {
                tokio::time::pause();
                tokio::task::yield_now().await;
                tokio::time::advance(Duration::from_secs(60)).await;
                tokio::time::resume();
            } else {
                let mut stream = UnixStream::connect(&path).await.unwrap();
                let mut frame = serde_json::to_vec(&anchor()).unwrap();
                frame.push(b'\n');
                stream.write_all(&frame).await.unwrap();
                client = Some(stream);
            }
            let cancelled = timeout(limit, started.recv()).await.unwrap().unwrap();
            if disconnect {
                for _ in 0..8 {
                    let reply = timeout(limit, request(&path, anchor())).await.unwrap();
                    assert!(matches!(reply, DaemonResponse::Err{code,..} if code=="anchor_busy"));
                }
                assert!(matches!(
                    timeout(limit, request(&path, DaemonRequest::Status {}))
                        .await
                        .unwrap(),
                    DaemonResponse::Ok { .. }
                ));
                drop(client.take());
                assert!(timeout(limit, cancelled).await.unwrap().is_err());
                stop.send(()).unwrap();
            } else {
                stop.send(()).unwrap();
                assert!(timeout(limit, cancelled).await.unwrap().is_err());
            }
            timeout(limit, job).await.unwrap().unwrap().unwrap();
        }
    }

    #[tokio::test]
    async fn anchor_deadline_uses_configured_exchange_timeout() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let mut cfg = config(root);
        let seed = root.join("coordinator-key");
        private(&seed, &[41; 32]);
        cfg.settings.coordinator = Some(config::Coordinator {
            allow_legacy_unsigned_reconnect: false,
            reconnect_sync: None,
            coordinator_id: "coord".into(),
            origin: "https://coord.example.com".into(),
            key_id: "test".into(),
            seed,
            timeout_ms: 750,
        });
        let d = session_daemon(cfg, root, &[], &[uid()]);
        assert_eq!(d.manual_anchor_deadline, Duration::from_secs(13));
    }

    #[tokio::test(start_paused = true)]
    async fn anchor_timeout_and_unavailable_release_the_permit() {
        let dir = tempfile::tempdir().unwrap();
        let (d, mut started) = setup(dir.path());
        let before = tokio::time::Instant::now();
        let reply = d.handle_request(uid(), anchor()).await;
        assert!(matches!(reply, DaemonResponse::Err{code,..} if code=="anchor_timeout"));
        assert_eq!(before.elapsed(), Duration::from_secs(490));
        assert!(started.recv().await.unwrap().await.is_err());
        drop(started);
        let reply = d.handle_request(uid(), anchor()).await;
        assert!(matches!(reply, DaemonResponse::Err{code,..} if code=="anchor_unavailable"));
    }

    #[tokio::test]
    async fn built_daemon_refuses_dispatch_when_external_checkpoint_parent_disappears() {
        use std::os::unix::fs::DirBuilderExt;
        use task_runtime_core::reason::ReasonCode;
        use task_runtime_runtime::grant_hardware_challenge;
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let ext = root.join("ext");
        fs::DirBuilder::new().mode(0o700).create(&ext).unwrap();
        let mut cfg = config(root);
        cfg.settings.checkpoint_path = ext.join("anchor");
        cfg.confinement_policy.read_write_paths.push(ext.clone());
        let daemon = NeuronEdgeOsDaemon::build(cfg, |store, a, c| {
            configure_workflow(root, store, a, c, Script::Accept);
            let path = root.join("policies").join(format!("{ORG}.json"));
            let mut policy: task_runtime_core::records::policy::PolicyRecord =
                serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
            policy.rules[0].approval = serde_json::from_value(json!("not_required")).unwrap();
            policy.policy_digest = policy.digest().unwrap();
            fs::write(path, serde_json::to_vec(&policy).unwrap()).unwrap();
        })
        .unwrap();
        let rt = daemon.runtime();
        let operator = Principal { uid: 90001 };
        let (ledger, epoch) = rt.hardware_identity().unwrap();
        rt.create_task(&operator, create_request(409))
            .await
            .unwrap();
        let grant = grant_request(409, 409);
        let policy = FilePolicySource {
            dir: root.join("policies"),
        }
        .current(&grant.org_id)
        .await
        .unwrap();
        let challenge =
            grant_hardware_challenge(&grant, &policy.policy_digest, &ledger, &epoch, "ext-guard")
                .unwrap();
        rt.issue_grant_with_hardware_key(
            &Principal { uid: 90002 },
            grant.clone(),
            "ext-guard",
            &proof(8, "issue", challenge, 1),
        )
        .await
        .unwrap();
        let started = rt.start_task(&operator, &grant.task_id).await.unwrap();
        started.run.abort();
        let raw = json!({"repository":"group/project","change_number":42,"head_revision":"0123456789abcdef0123456789abcdef01234567","merge_method":"squash"});
        let attempt = rt
            .propose_action(&grant.task_id, 1, raw, "merge_change", "ext-guard-prop")
            .await
            .unwrap();
        // Remove ONLY the external checkpoint directory while state_dir stays healthy.
        fs::remove_dir_all(&ext).unwrap();
        // Allow the background headroom sampler (20 ms cadence) to observe exhaustion.
        tokio::time::sleep(Duration::from_millis(120)).await;
        let err = rt
            .dispatch(&grant.task_id, &attempt.action_id)
            .await
            .unwrap_err();
        assert_eq!(err.reason_code, ReasonCode::DependencyUnavailable);
    }
}

mod reconnect {
    use super::*;
    use task_runtime_adapters::{
        fakes::coordinator::success,
        transport::{HttpRequest, HttpResponse, HttpTransport, TransportError},
    };
    use task_runtime_core::coordinator::{
        ReconnectSyncReply, ReconnectSyncRequest, SyncAttestation,
    };

    fn settings(root: &Path) -> Value {
        config(root);
        let mut v: Value = serde_json::from_slice(&fs::read(root.join("config")).unwrap()).unwrap();
        private(&root.join("transport"), &[41; 32]);
        v["installation_id"] = json!("node");
        v["revocation_authority_keys"] =
            json!([{"tenant_id":ORG,"key_id":"relay","public_key_hex":public(46)}]);
        v["revocation_opt_in_tenants"] = json!([ORG]);
        v["coordinator"] = json!({
            "coordinator_id":"coord", "origin":"https://coord.example.com",
            "key_id":"transport", "seed":root.join("transport"), "timeout_ms":1000,
            "reconnect_sync":{
                "tenant_id":ORG, "installation_id":"node",
                "coordinator_sync_attestation_keys":[{"kid":"sync","pubkey_hex":public(42)}]
            }
        });
        v
    }
    fn parse(v: &Value) -> Result<NeuronEdgeOsDaemonConfig, DaemonError> {
        NeuronEdgeOsDaemonConfig::from_json(&serde_json::to_vec(v).unwrap())
    }
    #[test]
    fn reconnect_sync_keys() {
        let dir = tempfile::tempdir().unwrap();
        let mut v = settings(dir.path());
        assert!(parse(&v).is_ok());
        v["revocation_authority_keys"] =
            json!([{"tenant_id":ORG,"key_id":"relay","public_key_hex":public(43)}]);
        assert!(parse(&v).is_ok());
        for bad in [
            format!("02{}", "00".repeat(31)),
            format!("{}7f", "ff".repeat(31)),
            "00".repeat(32),
            format!("01{}", "00".repeat(31)),
            public(43),
            public(7),
            public(8),
        ] {
            let mut bad_config = v.clone();
            bad_config["coordinator"]["reconnect_sync"]["coordinator_sync_attestation_keys"][0]
                ["pubkey_hex"] = json!(bad);
            assert!(parse(&bad_config).is_err());
        }
        for (kid, n) in [
            ("sync", 44),
            ("different", 42),
            ("transport", 45),
            ("relay", 46),
            ("writer", 47),
            ("customer", 48),
        ] {
            let mut bad = v.clone();
            bad["coordinator"]["reconnect_sync"]["coordinator_sync_attestation_keys"]
                .as_array_mut()
                .unwrap()
                .push(json!({"kid":kid,"pubkey_hex":public(n)}));
            assert!(parse(&bad).is_err());
        }
        v["installation_id"] = json!("another");
        assert!(parse(&v).is_err());
    }

    #[test]
    fn reconnect_sync_checks_all_pins_but_trusts_only_local_authorities() {
        let dir = tempfile::tempdir().unwrap();
        let v = settings(dir.path());
        let other = TenantId::parse("org_00000000000000000000000000000002").unwrap();
        for (kid, n, allowed) in [
            ("foreign", 42, false),
            ("sync", 44, false),
            ("foreign", 44, true),
        ] {
            let mut cfg = parse(&v).unwrap();
            let pin = |n| SigningKey::from_bytes(&[n; 32]).verifying_key().to_bytes();
            cfg.settings
                .pins
                .insert((other.clone(), kid.into()), pin(n));
            cfg.settings
                .pins
                .insert((TenantId::parse(ORG).unwrap(), "local".into()), pin(45));
            let result = cfg.settings.take_sync_config();
            assert_eq!(result.is_ok(), allowed);
            if allowed {
                let mut sync = result.unwrap().unwrap();
                let keys = &sync.revocation_keys;
                assert_eq!(keys.len(), 2);
                assert!(keys
                    .iter()
                    .any(|k| k.kid == "local" && k.public_key == pin(45)));
                assert!(keys
                    .iter()
                    .any(|k| k.kid == "relay" && k.public_key == pin(46)));
                config::bind_host_keys(&mut sync, dir.path(), None).unwrap();
                assert!(sync.revocation_keys.is_empty());
                for ((_, kid), key) in &cfg.settings.pins {
                    assert!(sync
                        .other_role_keys
                        .iter()
                        .any(|p| p.kid == *kid && p.public_key == *key));
                }
            }
        }
    }

    #[test]
    fn reject_invalid_revoked_keys() {
        let dir = tempfile::tempdir().unwrap();
        let mut v = settings(dir.path());
        for kid in ["typo", "sync"] {
            v["coordinator"]["reconnect_sync"]["revoked_sync_attestation_kids"] = json!([kid]);
            assert!(parse(&v).is_err(), "{kid}");
        }
    }

    #[test]
    fn reject_publisher_overlap() {
        for n in [42, 43] {
            let dir = tempfile::tempdir().unwrap();
            let mut cfg = parse(&settings(dir.path())).unwrap();
            cfg.confinement_policy.allowed_fds = (0..256).collect();
            private(&dir.path().join("trust.json"), &serde_json::to_vec(&json!({
                "id":"trust","version":1,"publishers":[{"publisher":"publisher","ed25519_public_key_hex":public(n)}]
            })).unwrap());
            assert_eq!(
                NeuronEdgeOsDaemon::build(cfg, |_, _, _| {}).is_ok(),
                n != 42
            );
        }
    }

    #[test]
    fn reject_public_lane_overlap() {
        use neuronedge_os_lane_wasm::*;
        for n in [42, 43] {
            let dir = tempfile::tempdir().unwrap();
            let mut cfg = parse(&settings(dir.path())).unwrap();
            cfg.confinement_policy.allowed_fds = (0..256).collect();
            cfg.lane_a = Some(Arc::new(
                WasmLaneSupervisor::new(
                    std::env::current_exe().unwrap(),
                    [(
                        "compiler".into(),
                        SigningKey::from_bytes(&[n; 32]).verifying_key().to_bytes(),
                    )]
                    .into(),
                    WasmLanePolicy {
                        max_concurrent_executions: 1,
                        max_concurrent_per_tenant: 1,
                        max_revoked_sessions_per_tenant: 1,
                        wasm_module_root: Some(dir.path().into()),
                        allowed_modules_by_tenant: Default::default(),
                        limits: ExecutionLimits {
                            fuel: 1,
                            memory_bytes: 65536,
                            output_bytes: 1,
                            wall_ms: 1,
                        },
                        max_host_calls: 1,
                        max_host_call_bytes: 1,
                    },
                )
                .unwrap(),
            ));
            assert_eq!(
                NeuronEdgeOsDaemon::build(cfg, |_, _, _| {}).is_ok(),
                n != 42
            );
        }
    }

    mod reporting {
        use super::*;
        use task_runtime_core::{
            coordinator::{EventPhase, HaltReason, MotionEnvelopeEvent, SensorOutcome, StoreScope},
            reason::ReasonCode,
        };
        use task_runtime_core::{
            ed25519::SigningKey,
            motion::*,
            records::grant::{BudgetValue, BudgetValues},
        };
        use task_runtime_runtime::grant_hardware_challenge;
        fn key(n: u8) -> SigningKey {
            SigningKey::from_bytes(&[n; 32])
        }
        fn pins() -> PinnedSimActuatorConfig {
            PinnedSimActuatorConfig {
                robot_id: "bot".into(),
                isolated_sim_domain_id: "sim://private".into(),
                direct_control_socket: "control.sock".into(),
                receiver_pubkey_ed25519: key(2).verifying_key().to_bytes(),
                authorized_publisher_id: "bridge".into(),
                coordinate_frame_id: "map".into(),
                sim_hard_linear_mm_s: 600,
                sim_hard_angular_mrad_s: 500,
                sim_t_stop_max_ms: 100,
                sim_footprint_radius_mm: 10,
                sim_min_pose_uncertainty_mm: 5,
                link_margin_ms: 50,
            }
        }
        pub fn action() -> Value {
            json!({"robot_id":"bot","operation":"patrol_velocity_envelope","max_linear_mm_s":500,"max_angular_mrad_s":500,"geofence_mm":{"min_x_mm":-5000,"max_x_mm":5000,"min_y_mm":-5000,"max_y_mm":5000},"t_stop_max_ms":100,"max_hold_ms":500,"envelope_ttl_ms":60000,"max_setpoints":32})
        }
        fn input() -> Value {
            let mut v = action();
            for k in ["operation", "max_setpoints", "envelope_ttl_ms"] {
                v.as_object_mut().unwrap().remove(k);
            }
            v["schema_version"] = json!("1.0");
            v["pose_uncertainty_mm"] = json!(5);
            v["pose_max_age_ms"] = json!(100);
            v["max_envelope_ttl_ms"] = json!(60000);
            v
        }

        struct Receiver;
        #[async_trait::async_trait]
        impl task_runtime_runtime::motion::SimReceiver for Receiver {
            fn isolated_sim_domain_id(&self) -> &str {
                "sim://private"
            }
            fn direct_control_socket(&self) -> &str {
                "control.sock"
            }
            async fn challenge(
                &self,
                nonce: &str,
            ) -> Result<SignedEnvelope<ReceiverChallengeV1>, ReasonCode> {
                SignedEnvelope::sign(
                    ReceiverChallengeV1 {
                        host_request_nonce_hex: nonce.into(),
                        receiver_session_id: "receiver".into(),
                        receiver_nonce_hex: "01".repeat(32),
                        actuator_id: pins().actuator_id(),
                        boot_generation: "1".into(),
                        challenge_ttl_ms: 1000,
                    },
                    &key(2),
                )
            }
            async fn open(
                &self,
                o: SignedEnvelope<EnvelopeOpenV1>,
            ) -> Result<SignedEnvelope<EnvelopeOpenAckV1>, ReasonCode> {
                let o = o.payload;
                SignedEnvelope::sign(
                    EnvelopeOpenAckV1 {
                        receiver_session_id: o.receiver_session_id,
                        receiver_nonce_hex: o.receiver_nonce_hex,
                        envelope_id: o.envelope_id,
                        attempt_id: o.attempt_id,
                        actuator_id: o.actuator_id,
                        accepted: true,
                        opened_offset_ms: 0,
                    },
                    &key(2),
                )
            }

            fn stop(&self, _: &SignedEnvelope<SignedMotionCommandV1>) {}
        }

        struct Reports;
        #[async_trait::async_trait]
        impl HttpTransport for Reports {
            async fn send(&self, r: HttpRequest) -> Result<HttpResponse, TransportError> {
                let body: Value = serde_json::from_slice(r.body().unwrap()).unwrap();
                if r.path() == "/v1/coordination/safe-state-acks" {
                    let ack = &body["acks"][0];
                    assert_eq!(ack["grant_accepted"], true);
                    assert_eq!(ack["recorded_at_ms"], at(NOW).unix_ms());
                    assert_eq!(ack["observed_stationary"], true);
                    return success(json!({}));
                }
                assert_eq!(r.path(), "/v1/coordination/projections");
                let event = &body["events"][0];
                match event["kind"].as_str().unwrap() {
                    "edge_motion_envelope_event" => assert_eq!(
                        event["payload"]["event_phase"],
                        if event["event_id"] == format!("evt_{:032x}", 1) {
                            "envelope_opened"
                        } else {
                            "envelope_closed"
                        }
                    ),
                    "edge_sensor_ingest_event" => assert_eq!(event["payload"]["frame_seq"], 1),
                    "edge_audit_storage_halt_event" => {
                        assert_eq!(event["payload"]["available_bytes_bucket"], "lt_1m")
                    }
                    kind => unreachable!("unexpected event {kind}"),
                }
                success(json!({"results":[]}))
            }
        }

        #[tokio::test]
        async fn daemon_reports_settled_motion_and_edge_events() {
            let dir = tempfile::tempdir().unwrap();
            let root = dir.path();
            let mut cfg = parse(&settings(root)).unwrap();
            cfg.confinement_policy.allowed_fds = (0..256).collect();
            cfg.coordinator_transport = Some(|| Arc::new(Reports));
            cfg.pinned_sim_actuators.insert("bot".into(), pins());
            let method = "motion_envelope.patrol_velocity_envelope";
            let target = "motion://bot/robots/bot/cmd_vel";
            let d = NeuronEdgeOsDaemon::build(cfg, |store, adapters, c| {
                configure_workflow(root, store, adapters, c, Script::Accept);
                let profile = "prof_00000000000000000000000000000004";
                accept_profile(
                    root,
                    store,
                    profile,
                    "profiles/linux-aarch64-edge-motion-1.json",
                    2,
                );
                c.workflow_profiles
                    .insert(EDGE_MOTION_WORKFLOW.into(), (id(profile), "1.0.0".into()));
                c.workflows.push(
                    serde_json::from_slice(
                        &fs::read(fixture(&format!("workflows/{EDGE_MOTION_WORKFLOW}-1.json")))
                            .unwrap(),
                    )
                    .unwrap(),
                );
                let path = root.join("policies").join(format!("{ORG}.json"));
                let mut policy: task_runtime_core::records::policy::PolicyRecord =
                    serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
                let rule = json!({
                    "rule_id":"motion","adapter_id":EDGE_MOTION_ADAPTER,
                    "methods":[method],"targets":[target],"approval":"not_required",
                    "budget_mode":"hard_cap","retry_reuses_approval":false
                });
                policy.rules.push(serde_json::from_value(rule).unwrap());
                policy.policy_digest = policy.digest().unwrap();
                private(&path, &serde_json::to_vec(&policy).unwrap());
            })
            .unwrap();
            let pack = "cap-actuation-ros";
            let host = d.capability_host();
            host.register(
                named_manifest(pack, 1, false),
                b"artifact",
                true,
                true,
                true,
            )
            .unwrap();
            host.enable(
                pack,
                Some(&proof(9, "approve", host.challenge(pack).unwrap().0, 1)),
            )
            .unwrap();
            let mut create = create_request(1);
            create.workflow_id = EDGE_MOTION_WORKFLOW.into();
            create.input = serde_json::to_vec(&input()).unwrap();
            let rt = d.runtime();
            let issuer = Principal { uid: 90001 };
            rt.create_task(&issuer, create).await.unwrap();
            let mut g = grant_request(1, 1);
            g.audience = EDGE_MOTION_ADAPTER.into();
            g.actions = vec![method.into()];
            g.targets = vec![target.into()];
            g.required_approval_class = "none".into();
            g.budget_limits = BudgetValues::new(
                ["operations", "motion_setpoints"]
                    .map(|u| BudgetValue {
                        unit: u.into(),
                        amount: 50,
                    })
                    .to_vec(),
            )
            .unwrap();
            let policy = FilePolicySource {
                dir: root.join("policies"),
            }
            .current(&g.org_id)
            .await
            .unwrap();
            let (l, e) = rt.hardware_identity().unwrap();
            let ch = grant_hardware_challenge(&g, &policy.policy_digest, &l, &e, "motion").unwrap();
            rt.issue_grant_with_hardware_key(
                &Principal { uid: 90002 },
                g,
                "motion",
                &proof(8, "issue", ch, 1),
            )
            .await
            .unwrap();
            let started = rt.start_task(&issuer, &task_id(1)).await.unwrap();
            started.run.abort();
            let _ = started.run.await;
            let a = rt
                .propose_action(&task_id(1), 1, action(), EDGE_MOTION_ADAPTER, "motion")
                .await
                .unwrap();

            let open = host
                .open_motion_envelope(&a.task_id, &a.action_id, Arc::new(Receiver), key(1))
                .await
                .unwrap()
                .payload;
            let mut event = MotionEnvelopeEvent {
                event_phase: EventPhase::EnvelopeOpened,
                envelope_id: open.envelope_id.clone(),
                actuator_id: open.actuator_id.clone(),
                stop_reason: None,
                observed_stationary: None,
                setpoint_count: 0,
                observed_offset_ms: None,
            };
            let time = at(NOW).unix_ms();
            let stop = rt
                .request_stop_envelope(&a.task_id, StopReason::Cancelled)
                .unwrap()
                .payload;
            let mut ack = SafeStopAckV1 {
                receiver_session_id: open.receiver_session_id,
                receiver_nonce_hex: open.receiver_nonce_hex,
                envelope_id: open.envelope_id,
                attempt_id: open.attempt_id,
                task_id: open.task_id,
                run_epoch: open.run_epoch,
                actuator_id: open.actuator_id,
                stop_seq: stop.seq,
                stop_reason: StopReason::Cancelled,
                stop_accepted: true,
                observed_stationary: true,
                observed_linear_mm_s: 0,
                observed_angular_mrad_s: 0,
                observed_offset_ms: 1,
            };
            let signed = SignedEnvelope::sign(ack.clone(), &key(2)).unwrap();
            let outcome = SensorOutcome::ConfirmedStationary;
            assert_eq!(
                d.report_safe_stop(&stop, &signed, true, outcome, time)
                    .await,
                Err(ReasonCode::AuthorityDenied)
            );
            let receipt = rt
                .settle_motion_envelope(&a.task_id, Some(&signed))
                .await
                .unwrap();
            assert_eq!(receipt.observed_at.unix_ms(), time);
            for (grant, at) in [(false, time), (true, time + 1)] {
                assert_eq!(
                    d.report_safe_stop(&stop, &signed, grant, outcome, at).await,
                    Err(ReasonCode::AuthorityDenied)
                );
            }
            for offset in [2, open.envelope_deadline_offset_ms + 1] {
                ack.observed_offset_ms = offset;
                let other = SignedEnvelope::sign(ack.clone(), &key(2)).unwrap();
                assert_eq!(
                    d.report_safe_stop(&stop, &other, true, outcome, time).await,
                    Err(ReasonCode::AuthorityDenied)
                );
            }
            d.report_safe_stop(&stop, &signed, true, outcome, time)
                .await
                .unwrap();
            d.report_motion(1, time, event.clone()).await.unwrap();
            event.event_phase = EventPhase::EnvelopeClosed;
            event.stop_reason = stop.stop_reason;
            event.observed_stationary = Some(true);
            event.observed_offset_ms = Some(1);
            d.report_motion(2, time, event).await.unwrap();
            let observation=serde_json::from_value(json!({"schema_version":1,"frame_seq":1,"recorded_at_ms":time,"modality":"vision_frame","zone_id":4,"alert_class":"zone_intrusion","severity":"warning","confidence_bps":7500})).unwrap();
            d.report_sensor(3, &observation).await.unwrap();
            d.report_audit_storage(
                4,
                time,
                HaltReason::AuditStorageExhausted,
                StoreScope::ExternalCheckpoint,
                10,
                1,
            )
            .await
            .unwrap();
        }
    }
    struct Complete(Option<RevocationDirectiveV1>);
    #[async_trait::async_trait]
    impl HttpTransport for Complete {
        async fn send(&self, r: HttpRequest) -> Result<HttpResponse, TransportError> {
            if r.path().starts_with("/v1/coordination/items") {
                let mut response = success(
                    json!({"items":[],"last_seq":0,"poll_after_seconds":if self.0.is_some(){7}else{1}}),
                )?;
                response.reconnect_sync = true;
                return Ok(response);
            }
            if r.path()
                .starts_with("/v1/coordination/revocation-directives")
            {
                return success(
                    json!({"schema_version":1,"directives":[self.0.as_ref().unwrap()],"has_more":false,"poll_after_seconds":30}),
                );
            }
            assert_eq!(r.path(), "/v1/coordination/reconnect-sync");
            let request: ReconnectSyncRequest = serde_json::from_slice(r.body().unwrap()).unwrap();
            let attestation = SyncAttestation {
                alg: "ed25519".into(),
                kid: "sync".into(),
                tenant_id: ORG.into(),
                installation_id: request.installation_id,
                reconnect_nonce: request.reconnect_nonce,
                feed_cursor: request.last_feed_cursor,
                feed_head_digest: request.last_feed_head_digest,
                active_directive_digests: self
                    .0
                    .iter()
                    .map(directive_digest)
                    .map(|d| d.to_oags_string())
                    .collect(),
                completed_at_ms: 100,
                valid_until_ms: 60100,
            };
            let sig = SigningKey::from_bytes(&[42; 32]).sign(&attestation.signing_bytes().unwrap());
            success(json!(ReconnectSyncReply::Completed {
                schema_version: 1,
                attestation,
                sig_b64url: url_encode(&sig.to_bytes())
            }))
        }
    }

    struct WaitForFeed;
    #[async_trait::async_trait]
    impl HttpTransport for WaitForFeed {
        async fn send(&self, r: HttpRequest) -> Result<HttpResponse, TransportError> {
            if r.path()
                .starts_with("/v1/coordination/revocation-directives")
            {
                return success(json!({
                    "directives": [],
                    "next_after_epoch": 0,
                    "poll_after_seconds": 30
                }));
            }
            if r.path().starts_with("/v1/coordination/items") {
                return Complete(None).send(r).await;
            }
            assert_eq!(r.path(), "/v1/coordination/reconnect-sync");
            let request: ReconnectSyncRequest = serde_json::from_slice(r.body().unwrap()).unwrap();
            success(json!(ReconnectSyncReply::SyncRequired {
                schema_version: 1,
                installation_id: request.installation_id,
                reconnect_nonce: request.reconnect_nonce,
                poll_after_seconds: 13,
                required_feed_cursor: request.last_feed_cursor,
                required_feed_head_digest: request.last_feed_head_digest,
            }))
        }
    }

    #[tokio::test]
    async fn sync_required_honors_longer_delay() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let mut cfg = parse(&settings(root)).unwrap();
        cfg.confinement_policy.allowed_fds = (0..256).collect();
        cfg.coordinator_transport = Some(|| Arc::new(WaitForFeed));
        let d = session_daemon(cfg, root, &[], &[]);
        private(
            &root.join("role-map.toml"),
            format!(
                "[[entries]]\nuid=90006\nroles=[\"coordinator_adapter\"]\norg_ids=[\"{ORG}\"]\n"
            )
            .as_bytes(),
        );
        assert_eq!(
            d.coordinate_once(&Principal { uid: 90006 }).await.as_secs(),
            13
        );
        assert!(d.runtime().reconnect_fence_closed());
        // Open-fence steady-state polling caps at 2s (half of 4s motion health limit).
        let reporting = d.reporting.as_ref().unwrap();
        assert_eq!(reporting.client.delay(false), 2);
        // Huge SyncRequired poll_after_seconds clamps to 60s.
        reporting
            .client
            .poll_delay
            .store(u64::MAX, std::sync::atomic::Ordering::Release);
        assert_eq!(reporting.client.delay(true), 60);
        assert_eq!(reporting.client.delay(false), 2);
        // Startup rejects reconnect_sync when top-level installation_id or revocation opt-in is missing.
        let mut missing_inst = settings(root);
        missing_inst
            .as_object_mut()
            .unwrap()
            .remove("installation_id");
        assert!(parse(&missing_inst).is_err());
        let mut missing_opt_in = settings(root);
        missing_opt_in["revocation_opt_in_tenants"] = json!([]);
        assert!(parse(&missing_opt_in).is_err());
    }

    fn directive_digest(d: &RevocationDirectiveV1) -> Sha256Digest {
        Sha256Digest::from_bytes(FipsHasher.sha256(&d.signing_payload().unwrap()))
    }

    #[tokio::test]
    async fn advertising_coordinator_requires_explicit_legacy_mode() {
        use task_runtime_adapters::traits::CoordinatorClient;
        for legacy in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let mut v = settings(dir.path());
            v["coordinator"]
                .as_object_mut()
                .unwrap()
                .remove("reconnect_sync");
            if legacy {
                v["coordinator"]["allow_legacy_unsigned_reconnect"] = json!(true);
            }
            let cfg = parse(&v).unwrap();
            let client = coordinator::Client::new(
                cfg.settings.coordinator.as_ref().unwrap(),
                &cfg.settings.pins,
                Some(Arc::new(Complete(None))),
            )
            .unwrap();
            let page = client.poll(0, 20).await;
            assert!(client.supports_reconnect_sync());
            if legacy {
                assert!(page.is_ok());
            } else {
                assert_eq!(
                    page.unwrap_err(),
                    task_runtime_core::reason::ReasonCode::CoordinatorRefused
                );
            }
            assert_eq!(client.delay(false), if legacy { 1 } else { 2 });
            assert_eq!(client.delay(true), 2);
        }
    }

    #[tokio::test]
    async fn reconnect_waits_for_daemon_containment() {
        use neuronedge_os_egress::{CredentialSlot, SecretBindingMeta};
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let mut v = settings(root);
        v["installation_id"] = json!("node");
        v["revocation_authority_keys"] =
            json!([{"tenant_id":ORG,"key_id":"site","public_key_hex":public(43)}]);
        v["revocation_opt_in_tenants"] = json!([ORG]);
        let mut cfg = parse(&v).unwrap();
        cfg.confinement_policy.allowed_fds = (0..256).collect();
        let tenant = TenantId::parse(ORG).unwrap();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        let mut directive = RevocationDirectiveV1 {
            schema_version: 1,
            directive_id: format!("rdir_{:032x}", 1),
            tenant_id: tenant.clone(),
            revocation_epoch: 1,
            scope: RevocationScopeV1::TenantAllActiveSessions {},
            target_installation_id: None,
            issued_at_ms: now,
            expires_at_ms: now + 3600000,
            reason_code: RevocationReasonCode::IncidentContainment,
            authority_key_id: "site".into(),
            signature_hex: String::new(),
        };
        directive.signature_hex = hex::encode(
            SigningKey::from_bytes(&[43; 32])
                .sign(&directive.signing_payload().unwrap())
                .to_bytes(),
        );
        let digest = directive_digest(&directive);
        static ACTIVE: std::sync::OnceLock<RevocationDirectiveV1> = std::sync::OnceLock::new();
        ACTIVE.set(directive).unwrap();
        cfg.coordinator_transport = Some(|| Arc::new(Complete(ACTIVE.get().cloned())));
        let engine = Arc::new(test_engine(Default::default()));
        cfg.inference_router = Some(Arc::new(InferenceRouter::new(
            Some(engine.clone()),
            None,
            None,
        )));
        let d = session_daemon(cfg, root, &[1], &[13]);
        let mut map = fs::read_to_string(root.join("role-map.toml")).unwrap();
        map += &format!(
            "[[entries]]\nuid=90006\nroles=[\"coordinator_adapter\"]\norg_ids=[\"{ORG}\"]\n"
        );
        private(&root.join("role-map.toml"), map.as_bytes());
        let rt = d.runtime();
        rt.create_task(&Principal { uid: 90001 }, create_request(1))
            .await
            .unwrap();
        let started = rt
            .start_task(&Principal { uid: 90001 }, &task_id(1))
            .await
            .unwrap();
        started.run.abort();
        let _ = started.run.await;
        let task = TaskId::parse(task_id(1).as_str()).unwrap();
        let ResponsePayload::SessionOpened { session_id, .. } = d
            .test_registration(
                1,
                DaemonRequest::OpenSession {
                    tenant_id: tenant.clone(),
                    task_id: task.clone(),
                },
            )
            .await
            .unwrap()
        else {
            unreachable!()
        };
        let meta = SecretBindingMeta {
            tenant_id: tenant.clone(),
            session_id: session_id.clone(),
            grant_id: GrantId::parse(&format!("grt_{:032x}", 1)).unwrap(),
            connector_id: "api".into(),
            operation_name: "send".into(),
            credential_slot: CredentialSlot::AuthorizationBearer,
            credential_scope: neuronedge_os_policy::CredentialScope::Reusable,
            credential_version: 1,
            expires_at_ms: TimestampMs::new(4_000_000_000_000).unwrap(),
        };
        use neuronedge_os_egress::tripwire::TripwireOutcome;
        engine
            .infer(&tenant, 1, &session_id, "Hello", 1, false, &false.into())
            .unwrap();
        assert!(engine.has_session(&tenant, 1, &session_id));
        let placeholder = d.issue_placeholder(meta.clone(), None).unwrap();
        let scan = || {
            d.secret_vault()
                .tripwire()
                .unwrap()
                .scan_outbound(
                    &tenant,
                    &session_id,
                    None,
                    "api",
                    &[placeholder.as_str().as_bytes()],
                )
                .unwrap()
        };
        assert!(matches!(scan(), TripwireOutcome::OwnLiveMatch(_)));
        let p = Principal { uid: 90006 };
        let unavailable = task_runtime_core::reason::ReasonCode::CoordinatorUnavailable;
        assert_eq!(
            rt.coordinator()
                .unwrap()
                .poll_once(&p)
                .await
                .unwrap_err()
                .reason_code,
            unavailable
        );
        assert_eq!(
            rt.reconnect_sync().await.unwrap_err().reason_code,
            unavailable
        );
        assert!(rt.reconnect_fence_closed());
        let row = || {
            d.reader
                .get_applied_revocation_directive(&tenant, &digest)
                .unwrap()
        };
        assert!(row().is_none());
        assert!(d.admit_lane_b(&tenant, &session_id).is_ok());
        assert!(!rt.is_task_quarantined(&task_id(1)).unwrap());
        // A send in progress must prevent both the durable claim and fence
        // from completing, even with a valid signed attestation.
        let fence = d.egress_broker().containment_fence();
        let guard = fence
            .try_acquire_send_guard(&tenant, Some(&task), Some(&session_id))
            .unwrap();
        assert_eq!(d.coordinate_once(&p).await.as_secs(), 7);
        assert!(rt.reconnect_fence_closed());
        let draining = row().unwrap();
        assert_eq!(draining.status, "applying");
        assert!(draining.receipt_seq.is_none());
        drop(guard);
        // Once the fence opens, steady-state polling caps at 2s (half of 4s motion health limit).
        assert_eq!(d.coordinate_once(&p).await.as_secs(), 2);
        assert!(!engine.has_session(&tenant, 1, &session_id));
        let record = row().unwrap();
        assert_eq!(record.status, "applied");
        assert!(record.receipt_seq.is_some());
        assert!(d.has_tenant_cutoff(&tenant, now));
        assert!(rt.is_task_quarantined(&task_id(1)).unwrap());
        assert!(d
            .egress_broker()
            .containment_fence()
            .is_fenced(&tenant, None, Some(&session_id)));
        assert!(d.admit_lane_b(&tenant, &session_id).is_err());
        assert!(matches!(scan(), TripwireOutcome::ForeignOrRetiredMatch(_)));
        assert!(d.issue_placeholder(meta, None).is_err());
        assert!(!rt.reconnect_fence_closed());
    }

    #[tokio::test]
    async fn reconnect_sync_completion() {
        for revoked in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let root = dir.path();
            let mut v = settings(root);
            if revoked {
                v["coordinator"]["reconnect_sync"]["coordinator_sync_attestation_keys"]
                    .as_array_mut()
                    .unwrap()
                    .push(json!({"kid":"backup","pubkey_hex":public(44)}));
                v["coordinator"]["reconnect_sync"]["revoked_sync_attestation_kids"] =
                    json!(["sync"]);
            }
            let mut cfg = parse(&v).unwrap();
            cfg.confinement_policy.allowed_fds = (0..256).collect();
            cfg.coordinator_transport = Some(|| Arc::new(Complete(None)));
            let d = session_daemon(cfg, root, &[], &[]);
            private(&root.join("role-map.toml"),format!("[[entries]]\nuid=90006\nroles=[\"coordinator_adapter\"]\norg_ids=[\"{ORG}\"]\n").as_bytes());
            let rt = d.runtime();
            assert!(rt.reconnect_fence_closed());
            let result = rt
                .coordinator()
                .unwrap()
                .poll_once(&Principal { uid: 90006 })
                .await;
            assert_eq!(result.is_err(), revoked, "{result:?}");
            assert_eq!(rt.reconnect_fence_closed(), revoked);
        }
    }

    #[test]
    fn reconnect_sync_live_key_overlap() {
        for n in [30, 31, 41, 42] {
            let dir = tempfile::tempdir().unwrap();
            let mut v = settings(dir.path());
            v["coordinator"]["reconnect_sync"]["coordinator_sync_attestation_keys"][0]
                ["pubkey_hex"] = json!(public(n));
            let mut cfg = parse(&v).unwrap();
            cfg.confinement_policy.allowed_fds = (0..256).collect();
            assert_eq!(
                NeuronEdgeOsDaemon::build(cfg, |_, _, _| {}).is_ok(),
                n == 42
            );
        }
    }
}
