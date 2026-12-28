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
    let settings = json!({
    "state_dir":root.join("state"),"checkpoint_path":root.join("anchor"),"sources_dir":root,
    "writer_seed":root.join("writer"),"checkpoint_seed":root.join("checkpoint"),
    "writer_key_id":"writer","checkpoint_key_id":"checkpoint",
    "expected_uid":uid(),"expected_gid":rustix::process::getegid().as_raw(),"read_write_paths":[root],
    "rp_id":"runtime.example","expected_origin":"https://runtime.example","pack_roots":{"customer":public(7)},
    "hardware_keys":[{"credential_id":"issue","owner_subject":"local:issuer","algorithm":"ed25519","public_key_hex":public(8),"allowed_roles":["issuer"]},
    {"credential_id":"approve","owner_subject":"local:operator-4","algorithm":"ed25519","public_key_hex":public(9),"allowed_roles":["approver"]}],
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
fn manifest(major: u16, bad: bool) -> CapabilityPackManifest {
    let build = |sig| {
        CapabilityPackManifest::new(
            CapabilityPackId::parse("cap-1-a").unwrap(),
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
    register(manifest(1, false), b"artifact").unwrap();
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
pub(super) async fn request(path: &Path, r: DaemonRequest) -> DaemonResponse {
    let mut bytes = serde_json::to_vec(&r).unwrap();
    bytes.push(b'\n');
    wire(path, bytes).await
}
#[tokio::test]
async fn socket_posture_launch_and_frame_limit() {
    let dir = tempfile::tempdir().unwrap();
    let d = Arc::new(NeuronEdgeOsDaemon::start(config(dir.path())).unwrap());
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
    let response = request(&path, DaemonRequest::Status).await;
    let DaemonResponse::Ok {
        payload: ResponsePayload::Status(s),
    } = response
    else {
        unreachable!()
    };
    assert_eq!(s.caller_uid, uid());
    assert_eq!(s.daemon_uid, uid());
    assert_eq!(s.fips_label, d.fips_status().label());
    assert_eq!(s.fips_active, cfg!(feature = "fips"));
    assert!(s.untrusted_tool_launch_disabled);
    let mut held = Vec::new();
    for _ in 0..8 {
        held.push(UnixStream::connect(&path).await.unwrap());
    }
    // Saturated ordinary slots must still reach control authorization.
    for request in [
        DaemonRequest::CapabilityDisable {
            pack_id: "cap-browser".into(),
        },
        DaemonRequest::RevokeLaneSession {
            tenant_id: TenantId::parse(ORG).unwrap(),
            session_id: SessionId::parse(&format!("sess_{:032x}", 1)).unwrap(),
        },
    ] {
        let reply = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            self::request(&path, request),
        )
        .await
        .unwrap();
        assert!(matches!(reply,DaemonResponse::Err{code,..} if code=="request_denied"));
    }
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
const ORG: &str = "org_00000000000000000000000000000001";
const PROFILE_ID: &str = "prof_00000000000000000000000000000001";
const TARGET: &str = "https://changes.example.com/group/project/42";
const NOW: &str = "2026-10-31T12:00:00.000+00:00";
fn at(s: &str) -> Instant {
    Instant::parse(s).unwrap()
}
fn id(s: &str) -> Id {
    Id::parse(s).unwrap()
}
fn fixture(name: &str) -> PathBuf {
    std::env::var_os("TASK_RUNTIME_FIXTURES")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../task-runtime/fixtures")
        })
        .join(name)
}
fn configure_workflow(
    root: &Path,
    store: &Store,
    adapters: &mut Adapters,
    cfg: &mut RuntimeConfig,
    script: Script,
) {
    let profiles = root.join("profiles").join(PROFILE_ID);
    fs::create_dir_all(&profiles).unwrap();
    let bytes = fs::read(fixture("profiles/conformance-process-1.json")).unwrap();
    fs::write(profiles.join("1.0.0.json"), &bytes).unwrap();
    let profile = parse_profile(&bytes, at(NOW)).unwrap();
    let trust = fs::read(fixture("trust/reference-1.json")).unwrap();
    fs::write(root.join("trust.json"), &trust).unwrap();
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
        id("acc_00000000000000000000000000000001"),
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
            key: "accept".into(),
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
    let policies = root.join("policies");
    fs::create_dir(&policies).unwrap();
    fs::copy(
        fixture("config/policy-change-review-1.json"),
        policies.join(format!("{ORG}.json")),
    )
    .unwrap();
    for name in ["observations.json", "revocation.json"] {
        fs::copy(fixture(&format!("config/{name}")), root.join(name)).unwrap();
    }
    fs::write(
        root.join("lifecycle.json"),
        br#"{"status_ref":"lifecycle/1","generation":4,"compatible":true,"drain_requested":false}"#,
    )
    .unwrap();
    fs::write(
        root.join("role-map.toml"),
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
        ),
    )
    .unwrap();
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
fn task_id(n: u32) -> Id {
    id(&format!("task_{n:032x}"))
}

/// A context reference identifier for the test number `n` and the slot `k` of the input.
fn context_id(n: u32, slot: u32) -> Id {
    id(&format!("ctx_{:032x}", n * 10 + slot))
}

/// The input bytes of the change review, bound to the task and its context identifiers.
fn input_bytes(n: u32) -> Vec<u8> {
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
fn create_request(n: u32) -> task_runtime_runtime::tasks::CreateTaskRequest {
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
fn grant_request(n: u32, grant_seq: u32) -> task_runtime_runtime::tasks::GrantRequest {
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
fn boot_instance() -> InstanceIdentity {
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
    use task_runtime_adapters::{
        fakes::transport::ScriptedTransport,
        reference::coordinator::{CoordinatorConfig, HttpCoordinatorClient},
        transport::{HttpResponse, Origin},
    };
    let allowed = HttpResponse {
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
            &[task_runtime_core::ids::Id::parse("org_00000000000000000000000000000002").unwrap()]
        )
        .await
        .is_err());
    assert!(matches!(
        daemon
            .handle_request(
                90001,
                DaemonRequest::ExportReceipts {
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
    drop(daemon);
    task_runtime_runtime::restore::restore_state(&backup, &root.join("state")).unwrap();
    for _ in 0..2 {
        let reopened = NeuronEdgeOsDaemon::start(config(root)).unwrap();
        let page = reopened
            .export(
                None,
                None,
                &[task_runtime_core::ids::Id::parse(ORG).unwrap()],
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
    fs::write(root.join("role-map.toml"),"[[entries]]\nuid=11\nroles=[\"runtime_administrator\"]\n[[entries]]\nuid=12\nroles=[\"approver\"]\n").unwrap();
    let valid = proof(9, "approve", c, 1);
    assert!(matches!(
        d.handle_request(12, enable(Some(valid.clone()))).await,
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
    assert_eq!(records[2]["credential_id"], "approve");
    assert_eq!(records[2]["outcome"], "enabled");
    assert_eq!(records[4]["outcome"], "disabled");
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
    let a = config::adapters(root).unwrap();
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
    let d = Arc::new(NeuronEdgeOsDaemon::start(cfg).unwrap());
    let tenant_id = TenantId::parse("org_00000000000000000000000000000001").unwrap();
    let session_id = SessionId::parse("sess_00000000000000000000000000000001").unwrap();
    fs::write(
        dir.path().join("role-map.toml"),
        [11, 12]
            .map(|uid| {
                format!(
                    "[[entries]]\nuid={uid}\nroles=[\"runtime_administrator\"]\norg_ids=[\"{}\"]\n",
                    tenant_id.as_str()
                )
            })
            .concat(),
    )
    .unwrap();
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
        async move { d.handle_request(11, req).await }
    });
    tokio::time::timeout(Duration::from_secs(2), ready.recv())
        .await
        .unwrap()
        .unwrap();
    let before = std::time::Instant::now();
    for cmd in [
        DaemonRequest::ModelStatus,
        DaemonRequest::Status,
        DaemonRequest::CapabilityDisable { pack_id },
    ] {
        assert!(matches!(
            d.handle_request(11, cmd).await,
            DaemonResponse::Ok { .. }
        ));
    }
    assert!(before.elapsed() < Duration::from_secs(1));
    assert!(!worker.is_finished());
    release.send(()).unwrap();
    let output = |response| match response {
        DaemonResponse::Ok {
            payload: ResponsePayload::Infer(r),
        } => Some(r.output_text.clone()),
        _ => None,
    };
    let a = output(worker.await.unwrap()).expect("first inference");
    let wipe = DaemonRequest::WipeSession {
        tenant_id,
        session_id,
    };
    assert!(matches!(
        d.handle_request(12, wipe.clone()).await,
        DaemonResponse::Ok {
            payload: ResponsePayload::SessionWiped { wiped: false }
        }
    ));
    let b = output(d.handle_request(12, req).await).expect("second principal");
    assert_eq!(a, b);
    for uid in [12, 11] {
        assert!(matches!(
            d.handle_request(uid, wipe.clone()).await,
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
        let daemon = Arc::new(NeuronEdgeOsDaemon::start(cfg).unwrap());
        let tenant_id = TenantId::parse("org_00000000000000000000000000000001").unwrap();
        fs::write(
            dir.path().join("role-map.toml"),
            format!(
                "[[entries]]\nuid={}\nroles=[\"runtime_administrator\"]\norg_ids=[\"{}\"]\n",
                uid(),
                tenant_id.as_str()
            ),
        )
        .unwrap();
        let path = dir.path().join("ipc");
        let server = UnixSocketServer::bind(&path, false).unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let task = tokio::spawn(server.serve(daemon, async {
            let _ = rx.await;
        }));
        let mut stream = UnixStream::connect(&path).await.unwrap();
        let mut frame = serde_json::to_vec(&DaemonRequest::Infer {
            tenant_id,
            session_id: SessionId::parse("sess_00000000000000000000000000000001").unwrap(),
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
