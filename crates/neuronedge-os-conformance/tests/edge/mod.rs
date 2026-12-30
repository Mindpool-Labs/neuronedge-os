//! Runtime, store and simulator with independent deterministic clocks.
use super::*;
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};
use task_runtime_adapters::{
    capabilities::{Capabilities, Capability},
    config::PlacementConfig,
    fakes::{clock::TestClock, inference::FakeInference},
    reference::{
        identity::FileIdentitySource, lifecycle::FileLifecycleStatus,
        observations::FileObservationSource, placement_static::StaticPlacement,
        policy::FilePolicySource, profile_source::FileProfileSource,
        revocation::FileRevocationSource, secrets::FileSecretSource, EdgeObserveAdapter,
        MotionEnvelopeAdapter,
    },
    traits::{Channel, StopOutcome, TrustedTime, WorkspaceAdapter, WorkspaceHandle, WorkspaceSpec},
};
use task_runtime_core::{
    instant::Instant,
    profile::*,
    records::{
        admission::ComponentIdentity,
        grant::{BudgetValue, BudgetValues, Delegation},
        policy::PolicyRecord,
        task_run::{ExternalRef, TriggerKind},
    },
    roles::Role,
};
use task_runtime_runtime::{
    config::{AuthorityHardening, EvidenceSigningKey, RuntimeConfig},
    runtime::{Adapters, Runtime},
    statelock::StateDirLock,
    tasks::{CreateTaskRequest, GrantRequest},
};
use task_runtime_store::{DecisionRequest, IdempotencyScope, OpenOptions, Peer, Store};

pub const ORG: &str = "org_00000000000000000000000000000001";
const MOTION: &str = "motion_envelope.patrol_velocity_envelope";
const OBSERVE: &str = "edge_observe.record_observation";
const TARGET_M: &str = "motion://bot/robots/bot/cmd_vel";
const TARGET_O: &str = "observe://station/light";
fn fixtures() -> PathBuf {
    std::env::var_os("TASK_RUNTIME_FIXTURES")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../task-runtime/fixtures")
        })
}
pub(super) fn fixture(name: &str) -> Vec<u8> {
    fs::read(fixtures().join(name)).unwrap()
}
fn id(s: &str) -> Id {
    Id::parse(s).unwrap()
}
pub fn task(n: u32) -> Id {
    id(&format!("task_{n:032x}"))
}
fn time(ms: u64) -> Instant {
    Instant::parse(&format!(
        "2026-10-31T12:{:02}:{:02}.{:03}+00:00",
        ms / 60000,
        ms / 1000 % 60,
        ms % 1000
    ))
    .unwrap()
}
pub fn key(n: u8) -> SigningKey {
    SigningKey::from_bytes(&[n; 32])
}
pub fn public(n: u8) -> [u8; 32] {
    key(n).verifying_key().to_bytes()
}
pub fn config() -> PinnedSimActuatorConfig {
    PinnedSimActuatorConfig {
        robot_id: "bot".into(),
        isolated_sim_domain_id: "sim://private".into(),
        direct_control_socket: "control.sock".into(),
        receiver_pubkey_ed25519: public(2),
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

// Keep both tasks alive while tests send requests through the broker.
struct Idle(InstanceIdentity);
#[async_trait::async_trait]
impl WorkspaceAdapter for Idle {
    fn capabilities(&self) -> Capabilities {
        Capabilities::of(&[Capability::WorkspaceStart])
    }
    fn instance(&self) -> Result<InstanceIdentity, ReasonCode> {
        Ok(self.0.clone())
    }
    async fn start(&self, _: WorkspaceSpec) -> Result<Box<dyn WorkspaceHandle>, ReasonCode> {
        Ok(Box::new(Idle(self.0.clone())))
    }
}
#[async_trait::async_trait]
impl WorkspaceHandle for Idle {
    fn instance(&self) -> &InstanceIdentity {
        &self.0
    }
    fn channel(&mut self) -> &mut dyn Channel {
        self
    }
    async fn stop(self: Box<Self>) -> Result<StopOutcome, ReasonCode> {
        Ok(StopOutcome::Exited(Some(0)))
    }
}
#[async_trait::async_trait]
impl Channel for Idle {
    async fn recv(&mut self) -> Result<Option<Vec<u8>>, ReasonCode> {
        std::future::pending().await
    }
    async fn send(&mut self, _: &[u8]) -> Result<(), ReasonCode> {
        Ok(())
    }
}
fn instance() -> InstanceIdentity {
    let component = |name: &str| ComponentIdentity {
        id: name.into(),
        version: "1.0.0".into(),
        digest: Digest::sha256(name.as_bytes()),
    };
    InstanceIdentity {
        host_subject: "host-a".into(),
        workspace_subject: "workspace-a".into(),
        boot_generation: 1,
        configuration_generation: 1,
        runtime_identity: component("runtime-a"),
        model_identity: None,
        adapter_identities: vec![component("adapter-a")],
    }
}
pub mod effects;
pub struct Kit {
    pub dir: tempfile::TempDir,
    pub rt: Runtime,
    pub db: Arc<Store>,
    pub host: neuronedge_osd::CapabilityHost,
    pub control: Arc<DirectControl>,
    pub rx: Arc<SimMotionReceiver>,
    pub router: Arc<IsolatedSimRouter>,
    pub bridge: ActuationRosBridge,
    clock: Arc<TestClock>,
    receiver_clock: Arc<TestClock>,
}
impl Kit {
    pub fn new() -> Self {
        let kit = Self::disabled();
        approval::approve(&kit.host);
        kit
    }
    pub fn disabled() -> Self {
        Self::in_domain("sim://private")
    }
    pub fn in_domain(domain: &str) -> Self {
        Self::with_storage(domain, None)
    }
    pub fn with_storage(
        domain: &str,
        audit_storage_guard: Option<Arc<dyn task_runtime_runtime::motion::AuditStorageProbe>>,
    ) -> Self {
        Self::with_effects(domain, audit_storage_guard).0
    }
    pub fn with_effects(
        domain: &str,
        audit_storage_guard: Option<Arc<dyn task_runtime_runtime::motion::AuditStorageProbe>>,
    ) -> (Self, Arc<effects::Effects>) {
        let mut pins = config();
        pins.isolated_sim_domain_id = domain.into();
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::set_permissions(root, fs::Permissions::from_mode(0o700)).unwrap();
        for d in ["state", "policies", "bundles"] {
            let p = root.join(d);
            fs::create_dir(&p).unwrap();
            fs::set_permissions(&p, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let store = || {
            Store::open(
                &root.join("store.db"),
                OpenOptions {
                    busy_timeout_ms: 2000,
                    new_epoch: id("db_00000000000000000000000000000001"),
                },
            )
            .unwrap()
        };
        let db = Arc::new(store());
        let trust = fixture("trust/reference-1.json");
        fs::write(root.join("trust.json"), &trust).unwrap();
        let trust = load_trust_source(&trust).unwrap();
        let mut workflows = vec![];
        let mut workflow_profiles = std::collections::BTreeMap::new();
        let mut profiles = vec![
            (1, EDGE_MOTION_WORKFLOW, "motion"),
            (2, EDGE_OBSERVE_WORKFLOW, "observe"),
        ];
        if audit_storage_guard.is_some() {
            profiles.push((3, "change-review", "review"));
        }
        for (n, name, kind) in profiles {
            let bytes = if kind == "review" {
                fixture("profiles/conformance-process-1.json")
            } else {
                fixture(&format!("profiles/linux-aarch64-edge-{kind}-1.json"))
            };
            let profile = parse_profile(&bytes, time(0)).unwrap();
            let path = root.join("profiles").join(profile.profile_id.as_str());
            fs::create_dir_all(&path).unwrap();
            fs::write(path.join("1.0.0.json"), bytes).unwrap();
            workflow_profiles.insert(name.into(), (profile.profile_id.clone(), "1.0.0".into()));
            workflows.push(
                serde_json::from_slice(&fixture(&format!("workflows/{name}-1.json"))).unwrap(),
            );
            let actor = "local:operator-3".to_string();
            let decision = decide_acceptance(
                &profile,
                Some(&trust),
                ProvenanceDecision::AdministratorAccepted {
                    principal: actor.clone(),
                },
                None,
                None,
                time(0),
                id(&format!("acc_{n:032x}")),
            )
            .unwrap();
            let method = "AcceptExecutionProfile";
            db.accept_profile(&DecisionRequest {
                profile,
                decision,
                expected_version: None,
                scope: IdempotencyScope {
                    org_id: id(ORG),
                    method: method.into(),
                    principal: "uid:1003".into(),
                },
                key: name.into(),
                request_digest: Digest::sha256(name.as_bytes()),
                peer: Peer {
                    uid: 1003,
                    role: Some(Role::ProfileAdministrator),
                    method: method.into(),
                },
                actor,
                now: time(0),
            })
            .unwrap();
        }
        let mut policy: PolicyRecord =
            serde_json::from_slice(&fixture("config/policy-change-review-1.json")).unwrap();
        policy.rules = serde_json::from_value(json!([{"rule_id":"motion","adapter_id":EDGE_MOTION_ADAPTER,"methods":[MOTION],"targets":[TARGET_M],"approval":"not_required","budget_mode":"hard_cap","retry_reuses_approval":false},{"rule_id":"observe","adapter_id":EDGE_OBSERVE_ADAPTER,"methods":[OBSERVE],"targets":[TARGET_O],"approval":"not_required","budget_mode":"hard_cap","retry_reuses_approval":false}])).unwrap();
        if audit_storage_guard.is_some() {
            policy.rules.push(serde_json::from_value(json!({"rule_id":"effects","adapter_id":"merge_change","methods":effects::METHODS,"targets":[effects::TARGET],"approval":"not_required","budget_mode":"hard_cap","retry_reuses_approval":false})).unwrap());
        }
        policy.policy_digest = policy.digest().unwrap();
        fs::write(
            root.join("policies").join(format!("{ORG}.json")),
            serde_json::to_vec(&policy).unwrap(),
        )
        .unwrap();
        for file in ["observations.json", "revocation.json"] {
            fs::write(root.join(file), fixture(&format!("config/{file}"))).unwrap();
        }
        let roles = String::from_utf8(fixture("config/role-map.toml")).unwrap();
        fs::write(root.join("role-map.toml"),format!("{roles}\n[[entries]]\nuid = 1010\nroles = [\"coordinator_adapter\"]\nperson_subject = \"local:operator-10\"\norg_ids = [\"{ORG}\"]\n")).unwrap();
        fs::write(root.join("lifecycle.json"),br#"{"status_ref":"lifecycle/1","generation":4,"compatible":true,"drain_requested":false}"#).unwrap();
        let seed = root.join("bundle-seed");
        fs::write(&seed, hex::encode([3; 32])).unwrap();
        fs::set_permissions(seed, fs::Permissions::from_mode(0o600)).unwrap();
        let clock = Arc::new(TestClock::new(time(0), 1000));
        let mut adapters = Adapters {
            identity: Arc::new(FileIdentitySource {
                path: root.join("role-map.toml"),
            }),
            policy: Arc::new(FilePolicySource {
                dir: root.join("policies"),
            }),
            revocation: Arc::new(FileRevocationSource {
                path: root.join("revocation.json"),
            }),
            secrets: Arc::new(FileSecretSource { dir: root.into() }),
            profile_source: Arc::new(FileProfileSource {
                profiles_dir: root.join("profiles"),
                trust_path: root.join("trust.json"),
            }),
            lifecycle: Arc::new(FileLifecycleStatus {
                path: root.join("lifecycle.json"),
            }),
            time: clock.clone(),
            workspace: Arc::new(Idle(instance())),
            observations: Arc::new(FileObservationSource {
                path: root.join("observations.json"),
            }),
            placement: Arc::new(StaticPlacement::new(PlacementConfig {
                endpoint_ref: "inference/local-1".into(),
                model_ref: "model/local-1".into(),
                placement_source_revision: "1".into(),
            })),
            inference: Arc::new(FakeInference::new(
                "inference/local-1",
                "answered",
                3,
                4,
                false,
            )),
            actions: Default::default(),
            target_status: Default::default(),
        };
        adapters
            .actions
            .insert(EDGE_MOTION_ADAPTER.into(), Arc::new(MotionEnvelopeAdapter));
        adapters
            .actions
            .insert(EDGE_OBSERVE_ADAPTER.into(), Arc::new(EdgeObserveAdapter));
        let effects = Arc::new(effects::Effects::default());
        let mut refs = std::collections::BTreeMap::new();
        if audit_storage_guard.is_some() {
            adapters
                .actions
                .insert("merge_change".into(), effects.clone());
            let token = root.join("fixture-token");
            fs::write(&token, b"fixture").unwrap();
            fs::set_permissions(token, fs::Permissions::from_mode(0o600)).unwrap();
            refs.insert("merge_change".into(), "fixture-token".into());
        }
        let mut host = approval::registry(root);
        let cfg = RuntimeConfig {
            pinned_sim_actuators: [("bot".into(), pins.clone())].into(),
            audit_storage_guard,
            motion_activation_gate: Some(Arc::new(host.live_gate())),
            authority_hardening: AuthorityHardening::Standard,
            state_dir: root.join("state"),
            harness_command: vec!["idle".into()],
            workflows,
            workflow_profiles,
            max_approval_lifetime_seconds: 900,
            max_action_lifetime_seconds: 900,
            inference_credential_ref: "inference-token".into(),
            action_credential_refs: refs,
            evidence_signing_keys: [(
                "audit".into(),
                EvidenceSigningKey {
                    credential_ref: "bundle-seed".into(),
                    org_ids: vec![id(ORG)],
                },
            )]
            .into(),
            evidence_export_dir: Some(root.join("bundles")),
            approval_scopes: Default::default(),
            bridge_max_line_bytes: 65536,
            inference_message_overhead_units: 0,
        };
        let lock = StateDirLock::acquire(&cfg.state_dir).unwrap();
        let rt = Runtime::new(store(), adapters, cfg, lock).unwrap();
        host.bind_motion(rt.clone(), db.clone());
        let receiver_clock = Arc::new(TestClock::new(time(0), 1000));
        let shared = receiver_clock.clone();
        let rx = Arc::new(
            SimMotionReceiver::new(
                pins,
                public(1),
                key(2),
                "1".into(),
                Arc::new(move || shared.now().unwrap().monotonic_ms),
            )
            .unwrap(),
        );
        let router = IsolatedSimRouter::new(rx.clone());
        let bridge = ActuationRosBridge::new(router.publisher().unwrap());
        let control = rx.direct_control().unwrap();
        (
            Self {
                host,
                control,
                dir,
                rt,
                db,
                rx,
                router,
                bridge,
                clock,
                receiver_clock,
            },
            effects,
        )
    }
    pub fn set(&self, ms: u64) {
        self.set_receiver(ms);
        self.clock.set(time(ms), ms, 1)
    }
    pub fn set_receiver(&self, ms: u64) {
        self.receiver_clock.set(time(ms), ms, 1)
    }
    pub fn host_ms(&self) -> u64 {
        self.clock.now().unwrap().monotonic_ms
    }
    pub async fn start(&self, n: u32, motion: bool, imported: bool) {
        let (name, adapter, method, target, unit, value) = if motion {
            (
                EDGE_MOTION_WORKFLOW,
                EDGE_MOTION_ADAPTER,
                MOTION,
                TARGET_M,
                "motion_setpoints",
                input(),
            )
        } else {
            (
                EDGE_OBSERVE_WORKFLOW,
                EDGE_OBSERVE_ADAPTER,
                OBSERVE,
                TARGET_O,
                "observation_records",
                json!({"schema_version":"1.0","node_id":"station","sensor_channels":["light"],"max_records_per_epoch":10}),
            )
        };
        self.start_with(n, imported, (name, adapter, method, target, unit, value))
            .await;
    }
    pub(super) async fn start_with(
        &self,
        n: u32,
        imported: bool,
        (name, adapter, method, target, unit, value): (&str, &str, &str, &str, &str, Value),
    ) {
        let issuer = Principal { uid: 1001 };
        let external_refs = if imported {
            vec![ExternalRef {
                kind: "coordinator".into(),
                coordinator_id: Some("local".into()),
                proposal_ref: None,
            }]
        } else {
            vec![]
        };
        self.rt
            .create_task(
                &issuer,
                CreateTaskRequest {
                    task_id: task(n),
                    org_id: id(ORG),
                    workflow_id: name.into(),
                    workflow_version: 1,
                    input: serde_json::to_vec(&value).unwrap(),
                    context_refs: vec![],
                    trigger_kind: TriggerKind::Person,
                    trigger_ref: "person:operator-1".into(),
                    retention_class: "default".into(),
                    external_refs,
                },
            )
            .await
            .unwrap();
        let budget_limits = BudgetValues::new(
            ["operations", unit]
                .map(|u| BudgetValue {
                    unit: u.into(),
                    amount: 50,
                })
                .to_vec(),
        )
        .unwrap();
        self.rt
            .issue_grant(
                &issuer,
                &task(n),
                GrantRequest {
                    grant_id: id(&format!("grt_{:032x}", 0x100 + n)),
                    grant_version: 1,
                    org_unit_id: None,
                    org_id: id(ORG),
                    task_id: task(n),
                    subject: "local:operator-1".into(),
                    audience: adapter.into(),
                    actions: vec![method.into()],
                    targets: vec![target.into()],
                    context_limits: vec![],
                    budget_limits,
                    required_approval_class: "none".into(),
                    not_before: time(0),
                    expires_at: time(0).plus_seconds(3600),
                    delegation: Delegation::None,
                },
            )
            .await
            .unwrap();
        self.rt.start_task(&issuer, &task(n)).await.unwrap();
    }
    pub async fn open(&self, n: u32, params: Value) -> EnvelopeOpenV1 {
        let a = self
            .rt
            .propose_action(&task(n), 1, params, EDGE_MOTION_ADAPTER, "motion")
            .await
            .unwrap();
        self.host
            .open_motion_envelope(&task(n), &a.action_id, self.control.clone(), key(1))
            .await
            .unwrap()
            .payload
    }
    pub async fn command(&self, n: u32, v: i64) -> SignedEnvelope<SignedMotionCommandV1> {
        let pose = self
            .control
            .pose(&self.rx.active_nonce().unwrap())
            .await
            .unwrap();
        self.rt.evaluate_setpoint(&task(n), v, 0, &pose).unwrap()
    }
    pub async fn drive(&self, n: u32, v: i64) -> SignedEnvelope<SignedMotionCommandV1> {
        let c = self.command(n, v).await;
        self.bridge
            .relay(&c.payload.topic, &serde_json::to_vec(&c).unwrap())
            .unwrap();
        assert_eq!(self.rx.velocity().unwrap(), (v, 0));
        c
    }
    pub async fn observe(&self, n: u32, seq: u64) {
        let raw = json!({"node_id":"station","channel":"light","seq":seq,"reading_digest":Digest::sha256(b"light")});
        let a = self
            .rt
            .propose_action(
                &task(n),
                1,
                raw,
                EDGE_OBSERVE_ADAPTER,
                &format!("reading-{seq}"),
            )
            .await
            .unwrap();
        let r = self.rt.dispatch(&task(n), &a.action_id).await.unwrap();
        assert_eq!(r.usage_settlement.get("observation_records"), 1);
    }
    pub fn state(&self, n: u32) -> TaskState {
        self.db
            .read(|tx| tx.get_task(&task(n)))
            .unwrap()
            .unwrap()
            .state
    }
    pub async fn wait_closed(&self) {
        tokio::time::timeout(std::time::Duration::from_millis(150), async {
            while self.rx.active_nonce().is_ok() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap()
    }
    pub async fn settle(&self, n: u32, o: &EnvelopeOpenV1, reason: StopReason, count: u64) {
        let ack = tokio::time::timeout(std::time::Duration::from_millis(150), async {
            loop {
                if let Some(ack) = self.control.stop_ack(&o.attempt_id).await.unwrap() {
                    break ack;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        let a = ack.verify(&public(2)).unwrap();
        assert_eq!(a.stop_reason, reason);
        assert!(a.observed_stationary && a.stop_accepted);
        let r = self
            .rt
            .settle_motion_envelope(&task(n), Some(&ack))
            .await
            .unwrap();
        assert_eq!(r.usage_settlement.get("operations"), 1);
        assert_eq!(r.usage_settlement.get("motion_setpoints"), count);
    }
}
pub mod approval;

pub fn verify_bundle(k: &Kit, path: &Path, expected: i32) {
    let verifier = std::env::var_os("TASK_RUNTIME_VERIFY")
        .map(PathBuf::from)
        .unwrap_or_else(|| fixtures().join("../target/debug/task-runtime-verify"));
    let trust = k.dir.path().join("keys.toml");
    fs::write(&trust, format!("audit = \"{}\"", hex::encode(public(3)))).unwrap();
    let history = k.dir.path().join("history.json");
    let profiles = ["motion","observe"].map(|kind| {
        let p: Value = serde_json::from_slice(&fixture(&format!("profiles/linux-aarch64-edge-{kind}-1.json"))).unwrap();
        json!({"profile_id":p["profile_id"],"profile_version":p["profile_version"],"profile_digest":p["profile_digest"],
            "intervals":[{"status":p["status"],"from":p["valid_from"],"until":p["expires_at"]}]})
    });
    fs::write(
        &history,
        json!({"schema_version":"1","profiles":profiles,"trust_sources":[]}).to_string(),
    )
    .unwrap();
    let output = std::process::Command::new(verifier)
        .arg(path)
        .args(["--at", "2026-10-31T12:00:00.100+00:00", "--json", "--trust"])
        .arg(trust)
        .arg("--history")
        .arg(history)
        .output()
        .unwrap();
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(output.status.code(), Some(expected), "{report}");
    assert_eq!(report["exit_status"], expected);
    if expected == 0 {
        for axis in ["chain", "signature", "key_trust", "schema"] {
            assert_eq!(report[axis]["result"], "valid", "{report}");
        }
        let dispatches = report["dispatches"].as_array().unwrap();
        assert_eq!(dispatches.len(), 1);
        for dispatch in dispatches {
            for axis in [
                "publisher_provenance",
                "local_acceptance",
                "withdrawal_status",
                "admission_evidence_validity",
                "lease_validity",
                "lifecycle_status",
                "overall",
            ] {
                assert_eq!(dispatch["at_dispatch"][axis]["result"], "valid", "{report}");
            }
        }
    }
}
