//! These scenarios run in the standalone daemon build with a loopback transport.
use super::*;
use crate::{ipc::*, tests::*};
use neuronedge_os_types::{ContainmentDisposition, SessionId, TaskId, TenantId};
use serde_json::{json, Value};
use std::{fs, path::Path, time::Duration};
use task_runtime_adapters::{
    fakes::target::Script, reference::policy::FilePolicySource, traits::PolicySource,
};
use task_runtime_runtime::{
    approval_hardware_challenge, grant_hardware_challenge, runtime::Principal,
};
use tokio::{net::UnixStream, time::timeout};

const AGENT: u32 = 1;
const AUDIT: u32 = 90004;
fn tenant() -> TenantId {
    TenantId::parse(ORG).unwrap()
}
fn task(n: u32) -> TaskId {
    TaskId::parse(task_id(n).as_str()).unwrap()
}
pub(super) fn roles(root: &Path) {
    let path = root.join("role-map.toml");
    let mut text = fs::read_to_string(&path).unwrap();
    text += &format!(
        r#"
[[entries]]
uid={AGENT}
roles=["harness_bridge"]
person_subject="local:operator-1"
org_ids=["{ORG}"]
[[entries]]
uid={AUDIT}
roles=["audit_consumer"]
org_ids=["{ORG}"]
[[entries]]
uid=90005
roles=["approver","issuer","runtime_administrator"]
person_subject="local:other"
org_ids=["org_00000000000000000000000000000002"]
"#
    );
    private(&path, text.as_bytes());
}
fn build(root: &Path, cfg: NeuronEdgeOsDaemonConfig) -> Arc<NeuronEdgeOsDaemon> {
    let egress = !cfg.bindings.is_empty();
    let target = cfg.settings.approval_scopes[&uid()].targets[0].clone();
    Arc::new(
        NeuronEdgeOsDaemon::build(cfg, |store, a, c| {
            let secrets = a.secrets.clone();
            configure_workflow(root, store, a, c, Script::Accept);
            roles(root);
            if egress {
                let path = root.join("policies").join(format!("{ORG}.json"));
                let mut policy: task_runtime_core::records::policy::PolicyRecord =
                    serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
                policy.rules[0].targets = vec![target];
                policy.policy_digest = policy.digest().unwrap();
                private(&path, &serde_json::to_vec(&policy).unwrap());
                a.secrets = secrets;
                c.action_credential_refs.clear();
                a.actions.clear();
                a.target_status.clear();
            }
        })
        .unwrap(),
    )
}
fn create(n: u32) -> DaemonRequest {
    DaemonRequest::TaskCreate {
        task_id: task_id(n).to_string(),
        org_id: ORG.into(),
        workflow_id: "change-review".into(),
        workflow_version: 1,
        input: serde_json::from_slice(&input_bytes(n)).unwrap(),
        context_refs: vec![],
        trigger_kind: "person".into(),
        trigger_ref: "person:operator-1".into(),
        retention_class: "default".into(),
    }
}
async fn ok(d: &NeuronEdgeOsDaemon, u: u32, r: DaemonRequest) -> ResponsePayload {
    let method = r.method();
    let reply = d.handle_request(u, r).await;
    assert!(
        matches!(reply, DaemonResponse::Ok { .. }),
        "{method} {reply:?}"
    );
    let DaemonResponse::Ok { payload } = reply else {
        unreachable!()
    };
    payload
}
fn open(n: u32) -> DaemonRequest {
    DaemonRequest::OpenSession {
        tenant_id: tenant(),
        task_id: task(n),
    }
}
pub(super) async fn mint(d: &NeuronEdgeOsDaemon, n: u32) -> SessionId {
    let ResponsePayload::SessionOpened { session_id, .. } = ok(d, AGENT, open(n)).await else {
        unreachable!()
    };
    session_id
}
async fn fresh(d: &NeuronEdgeOsDaemon, n: u32) -> SessionId {
    assert!(matches!(
        ok(d, 90001, create(n)).await,
        ResponsePayload::TaskCreated { .. }
    ));
    mint(d, n).await
}
fn contain(n: u32, s: &SessionId) -> DaemonRequest {
    DaemonRequest::ContainSession {
        tenant_id: tenant(),
        task_id: task(n),
        session_id: s.clone(),
        reason: "operator stop".into(),
    }
}
fn denied(r: DaemonResponse) {
    assert!(
        matches!(r,DaemonResponse::Err{code,message} if code=="request_denied" && message=="request denied")
    );
}
fn contained(r: DaemonResponse) -> ContainmentPayload {
    let DaemonResponse::Ok {
        payload: ResponsePayload::SessionContained(c),
    } = r
    else {
        unreachable!("{r:?}")
    };
    c
}
async fn grant(d: &NeuronEdgeOsDaemon, root: &Path, n: u32, count: u32, target: Option<String>) {
    let rt = d.runtime();
    let mut g = grant_request(n, n);
    if let Some(t) = target {
        g.targets = vec![t];
    }
    let policy = FilePolicySource {
        dir: root.join("policies"),
    }
    .current(&g.org_id)
    .await
    .unwrap();
    let (ledger, epoch) = rt.hardware_identity().unwrap();
    let key = format!("grant-{n}");
    let challenge =
        grant_hardware_challenge(&g, &policy.policy_digest, &ledger, &epoch, &key).unwrap();
    rt.issue_grant_with_hardware_key(
        &Principal { uid: 90002 },
        g,
        &key,
        &proof(8, "issue", challenge, count),
    )
    .await
    .unwrap();
}
async fn pending(
    d: &NeuronEdgeOsDaemon,
    root: &Path,
    n: u32,
    count: u32,
    target: Option<String>,
    approve: bool,
) -> (Id, Id) {
    ok(d, 90001, create(n)).await;
    grant(d, root, n, count, target).await;
    let rt = d.runtime();
    let started = rt
        .start_task(&Principal { uid: 90001 }, &task_id(n))
        .await
        .unwrap();
    started.run.abort();
    let _ = started.run.await;
    let a=rt.propose_action(&task_id(n),1,json!({"repository":"group/project","change_number":42,"head_revision":"0123456789abcdef0123456789abcdef01234567","merge_method":"squash"}),"merge_change",&format!("propose-{n}")).await.unwrap();
    let id = task_runtime_runtime::actions::approval_id_for(&a.attempt_id);
    if approve {
        let v = rt
            .get_approval_request(&Principal { uid: uid() }, &id)
            .await
            .unwrap();
        let (l, e) = rt.hardware_identity().unwrap();
        let expires = at(NOW).plus_seconds(60);
        let ch =
            approval_hardware_challenge(&v.core_digest, &id, &v.nonce, expires, &l, &e).unwrap();
        ok(
            d,
            uid(),
            DaemonRequest::Approve {
                expected_inspection_digest: None,
                approval_id: id.to_string(),
                nonce_echo: v.nonce,
                expires_at: expires.to_string(),
                request_idempotency_key: format!("approve-{n}"),
                hardware_assertion: proof(9, "approve", ch, count),
            },
        )
        .await;
    }
    (id, a.action_id)
}

#[tokio::test]
async fn dual_socket_authorization() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    for role in [
        "audit_consumer",
        "approver",
        "runtime_administrator",
        "issuer",
    ] {
        let cfg = config(root);
        private(
            &root.join("role-map.toml"),
            format!("[[entries]]\nuid={AGENT}\nroles=[\"harness_bridge\",\"{role}\"]\n").as_bytes(),
        );
        assert!(matches!(
            NeuronEdgeOsDaemon::start(cfg),
            Err(DaemonError::Denied)
        ));
    }
    let mut cfg = config(root);
    private(
        &root.join("role-map.toml"),
        format!("[[entries]]\nuid={AGENT}\nroles=[\"harness_bridge\"]\n").as_bytes(),
    );
    cfg.settings.operator_gid = None;
    assert!(matches!(
        NeuronEdgeOsDaemon::start(cfg),
        Err(DaemonError::Denied)
    ));
    let mut cfg = config(root);
    cfg.settings.operator_gid = Some(65533);
    cfg.settings.validate_roles().unwrap();
    cfg.settings.uid_groups.insert(AGENT, vec![65533]);
    assert!(matches!(
        NeuronEdgeOsDaemon::start(cfg),
        Err(DaemonError::Denied)
    ));
    let mut cfg = config(root);
    cfg.settings.operator_gid = Some(rustix::process::getegid().as_raw());
    private(
        &root.join("role-map.toml"),
        format!("[[entries]]\nuid={}\nroles=[\"harness_bridge\"]\n", uid()).as_bytes(),
    );
    assert!(matches!(
        NeuronEdgeOsDaemon::start(cfg),
        Err(DaemonError::Denied)
    ));
    let mut cfg = config(root);
    cfg.settings.operator_gid = Some(rustix::process::getegid().as_raw());
    private(&root.join("role-map.toml"), b"entries=[]\n");
    let d = build(root, cfg);
    let s = fresh(&d, 1).await;
    for req in [
        contain(1, &s),
        create(3),
        DaemonRequest::TaskStart {
            task_id: task_id(1).to_string(),
        },
    ] {
        denied(d.handle_request(90005, req).await);
    }
    denied(d.handle_request(uid(), contain(3, &s)).await);
    assert!(!d
        .egress_broker()
        .containment_fence()
        .is_fenced(&tenant(), Some(&task(1)), Some(&s)));
    let (approval, _) = pending(&d, root, 2, 1, None, false).await;
    for r in [
        contain(1, &s),
        DaemonRequest::CapabilityDisable {
            pack_id: "cap-1-a".into(),
        },
        DaemonRequest::ApprovalDeny {
            approval_id: approval.to_string(),
            nonce_echo: "wrong".into(),
            reason: None,
        },
        create(3),
    ] {
        denied(d.handle_request(AUDIT, r).await);
    }
    for r in [
        DaemonRequest::ApprovalList { org_id: ORG.into() },
        DaemonRequest::ApprovalInspect {
            approval_id: approval.to_string(),
        },
    ] {
        denied(d.handle_request(90005, r).await);
    }
    let op = root.join("op");
    let ag = root.join("ag");
    let server = DualSocketServer::bind(&op, &ag).unwrap();
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let job = tokio::spawn(server.serve(d.clone(), async {
        let _ = rx.await;
    }));
    denied(request(&ag, DaemonRequest::Status {}).await);
    denied(request(&op, open(3)).await);
    private(&root.join("role-map.toml"),format!("[[entries]]\nuid={}\nroles=[\"harness_bridge\"]\nperson_subject=\"local:operator-1\"\norg_ids=[\"{ORG}\"]\n",uid()).as_bytes());
    assert!(d.runtime().peer(&Principal { uid: uid() }).await.is_err());
    denied(request(&op, DaemonRequest::CapabilityList {}).await);
    for r in [
        DaemonRequest::CapabilityChallenge {
            pack_id: "unknown".into(),
        },
        DaemonRequest::ApprovalList { org_id: ORG.into() },
        contain(1, &s),
    ] {
        denied(request(&ag, r).await);
    }
    let mut raw = UnixStream::connect(&ag).await.unwrap();
    raw.write_all(b"bad\n").await.unwrap();
    let mut bytes = vec![];
    raw.read_to_end(&mut bytes).await.unwrap();
    denied(serde_json::from_slice(&bytes).unwrap());
    tx.send(()).unwrap();
    job.await.unwrap().unwrap();
    assert!(!op.exists() && !ag.exists());
}

fn with_lanes(mut daemon: NeuronEdgeOsDaemon) -> Arc<NeuronEdgeOsDaemon> {
    use neuronedge_os_lane_posix::{PosixLaneSupervisor, RevocationRegistry};
    use neuronedge_os_lane_wasm::*;
    daemon.inference_router = Some(Arc::new(InferenceRouter::new(
        Some(Arc::new(test_engine(Default::default()))),
        None,
        None,
    )));
    daemon.lane_a = Some(Arc::new(
        WasmLaneSupervisor::new(
            "/unused".into(),
            TrustRoots::new(),
            WasmLanePolicy {
                max_concurrent_executions: 2,
                max_concurrent_per_tenant: 2,
                max_revoked_sessions_per_tenant: 256,
                wasm_module_root: None,
                allowed_modules_by_tenant: Default::default(),
                limits: ExecutionLimits {
                    fuel: 1000,
                    memory_bytes: 65536,
                    output_bytes: 1024,
                    wall_ms: 1000,
                },
                max_host_calls: 1,
                max_host_call_bytes: 1024,
            },
        )
        .unwrap(),
    ));
    daemon.lane_b = Some(Arc::new(PosixLaneSupervisor {
        registry: Box::leak(Box::new(RevocationRegistry::new(256))),
        timeout: Duration::from_secs(10),
        max_output_bytes: 4096,
    }));
    Arc::new(daemon)
}

fn populate_local(d: &NeuronEdgeOsDaemon, s: &SessionId) {
    use neuronedge_os_types::{GrantId, TimestampMs};
    let engine = d.inference_router.as_ref().unwrap().local.as_ref().unwrap();
    engine
        .infer(&tenant(), AGENT, s, "Hello", 1, false, &false.into())
        .unwrap();
    assert!(engine.has_session(&tenant(), AGENT, s));
    d.issue_placeholder(
        SecretBindingMeta {
            tenant_id: tenant(),
            session_id: s.clone(),
            grant_id: GrantId::parse(&format!("grt_{:032x}", 1)).unwrap(),
            connector_id: "api".into(),
            operation_name: "send".into(),
            credential_slot: CredentialSlot::AuthorizationBearer,
            credential_scope: neuronedge_os_policy::CredentialScope::Reusable,
            credential_version: 1,
            expires_at_ms: TimestampMs::new(4_000_000_000_000).unwrap(),
        },
        None,
    )
    .unwrap();
    assert_eq!(resident_placeholders(d.secret_vault()), 1);
}
struct Live {
    a: tokio::task::JoinHandle<()>,
    b: Arc<neuronedge_os_lane_posix::Execution>,
}
impl Live {
    fn start(d: &NeuronEdgeOsDaemon, s: &SessionId) -> Self {
        populate_local(d, s);
        let a = d
            .lane_a
            .as_ref()
            .unwrap()
            .hold_registration(tenant(), s.clone());
        let b = d
            .lane_b
            .as_ref()
            .unwrap()
            .registry
            .register_test_execution(tenant(), s.clone())
            .unwrap();
        assert!(!a.is_finished() && b.check().is_ok() && b.dir().exists());
        Self { a, b }
    }
    async fn assert_drained(self, d: &NeuronEdgeOsDaemon, s: &SessionId) {
        timeout(Duration::from_secs(1), self.a)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(d.lane_a.as_ref().unwrap().revoked_count(&tenant()), 2);
        assert!(self.b.check().is_err() && !self.b.dir().exists());
        assert_eq!(resident_placeholders(d.secret_vault()), 0);
        assert!(!d
            .inference_router
            .as_ref()
            .unwrap()
            .local
            .as_ref()
            .unwrap()
            .has_session(&tenant(), AGENT, s));
    }
}

#[tokio::test]
async fn clean_close_preserves_capacity() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let d = with_lanes(Arc::try_unwrap(build(root, config(root))).unwrap());
    ok(&d, 90001, create(1)).await;
    let fence = d.egress_broker().containment_fence();
    for n in 0..301 {
        let s = mint(&d, 1).await;
        if n == 0 {
            populate_local(&d, &s);
            let busy = d.admit_lane_b(&tenant(), &s).unwrap();
            denied(
                d.handle_request(
                    AGENT,
                    DaemonRequest::CloseSession {
                        tenant_id: tenant(),
                        session_id: s.clone(),
                    },
                )
                .await,
            );
            drop(busy);
        }
        ok(
            &d,
            AGENT,
            DaemonRequest::CloseSession {
                tenant_id: tenant(),
                session_id: s.clone(),
            },
        )
        .await;
        assert!(
            !fence.is_globally_halted() && !fence.is_fenced(&tenant(), Some(&task(1)), Some(&s))
        );
        if n == 0 {
            denied(
                d.handle_request(
                    AGENT,
                    DaemonRequest::CloseSession {
                        tenant_id: tenant(),
                        session_id: s.clone(),
                    },
                )
                .await,
            );
        }
        assert_eq!(d.session_counts(), (0, 0, 0));
        assert_eq!(d.lane_a.as_ref().unwrap().revoked_count(&tenant()), 0);
        assert_eq!(resident_placeholders(d.secret_vault()), 0);
        assert_eq!(
            d.inference_router
                .as_ref()
                .unwrap()
                .local
                .as_ref()
                .unwrap()
                .status()
                .active_sessions,
            0
        );
    }
    assert!(d
        .runtime()
        .list_session_tombstones()
        .await
        .unwrap()
        .is_empty());
}

#[tokio::test]
async fn lane_cleanup_failure_reports_draining() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let d = with_lanes(Arc::try_unwrap(build(root, config(root))).unwrap());
    let s = fresh(&d, 1).await;
    let live = Live::start(&d, &s);
    // A file in place of the scratch directory makes remove_dir_all fail.
    fs::remove_dir(live.b.dir()).unwrap();
    fs::write(live.b.dir(), b"blocked").unwrap();
    let server = UnixSocketServer::bind(&root.join("ipc"), false).unwrap();
    tokio::spawn(server.serve(d.clone(), std::future::pending()));
    let c = cli(
        root,
        &[
            "contain",
            "--tenant",
            ORG,
            "--task",
            task(1).as_str(),
            "--session",
            s.as_str(),
            "--reason",
            "stop",
        ],
        1,
    )
    .await;
    assert_eq!(c["disposition"], "draining");
    assert_eq!(c["tombstone_committed"], true);
    let failed: Vec<_> = c["subsystems"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| r["success"] == false)
        .map(|r| r["subsystem"].as_str().unwrap())
        .collect();
    assert_eq!(failed, ["lane_b"]);
    fs::remove_file(live.b.dir()).unwrap();
    live.assert_drained(&d, &s).await;
}

#[tokio::test]
async fn motion_ownership_survives_clean_close() {
    let dir = tempfile::tempdir().unwrap();
    let (d, s, receiver) = motion::active(dir.path()).await;
    ok(
        &d,
        AGENT,
        DaemonRequest::CloseSession {
            tenant_id: tenant(),
            session_id: s,
        },
    )
    .await;
    assert_eq!(d.session_counts(), (0, 0, 0));
    let foreign = TenantId::parse("org_00000000000000000000000000000002").unwrap();
    denied(
        d.handle_request(
            90005,
            DaemonRequest::ContainSession {
                tenant_id: foreign,
                task_id: task(1),
                session_id: SessionId::parse(&format!("sess_{:032x}", 77)).unwrap(),
                reason: "stop".into(),
            },
        )
        .await,
    );
    assert!(!receiver.stopped.load(std::sync::atomic::Ordering::Acquire));
    let next = mint(&d, 1).await;
    assert!(contained(d.handle_request(uid(), contain(1, &next)).await).tombstone_committed);
    assert!(receiver.stopped.load(std::sync::atomic::Ordering::Acquire));
}

#[tokio::test]
async fn unreadable_session_store_still_drains() {
    let dir = tempfile::tempdir().unwrap();
    let (d, s, receiver) = motion::active(dir.path()).await;
    let live = Live::start(&d, &s);
    let db = rusqlite::Connection::open(dir.path().join("state/store.db")).unwrap();
    let table:String = db.query_row("SELECT name FROM sqlite_schema WHERE type='table' AND sql LIKE '%closed_cleanly_at_ms%'", [], |row| row.get(0)).unwrap();
    assert!(table.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'));
    db.execute_batch(&format!(
        "ALTER TABLE {table} RENAME TO unavailable_sessions"
    ))
    .unwrap();
    assert!(d.reader.read(|tx| tx.get_session(&s)).is_err());
    let c = contained(d.handle_request(uid(), contain(1, &s)).await);
    assert!(receiver.stopped.load(std::sync::atomic::Ordering::Acquire));
    assert!(!c.tombstone_committed && !c.checkpoint_confirmed);
    assert_eq!(c.disposition, ContainmentDisposition::Draining);
    assert!(d.egress_broker().containment_fence().is_globally_halted());
    live.assert_drained(&d, &s).await;
}

#[tokio::test]
async fn emergency_drain() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let (d, s, receiver) = motion::active(root).await;
    let live = Live::start(&d, &s);
    let mut held = vec![];
    let op = root.join("authority-operator.sock");
    for (plane, path, count) in [
        (SocketPlane::Agent, root.join("authority-agent.sock"), 32),
        (SocketPlane::Operator, op.clone(), 16),
    ] {
        let mut server = UnixSocketServer::bind_plane(&path, plane, true).unwrap();
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let mut peers: std::collections::VecDeque<_> = (0..count).map(|n| 20000 + n / 8).collect();
        if plane == SocketPlane::Operator {
            peers.extend([AUDIT, 90002].into_iter().cycle().take(16));
        }
        server.test_slots = Some((peers, tx));
        tokio::spawn(server.serve(d.clone(), std::future::pending()));
        for _ in 0..count {
            held.push(UnixStream::connect(&path).await.unwrap());
            assert_eq!(rx.recv().await, Some(true));
        }
        if plane == SocketPlane::Operator {
            for _ in 0..16 {
                let mut flood = UnixStream::connect(&path).await.unwrap();
                assert_eq!(
                    timeout(Duration::from_millis(500), flood.read(&mut [0]))
                        .await
                        .unwrap()
                        .unwrap(),
                    0
                );
                assert!(rx.try_recv().is_err());
            }
            let start = std::time::Instant::now();
            let mut idle = UnixStream::connect(&path).await.unwrap();
            assert_eq!(rx.recv().await, Some(false));
            let (reply, elapsed) = tokio::join!(
                timeout(Duration::from_secs(2), request(&op, contain(1, &s))),
                async {
                    assert_eq!(
                        timeout(Duration::from_secs(1), idle.read(&mut [0]))
                            .await
                            .unwrap()
                            .unwrap(),
                        0
                    );
                    start.elapsed()
                }
            );
            assert_eq!(rx.recv().await, Some(false));
            assert!(
                (Duration::from_millis(45)..Duration::from_millis(250)).contains(&elapsed),
                "{elapsed:?}"
            );
            let c = contained(reply.unwrap());
            assert!(receiver.stopped.load(std::sync::atomic::Ordering::Acquire));
            assert_eq!(c.disposition, ContainmentDisposition::Contained, "{c:?}");
            assert!(
                c.tombstone_committed
                    && c.checkpoint_confirmed
                    && c.subsystems.len() == 9
                    && c.subsystems.iter().all(|s| s.configured && s.success)
            );
        }
    }
    live.assert_drained(&d, &s).await;
    drop(held);
}

#[tokio::test]
async fn sqlite_busy_still_stops_and_drains() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let (d, s, receiver) = motion::active(root).await;
    let live = Live::start(&d, &s);
    let db = rusqlite::Connection::open(root.join("state/store.db")).unwrap();
    db.execute_batch("BEGIN EXCLUSIVE").unwrap();
    let c = contained(d.handle_request(uid(), contain(1, &s)).await);
    db.execute_batch("ROLLBACK").unwrap();
    assert!(receiver.stopped.load(std::sync::atomic::Ordering::Acquire));
    assert_eq!(c.disposition, ContainmentDisposition::Draining);
    assert!(!c.tombstone_committed && !c.checkpoint_confirmed);
    assert!(c
        .subsystems
        .iter()
        .filter(|r| r.subsystem != "runtime")
        .all(|r| r.configured && r.success));
    live.assert_drained(&d, &s).await;
    let f = d.egress_broker().containment_fence();
    assert!(f.is_globally_halted());
    assert!(f
        .try_acquire_send_guard(&tenant(), Some(&task(99)), None)
        .is_err());
}

#[tokio::test]
async fn crash_and_restore() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let d = build(root, config(root));
    let old = fresh(&d, 1).await;
    let clean = fresh(&d, 2).await;
    let close = |s| DaemonRequest::CloseSession {
        tenant_id: tenant(),
        session_id: s,
    };
    ok(&d, AGENT, close(clean)).await;
    let backup = root.join("backup");
    d.runtime()
        .backup(&Principal { uid: uid() }, &backup)
        .await
        .unwrap();
    drop(d);
    let d = NeuronEdgeOsDaemon::start(config(root)).unwrap();
    assert!(d
        .egress_broker()
        .containment_fence()
        .is_fenced(&tenant(), Some(&task(1)), Some(&old)));
    denied(d.handle_request(AGENT, close(old)).await);
    denied(d.handle_request(AGENT, open(1)).await);
    assert!(d
        .reader
        .read(|tx| tx.require_task_execution(&task_id(1)))
        .is_err());
    let next = mint(&d, 2).await;
    ok(&d, AGENT, close(next)).await;
    drop(d);
    task_runtime_runtime::restore::restore_state(&backup, &root.join("state")).unwrap();
    let d = NeuronEdgeOsDaemon::build(config(root), |_, a, c| {
        install_workflow(root, a, c, Script::Accept);
    })
    .unwrap();
    denied(d.handle_request(AGENT, open(2)).await);
    assert!(d
        .reader
        .read(|tx| tx.require_task_execution(&task_id(2)))
        .is_err());
    ok(&d, 90001, create(3)).await;
    grant(&d, root, 3, 1, None).await;
    assert!(matches!(
        ok(
            &d,
            90001,
            DaemonRequest::TaskStart {
                task_id: task_id(3).to_string()
            }
        )
        .await,
        ResponsePayload::TaskStarted { .. }
    ));
}

async fn cli(root: &Path, args: &[&str], exit: i32) -> Value {
    let mut cmd = std::process::Command::new(std::env::var_os("NEURONEDGE_OS_TEST_CLI").unwrap());
    cmd.current_dir(root).args(args).arg("--json");
    if !matches!(args[0],"verify-receipt"|"replay") {
        cmd.args([
            "--socket",
            "ipc",
            "--expected-daemon-uid",
            &uid().to_string(),
        ]);
    }
    let out = tokio::task::spawn_blocking(move || cmd.output().unwrap())
        .await
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(exit),
        "{args:?} {} {}",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    serde_json::from_slice(if exit == 64 { &out.stderr } else { &out.stdout }).unwrap()
}
#[tokio::test]
async fn signed_operator_evidence() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let d = build(root, config(root));
    d.capability_host()
        .register(manifest(1, false), b"artifact", true, true, true)
        .unwrap();
    let server = UnixSocketServer::bind(&root.join("ipc"), false).unwrap();
    let job = tokio::spawn(server.serve(d.clone(), std::future::pending()));
    let (first, _) = pending(&d, root, 1, 1, None, false).await;
    let first = first.to_string();
    let list = cli(root, &["approval", "list", "--org-id", ORG], 0).await;
    assert_eq!(list["approvals"][0]["approval_id"], first);
    let inspect = cli(root, &["approval", "inspect", "--approval-id", &first], 0).await;
    assert!(inspect["canonical_action"]["parameters"].is_object());
    private(
        &root.join("nonce"),
        inspect["nonce"].as_str().unwrap().as_bytes(),
    );
    private(&root.join("wrong"), b"wrong");
    let digest = inspect["canonical_digest"].as_str().unwrap();
    for (flag, nonce, digest, exit) in [
        ("--nonce-file", "nonce", "wrong", 1),
        ("--nonce-file", "wrong", digest, 1),
        ("--nonce", "inline", digest, 64),
    ] {
        let result = cli(
            root,
            &[
                "approval",
                "approve",
                "--approval-id",
                &first,
                "--digest",
                digest,
                flag,
                nonce,
                "--idempotency-key",
                "key",
                "--expires-at",
                "2027-01-01T00:00:00Z",
                "--assertion-file",
                "unused",
            ],
            exit,
        )
        .await;
        if exit == 1 {
            assert!(result.to_string().contains("stale_inspection"), "{result}");
        }
    }
    cli(
        root,
        &[
            "approval",
            "deny",
            "--approval-id",
            &first,
            "--nonce-file",
            "nonce",
        ],
        0,
    )
    .await;
    let challenge = cli(
        root,
        &["capability", "challenge", "--pack-id", "cap-1-a"],
        0,
    )
    .await;
    assert!(challenge["expires_at_ms"].is_u64());
    let s = fresh(&d, 2).await;
    let c = cli(
        root,
        &[
            "contain",
            "--tenant",
            ORG,
            "--task",
            task(2).as_str(),
            "--session",
            s.as_str(),
            "--reason",
            "stop",
        ],
        0,
    )
    .await;
    assert_eq!(c["checkpoint_confirmed"], true);
    for entry in c["subsystems"].as_array().unwrap() {
        let name = entry["subsystem"].as_str().unwrap();
        assert_eq!(
            entry["configured"],
            name == "runtime" || name.starts_with("vault")
        );
    }
    assert!(
        matches!(d.handle_request(90001, DaemonRequest::TaskStart { task_id: task_id(2).to_string() }).await,
        DaemonResponse::Err { code, .. } if code == "session_contained")
    );
    let page = |after_seq, snapshot_head_seq, limit| DaemonRequest::ExportReceipts {
        after_seq,
        snapshot_head_seq,
        limit,
        auditor_nonce_hex: Some("ab".repeat(32)),
    };
    let ResponsePayload::ReceiptExport(first_page) = ok(&d, uid(), page(None, None, Some(1))).await
    else {
        unreachable!()
    };
    assert!(first_page.has_more);
    assert_eq!(first_page.entries.len(), 1);
    let (_, action) = pending(&d, root, 3, 2, None, true).await;
    let s = fresh(&d, 4).await;
    let sibling = task_id(3);
    let (response, dispatch) = tokio::join!(
        d.handle_request(uid(), contain(4, &s)),
        d.runtime().dispatch(&sibling, &action)
    );
    assert!(contained(response).checkpoint_confirmed);
    assert!(dispatch.is_ok(), "{dispatch:?}");
    let pin = first_page.snapshot_head_seq.unwrap();
    let ResponsePayload::ReceiptExport(rest) = ok(&d, uid(), page(Some(1), Some(pin), None)).await
    else {
        unreachable!()
    };
    assert_eq!(rest.snapshot_head_hash, first_page.snapshot_head_hash);
    assert_eq!(rest.snapshot_head_seq, Some(pin));
    assert_eq!(
        rest.entries.iter().map(|e| e.seq).collect::<Vec<_>>(),
        (2..=pin).collect::<Vec<_>>()
    );
    assert!(!rest.has_more);
    // The concurrent dispatch may finish before the containment checkpoint.
    // Append a later dispatch to exercise strict suffix handling deterministically.
    let (_, later) = pending(&d, root, 5, 3, None, true).await;
    d.runtime().dispatch(&task_id(5), &later).await.unwrap();
    let export = cli(root, &["receipt", "export", "--out", "bundle"], 0).await;
    assert!(export["total_entries"].as_u64().unwrap() > pin);
    let nonce = export["auditor_nonce"].as_str().unwrap();
    assert_eq!(nonce.len(), 64);
    let mut bundle: Value =
        serde_json::from_slice(&fs::read(root.join("bundle")).unwrap()).unwrap();
    assert!(bundle["entries"]
        .as_array()
        .unwrap()
        .iter()
        .any(|e| e["kind"] == "dispatch_started"));
    assert!(bundle["entries"]
        .as_array()
        .unwrap()
        .iter()
        .any(|e| e["defense"]["kind"] == "session_contained"));
    let (l, e) = d.runtime().hardware_identity().unwrap();
    let pin = json!({"ledger_id":l,"database_epoch":e,"writer_key_id":"writer","writer_public_key_hex":hex::encode(d.writer.1),"checkpoint_key_id":"checkpoint","checkpoint_public_key_hex":hex::encode(d.checkpoint.1),"min_confirmed_seq":1});
    private(&root.join("pin"), &serde_json::to_vec(&pin).unwrap());
    let verify = [
        "verify-receipt",
        "--bundle",
        "bundle",
        "--trust-anchor",
        "pin",
        "--expected-nonce",
        nonce,
    ];
    let report = cli(root, &verify, 3).await;
    assert_eq!(report["nonce_checked"], true);
    assert_eq!(
        report["trust_anchor_sha256"],
        hex::encode(FipsHasher.sha256(&fs::read(root.join("pin")).unwrap()))
    );
    cli(root, &[&verify[..], &["--allow-unconfirmed"]].concat(), 0).await;
    cli(root, &verify[..5], 2).await;
    let unchecked = cli(
        root,
        &[&verify[..5], &["--allow-unverified-nonce"]].concat(),
        3,
    )
    .await;
    assert_eq!(unchecked["nonce_checked"], false);
    let bad = "00".repeat(32);
    cli(root, &[&verify[..6], &[bad.as_str()]].concat(), 2).await;
    let rows = bundle["entries"].as_array_mut().unwrap();
    rows.pop();
    bundle["total_entries"] = json!(rows.len());
    private(&root.join("bundle"), &serde_json::to_vec(&bundle).unwrap());
    cli(root, &verify, 2).await;
    job.abort();
    let _ = job.await;
    drop(d);
    assert!(NeuronEdgeOsDaemon::start(config(root)).is_ok());
}

#[tokio::test]
async fn atomic_dispatch() {
    use neuronedge_os_oips::*;
    struct Verify;
    impl AttestationVerifier for Verify {
        fn verify(&self, _: &[u8; 32], _: &[u8]) -> bool {
            false
        }
    }
    for send_first in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let mut cfg = config(root);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let port = addr.port();
        let host = "changes.example.com";
        let route = "/group/project/42";
        let operation = "merge";
        let cert = rcgen::generate_simple_self_signed(vec![host.into()]).unwrap();
        let pin = FipsHasher.sha256(&cert.key_pair.public_key_der());
        let server = tokio_rustls::TlsAcceptor::from(Arc::new(
            server_config(
                FipsPolicy::BestEffort,
                vec![cert.cert.der().clone()],
                &SecretBytes::new(cert.key_pair.serialize_der()),
            )
            .unwrap(),
        ));
        cfg.tls_roots.add(cert.cert.der().clone()).unwrap();
        cfg.connectors = ConnectorRegistry::new([ConnectorSpec {
            connector_id: "forge".into(),
            canonical_host: host.into(),
            port,
            recipient_trust: neuronedge_os_policy::RecipientTrust::Trusted,
            attested_identity: None,
            allowed_operations: [(
                operation.into(),
                OperationSpec {
                    method: HttpMethod::Post,
                    route_pattern: route.into(),
                    credential_slot: None,
                    allowed_request_headers: Default::default(),
                    max_request_bytes: 1024,
                    max_response_bytes: 128,
                    allowed_response_fields: Default::default(),
                    tls_pins: SpkiPinSet::new(vec![pin]).unwrap(),
                },
            )]
            .into(),
        }])
        .unwrap();
        cfg.test_transport = Some(daemon::TestTransport {
            addr,
            connect: loopback,
            clock: |vault| set_clock(vault, Arc::new(Clock)),
        });
        for scope in cfg.settings.approval_scopes.values_mut() {
            scope.methods = vec![operation.into()];
            scope.targets = vec![format!("https://{host}:{port}{route}")];
        }
        cfg.bind_egress(
            "forge".into(),
            Arc::new(Resolver(
                port,
                MergeChange::new(
                    MergeChangeConfig {
                        origin: Origin::parse("https://changes.example.com").unwrap(),
                        merge_methods: vec!["squash".into()],
                        timeout_ms: 10000,
                        credential_ref: "unused".into(),
                    },
                    None,
                )
                .unwrap(),
                false,
            )),
            vec![],
        );

        let relay = Arc::new(
            AttestedInferenceRelay::new(
                [],
                CustodyPolicy {
                    remote_rules: vec![],
                },
                Arc::new(Verify),
                Arc::new(SystemClock),
                FipsPolicy::BestEffort,
                rustls::RootCertStore::empty(),
            )
            .unwrap(),
        );
        cfg.inference_router = Some(Arc::new(InferenceRouter::new(None, Some(relay), None)));
        let d = build(root, cfg);
        let f = d.egress_broker().containment_fence();
        let relay = d
            .inference_router
            .as_ref()
            .unwrap()
            .remote_relay
            .as_ref()
            .unwrap();
        assert!(Arc::ptr_eq(&f, &relay.containment_fence()));
        let (_, action) = pending(
            &d,
            root,
            1,
            1,
            Some(format!("https://{host}:{port}{route}")),
            true,
        )
        .await;
        let s = mint(&d, 1).await;
        let dispatch = tokio::spawn({
            let d = d.clone();
            async move { d.runtime().dispatch(&task_id(1), &action).await }
        });
        let tcp = timeout(Duration::from_secs(3), listener.accept())
            .await
            .unwrap()
            .unwrap()
            .0;
        if send_first {
            let mut stream = server.accept(tcp).await.unwrap();
            let mut prefix = [0; 4];
            stream.read_exact(&mut prefix).await.unwrap();
            assert_eq!(&prefix, b"POST");
            let c = contained(d.handle_request(uid(), contain(1, &s)).await);
            assert_eq!(c.in_flight_sends, 1);
            assert_eq!(c.disposition, ContainmentDisposition::Draining);
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")
                .await
                .unwrap();
            stream.flush().await.unwrap();
            let _ = dispatch.await.unwrap();
            assert_eq!(f.in_flight_sends(&tenant(), Some(&task(1)), Some(&s)), 0);
            let done = contained(d.handle_request(uid(), contain(1, &s)).await);
            assert_eq!(
                done.disposition,
                ContainmentDisposition::Contained,
                "{done:?}"
            );
        } else {
            let c = contained(d.handle_request(uid(), contain(1, &s)).await);
            assert_eq!(c.in_flight_sends, 0);
            let mut stream = server.accept(tcp).await.unwrap();
            let mut bytes = Vec::new();
            let _ = stream.read_to_end(&mut bytes).await;
            assert!(bytes.is_empty());
            let _ = dispatch.await.unwrap();
        }
        let hash = |b| neuronedge_os_types::Sha256Digest::from_bytes([b; 32]);
        let request = RemoteInferenceRequest {
            tenant_id: tenant(),
            session_id: s.clone(),
            data_class: neuronedge_os_types::DataClass::Confidential,
            placement_input: PlacementInput {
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
                data_class: neuronedge_os_types::DataClass::Confidential,
                floor_bps: 8000,
                now_ms: Clock.now_ms().unwrap(),
                fresh_nonce: hash(3),
            },
            prompt: zeroize::Zeroizing::new("hello".into()),
            max_new_tokens: 4,
            target_endpoint_id: None,
        };
        assert!(relay
            .containment_fence()
            .is_fenced(&tenant(), None, Some(&s)));
        assert!(matches!(
            relay
                .execute_remote_inference(&request, &Default::default())
                .await,
            Err(EgressError::RequestDenied)
        ));
        f.halt_all_dispatch();
        assert!(relay
            .containment_fence()
            .try_acquire_send_guard(&tenant(), Some(&task(8)), None)
            .is_err());
    }
}

#[path = "../../../neuronedge-osd/tests/support/relay.rs"]
mod relay;

mod motion {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use task_runtime_core::{
        ed25519::SigningKey,
        motion::*,
        records::grant::{BudgetValue, BudgetValues},
    };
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

    pub(super) struct Receiver {
        pub(super) stopped: AtomicBool,
        daemon: std::sync::Weak<NeuronEdgeOsDaemon>,
        session: SessionId,
    }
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
        fn stop(&self, c: &SignedEnvelope<SignedMotionCommandV1>) {
            if !self.stopped.swap(true, Ordering::AcqRel) {
                assert_eq!(c.payload.stop_reason, Some(StopReason::Cancelled));
                let d = self.daemon.upgrade().unwrap();
                assert!(d.egress_broker().containment_fence().is_fenced(
                    &tenant(),
                    Some(&task(1)),
                    Some(&self.session)
                ));
                assert!(d
                    .reader
                    .read(|tx| tx.list_session_tombstones())
                    .unwrap()
                    .is_empty());
            }
        }
    }
    pub(super) async fn active(root: &Path) -> (Arc<NeuronEdgeOsDaemon>, SessionId, Arc<Receiver>) {
        configured(root, config(root)).await
    }
    pub(super) async fn configured(
        root: &Path,
        mut cfg: NeuronEdgeOsDaemonConfig,
    ) -> (Arc<NeuronEdgeOsDaemon>, SessionId, Arc<Receiver>) {
        cfg.pinned_sim_actuators.insert("bot".into(), pins());
        let method = "motion_envelope.patrol_velocity_envelope";
        let target = "motion://bot/robots/bot/cmd_vel";
        let d=with_lanes(NeuronEdgeOsDaemon::build(cfg,|store,a,c|{
configure_workflow(root,store,a,c,Script::Accept);roles(root);
let profile="prof_00000000000000000000000000000004";
accept_profile(root,store,profile,"profiles/linux-aarch64-edge-motion-1.json",2);
c.workflow_profiles.insert(EDGE_MOTION_WORKFLOW.into(),(id(profile),"1.0.0".into()));
c.workflows.push(serde_json::from_slice(&fs::read(fixture(&format!("workflows/{EDGE_MOTION_WORKFLOW}-1.json"))).unwrap()).unwrap());
let path=root.join("policies").join(format!("{ORG}.json"));
let mut policy:task_runtime_core::records::policy::PolicyRecord=serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
policy.rules.push(serde_json::from_value(json!({"rule_id":"motion","adapter_id":EDGE_MOTION_ADAPTER,"methods":[method],"targets":[target],"approval":"not_required","budget_mode":"hard_cap","retry_reuses_approval":false})).unwrap());
policy.policy_digest=policy.digest().unwrap();private(&path,&serde_json::to_vec(&policy).unwrap());
}).unwrap());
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
        let session = mint(&d, 1).await;
        let receiver = Arc::new(Receiver {
            daemon: Arc::downgrade(&d),
            session: session.clone(),
            stopped: AtomicBool::new(false),
        });
        let a = rt
            .propose_action(&task_id(1), 1, action(), EDGE_MOTION_ADAPTER, "motion")
            .await
            .unwrap();
        use task_runtime_runtime::motion::MotionActivationGate;
        assert!(host.live_gate().is_motion_active());
        assert!(host.pending.begin(Some(&task(1))));
        assert!(!host.live_gate().is_motion_active());
        assert!(matches!(
            host.open_motion_envelope(&task_id(1), &a.action_id, receiver.clone(), key(1))
                .await,
            Err(DaemonError::Denied)
        ));
        host.pending.committed(&task(1)).unwrap();
        assert!(host.live_gate().is_motion_active());
        host.open_motion_envelope(&task_id(1), &a.action_id, receiver.clone(), key(1))
            .await
            .unwrap();
        (d, session, receiver)
    }
}

#[path = "taint.rs"]
mod taint;

#[cfg(sinkhole_scenarios)]
mod sinkhole;
