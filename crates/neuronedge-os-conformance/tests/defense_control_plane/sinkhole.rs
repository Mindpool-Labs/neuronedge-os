//! Real runtime, private pack installation and checkpoint storage.
use super::*;
use neuronedge_os_types::{
    CapabilityAbiVersion, CapabilityPackId, CapabilityPackManifest, CapabilityRiskClass, DataClass,
    DefensePolicyV1, Sha256Digest, SinkholeBoundsV1, SinkholeCloseReason as Close,
    WorkspaceStorageId,
};
use std::os::unix::fs::PermissionsExt;
use task_runtime_core::ed25519::{Signer, SigningKey};
const PACK: &str = "cap-defense-honeypot";
pub(super) fn settings(root: &Path) -> NeuronEdgeOsDaemonConfig {
    let _ = config(root);
    let mut v: Value = serde_json::from_slice(&fs::read(root.join("config")).unwrap()).unwrap();
    for n in ["forensics", "external"] {
        let path = root.join(n);
        fs::create_dir_all(&path).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    }
    v["checkpoint_path"] = json!(root.join("external/anchor"));
    v["forensic_dir"] = json!(root.join("forensics").canonicalize().unwrap());
    v["max_per_tenant_sinkholes"] = json!(2);
    v["max_concurrent_sinkholes"] = json!(2);
    v["max_total_forensic_bytes"] = json!(3145728);
    if cfg!(target_os = "linux") {
        v["supplementary_gids"] = json!(fs::read_to_string("/proc/self/status")
            .unwrap()
            .lines()
            .find_map(|l| l.strip_prefix("Groups:"))
            .unwrap()
            .split_whitespace()
            .map(|s| s.parse::<u32>().unwrap())
            .collect::<Vec<_>>());
    }
    let path =
        Path::new(&std::env::var_os("TEST_PACK_DIR").unwrap()).join("neuronedge-os-honeypot");
    let digest = Sha256Digest::from_bytes(FipsHasher.sha256(&fs::read(&path).unwrap()));
    let manifest = CapabilityPackManifest::new(
        CapabilityPackId::parse(PACK).unwrap(),
        "1.0.0".into(),
        CapabilityAbiVersion { major: 1, minor: 0 },
        CapabilityRiskClass::SideEffecting,
        digest,
        "customer".into(),
        "00".repeat(64),
    )
    .unwrap();
    let sig = SigningKey::from_bytes(&[7; 32]).sign(&manifest.signing_bytes().unwrap());
    v["packs"] = json!([{"pack_id":PACK,"version":"1.0.0","abi_major":1,"abi_minor":0,"risk_class":"side_effecting","binary_sha256":digest.to_oags_string(),"signer_key_id":"customer","signature_hex":hex::encode(sig.to_bytes()),"artifact":path,"entitled":true,"console_enabled":true,"local_allowed":true}]);
    NeuronEdgeOsDaemonConfig::from_json(&serde_json::to_vec(&v).unwrap()).unwrap()
}
fn enabled(root: &Path) -> Arc<NeuronEdgeOsDaemon> {
    let d = build(root, settings(root));
    enable(&d);
    d
}
pub(super) fn enable(d: &NeuronEdgeOsDaemon) {
    let host = d.capability_host();
    let _ = host.challenge(PACK).unwrap().0;
    assert!(host.enable(PACK, None).is_err());
    let c = host.challenge(PACK).unwrap().0;
    host.enable(PACK, Some(&proof(9, "approve", c, 1))).unwrap();
}
fn installed(root: &Path) -> Arc<NeuronEdgeOsDaemon> {
    let d = enabled(root);
    d.set_sinkhole_harness(0, false, false);
    d
}
fn engage(n: u32, s: &SessionId) -> DaemonRequest {
    DaemonRequest::EngageSinkhole {
        tenant_id: tenant(),
        task_id: task(n),
        session_id: s.clone(),
        reason: "observe".into(),
        bounds: None,
        fallback_hard_kill: None,
    }
}
fn infer(s: &SessionId) -> DaemonRequest {
    DaemonRequest::Infer {
        tenant_id: tenant(),
        session_id: s.clone(),
        data_class: DataClass::Public,
        prompt: "test\u{202e}text".into(),
        max_new_tokens: 8,
        close_session: false,
    }
}
fn export(s: &SessionId) -> DaemonRequest {
    DaemonRequest::ExportSinkholeCapture {
        tenant_id: tenant(),
        session_id: s.clone(),
    }
}
fn escalate(n: u32, s: &SessionId) -> DaemonRequest {
    DaemonRequest::EscalateSinkhole {
        tenant_id: tenant(),
        task_id: task(n),
        session_id: s.clone(),
        reason: "stop".into(),
    }
}
pub(super) async fn observe(d: &NeuronEdgeOsDaemon, n: u32, s: &SessionId, b: SinkholeBoundsV1) {
    let mut r = engage(n, s);
    if let DaemonRequest::EngageSinkhole { bounds, .. } = &mut r {
        *bounds = Some(b)
    }
    let p = ok(d, uid(), r).await;
    assert!(
        matches!(&p,ResponsePayload::SinkholeEngaged(p) if !p.escalated_to_hard_kill&&!p.session_still_active),
        "{p:?}"
    );
    assert!(d
        .egress_broker()
        .containment_fence()
        .is_fenced(&tenant(), Some(&task(n)), Some(s)));
    assert!(d
        .reader
        .read(|tx| tx.require_task_execution(&task_id(n)))
        .is_err());
}
#[tokio::test]
async fn authority_and_fallback() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let d = build(root, settings(root));
    let s = fresh(&d, 1).await;
    for r in [
        engage(1, &s),
        DaemonRequest::SinkholeStatus {
            tenant_id: tenant(),
            session_id: None,
        },
        export(&s),
        escalate(1, &s),
    ] {
        for (plane, user) in [
            (SocketPlane::Agent, AGENT),
            (SocketPlane::Agent, uid()),
            (SocketPlane::Operator, AUDIT),
            (SocketPlane::Operator, 90005),
        ] {
            denied(d.handle_request_on_plane(plane, user, r.clone()).await)
        }
    }
    let server = UnixSocketServer::bind(&root.join("ipc"), false).unwrap();
    let job = tokio::spawn(server.serve(d.clone(), std::future::pending()));
    let response = cli(
        root,
        &[
            "defense",
            "sinkhole",
            "engage",
            "--tenant-id",
            ORG,
            "--task-id",
            task(1).as_str(),
            "--session-id",
            s.as_str(),
            "--reason",
            "test",
            "--no-fallback-hard-kill",
        ],
        1,
    )
    .await;
    assert_eq!(response["session_still_active"], true);
    assert!(!d.runtime().has_session_tombstone(&s).await.unwrap());
    assert!(
        matches!(ok(&d,uid(),engage(1,&s)).await,ResponsePayload::SinkholeEngaged(p) if p.escalated_to_hard_kill&&!p.session_still_active)
    );
    assert!(d.runtime().has_session_tombstone(&s).await.unwrap());
    job.abort();
}
#[tokio::test]
async fn capture_and_replay() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let d = installed(root);
    let s = fresh(&d, 1).await;
    grant(&d, root, 1, 1, None).await;
    let grants = d
        .reader
        .read(|tx| tx.list_task_grants(&task_id(1)))
        .unwrap();
    assert_eq!(grants.len(), 1);
    assert!(d.reader.read(|tx| tx.check_lineage(&grants[0])).is_ok());
    let writable = WorkspaceStorageId::parse(&format!("ws_{:032x}", 2)).unwrap();
    d.register_clean_workspace(&tenant(), &writable)
        .await
        .unwrap();
    d.attach_session_workspace(&tenant(), &s, &writable, true)
        .await
        .unwrap();
    let w = WorkspaceStorageId::parse(&format!("ws_{:032x}", 1)).unwrap();
    d.register_clean_workspace(&tenant(), &w).await.unwrap();
    d.attach_session_workspace(&tenant(), &s, &w, false)
        .await
        .unwrap();
    let secret = d.issue_session_decoy(&tenant(), &s, Some(w)).unwrap();
    observe(&d, 1, &s, Default::default()).await;
    assert!(d.reader.read(|tx| tx.check_lineage(&grants[0])).is_err());
    let db = rusqlite::Connection::open(root.join("state/store.db")).unwrap();
    let count = |table: &str| {
        db.query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
            row.get::<_, i64>(0)
        })
        .unwrap()
    };
    assert_eq!(count("workspace_attachments"), 0);
    assert_eq!(count("session_sinkholes"), 1);
    let (entries, cp) = d.runtime().export_neuronedge_os_ledger().await.unwrap();
    assert_eq!(cp.unwrap().confirmed_seq, entries.len() as u64);
    assert!(
        matches!(entries.last(),Some(neuronedge_os_receipts::LedgerReceiptEntry::V2(e)) if matches!(e.kind,neuronedge_os_receipts::ReceiptKindV2::DefenseEvent{kind:neuronedge_os_types::DefenseEventKind::SinkholeEngaged,..}))
    );
    denied(d.handle_request(uid(), export(&s)).await);
    denied(
        d.handle_request(
            AGENT,
            DaemonRequest::WipeSession {
                tenant_id: tenant(),
                session_id: s.clone(),
            },
        )
        .await,
    );
    assert!(matches!(
        ok(&d, AGENT, infer(&s)).await,
        ResponsePayload::Infer(_)
    ));
    let wasm = DaemonRequest::RunWasmTool {
        tenant_id: tenant(),
        session_id: s.clone(),
        manifest: json!({"tool_or_model":secret.as_str(),"method":secret.as_str()}),
        cwasm_path: "/missing".into(),
        input_b64: "".into(),
        allowed_host_imports: vec!["write".into()],
        max_fuel: 1,
        max_memory_bytes: 1,
        max_output_bytes: 1,
        max_wall_ms: 1,
    };
    assert!(matches!(
        ok(&d, AGENT, wasm).await,
        ResponsePayload::WasmToolResult(_)
    ));
    let mut retired = infer(&s);
    if let DaemonRequest::Infer { prompt, .. } = &mut retired {
        *prompt = secret.as_str().into()
    }
    ok(&d, AGENT, retired).await;
    d.set_sinkhole_io_faults(true, 0);
    ok(&d, AGENT, infer(&s)).await;
    d.set_sinkhole_io_faults(false, 0);
    let mut large = infer(&s);
    if let DaemonRequest::Infer { prompt, .. } = &mut large {
        *prompt = "x".repeat(9000).into()
    }
    ok(&d, AGENT, large).await;
    assert_eq!(
        d.runtime()
            .export_neuronedge_os_ledger()
            .await
            .unwrap()
            .0
            .len(),
        entries.len()
    );
    assert_eq!(count("workspace_attachments"), 0);
    assert!(contained(d.handle_request(uid(), escalate(1, &s)).await).checkpoint_confirmed);
    let ResponsePayload::SinkholeCaptureExport(b) = ok(&d, uid(), export(&s)).await else {
        unreachable!()
    };
    assert_eq!(b.frames.len(), 5);
    assert!(b.frames[2].scrubbed && b.frames[2].canonical_action_bytes_utf8.is_none());
    assert!(b.frames[3].scrubbed && b.frames[3].canonical_action_bytes_utf8.is_none());
    assert_eq!(b.frames[3].method, "[redacted]");
    assert_eq!(b.frames[3].tool_or_model, "[redacted]");
    assert!(b.frames[4].truncated && b.frames[4].canonical_action_bytes_utf8.is_none());
    assert!(!b.frames[0].scrubbed);
    assert!(b.frames[1].scrubbed);
    assert_eq!(b.frames[1].tool_or_model, "[redacted]");
    assert_eq!(b.frames[1].method, "[redacted]");
    assert!(b.frames[1].canonical_action_bytes_utf8.is_none());
    assert_eq!(b.manifest.close_reason, Close::OperatorEscalated);
    let server = UnixSocketServer::bind(&root.join("ipc"), false).unwrap();
    let job = tokio::spawn(server.serve(d.clone(), std::future::pending()));
    let cmd = [
        "defense",
        "sinkhole",
        "export-capture",
        "--tenant-id",
        ORG,
        "--session-id",
        s.as_str(),
        "--out",
        "capture",
    ];
    cli(root, &cmd, 0).await;
    let path = root.join("capture");
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let original = fs::read(&path).unwrap();
    cli(root, &cmd, 1).await;
    assert_eq!(fs::read(&path).unwrap(), original);
    std::os::unix::fs::symlink("capture", root.join("link")).unwrap();
    let mut cmd = cmd;
    cmd[8] = "link";
    cli(root, &cmd, 1).await;
    let e = cli(root, &["receipt", "export", "--out", "bundle"], 0).await;
    let (l, epoch) = d.runtime().hardware_identity().unwrap();
    let pin = json!({"ledger_id":l,"database_epoch":epoch,"writer_key_id":"writer","writer_public_key_hex":hex::encode(d.writer.1),"checkpoint_key_id":"checkpoint","checkpoint_public_key_hex":hex::encode(d.checkpoint.1),"min_confirmed_seq":1});
    private(&root.join("pin"), &serde_json::to_vec(&pin).unwrap());
    for (enabled, exit) in [(true, 0), (false, 5)] {
        let policy = DefensePolicyV1 {
            pre_approval_inspector_enabled: enabled,
            ..DefensePolicyV1::strict_default()
        };
        private(&root.join("policy"), &serde_json::to_vec(&policy).unwrap());
        cli(
            root,
            &[
                "replay",
                "--bundle",
                "bundle",
                "--capture",
                "capture",
                "--trust-anchor",
                "pin",
                "--expected-nonce",
                e["auditor_nonce"].as_str().unwrap(),
                "--candidate-policy",
                "policy",
                "--fail-on-regression",
            ],
            exit,
        )
        .await;
    }
    job.abort();
}
#[tokio::test]
async fn terminal_limits() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let d = installed(root);
    for (n, close) in [
        (1, Close::RequestCapReached),
        (2, Close::ByteCapReached),
        (3, Close::StorageUnavailable),
        (4, Close::PackUnavailable),
        (6, Close::PackUnavailable),
        (5, Close::PackUnavailable),
    ] {
        let s = fresh(&d, n).await;
        d.set_sinkhole_harness(0, false, false);
        let mut b = SinkholeBoundsV1::default();
        if n == 1 {
            b.max_requests = 1
        }
        if n == 2 {
            b.max_capture_bytes = 16384
        }
        observe(&d, n, &s, b).await;
        if n <= 2 {
            ok(&d, AGENT, infer(&s)).await;
        }
        if n == 5 {
            ok(
                &d,
                uid(),
                DaemonRequest::CapabilityDisable {
                    pack_id: PACK.into(),
                },
            )
            .await;
        } else {
            d.set_sinkhole_harness(0, n == 3, n == 4);
            if n == 6 {
                d.set_sinkhole_io_faults(false, 700)
            }
        }
        denied(d.handle_request(AGENT, infer(&s)).await);
        let r = d.runtime().get_session_sinkhole(&s).await.unwrap().unwrap();
        assert_eq!(r.close_reason, Some(close));
        if n == 3 {
            assert!(r.capture_manifest_digest.is_none());
            denied(d.handle_request(uid(), export(&s)).await);
        }
    }
}
#[tokio::test]
async fn restart() {
    use std::io::Write;
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let d = installed(root);
    let s = fresh(&d, 1).await;
    observe(&d, 1, &s, Default::default()).await;
    ok(&d, AGENT, infer(&s)).await;
    let healthy = fresh(&d, 2).await;
    ok(
        &d,
        AGENT,
        DaemonRequest::CloseSession {
            tenant_id: tenant(),
            session_id: healthy,
        },
    )
    .await;
    drop(d);
    fs::OpenOptions::new()
        .append(true)
        .open(root.join(format!("forensics/{}.ndjson", s.as_str())))
        .unwrap()
        .write_all(b"{\"torn")
        .unwrap();
    let cfg = settings(root);
    let external = root.join("external");
    fs::set_permissions(&external, fs::Permissions::from_mode(0o500)).unwrap();
    let d = NeuronEdgeOsDaemon::start(cfg).unwrap();
    denied(d.handle_request(AGENT, infer(&s)).await);
    let _ = mint(&d, 2).await;
    let state = || async {
        d.runtime()
            .list_session_tombstones()
            .await
            .unwrap()
            .into_iter()
            .find(|r| r.session_id == s)
            .unwrap()
            .disposition
    };
    assert_eq!(state().await, ContainmentDisposition::Draining);
    fs::set_permissions(&external, fs::Permissions::from_mode(0o700)).unwrap();
    timeout(Duration::from_secs(6), async {
        while state().await != ContainmentDisposition::Contained {
            tokio::time::sleep(Duration::from_millis(50)).await
        }
    })
    .await
    .unwrap();
    let ResponsePayload::SinkholeCaptureExport(b) = ok(&d, uid(), export(&s)).await else {
        unreachable!()
    };
    assert_eq!(b.frames.len(), 1);
    assert_eq!(b.manifest.close_reason, Close::DaemonRecovery);
}
#[tokio::test]
async fn deadline_and_race() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let d = installed(root);
    let s = fresh(&d, 1).await;
    let (arrived, resume) = d.pause_sinkhole(true);
    let (result, kill) = tokio::join!(d.handle_request(uid(), engage(1, &s)), async {
        arrived.await.unwrap();
        let kill = d.handle_request(uid(), contain(1, &s));
        tokio::pin!(kill);
        tokio::select! {
            biased;
            r = &mut kill => panic!("early kill {r:?}"),
            () = tokio::task::yield_now() => {}
        }
        resume.send(()).unwrap();
        kill.await
    });
    assert!(
        matches!(result,DaemonResponse::Ok{payload:ResponsePayload::SinkholeEngaged(p)} if p.escalated_to_hard_kill && p.containment_complete)
    );
    let row = d.runtime().get_session_sinkhole(&s).await.unwrap().unwrap();
    assert!(row.escalated_at_ms.is_some());
    assert_eq!(
        d.runtime()
            .list_session_sinkholes(None)
            .await
            .unwrap()
            .iter()
            .filter(|r| r.escalated_at_ms.is_none())
            .count(),
        0
    );
    assert!(contained(kill).tombstone_committed);
    denied(d.handle_request(AGENT, infer(&s)).await);
    let s = fresh(&d, 2).await;
    observe(
        &d,
        2,
        &s,
        SinkholeBoundsV1 {
            max_ttl_ms: 5000,
            ..Default::default()
        },
    )
    .await;
    d.suppress_timer(&tenant(), &s).unwrap();
    d.set_sinkhole_harness(5100, false, false);
    denied(d.handle_request(AGENT, infer(&s)).await);
    assert_eq!(
        d.runtime()
            .get_session_sinkhole(&s)
            .await
            .unwrap()
            .unwrap()
            .close_reason,
        Some(Close::TtlExpired)
    );
    let s = fresh(&d, 3).await;
    fs::File::create(root.join("forensics/orphan"))
        .unwrap()
        .set_len(3145728)
        .unwrap();
    assert!(
        matches!(ok(&d,uid(),engage(3,&s)).await,ResponsePayload::SinkholeEngaged(p) if p.escalated_to_hard_kill)
    );
}

#[tokio::test]
async fn concurrent_close_and_quota() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let d = installed(root);
    let s = fresh(&d, 1).await;
    observe(&d, 1, &s, Default::default()).await;
    d.set_sinkhole_harness(200, false, false);
    let request = d.handle_request(AGENT, infer(&s));
    let close = async {
        let file = root.join(format!("forensics/{}.ndjson", s.as_str()));
        timeout(Duration::from_secs(2), async {
            while file.metadata().unwrap().len() == 0 {
                tokio::task::yield_now().await
            }
        })
        .await
        .unwrap();
        let free = 3145728 - file.metadata().unwrap().len();
        fs::File::create(root.join("forensics/orphan"))
            .unwrap()
            .set_len(free)
            .unwrap();
        let (a, b) = tokio::join!(
            d.handle_request(uid(), contain(1, &s)),
            d.handle_request(uid(), contain(1, &s))
        );
        assert!(contained(a).checkpoint_confirmed && contained(b).checkpoint_confirmed);
    };
    let (reply, ()) = tokio::join!(request, close);
    denied(reply);
    let row = d.runtime().get_session_sinkhole(&s).await.unwrap().unwrap();
    assert!(row.capture_manifest_digest.is_none());
    denied(d.handle_request(uid(), export(&s)).await);
}

fn wasm(s: &SessionId) -> DaemonRequest {
    DaemonRequest::RunWasmTool {
        tenant_id: tenant(),
        session_id: s.clone(),
        manifest: json!({"name":"a b","x":1.5}),
        cwasm_path: "missing".into(),
        input_b64: "".into(),
        allowed_host_imports: vec!["write_output".into()],
        max_fuel: u64::MAX,
        max_memory_bytes: 1,
        max_output_bytes: 1,
        max_wall_ms: 1,
    }
}

#[tokio::test]
async fn escaped_capture_and_duplicate_engagement() {
    let dir = tempfile::tempdir().unwrap();
    let d = installed(dir.path());
    let s = fresh(&d, 1).await;
    observe(&d, 1, &s, Default::default()).await;
    ok(&d, AGENT, infer(&s)).await;
    observe(&d, 1, &s, Default::default()).await;
    for (x, fuel) in [
        (json!(1.5), 1),
        (json!(1), u64::MAX),
        (json!(1.5), u64::MAX),
    ] {
        let mut r = wasm(&s);
        if let DaemonRequest::RunWasmTool {
            manifest, max_fuel, ..
        } = &mut r
        {
            manifest["x"] = x;
            *max_fuel = fuel;
        }
        assert!(matches!(
            ok(&d, AGENT, r).await,
            ResponsePayload::WasmToolResult(_)
        ));
    }
    let mut r = infer(&s);
    if let DaemonRequest::Infer { prompt, .. } = &mut r {
        *prompt = "\"".repeat(4000).into();
    }
    assert!(matches!(ok(&d, AGENT, r).await, ResponsePayload::Infer(_)));
    assert!(contained(d.handle_request(uid(), escalate(1, &s)).await).checkpoint_confirmed);
    let ResponsePayload::SinkholeCaptureExport(b) = ok(&d, uid(), export(&s)).await else {
        unreachable!()
    };
    assert_eq!(b.manifest.close_reason, Close::OperatorEscalated);
    assert_eq!(b.frames.len(), 5);
    assert!(b.frames[0].canonical_action_bytes_utf8.is_some());
    for f in &b.frames[1..4] {
        assert_eq!(f.tool_or_model, "invalid_tool_name");
        assert!(!f.scrubbed);
        assert_eq!(f.side_effecting, None);
        let raw = f.canonical_action_bytes_utf8.as_ref().unwrap();
        f.inspection_report
            .verify_against(raw.as_bytes(), |b| FipsHasher.sha256(b))
            .unwrap();
    }
    let f = &b.frames[4];
    assert!(f.truncated && !f.scrubbed && f.canonical_action_bytes_utf8.is_none());
    assert!(f.inspection_report.byte_len <= 8192);
}

#[tokio::test]
async fn defense_races() {
    for early in [true, false] {
        for canary in [true, false] {
            let dir = tempfile::tempdir().unwrap();
            let d = installed(dir.path());
            let s = fresh(&d, 1).await;
            let decoy = d.issue_session_decoy(&tenant(), &s, None).unwrap();
            let TripwireOutcome::OwnLiveMatch(hit) = d
                .placeholder_tripwire()
                .scan_outbound(&tenant(), &s, None, "api", &[decoy.as_str().as_bytes()])
                .unwrap()
            else {
                unreachable!()
            };
            if !early {
                observe(&d, 1, &s, Default::default()).await;
            }
            let (arrived, resume) = d.pause_sinkhole(early);
            let probe = async {
                if early {
                    d.handle_request(uid(), engage(1, &s)).await
                } else {
                    d.handle_request(AGENT, infer(&s)).await
                }
            };
            let trigger = async {
                arrived.await.unwrap();
                if early {
                    denied(d.handle_request(uid(), engage(1, &s)).await);
                }
                if canary {
                    d.deliver_canary(&tenant(), &task(1), &s, &hit);
                } else {
                    d.freeze_task(&tenant(), &task(1), Sha256Digest::from_bytes([1; 32]))
                        .unwrap();
                }
                denied(d.handle_request(AGENT, infer(&s)).await);
                resume.send(()).unwrap();
            };
            let (reply, ()) = timeout(Duration::from_secs(10), async {
                tokio::join!(probe, trigger)
            })
            .await
            .unwrap();
            if early {
                assert!(
                    matches!(&reply,DaemonResponse::Ok{payload:ResponsePayload::SinkholeEngaged(p)} if p.escalated_to_hard_kill && p.containment_complete),
                    "{reply:?}"
                );
            } else {
                denied(reply);
            }
            d.drain_tripwire_events().await.unwrap();
            denied(d.handle_request(uid(), engage(1, &s)).await);
            denied(d.handle_request(AGENT, infer(&s)).await);
            let ResponsePayload::SinkholeCaptureExport(b) = ok(&d, uid(), export(&s)).await else {
                unreachable!()
            };
            assert_eq!(b.frames.len(), usize::from(!early));
            let entries = d.runtime().export_neuronedge_os_ledger().await.unwrap().0;
            use neuronedge_os_types::DefenseEventKind as Kind;
            for expected in [
                Kind::SinkholeClosed,
                Kind::SessionContained,
                if canary {
                    Kind::CanaryTripped
                } else {
                    Kind::FrictionFreeze
                },
            ] {
                assert_eq!(entries.iter().filter(|e| matches!(e,neuronedge_os_receipts::LedgerReceiptEntry::V2(e) if matches!(e.kind,neuronedge_os_receipts::ReceiptKindV2::DefenseEvent{kind,..} if kind==expected))).count(),1,"{expected:?}");
            }
        }
    }
}

#[tokio::test]
async fn shared_quota_and_disable() {
    let dir = tempfile::tempdir().unwrap();
    let d = installed(dir.path());
    let a = fresh(&d, 1).await;
    let b = fresh(&d, 2).await;
    observe(
        &d,
        1,
        &a,
        SinkholeBoundsV1 {
            max_capture_bytes: 1048576,
            ..Default::default()
        },
    )
    .await;
    let mut r = engage(2, &b);
    if let DaemonRequest::EngageSinkhole {
        fallback_hard_kill, ..
    } = &mut r
    {
        *fallback_hard_kill = Some(false)
    }
    assert!(
        matches!(ok(&d,uid(),r).await,ResponsePayload::SinkholeEngaged(p) if p.session_still_active)
    );
    assert!(d
        .runtime()
        .get_session_sinkhole(&b)
        .await
        .unwrap()
        .is_none());
    ok(&d, AGENT, infer(&a)).await;
    observe(
        &d,
        2,
        &b,
        SinkholeBoundsV1 {
            max_capture_bytes: 262144,
            ..Default::default()
        },
    )
    .await;
    ok(&d, AGENT, infer(&b)).await;
    ok(
        &d,
        uid(),
        DaemonRequest::CapabilityDisable {
            pack_id: PACK.into(),
        },
    )
    .await;
    for s in [a, b] {
        denied(d.handle_request(AGENT, infer(&s)).await);
        timeout(Duration::from_secs(5), async {
            loop {
                let row = d.runtime().get_session_sinkhole(&s).await.unwrap().unwrap();
                if row.capture_manifest_digest.is_some() {
                    assert_eq!(row.close_reason, Some(Close::PackUnavailable));
                    assert!(row.escalated_at_ms.is_some());
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        let ResponsePayload::SinkholeCaptureExport(b) = ok(&d, uid(), export(&s)).await else {
            unreachable!()
        };
        assert_eq!(b.frames.len(), 1);
    }
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn production_refusal() {
    let dir = tempfile::tempdir().unwrap();
    let d = enabled(dir.path());
    let s = fresh(&d, 1).await;
    assert!(
        matches!(ok(&d,uid(),engage(1,&s)).await,ResponsePayload::SinkholeEngaged(p) if p.escalated_to_hard_kill && p.containment_complete)
    );
    assert!(d.runtime().has_session_tombstone(&s).await.unwrap());
    denied(d.handle_request(AGENT, infer(&s)).await);
}

#[tokio::test]
async fn reserved_escalation() {
    let dir = tempfile::tempdir().unwrap();
    let d = installed(dir.path());
    let s = fresh(&d, 1).await;
    observe(&d, 1, &s, Default::default()).await;
    let path = dir.path().join("ipc");
    let mut server = UnixSocketServer::bind(&path, false).unwrap();
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    server.test_slots = Some(((0..16).map(|i| 20000 + i / 8).collect(), tx));
    let job = tokio::spawn(server.serve(d.clone(), std::future::pending()));
    let mut held = Vec::new();
    for _ in 0..16 {
        held.push(UnixStream::connect(&path).await.unwrap());
        assert_eq!(rx.recv().await, Some(true));
    }
    assert!(contained(request(&path, escalate(1, &s)).await).checkpoint_confirmed);
    assert_eq!(rx.recv().await, Some(false));
    denied(d.handle_request(AGENT, infer(&s)).await);
    job.abort();
}

#[tokio::test]
async fn settlement_and_projections() {
    use task_runtime_core::records::action_receipt::{OutcomeState, ReservationDisposition};
    struct Delayed {
        inner: Arc<dyn ActionAdapter>,
        sent: Arc<tokio::sync::Notify>,
        release: Arc<tokio::sync::Notify>,
    }
    #[async_trait::async_trait]
    impl ActionAdapter for Delayed {
        fn id(&self) -> &str {
            self.inner.id()
        }
        fn version(&self) -> &str {
            self.inner.version()
        }
        fn capabilities(&self) -> task_runtime_adapters::capabilities::Capabilities {
            self.inner.capabilities()
        }
        fn resolve(&self, v: &Value) -> Result<ResolvedAction, ReasonCode> {
            self.inner.resolve(v)
        }
        async fn dispatch(
            &self,
            r: &ResolvedAction,
            op: &Id,
            a: &Id,
            c: &Secret,
        ) -> Result<DispatchResult, DispatchError> {
            let answer = self.inner.dispatch(r, op, a, c).await?;
            self.sent.notify_one();
            self.release.notified().await;
            Ok(answer)
        }
    }
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let sent = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let d = Arc::new(
        NeuronEdgeOsDaemon::build(settings(root), |store, a, c| {
            configure_workflow(root, store, a, c, Script::Accept);
            roles(root);
            let inner = a.actions.remove("merge_change").unwrap();
            a.actions.insert(
                "merge_change".into(),
                Arc::new(Delayed {
                    inner,
                    sent: sent.clone(),
                    release: release.clone(),
                }),
            );
        })
        .unwrap(),
    );
    enable(&d);
    d.set_sinkhole_harness(0, false, false);
    let (_, action) = pending(&d, root, 1, 2, None, true).await;
    let s = mint(&d, 1).await;
    let dispatch = tokio::spawn({
        let d = d.clone();
        async move { d.runtime().dispatch(&task_id(1), &action).await }
    });
    timeout(Duration::from_secs(3), sent.notified())
        .await
        .unwrap();
    observe(&d, 1, &s, Default::default()).await;
    let db = rusqlite::Connection::open(root.join("state/store.db")).unwrap();
    let snapshot = || {
        [
            "actions",
            "approval_requests",
            "approvals",
            "receipts",
            "neuronedge_os_receipts",
            "coordinator_projection_outbox",
        ]
        .map(|table| {
            db.query_row(&format!("SELECT count(*) FROM {table}"), [], |r| {
                r.get::<_, i64>(0)
            })
            .unwrap()
        })
    };
    let before = snapshot();
    assert_eq!((before[0], before[3]), (1, 0));
    assert!(matches!(
        ok(&d, AGENT, infer(&s)).await,
        ResponsePayload::Infer(_)
    ));
    assert!(matches!(
        ok(&d, AGENT, wasm(&s)).await,
        ResponsePayload::WasmToolResult(_)
    ));
    assert_eq!(snapshot(), before);
    release.notify_one();
    let receipt = dispatch.await.unwrap().unwrap();
    assert_eq!(receipt.outcome_state, OutcomeState::Succeeded);
    assert!(matches!(
        receipt.reservation_disposition,
        ReservationDisposition::Released | ReservationDisposition::Partial
    ));
    assert_eq!(snapshot()[3], 1);
    assert!(contained(d.handle_request(uid(), escalate(1, &s)).await).checkpoint_confirmed);
    assert_eq!(snapshot()[3], 1);
}

#[tokio::test]
async fn fallback_and_retry() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let d = installed(root);
    let s = fresh(&d, 1).await;
    let fence = d.egress_broker().containment_fence();
    let guard = fence
        .try_acquire_send_guard(&tenant(), Some(&task(1)), Some(&s))
        .unwrap();
    fence.fence_session(tenant(), s.clone());
    let server = UnixSocketServer::bind(&root.join("ipc"), false).unwrap();
    let job = tokio::spawn(server.serve(d.clone(), std::future::pending()));
    let response = cli(
        root,
        &[
            "defense",
            "sinkhole",
            "engage",
            "--tenant-id",
            ORG,
            "--task-id",
            task(1).as_str(),
            "--session-id",
            s.as_str(),
            "--reason",
            "test",
        ],
        1,
    )
    .await;
    assert_eq!(response["escalated_to_hard_kill"], true);
    assert_eq!(response["containment_complete"], false);
    assert_eq!(response["disposition"], "draining");
    assert!(d
        .runtime()
        .get_session_sinkhole(&s)
        .await
        .unwrap()
        .is_none());
    drop(guard);
    timeout(Duration::from_secs(5), async {
        while !d
            .runtime()
            .list_session_tombstones()
            .await
            .unwrap()
            .iter()
            .any(|r| r.session_id == s && r.disposition == ContainmentDisposition::Contained)
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    job.abort();
    let s = fresh(&d, 2).await;
    observe(&d, 2, &s, Default::default()).await;
    let db = rusqlite::Connection::open(root.join("state/store.db")).unwrap();
    db.execute_batch("CREATE TRIGGER refuse_tombstone BEFORE INSERT ON session_tombstones BEGIN SELECT RAISE(ABORT,'unavailable'); END;").unwrap();
    d.set_sinkhole_harness(0, false, true);
    denied(d.handle_request(AGENT, infer(&s)).await);
    assert!(fence.is_globally_halted());
    assert!(!d.runtime().has_session_tombstone(&s).await.unwrap());
    db.execute_batch("DROP TRIGGER refuse_tombstone").unwrap();
    timeout(Duration::from_secs(6), async {
        while !d
            .runtime()
            .list_session_tombstones()
            .await
            .unwrap()
            .iter()
            .any(|r| r.session_id == s && r.disposition == ContainmentDisposition::Contained)
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    let row = d.runtime().get_session_sinkhole(&s).await.unwrap().unwrap();
    assert_eq!(row.close_reason, Some(Close::PackUnavailable));
    assert!(row.capture_manifest_digest.is_some());
}

#[tokio::test]
async fn published_bundle_retry() {
    use std::os::unix::fs::MetadataExt;
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let d = installed(root);
    let s = fresh(&d, 1).await;
    let evidence = root.join("forensics");
    fs::File::create(evidence.join("other"))
        .unwrap()
        .set_len(3145728 - 2 * 524288 - 4096)
        .unwrap();
    observe(&d, 1, &s, Default::default()).await;
    ok(&d, AGENT, infer(&s)).await;
    let db = rusqlite::Connection::open(root.join("state/store.db")).unwrap();
    db.execute_batch("CREATE TRIGGER refuse_digest BEFORE UPDATE OF capture_manifest_digest ON session_sinkholes BEGIN SELECT RAISE(ABORT,'unavailable'); END;").unwrap();
    let c = contained(d.handle_request(uid(), escalate(1, &s)).await);
    assert!(c.tombstone_committed && !c.checkpoint_confirmed);
    let file = evidence.join(format!("{}.json", s.as_str()));
    let inode = file.metadata().unwrap().ino();
    let raw = evidence.join(format!("{}.ndjson", s.as_str()));
    assert!(raw.exists());
    db.execute_batch("DROP TRIGGER refuse_digest").unwrap();
    timeout(Duration::from_secs(6), async {
        while raw.exists() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(file.metadata().unwrap().ino(), inode);
    let ResponsePayload::SinkholeCaptureExport(b) = ok(&d, uid(), export(&s)).await else {
        unreachable!()
    };
    assert_eq!(b.frames.len(), 1);
}

const ANCHOR: &[&str] = &["receipt", "anchor", "--tenant-id", ORG];

#[tokio::test]
async fn receipt_anchor_consent_and_scope() {
    use task_runtime_adapters::fakes::coordinator::scripted_client;
    for enabled in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let mut cfg = config(root);
        cfg.export_head_anchor_opt_in_tenant = enabled.then(tenant);
        let d = build(root, cfg);
        let (client, http) = scripted_client(vec![]).unwrap();
        d.runtime()
            .attach_coordinator(Arc::new(crate::coordinator::Client::from(client)))
            .unwrap();
        assert!(d
            .runtime()
            .enable_export_head_anchor_opt_in(Some(tenant()))
            .is_err());
        let server = UnixSocketServer::bind(&root.join("ipc"), false).unwrap();
        let job = tokio::spawn(server.serve(d.clone(), std::future::pending()));
        let req = DaemonRequest::AnchorReceiptHead {
            tenant_id: tenant(),
        };
        for (plane, user) in [
            (SocketPlane::Agent, AGENT),
            (SocketPlane::Agent, uid()),
            (SocketPlane::Operator, AUDIT),
            (SocketPlane::Operator, 90005),
        ] {
            denied(d.handle_request_on_plane(plane, user, req.clone()).await);
        }
        let other = TenantId::parse("org_00000000000000000000000000000002").unwrap();
        denied(
            d.handle_request(
                uid(),
                DaemonRequest::AnchorReceiptHead {
                    tenant_id: other.clone(),
                },
            )
            .await,
        );
        if enabled {
            fresh(&d, 1).await;
            d.runtime()
                .tighten_defense_policy(
                    &Principal { uid: 90005 },
                    &other,
                    DefensePolicyV1 {
                        friction_freeze_threshold: 15,
                        ..DefensePolicyV1::strict_default()
                    },
                )
                .await
                .unwrap();
            denied(d.handle_request(uid(), req).await);
        } else {
            assert_eq!(cli(root, ANCHOR, 1).await["status"], "disabled");
        }
        assert!(http.requests().is_empty());
        job.abort();
    }
}

#[tokio::test]
async fn receipt_anchor_verdicts() {
    use task_runtime_adapters::fakes::coordinator::{rejection, scripted_client, success};
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let mut cfg = config(root);
    cfg.export_head_anchor_opt_in_tenant = Some(tenant());
    let d = build(root, cfg);
    let challenge = |n: u64, prefix: Option<u64>| {
        success(json!({
            "schema_version":1,"challenge_id":format!("ehc_{n:032x}"),
            "auditor_nonce_hex":format!("{n:064x}"),"required_prefix_seq":prefix,
            "expires_at_ms":9_007_199_254_740_991_u64
        }))
    };
    let accepted = |verdict: &str| success(json!({"schema_version":1,"integrity_status":verdict}));
    let (client, http) = scripted_client(vec![
        challenge(1, None),
        accepted("verified_baseline"),
        challenge(2, None),
        accepted("verified"),
        challenge(3, Some(1)),
        rejection(409, "CONFLICT"),
        challenge(4, Some(1)),
        accepted("verified"),
        challenge(5, None),
        rejection(409, "LEDGER_CONTINUITY_VIOLATION"),
        rejection(404, "NOT_FOUND"),
    ])
    .unwrap();
    d.runtime()
        .attach_coordinator(Arc::new(crate::coordinator::Client::from(client)))
        .unwrap();
    let server = UnixSocketServer::bind(&root.join("ipc"), false).unwrap();
    let job = tokio::spawn(server.serve(d.clone(), std::future::pending()));
    let first = cli(root, ANCHOR, 0).await;
    assert_eq!(first["status"], "anchored");
    assert_eq!(first["integrity_status"], "verified_baseline");
    assert_eq!(first["last_seq"], 0);
    assert_eq!(first["used_prefix_anchor"], false);
    for (n, prefix) in [(1, false), (2, true)] {
        let session = fresh(&d, n).await;
        ok(&d, uid(), contain(n, &session)).await;
        let reply = cli(root, ANCHOR, 0).await;
        assert_eq!(reply["integrity_status"], "verified");
        assert_eq!(reply["last_seq"], n);
        assert_eq!(reply["used_prefix_anchor"], prefix);
    }
    let requests = http.requests();
    assert_eq!(requests.len(), 8);
    for pair in requests.chunks_exact(2) {
        assert_eq!(pair[0].path, "/v1/coordination/export-head-challenge");
        assert_eq!(pair[1].path, "/v1/coordination/export-head-anchor");
    }
    let body =
        |i: usize| serde_json::from_slice::<Value>(requests[i].body.as_ref().unwrap()).unwrap();
    assert_ne!(body(5)["challenge_id"], body(7)["challenge_id"]);
    let prefix = &body(7)["prefix_anchor_head"];
    assert_eq!(prefix["last_seq"], 1);
    assert_eq!(prefix["head_hash"], body(3)["export_head"]["head_hash"]);
    assert_eq!(
        prefix["auditor_nonce_hex"],
        task_runtime_runtime::derive_prefix_anchor_nonce_hex(&format!("{:064x}", 4), 1)
    );
    assert_eq!(cli(root, ANCHOR, 2).await["status"], "continuity_violation");
    assert_eq!(
        cli(root, ANCHOR, 1).await["status"],
        "unsupported_by_coordinator"
    );
    assert_eq!(http.requests().len(), 11);
    job.abort();
}

#[tokio::test]
async fn sinkhole_telemetry_negotiation() {
    for supported in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let mut cfg = settings(root);
        cfg.defense_telemetry_opt_in_tenant = Some(tenant());
        cfg.export_head_anchor_opt_in_tenant = Some(tenant());
        let d = build(root, cfg);
        enable(&d);
        d.set_sinkhole_harness(0, false, false);
        let mut caps = vec!["defense_telemetry_v1"];
        if supported {
            caps.push("sinkhole_telemetry_v1");
        }
        let http = negotiate_test_capabilities(&d, root, &caps).await;
        let server = UnixSocketServer::bind(&root.join("ipc"), false).unwrap();
        let job = tokio::spawn(server.serve(d.clone(), std::future::pending()));
        assert_eq!(
            cli(root, ANCHOR, 1).await["status"],
            "unsupported_by_coordinator"
        );
        job.abort();
        let _ = job.await;
        let session = fresh(&d, 1).await;
        observe(&d, 1, &session, SinkholeBoundsV1::default()).await;
        assert!(
            contained(d.handle_request(uid(), escalate(1, &session)).await).checkpoint_confirmed
        );
        let drops = d.telemetry_counter();
        drop(d);
        timeout(Duration::from_secs(5), async {
            while Arc::strong_count(&drops) != 1 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(drops.load(std::sync::atomic::Ordering::Relaxed), 0);
        let mut kinds = Vec::new();
        for r in http.requests().iter().skip(1) {
            assert_eq!(r.path, "/v1/coordination/defense-telemetry");
            let batch: Value = serde_json::from_slice(r.body.as_ref().unwrap()).unwrap();
            kinds.push(batch["findings"][0]["kind"].as_str().unwrap().to_owned());
        }
        assert!(kinds.iter().any(|kind| kind == "session_contained"), "{kinds:?}");
        for kind in ["sinkhole_engaged", "sinkhole_closed"] {
            assert_eq!(
                kinds.iter().filter(|v| *v == kind).count(),
                usize::from(supported)
            );
        }
    }
}
