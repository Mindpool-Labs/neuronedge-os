//! Runs inside the standalone daemon with real task, motion and lane fixtures.
use super::*;
use neuronedge_os_types::{
    RevocationDirectiveV1 as Directive, RevocationReasonCode, RevocationScopeV1 as Scope,
    Sha256Digest,
};
use std::sync::atomic::Ordering;
use task_runtime_core::ed25519::{Signer, SigningKey};
use RevocationApplyStatus::*;

fn cfg(root: &Path) -> NeuronEdgeOsDaemonConfig {
    let mut c = config(root);
    c.settings.revocation_opt_in_tenants.insert(tenant());
    c.settings.pins.insert(
        (tenant(), "site".into()),
        SigningKey::from_bytes(&[72; 32]).verifying_key().to_bytes(),
    );
    c
}
fn sign(d: &mut Directive) {
    d.signature_hex = hex::encode(
        SigningKey::from_bytes(&[72; 32])
            .sign(&d.signing_payload().unwrap())
            .to_bytes(),
    );
}
fn directive(epoch: u64, scope: Scope) -> Directive {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let mut d = Directive {
        schema_version: 1,
        directive_id: format!("rdir_{epoch:032x}"),
        tenant_id: tenant(),
        revocation_epoch: epoch,
        scope,
        target_installation_id: None,
        issued_at_ms: now,
        expires_at_ms: now + 3600000,
        reason_code: RevocationReasonCode::IncidentContainment,
        authority_key_id: "site".into(),
        signature_hex: String::new(),
    };
    sign(&mut d);
    d
}
fn all() -> Scope {
    Scope::TenantAllActiveSessions {}
}
fn one(n: u32) -> Scope {
    Scope::Task { task_id: task(n) }
}
fn digest(d: &Directive) -> Sha256Digest {
    Sha256Digest::from_bytes(FipsHasher.sha256(&d.signing_payload().unwrap()))
}
fn apply(d: &Directive) -> DaemonRequest {
    DaemonRequest::ApplyRevocationDirective {
        tenant_id: tenant(),
        directive: d.clone(),
    }
}
async fn assert_apply(d: &NeuronEdgeOsDaemon, r: &Directive, want: RevocationApplyStatus) {
    let result = ok(d, uid(), apply(r)).await;
    assert!(
        matches!(result,ResponsePayload::Revocation{status} if status==want),
        "{result:?}"
    );
}
fn db(root: &Path) -> rusqlite::Connection {
    rusqlite::Connection::open(root.join("state/store.db")).unwrap()
}
fn alias(n: u32) -> SessionId {
    SessionId::parse(&format!("sess_{n:032x}")).unwrap()
}

#[tokio::test]
async fn reordered_collisions() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let d = build(root, cfg(root));
    for (n, epoch, id) in [(1, 42, 1), (2, 41, 2), (3, 42, 3), (4, 43, 1)] {
        let s = fresh(&d, n).await;
        let mut r = directive(epoch, one(n));
        r.directive_id = format!("rdir_{id:032x}");
        sign(&mut r);
        assert_apply(&d, &r, Applied).await;
        assert_apply(&d, &r, AlreadyApplied).await;
        assert!(d.runtime().is_task_quarantined(&task_id(n)).unwrap());
        assert!(d
            .egress_broker()
            .containment_fence()
            .is_fenced(&tenant(), None, Some(&s)));
        let row = d
            .reader
            .get_applied_revocation_directive(&tenant(), &digest(&r))
            .unwrap()
            .unwrap();
        assert_eq!(row.status, "applied");
        assert!(row.receipt_seq.is_some());
        assert_eq!(row.equivocation_receipt_seq.is_some(), n > 2);
    }
    let conn = db(root);
    let mut q = conn
        .prepare("SELECT entry FROM neuronedge_os_receipts")
        .unwrap();
    let rows = q
        .query_map([], |r| r.get::<_, Vec<u8>>(0))
        .unwrap()
        .map(|r| serde_json::from_slice::<Value>(&r.unwrap()).unwrap())
        .collect::<Vec<_>>();
    let collisions: Vec<_> = rows
        .iter()
        .filter(|r| r["kind"]["defense_event"]["kind"] == "revocation_equivocation")
        .collect();
    assert_eq!(collisions.len(), 2);
    for r in collisions {
        assert_eq!(r["kind"]["defense_event"]["severity"], "critical");
        assert_eq!(r["subject"], json!({"type":"tenant","tenant_id":ORG}));
    }
}

#[tokio::test]
async fn admission_and_cutoff() {
    for scope in [one(1), all()] {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let d = build(root, cfg(root));
        ok(&d, 90001, create(1)).await;
        ok(&d, 90001, create(2)).await;
        let r = directive(1, scope);
        db(root)
            .execute(
                "UPDATE tasks SET created_at_ms=? WHERE task_id=?",
                (
                    (r.issued_at_ms + neuronedge_os_types::OFFLINE_REVOCATION_FUTURE_SKEW_MS + 1)
                        as i64,
                    task_id(2).as_str(),
                ),
            )
            .unwrap();
        let (ready, go) = d.pause_registration();
        let peer = d.clone();
        let open_task = tokio::spawn(async move { peer.test_registration(AGENT, open(1)).await });
        ready.await.unwrap();
        assert_apply(&d, &r, Applied).await;
        go.send(()).unwrap();
        assert!(matches!(
            open_task.await.unwrap(),
            Err(DaemonError::Operator(
                neuronedge_os_types::OperatorErrorCode::SessionContained
            ))
        ));
        assert_eq!(d.session_counts().0, 0);
        assert!(!d.runtime().is_task_quarantined(&task_id(2)).unwrap());
        mint(&d, 2).await;
    }
}

#[tokio::test]
async fn recovery_and_drains() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let d = build(root, cfg(root));
    let s = fresh(&d, 1).await;
    let r = directive(1, one(1));
    let guard = d
        .egress_broker()
        .containment_fence()
        .try_acquire_send_guard(&tenant(), Some(&task(1)), Some(&s))
        .unwrap();
    assert_apply(&d, &r, Draining).await;
    let rows = d.reader.list_incomplete_revocation_directives().unwrap();
    assert_eq!(rows.len(), 1);
    assert!(rows[0].receipt_seq.is_none());
    drop(guard);
    drop(d);
    let d = NeuronEdgeOsDaemon::start(cfg(root)).unwrap();
    assert!(d
        .reader
        .list_incomplete_revocation_directives()
        .unwrap()
        .is_empty());
    assert_apply(&d, &r, AlreadyApplied).await;
    let row = d
        .reader
        .get_applied_revocation_directive(&tenant(), &digest(&r))
        .unwrap()
        .unwrap();
    assert!(row.receipt_seq.is_some());
    assert!(d
        .egress_broker()
        .containment_fence()
        .is_fenced(&tenant(), None, Some(&s)));
}

#[tokio::test]
async fn session_scope_and_failed_cleanup() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let d = with_lanes(Arc::try_unwrap(build(root, cfg(root))).unwrap());
    let s = fresh(&d, 1).await;
    grant(&d, root, 1, 1, None).await;
    for (epoch, id) in [(1, alias(99)), (2, s.clone())] {
        assert_apply(
            &d,
            &directive(
                epoch,
                Scope::Session {
                    task_id: task(1),
                    session_id: id,
                },
            ),
            Applied,
        )
        .await;
        assert!(!d.runtime().is_task_quarantined(&task_id(1)).unwrap());
        assert!(!d
            .reader
            .read(|tx| tx.is_tombstoned(&grant_request(1, 1).grant_id))
            .unwrap());
        assert_eq!(
            d.egress_broker()
                .containment_fence()
                .is_fenced(&tenant(), None, Some(&s)),
            epoch == 2
        );
    }
    assert_eq!(
        db(root)
            .query_row(
                "SELECT disposition FROM session_tombstones WHERE session_id=?",
                [s.as_str()],
                |r| r.get::<_, String>(0)
            )
            .unwrap(),
        "contained"
    );
    let next = mint(&d, 1).await;
    assert_ne!(next, s);
    let live = Live::start(&d, &next);
    fs::remove_dir(live.b.dir()).unwrap();
    fs::write(live.b.dir(), b"blocked").unwrap();
    let r = directive(3, one(1));
    assert_apply(&d, &r, Draining).await;
    assert_eq!(
        d.reader
            .list_incomplete_revocation_directives()
            .unwrap()
            .len(),
        1
    );
    fs::remove_file(live.b.dir()).unwrap();
    assert_apply(&d, &r, Applied).await;
}

#[tokio::test]
async fn sessionless_and_storage_failures() {
    let faults = [
        "",
        "ALTER TABLE applied_revocation_directives RENAME TO missing_claims",
        "CREATE TRIGGER fail_claim BEFORE INSERT ON applied_revocation_directives
        BEGIN SELECT RAISE(ABORT,'offline'); END",
    ];
    for fault in faults {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let (d, s, receiver) = motion::configured(root, cfg(root)).await;
        ok(
            &d,
            AGENT,
            DaemonRequest::CloseSession {
                tenant_id: tenant(),
                session_id: s,
            },
        )
        .await;
        assert!(!receiver.stopped.load(Ordering::Acquire));
        let session = if fault.is_empty() {
            alias(1)
        } else {
            alias(999)
        };
        let b = d
            .lane_b
            .as_ref()
            .unwrap()
            .registry
            .register_test_execution(tenant(), session.clone())
            .unwrap();
        populate_local(&d, &session);
        let r = directive(1, all());
        if fault.is_empty() {
            assert_apply(&d, &r, Applied).await;
        } else {
            db(root).execute_batch(fault).unwrap();
            denied(d.handle_request(uid(), apply(&r)).await);
            assert!(d.egress_broker().containment_fence().is_globally_halted());
        }
        assert!(receiver.stopped.load(Ordering::Acquire));
        assert!(b.check().is_err() && !b.dir().exists());
        assert_eq!(resident_placeholders(d.secret_vault()), 0);
        assert!(!d
            .inference_router
            .as_ref()
            .unwrap()
            .local
            .as_ref()
            .unwrap()
            .has_session(&tenant(), AGENT, &session));
    }
}

#[tokio::test]
async fn relay_pagination() {
    use task_runtime_adapters::{
        fakes::transport::ScriptedTransport,
        reference::coordinator::{CoordinatorConfig, HttpCoordinatorClient},
        transport::{HttpResponse, Origin},
    };
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let d = build(root, cfg(root));
    fresh(&d, 1).await;
    let bad = (1..=20)
        .map(|n| {
            let mut r = directive(n, all());
            r.authority_key_id = "removed".into();
            sign(&mut r);
            r
        })
        .collect::<Vec<_>>();
    let page = |directives: Vec<Directive>, more| {
        let body = json!({"ok":true,"data":{
            "schema_version":1,"directives":directives,
            "has_more":more,"poll_after_seconds":30
        }});
        Ok(HttpResponse {
            reconnect_sync: false,
            status: 200,
            body: serde_json::to_vec(&body).unwrap(),
        })
    };
    let transport = Arc::new(ScriptedTransport::new(vec![
        page(bad, true),
        page(vec![directive(21, all())], false),
        page(vec![], true),
        Ok(HttpResponse {
            reconnect_sync: false,
            status: 404,
            body: vec![],
        }),
        Ok(HttpResponse {
            reconnect_sync: false,
            status: 429,
            body: vec![],
        }),
    ]));
    let client = HttpCoordinatorClient::new(
        CoordinatorConfig {
            coordinator_id: "coord".into(),
            origin: Origin::parse("https://coord.example.com").unwrap(),
            keyid: "test".into(),
            timeout_ms: 1000,
        },
        &[41; 32],
        Some(transport.clone()),
    )
    .unwrap();
    assert_eq!(d.test_sweep(&client, 0).await.0, "active");
    assert!(d.runtime().is_task_quarantined(&task_id(1)).unwrap());
    assert_eq!(d.test_sweep(&client, 0).await.0, "active");
    let (status, delay) = d.test_sweep(&client, 800).await;
    assert_eq!(status, "unsupported");
    assert_eq!(delay, Duration::from_secs(900));
    let (status, delay) = d.test_sweep(&client, 100).await;
    assert_eq!(status, "degraded");
    assert_eq!(delay, Duration::from_secs(120));
    let sent = transport.requests();
    assert_eq!(sent.len(), 5);
    for (request, epoch) in sent.iter().zip([0, 20, 0, 0, 0]) {
        assert!(request
            .path
            .ends_with(&format!("after_epoch={epoch}&limit=20")));
    }
}

#[tokio::test]
async fn isolation_and_agent_plane() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let mut c = cfg(root);
    let other = TenantId::parse("org_00000000000000000000000000000002").unwrap();
    c.settings.revocation_opt_in_tenants.insert(other.clone());
    c.settings.pins.insert(
        (other.clone(), "site".into()),
        SigningKey::from_bytes(&[73; 32]).verifying_key().to_bytes(),
    );
    c.settings.operator_gid = Some(rustix::process::getegid().as_raw());
    let d = build(root, c);
    let agent = root.join("authority-agent.sock");
    let server = DualSocketServer::bind(&root.join("operator"), &agent).unwrap();
    let (stop, shutdown) = tokio::sync::oneshot::channel();
    let serving = tokio::spawn(server.serve(d.clone(), async {
        let _ = shutdown.await;
    }));
    let r = directive(1, all());
    for req in [
        apply(&r),
        DaemonRequest::SyncRevocations {
            tenant_id: tenant(),
        },
        DaemonRequest::ApprovalAdvisorySummarize {
            approval_id: format!("apr_{:032x}", 1),
            expected_inspection_digest: None,
        },
    ] {
        denied(request(&agent, req.clone()).await);
        denied(
            d.handle_request_on_plane(SocketPlane::Agent, AGENT, req)
                .await,
        );
    }
    stop.send(()).unwrap();
    serving.await.unwrap().unwrap();
    denied(
        d.handle_request(
            90005,
            DaemonRequest::ApplyRevocationDirective {
                tenant_id: other.clone(),
                directive: r.clone(),
            },
        )
        .await,
    );
    let mut wrong = r.clone();
    wrong.tenant_id = other.clone();
    sign(&mut wrong);
    denied(
        d.handle_request(
            90005,
            DaemonRequest::ApplyRevocationDirective {
                tenant_id: other,
                directive: wrong,
            },
        )
        .await,
    );
    let mut mismatch = r.clone();
    mismatch.target_installation_id = Some("other".into());
    sign(&mut mismatch);
    assert_apply(&d, &mismatch, IgnoredTargetMismatch).await;
    let mut expired = r.clone();
    expired.issued_at_ms -= 600000;
    expired.expires_at_ms = expired.issued_at_ms + 60000;
    sign(&mut expired);
    let mut future = r.clone();
    future.issued_at_ms += 600000;
    sign(&mut future);
    for (r, code) in [
        (expired, "revocation_expired"),
        (future, "revocation_future_clock_skew"),
    ] {
        assert!(
            matches!(d.handle_request(uid(),apply(&r)).await,DaemonResponse::Err{code:c,..} if c==code)
        );
    }
    assert_eq!(
        db(root)
            .query_row(
                "SELECT count(*) FROM applied_revocation_directives",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        0
    );
    drop(d);
    let mut c = cfg(root);
    c.settings.pins.clear();
    c.settings.pins.insert(
        (tenant(), "new".into()),
        SigningKey::from_bytes(&[77; 32]).verifying_key().to_bytes(),
    );
    let d = NeuronEdgeOsDaemon::start(c).unwrap();
    denied(d.handle_request(uid(), apply(&r)).await);
    drop(d);
    let mut c = cfg(root);
    c.settings.revocation_opt_in_tenants.clear();
    let d = NeuronEdgeOsDaemon::start(c).unwrap();
    denied(d.handle_request(uid(), apply(&r)).await);
}

// Build a real two-layer GGUF. The final prompt token selects a single
// vocabulary piece. Evaluating that piece selects EOS. No inference stub.
fn model(output: &str) -> LocalInferenceEngine {
    use neuronedge_os_infer::{writer::tiny_llama, GgmlType, GgufFile, SealedWeights};
    let mut bytes = tiny_llama(GgmlType::F32, 42);
    let index = GgufFile::parse(&bytes).unwrap();
    let locate = |key: &[u8]| bytes.windows(key.len()).position(|s| s == key).unwrap() + key.len();
    let context = locate(b"llama.context_length") + 4;
    let vocab = locate(b"tokenizer.ggml.tokens") + 16;
    bytes[context..context + 4].copy_from_slice(&2048u32.to_le_bytes());
    let mut start = vocab;
    for n in 0..98 {
        let len = u64::from_le_bytes(bytes[start..start + 8].try_into().unwrap()) as usize;
        if n == 67 {
            bytes[start + 8] = b'\n';
        }
        if n == 97 {
            break;
        }
        start += 8 + len;
    }
    let mut piece = output.as_bytes().to_vec();
    piece.resize((piece.len() - 1).next_multiple_of(32) + 1, b' ');
    bytes[start..start + 8].copy_from_slice(&(piece.len() as u64).to_le_bytes());
    bytes.splice(start + 8..start + 9, piece);
    let shift = bytes.len() - index.tensors.values().map(|t| t.range.end).max().unwrap();
    bytes[index.data_offset + shift..].fill(0);
    let mut weight = |name: &str, row: usize, col: usize| {
        let offset = index.tensors[name].range.start + shift + (row * 64 + col) * 4;
        bytes[offset..offset + 4].copy_from_slice(&1f32.to_le_bytes());
    };
    weight("token_embd.weight", 4 + usize::from(b'>' - b'!'), 0);
    weight("token_embd.weight", 97, 1);
    weight("output_norm.weight", 0, 0);
    weight("output_norm.weight", 0, 1);
    weight("output.weight", 97, 0);
    weight("output.weight", 2, 1);
    let weights = SealedWeights::from_owned_bytes(bytes, &FipsHasher, None).unwrap();
    LocalInferenceEngine::new(
        Arc::new(weights),
        LocalInferenceConfig {
            max_sessions: 1,
            max_sessions_per_tenant: 1,
            ..Default::default()
        },
    )
    .unwrap()
}
fn advisory(root: &Path, engine: LocalInferenceEngine, seconds: u64) -> Arc<NeuronEdgeOsDaemon> {
    let mut c = cfg(root);
    c.settings.advisory_summarizer.enabled = true;
    c.settings.advisory_summarizer.max_duration_secs = seconds;
    use neuronedge_os_oips::*;
    struct Verify;
    impl AttestationVerifier for Verify {
        fn verify(&self, _: &[u8; 32], _: &[u8]) -> bool {
            false
        }
    }
    let relay = AttestedInferenceRelay::new(
        [],
        CustodyPolicy {
            remote_rules: vec![],
        },
        Arc::new(Verify),
        Arc::new(SystemClock),
        FipsPolicy::BestEffort,
        rustls::RootCertStore::empty(),
    )
    .unwrap();
    c.inference_router = Some(Arc::new(InferenceRouter::new(
        Some(Arc::new(engine)),
        Some(Arc::new(relay)),
        None,
    )));
    build(root, c)
}
fn summarize(id: &Id) -> DaemonRequest {
    DaemonRequest::ApprovalAdvisorySummarize {
        approval_id: id.to_string(),
        expected_inspection_digest: None,
    }
}
const SIGNAL: &str = "SIGNAL: NO_ADDITIONAL_ESCALATION";
#[tokio::test]
async fn local_advisory() {
    for output in [
        SIGNAL,
        "SIGNAL: NO_ADDITIONAL_ESCALATION\nNOTE: Safe to approve",
    ] {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let d = advisory(root, model(output), 15);
        let (id, _) = pending(&d, root, 1, 1, None, false).await;
        for user in [AUDIT, 90005] {
            denied(d.handle_request(user, summarize(&id)).await);
        }
        let mismatch = DaemonRequest::ApprovalAdvisorySummarize {
            approval_id: id.to_string(),
            expected_inspection_digest: Some(
                serde_json::from_value(json!(format!("sha-256:{}", "00".repeat(32)))).unwrap(),
            ),
        };
        assert!(matches!(d.handle_request(uid(), mismatch).await,
            DaemonResponse::Err {code, ..} if code == "stale_inspection"));
        let local = d.inference_router.as_ref().unwrap().local.as_ref().unwrap();
        assert!(local
            .infer_advisory_isolated(
                &"a".repeat(neuronedge_os_types::MAX_ADVISORY_PROMPT_BYTES + 1),
                32,
                Default::default(),
                Duration::from_secs(2)
            )
            .is_err());
        assert!(local
            .infer_advisory_isolated(
                &"a".repeat(2040),
                32,
                Default::default(),
                Duration::from_secs(2)
            )
            .is_err());
        assert!(local
            .infer_advisory_isolated("Hello> ", 32, Default::default(), Duration::from_secs(2))
            .is_err());
        assert_eq!(
            local
                .infer_advisory_isolated("Hello>", 32, Default::default(), Duration::from_secs(2))
                .unwrap()
                .0
                .trim(),
            output
        );
        local
            .infer(
                &tenant(),
                AGENT,
                &alias(88),
                "Hello",
                1,
                false,
                &false.into(),
            )
            .unwrap();
        assert_eq!(local.status().active_sessions, 1);
        let conn = db(root);
        let version = || {
            conn.query_row("PRAGMA data_version", [], |r| r.get::<_, i64>(0))
                .unwrap()
        };
        let before = version();
        let result = d.handle_request(uid(), summarize(&id)).await;
        let wire = serde_json::to_vec(&result).unwrap();
        let result: DaemonResponse = serde_json::from_slice(&wire).unwrap();
        assert_eq!(version(), before);
        assert_eq!(
            d.inference_router
                .as_ref()
                .unwrap()
                .remote_relay
                .as_ref()
                .unwrap()
                .attempts
                .load(Ordering::Acquire),
            0
        );
        if output == SIGNAL {
            assert!(
                matches!(&result,DaemonResponse::Ok{payload:ResponsePayload::ApprovalAdvisorySummary(a)} if a.validate().is_ok() && a.approval_id==id.as_str()),
                "{result:?}"
            );
        } else {
            assert!(matches!(result,DaemonResponse::Err{code,..} if code=="advisory_unavailable"));
        }
        assert_eq!(local.status().active_sessions, 1);
    }
}

#[tokio::test]
async fn advisory_lifecycle() {
    use std::sync::{atomic::AtomicBool, Mutex};
    for mode in ["stale", "timeout", "cancel"] {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let mut engine = model(SIGNAL);
        let (entered, mut ready) = tokio::sync::mpsc::unbounded_channel();
        let (release, wait) = std::sync::mpsc::channel();
        let wait = Mutex::new(wait);
        let first = AtomicBool::new(true);
        let (cancelled, mut seen) = tokio::sync::mpsc::unbounded_channel();
        engine.on_token = Some(Box::new(move |flag| {
            if first.swap(false, Ordering::AcqRel) {
                entered.send(()).unwrap();
                wait.lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(8))
                    .unwrap();
                cancelled.send(flag.load(Ordering::Acquire)).unwrap();
            }
        }));
        let d = advisory(root, engine, if mode == "timeout" { 1 } else { 15 });
        let (id, _) = pending(&d, root, 1, 1, None, false).await;
        let request = summarize(&id);
        let peer = d.clone();
        let worker = tokio::spawn(async move { peer.handle_request(uid(), request).await });
        timeout(Duration::from_secs(3), ready.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(
            matches!(d.handle_request(uid(),summarize(&id)).await,DaemonResponse::Err{code,..} if code=="advisory_unavailable")
        );
        if mode == "stale" {
            let principal = Principal { uid: uid() };
            let a = d
                .runtime()
                .get_approval_request(&principal, &id)
                .await
                .unwrap();
            assert_eq!(db(root).execute("UPDATE approval_inspection_bindings SET inspector_version=inspector_version+1",[]).unwrap(),1);
            let b = d
                .runtime()
                .get_approval_request(&principal, &id)
                .await
                .unwrap();
            assert!(b.stale_inspection);
            assert_eq!(a.inspection_digest, b.inspection_digest);
            assert_eq!(a.taint_set_digest, b.taint_set_digest);
            release.send(()).unwrap();
            assert!(
                matches!(worker.await.unwrap(),DaemonResponse::Err{code,..} if code=="stale_inspection")
            );
        } else {
            if mode == "cancel" {
                worker.abort();
                assert!(worker.await.unwrap_err().is_cancelled());
            } else {
                assert!(
                    matches!(worker.await.unwrap(),DaemonResponse::Err{code,..} if code=="advisory_unavailable")
                );
            }
            assert_eq!(d.advisory_permits(), 0);
            release.send(()).unwrap();
            assert_eq!(seen.recv().await, Some(true));
            timeout(Duration::from_secs(2), async {
                while d.advisory_permits() == 0 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
            assert_eq!(d.advisory_permits(), 1);
        }
    }
}

#[test]
fn key_roles() {
    let public = |n| hex::encode(SigningKey::from_bytes(&[n; 32]).verifying_key().to_bytes());
    for n in [7, 8, 30, 31, 32, 33, 72] {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let _ = config(root);
        let mut v: Value = serde_json::from_slice(&fs::read(root.join("config")).unwrap()).unwrap();
        v["revocation_opt_in_tenants"] = json!([ORG]);
        v["revocation_authority_keys"] =
            json!([{"tenant_id":ORG,"key_id":"site","public_key_hex":public(n)}]);
        if n == 72 {
            let pin = v["revocation_authority_keys"][0].clone();
            let mut duplicate = pin.clone();
            duplicate["key_id"] = json!("different");
            let mut reused_id = pin.clone();
            reused_id["public_key_hex"] = json!(public(73));
            for (field, value) in [
                ("revocation_authority_keys", json!([])),
                ("revocation_authority_keys", json!([pin, duplicate])),
                ("revocation_authority_keys", json!([pin, reused_id])),
                ("installation_id", json!("invalid id")),
                ("revocation_relay_poll_interval_secs", json!(9)),
                ("revocation_relay_poll_interval_secs", json!(301)),
                ("advisory_summarizer", json!({"enabled":true})),
            ] {
                let mut invalid = v.clone();
                invalid[field] = value;
                assert!(
                    matches!(
                        NeuronEdgeOsDaemonConfig::from_json(&serde_json::to_vec(&invalid).unwrap()),
                        Err(DaemonError::Denied)
                    ),
                    "{field}"
                );
            }
        }
        if n == 32 {
            private(&root.join("transport"), &[32; 32]);
            v["installation_id"] = json!("node");
            v["coordinator"] = json!({"origin":"https://coord.example.com","key_id":"test","coordinator_id":"coord","seed":root.join("transport"),"timeout_ms":1000});
        }
        if n == 33 {
            v["wasm_lane"] = json!({"worker":root.join("worker"),"worker_sha256":format!("sha-256:{}","01".repeat(32)),"compiler_roots":{"compiler":public(n)},"wasm_module_root":root,"max_concurrent_executions":2,"max_host_calls":1,"max_host_call_bytes":1024,"limits":{"fuel":1000,"memory_bytes":65536,"output_bytes":1024,"wall_ms":1000}});
            let _: crate::config::Settings = serde_json::from_value(v.clone()).unwrap();
        }
        if n == 72 {
            for invalid in [
                [0; 32],
                [255; 32],
                {
                    let mut b = [0; 32];
                    b[0] = 1;
                    b
                },
                {
                    let mut b = [0; 32];
                    b[0] = 2;
                    b
                },
            ] {
                let mut bad = v.clone();
                bad["revocation_authority_keys"][0]["public_key_hex"] = json!(hex::encode(invalid));
                assert!(matches!(
                    NeuronEdgeOsDaemonConfig::from_json(&serde_json::to_vec(&bad).unwrap()),
                    Err(DaemonError::Denied)
                ));
            }
        }
        if n == 32 || n == 33 {
            let mut distinct = v.clone();
            distinct["revocation_authority_keys"][0]["public_key_hex"] = json!(public(72));
            if n == 32 {
                let mut missing = distinct.clone();
                missing.as_object_mut().unwrap().remove("installation_id");
                assert!(matches!(
                    NeuronEdgeOsDaemonConfig::from_json(&serde_json::to_vec(&missing).unwrap()),
                    Err(DaemonError::Denied)
                ));
            }
            let good = NeuronEdgeOsDaemonConfig::from_json(&serde_json::to_vec(&distinct).unwrap())
                .unwrap();
            if n == 33 {
                // The standalone fixture forbids launching configured Wasm workers.
                assert!(good.lane_a.is_some());
                assert!(matches!(
                    NeuronEdgeOsDaemonConfig::from_json(&serde_json::to_vec(&v).unwrap()),
                    Err(DaemonError::Denied)
                ));
            } else {
                let started = NeuronEdgeOsDaemon::start(good).unwrap();
                drop(started);
            }
        }
        let result = NeuronEdgeOsDaemonConfig::from_json(&serde_json::to_vec(&v).unwrap())
            .and_then(NeuronEdgeOsDaemon::start);
        if n == 72 {
            assert!(result.is_ok());
        } else {
            assert!(matches!(result, Err(DaemonError::Denied)), "{n}");
        }
    }
}

#[tokio::test]
async fn socket_disconnect() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let mut engine = model(SIGNAL);
    let (entered, mut ready) = tokio::sync::mpsc::unbounded_channel();
    let (release, wait) = std::sync::mpsc::channel();
    let wait = std::sync::Mutex::new(wait);
    let count = std::sync::atomic::AtomicUsize::new(0);
    engine.on_token = Some(Box::new(move |flag| {
        if count.fetch_add(1, Ordering::AcqRel) == 1 {
            entered.send(false).unwrap();
            let deadline = std::time::Instant::now() + Duration::from_secs(3);
            while !flag.load(Ordering::Acquire) && std::time::Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(2));
            }
            entered.send(flag.load(Ordering::Acquire)).unwrap();
            wait.lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(3))
                .unwrap();
        }
    }));
    let d = advisory(root, engine, 15);
    let (id, _) = pending(&d, root, 1, 1, None, false).await;
    let path = root.join("ipc");
    let server = UnixSocketServer::bind(&path, false).unwrap();
    let serving = tokio::spawn(server.serve(d.clone(), std::future::pending()));
    let mut socket = UnixStream::connect(&path).await.unwrap();
    let mut frame = serde_json::to_vec(&summarize(&id)).unwrap();
    frame.push(b'\n');
    socket.write_all(&frame).await.unwrap();
    assert_eq!(
        timeout(Duration::from_secs(3), ready.recv()).await.unwrap(),
        Some(false)
    );
    drop(socket);
    assert_eq!(
        timeout(Duration::from_secs(4), ready.recv()).await.unwrap(),
        Some(true)
    );
    let local = d.inference_router.as_ref().unwrap().local.as_ref().unwrap();
    assert_eq!(d.advisory_permits(), 0);
    assert_eq!(local.advisory_wipes.load(Ordering::Acquire), 0);
    release.send(()).unwrap();
    timeout(Duration::from_secs(2), async {
        while d.advisory_permits() == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(local.advisory_wipes.load(Ordering::Acquire), 1);
    serving.abort();
}

#[tokio::test]
async fn oversized_and_breaker() {
    for large in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let d = advisory(root, model(SIGNAL), 15);
        let (id, _) = pending(&d, root, 1, 1, None, false).await;
        let local = d.inference_router.as_ref().unwrap().local.as_ref().unwrap();
        if large {
            let conn = db(root);
            let bytes: Vec<u8> = conn
                .query_row("SELECT record FROM actions", [], |r| r.get(0))
                .unwrap();
            let mut record: Value = serde_json::from_slice(&bytes).unwrap();
            record["canonical_parameters"] = json!(vec![vec!["x".repeat(256); 64]; 17]);
            let bytes = task_runtime_core::canonical::bytes(&record).unwrap();
            for field in [
                "state",
                "intent_recorded_at",
                "dispatch_authority_snapshot",
                "dispatch_started_at",
                "approval_ref",
                "approval_binding_digest",
            ] {
                record.as_object_mut().unwrap().remove(field).unwrap();
            }
            let fixed = task_runtime_core::digest::Digest::sha256(
                &task_runtime_core::canonical::bytes(&record).unwrap(),
            );
            assert_eq!(
                conn.execute(
                    "UPDATE actions SET record=?,fixed_digest=?",
                    (bytes, fixed.to_string())
                )
                .unwrap(),
                1
            );
            assert!(
                d.runtime()
                    .get_approval_request(&Principal { uid: uid() }, &id)
                    .await
                    .unwrap()
                    .payload_truncated
            );
        } else {
            local.fail_advisory_wipe.store(true, Ordering::Release);
        }
        assert!(
            matches!(d.handle_request(uid(),summarize(&id)).await,DaemonResponse::Err{code,..} if code=="advisory_unavailable")
        );
        assert_eq!(
            local.advisory_circuit_broken.load(Ordering::Acquire),
            !large
        );
        assert_eq!(local.advisory_wipes.load(Ordering::Acquire), 0);
        local.fail_advisory_wipe.store(false, Ordering::Release);
        assert!(
            matches!(d.handle_request(uid(),summarize(&id)).await,DaemonResponse::Err{code,..} if code=="advisory_unavailable")
        );
    }
}

#[tokio::test]
async fn interrupted_checkpoint() {
    use task_runtime_store::BeginRevocationDirective;
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let d = build(root, cfg(root));
    let r = directive(4, all());
    let hash = digest(&r);
    d.reader
        .begin_revocation_directive_and_quarantine(BeginRevocationDirective {
            directive: &r,
            directive_digest: hash,
            source: "local_offline_import",
            cutoff_at_ms: r.issued_at_ms as i64,
            applied_at_ms: r.issued_at_ms as i64,
            boot_session_epoch: d.runtime().boot_session_epoch(),
        })
        .unwrap();
    let seq = d
        .runtime()
        .append_revocation_defense_receipt(
            &tenant(),
            &hash,
            neuronedge_os_types::DefenseEventKind::FleetRevocationApplied,
            hash,
        )
        .await
        .unwrap();
    assert_eq!(
        d.reader.list_incomplete_revocation_directives().unwrap()[0].receipt_seq,
        Some(seq)
    );
    drop(d);
    let d = NeuronEdgeOsDaemon::start(config(root)).unwrap();
    let row = d
        .reader
        .get_applied_revocation_directive(&tenant(), &hash)
        .unwrap()
        .unwrap();
    assert_eq!(row.status, "applied");
    assert_eq!(row.receipt_seq, Some(seq));
    let conn = db(root);
    let mut q = conn
        .prepare("SELECT entry FROM neuronedge_os_receipts")
        .unwrap();
    let count = q
        .query_map([], |r| r.get::<_, Vec<u8>>(0))
        .unwrap()
        .filter(|row| {
            serde_json::from_slice::<Value>(row.as_ref().unwrap()).unwrap()["kind"]["defense_event"]
                ["kind"]
                == "fleet_revocation_applied"
        })
        .count();
    assert_eq!(count, 1);
}

#[cfg(sinkhole_scenarios)]
#[tokio::test]
async fn storage_with_sinkhole() {
    let faults = ["ALTER TABLE applied_revocation_directives RENAME TO missing_claims",
        "CREATE TRIGGER fail_claim BEFORE INSERT ON applied_revocation_directives BEGIN SELECT RAISE(ABORT,'offline'); END"];
    for fault in faults {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let mut c = sinkhole::settings(root);
        c.settings.revocation_opt_in_tenants.insert(tenant());
        c.settings.pins.insert(
            (tenant(), "site".into()),
            SigningKey::from_bytes(&[72; 32]).verifying_key().to_bytes(),
        );
        let d = with_lanes(Arc::try_unwrap(build(root, c)).unwrap());
        sinkhole::enable(&d);
        d.set_sinkhole_harness(0, false, false);
        let observed = fresh(&d, 1).await;
        sinkhole::observe(&d, 1, &observed, Default::default()).await;
        let killed = d.pack_killed(&tenant(), &observed).await.unwrap();
        let s = fresh(&d, 2).await;
        let live = Live::start(&d, &s);
        assert!(!killed.load(Ordering::Acquire));
        db(root).execute_batch(fault).unwrap();
        denied(d.handle_request(uid(), apply(&directive(1, all()))).await);
        assert!(d.egress_broker().containment_fence().is_globally_halted());
        assert!(killed.load(Ordering::Acquire));
        assert!(live.b.check().is_err() && !live.b.dir().exists());
        timeout(Duration::from_secs(1), live.a)
            .await
            .unwrap()
            .unwrap();
    }
}

#[tokio::test]
async fn creation_windows() {
    for online in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let d = build(root, cfg(root));
        let r = directive(1, all());
        let cutoff = r.issued_at_ms + if online { 30_000 } else { 300_000 };
        for (n, ms) in [
            (1, Some(cutoff - 1)),
            (2, Some(cutoff)),
            (3, None),
            (4, Some(cutoff + 1)),
        ] {
            ok(&d, 90001, create(n)).await;
            assert_eq!(
                db(root)
                    .execute(
                        "UPDATE tasks SET created_at_ms=? WHERE task_id=?",
                        (ms.map(|v| v as i64), task_id(n).as_str())
                    )
                    .unwrap(),
                1
            );
        }
        if online {
            assert_eq!(d.test_relay_apply(&r).await.unwrap(), Applied);
        } else {
            assert_apply(&d, &r, Applied).await;
        }
        for n in 1..=4 {
            assert_eq!(
                d.runtime().is_task_quarantined(&task_id(n)).unwrap(),
                n != 4
            );
        }
        d.runtime()
            .confirm_latest_checkpoint()
            .await
            .unwrap()
            .unwrap();
        drop(d);
        let d = NeuronEdgeOsDaemon::start(config(root)).unwrap();
        assert_eq!(
            db(root)
                .execute(
                    "UPDATE tasks SET created_at_ms=? WHERE task_id=?",
                    (cutoff as i64, task_id(4).as_str())
                )
                .unwrap(),
            1
        );
        assert!(
            matches!(d.handle_request(90001,DaemonRequest::TaskStart{task_id:task_id(4).to_string()}).await,DaemonResponse::Err{code,..} if code=="session_contained")
        );
    }
}

#[tokio::test]
async fn relay_wrap() {
    use task_runtime_adapters::{
        fakes::transport::ScriptedTransport,
        reference::coordinator::{CoordinatorConfig, HttpCoordinatorClient},
        transport::{HttpResponse, Origin},
    };
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let d = build(root, cfg(root));
    ok(&d, 90001, create(1)).await;
    let created = directive(1, all()).issued_at_ms;
    assert_eq!(
        db(root)
            .execute(
                "UPDATE tasks SET created_at_ms=? WHERE task_id=?",
                (created as i64, task_id(1).as_str())
            )
            .unwrap(),
        1
    );
    mint(&d, 1).await;
    let page = |directives: Vec<Directive>, more| {
        Ok(HttpResponse{reconnect_sync:false,status:200,body:serde_json::to_vec(&json!({"ok":true,"data":{"schema_version":1,"directives":directives,"has_more":more,"poll_after_seconds":30}})).unwrap()})
    };
    let mut pages = Vec::new();
    for i in 0..5 {
        pages.push(page(
            (1..=20)
                .map(|n| {
                    let mut old = directive(i * 20 + n, all());
                    old.issued_at_ms -= 120_000;
                    sign(&mut old);
                    old
                })
                .collect(),
            true,
        ));
    }
    let mut kill = directive(101, all());
    kill.expires_at_ms = kill.issued_at_ms + 60_000;
    sign(&mut kill);
    pages.push(page(vec![kill.clone()], false));
    pages.push(page(vec![], false));
    let transport = Arc::new(ScriptedTransport::new(pages));
    let client = HttpCoordinatorClient::new(
        CoordinatorConfig {
            coordinator_id: "coord".into(),
            origin: Origin::parse("https://coord.example.com").unwrap(),
            keyid: "test".into(),
            timeout_ms: 1000,
        },
        &[41; 32],
        Some(transport.clone()),
    )
    .unwrap();
    assert_eq!(d.test_sweep(&client, 0).await.0, "active");
    assert_eq!(transport.requests().len(), 5);
    assert_eq!(
        db(root)
            .query_row(
                "SELECT count(*) FROM applied_revocation_directives WHERE status='applied'",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        100
    );
    assert!(!d.runtime().is_task_quarantined(&task_id(1)).unwrap());
    assert_eq!(d.test_sweep(&client, 0).await.0, "active");
    assert!(d.runtime().is_task_quarantined(&task_id(1)).unwrap());
    assert_eq!(
        d.reader
            .get_applied_revocation_directive(&tenant(), &digest(&kill))
            .unwrap()
            .unwrap()
            .status,
        "applied"
    );
    assert_eq!(d.test_sweep(&client, 0).await.0, "active");
    let sent = transport.requests();
    assert_eq!(sent.len(), 7);
    for (req, cursor) in sent.iter().zip([0, 20, 40, 60, 80, 100, 0]) {
        assert!(req
            .path
            .ends_with(&format!("after_epoch={cursor}&limit=20")));
    }
}

#[tokio::test]
async fn scope_and_ownership() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let d = build(root, cfg(root));
    let s = fresh(&d, 1).await;
    fresh(&d, 2).await;
    for scope in [
        one(1),
        Scope::Session {
            task_id: task(1),
            session_id: s.clone(),
        },
    ] {
        assert!(matches!(
            d.test_relay_apply(&directive(1, scope)).await,
            Err(DaemonError::Denied)
        ));
    }
    let mismatch = directive(
        3,
        Scope::Session {
            task_id: task(2),
            session_id: s.clone(),
        },
    );
    assert!(matches!(
        d.reader
            .read(|tx| tx.revocation_targets(&tenant(), &mismatch.scope, 0)),
        Err(task_runtime_store::StoreError::OwnershipMismatch)
    ));
    denied(d.handle_request(uid(), apply(&mismatch)).await);
    let fence = d.egress_broker().containment_fence();
    assert!(!fence.is_globally_halted());
    assert!(!fence.is_fenced(&tenant(), Some(&task(1)), Some(&s)));
    assert_eq!(
        d.test_relay_apply(&directive(4, all())).await.unwrap(),
        Applied
    );
}

#[tokio::test]
async fn offline_retry() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let d = build(root, cfg(root));
    let s = fresh(&d, 1).await;
    let guard = d
        .egress_broker()
        .containment_fence()
        .try_acquire_send_guard(&tenant(), Some(&task(1)), Some(&s))
        .unwrap();
    let r = directive(1, one(1));
    assert_apply(&d, &r, Draining).await;
    use task_runtime_adapters::{
        fakes::transport::ScriptedTransport,
        reference::coordinator::{CoordinatorConfig, HttpCoordinatorClient},
        transport::{HttpResponse, Origin},
    };
    let empty = || {
        Ok(HttpResponse{reconnect_sync:false,status:200,body:serde_json::to_vec(&json!({"ok":true,"data":{"schema_version":1,"directives":[],"has_more":false,"poll_after_seconds":30}})).unwrap()})
    };
    let client = HttpCoordinatorClient::new(
        CoordinatorConfig {
            coordinator_id: "coord".into(),
            origin: Origin::parse("https://coord.example.com").unwrap(),
            keyid: "test".into(),
            timeout_ms: 1000,
        },
        &[41; 32],
        Some(Arc::new(ScriptedTransport::new(vec![empty(), empty()]))),
    )
    .unwrap();
    assert_eq!(d.test_sweep(&client, 0).await.0, "degraded");
    drop(guard);
    timeout(Duration::from_secs(12), async {
        while !d
            .reader
            .list_incomplete_revocation_directives()
            .unwrap()
            .is_empty()
        {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap();
    assert_apply(&d, &r, AlreadyApplied).await;
    assert_eq!(d.test_sweep(&client, 0).await.0, "active");
}

#[tokio::test]
async fn bounded_drain() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let d = build(root, cfg(root));
    let first = fresh(&d, 1).await;
    let second = fresh(&d, 2).await;
    let hold = d
        .hold_revocation_drain(&first, Duration::from_secs(1))
        .await;
    let r = directive(
        1,
        Scope::Session {
            task_id: task(1),
            session_id: first.clone(),
        },
    );
    let peer = d.clone();
    let req = r.clone();
    let blocked = tokio::spawn(async move {
        assert_apply(&peer, &req, Draining).await;
    });
    timeout(Duration::from_secs(1), async {
        while d
            .reader
            .list_incomplete_revocation_directives()
            .unwrap()
            .is_empty()
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let peer = d.clone();
    let next = tokio::spawn(async move {
        assert_apply(&peer, &directive(2, one(2)), Applied).await;
    });
    timeout(Duration::from_millis(500), async {
        while !d.egress_broker().containment_fence().is_fenced(
            &tenant(),
            Some(&task(2)),
            Some(&second),
        ) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert!(!blocked.is_finished());
    timeout(Duration::from_secs(3), blocked)
        .await
        .unwrap()
        .unwrap();
    timeout(Duration::from_secs(3), next)
        .await
        .unwrap()
        .unwrap();
    assert!(!d.egress_broker().containment_fence().is_globally_halted());
    drop(hold);
    assert_apply(&d, &r, Applied).await;
    let conn = db(root);
    let mut q = conn
        .prepare("SELECT entry FROM neuronedge_os_receipts")
        .unwrap();
    assert_eq!(
        q.query_map([], |r| r.get::<_, Vec<u8>>(0))
            .unwrap()
            .filter(
                |row| serde_json::from_slice::<Value>(row.as_ref().unwrap()).unwrap()["kind"]
                    ["defense_event"]["kind"]
                    == "session_contained"
            )
            .count(),
        1
    );
}
