//! Out-of-process guest and authority simulations.
#![cfg(feature = "test-driver")]
#![allow(clippy::unwrap_used, clippy::panic)]
use neuronedge_os_egress::{EgressBroker, SecretScrubber, TypedCallRequest, TypedCallResponse};
use neuronedge_os_lane_posix::{bridge::*, browser::*, *};
use neuronedge_os_types::{SecretRef, SessionId, TenantId};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
fn tenant(n: u8) -> TenantId {
    TenantId::parse(&format!("ten_{n:032x}")).unwrap()
}
fn session() -> SessionId {
    SessionId::parse(&format!("sess_{}", "1".repeat(32))).unwrap()
}
fn wait_for<T>(f: impl std::future::Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(f)
}
use serde_json::{json, Value};
use std::{
    cell::{Cell, RefCell},
    fs,
    os::unix::{fs::PermissionsExt, net::UnixStream},
    path::PathBuf,
    process::Command,
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use task_runtime_core::{
    base64::standard_encode,
    browser_authority::{HardwareAssertionEnvelope, HardwareAssertionPurpose},
    browser_guard_v1::*,
    canonical,
    digest::Digest,
    ed25519::{Signer, SigningKey},
    reason::ReasonCode,
};

const SECRET: &[u8] = b"broker-only-credential";
fn reference() -> SecretRef {
    SecretRef::parse(&format!("NE_SECRET_REF_{}", "1".repeat(64))).unwrap()
}
struct Vault;
impl KnownSecrets for Vault {
    fn check(&self, b: &[u8]) -> Result<()> {
        SecretScrubber::check(b, &[SECRET]).map_err(|_| PosixLaneError::Denied)
    }
    fn permits(&self, t: &TenantId, s: &SessionId, r: &SecretRef) -> bool {
        t == &tenant(1) && s == &session() && r == &reference()
    }
}
#[derive(Default)]
struct Gate {
    calls: Cell<usize>,
    sent: Cell<usize>,
    dir: RefCell<PathBuf>,
    scratch: RefCell<Option<fs::File>>,
    registry: RevocationRegistry,
}
impl LaneBAuthorityGate for Gate {
    fn authorize_browser_egress(
        &self,
        _: &Execution,
        event: &GuestEvent,
    ) -> Option<BrowserDestination> {
        matches!(event,GuestEvent::EgressRequest{action_id,..} if action_id=="egress"||action_id=="call-1").then(|| {
            BrowserDestination {
                origin: "https://example.org".into(),
                authorization: true,
            }
        })
    }
    fn authorize_and_dispatch(
        &self,
        e: &Execution,
        _: &FencedEgressBroker<'_>,
        id: &str,
        req: &TypedCallRequest,
    ) -> Result<TypedCallResponse> {
        self.calls.set(self.calls.get() + 1);
        assert_eq!(req.secret_ref, Some(reference()));
        assert_eq!(req.route, "/repository");
        if id == "unapproved" {
            return Err(PosixLaneError::Denied);
        }
        if id == "revoked" {
            wait_for(self.registry.revoke_session(e.tenant(), e.session()))?
        }
        e.dispatch(|| {
            self.sent.set(self.sent.get() + 1);
            let swapped =
                if Vault.permits(e.tenant(), e.session(), req.secret_ref.as_ref().unwrap()) {
                    SECRET
                } else {
                    return Err(PosixLaneError::Denied);
                };
            let payload = if id == "echo" {
                std::str::from_utf8(swapped).unwrap()
            } else {
                "approved"
            };
            Ok(TypedCallResponse {
                fields: [("result".into(), json!(payload))].into_iter().collect(),
            })
        })
    }
}
struct Agent<'a>(&'a Gate, &'a str);
impl PosixVmDriver for Agent<'_> {
    fn kind(&self) -> PosixVmBackendKind {
        if self.1 == "wrong" {
            PosixVmBackendKind::Unsupported
        } else {
            PosixVmBackendKind::TestDriver
        }
    }
    fn launch(&self, e: &Execution, s: &dyn KnownSecrets) -> Result<UnixStream> {
        *self.0.dir.borrow_mut() = e.dir().into();
        assert_eq!(
            fs::metadata(e.dir()).unwrap().permissions().mode() & 0o777,
            0o700
        );
        let d = VsockSessionDriver {
            program: std::env::current_exe().unwrap(),
            args: vec!["--exact".into(), "guest_process".into(), self.1.into()],
        };
        let channel = d.launch(e, s)?;
        *self.0.scratch.borrow_mut() = Some(fs::File::open(e.dir().join("scratch"))?);
        if self.1 == "race" {
            let (started, wait) = std::sync::mpsc::channel();
            thread::scope(|scope| {
                let reg = &self.0.registry;
                let revoker = scope.spawn(move || {
                    wait.recv().unwrap();
                    wait_for(reg.revoke_handle(&tenant(1), "handle")).unwrap()
                });
                e.dispatch(|| {
                    started.send(()).unwrap();
                    while e.check().is_ok() {
                        thread::yield_now()
                    }
                    assert!(!revoker.is_finished());
                    Ok(())
                })?;
                revoker.join().unwrap();
                e.dispatch(|| panic!("dispatch after revocation"))
            })?;
        }
        Ok(channel)
    }
}
impl Gate {
    fn run(
        &self,
        mode: &str,
        browser: Option<&mut BrowserGuardFederation<'_>>,
    ) -> Result<GuestEvent> {
        let broker = EgressBroker::new(
            Default::default(),
            Default::default(),
            neuronedge_os_crypto_fips::FipsPolicy::BestEffort,
            rustls::RootCertStore::empty(),
        );
        let bridge = BrokerEgressBridge {
            broker: &broker,
            gate: self,
        };
        let supervisor = PosixLaneSupervisor {
            registry: &self.registry,
            timeout: if mode == "timeout" {
                Duration::from_millis(500)
            } else {
                Duration::from_secs(8)
            },
            max_output_bytes: 1024,
        };
        let mut w = PosixWorkspaceInput {
            egress_placeholders: vec![reference()],
            ..Default::default()
        };
        if browser.is_some() {
            w.command = PosixToolCommand::BrowserGuard
        } else {
            w.args = vec!["clone".into(), "source".into(), "work".into()];
            w.env.insert("REF".into(), reference().as_str().into());
            w.files
                .insert("test.sh".into(), b"test -d work/.git".to_vec());
        }
        if mode == "secret" {
            w.files.insert("bad".into(), SECRET.to_vec());
        }
        let result = supervisor.run(
            PosixRunRequest {
                authorized_at: Instant::now(),
                tenant: &tenant(1),
                session: &session(),
                handle: "handle",
                input: w,
            },
            &Agent(self, mode),
            &Vault,
            &bridge,
            browser,
        );
        assert!(!self.dir.borrow().exists());
        if let Some(f) = self.scratch.borrow().as_ref() {
            assert_eq!(f.metadata().unwrap().len(), 0)
        }
        result
    }
}
fn request(mode: &str) -> GuestEvent {
    GuestEvent::EgressRequest {
        connector_id: "git".into(),
        operation_name: "clone".into(),
        method: if mode == "connect" { "CONNECT" } else { "GET" }.into(),
        route: if mode == "proxy" {
            "https://evil.test"
        } else {
            "/repository"
        }
        .into(),
        headers: vec![],
        body: vec![],
        secret_ref: Some(reference()),
        action_id: mode.into(),
    }
}
#[test]
fn guest_process() {
    let args: Vec<_> = std::env::args().collect();
    let Some(path) = args.last().filter(|p| p.ends_with("agent.sock")) else {
        // In the parent, also check that a shutdown frame round-trips.
        let mut frame = Vec::new();
        write_frame(&mut frame, &GuestCommand::Shutdown).unwrap();
        assert!(matches!(read_frame(&frame[..]), Ok(GuestCommand::Shutdown)));
        return;
    };
    let mode = &args[args.len() - 2];
    let mut stream = UnixStream::connect(path).unwrap();
    if matches!(mode.as_str(), "timeout" | "race") {
        thread::sleep(Duration::from_secs(30));
        return;
    }
    match read_frame(&mut stream).unwrap() {
        GuestCommand::Exec {
            tool: PosixToolCommand::Git,
            args,
            env,
            files,
            ..
        } => {
            assert_eq!(env["REF"], reference().as_str());
            write_frame(&mut stream, &request(mode)).unwrap();
            let GuestCommand::EgressResponse(v) = read_frame(&mut stream).unwrap() else {
                panic!()
            };
            assert_eq!(v, json!({"result":"approved"}));
            assert!(Command::new("/usr/bin/git")
                .args(["init", "--bare", "source"])
                .status()
                .unwrap()
                .success());
            assert!(Command::new("/usr/bin/git")
                .args(args)
                .status()
                .unwrap()
                .success());
            fs::write("test.sh", &files["test.sh"]).unwrap();
            assert!(Command::new("/bin/bash")
                .arg("test.sh")
                .status()
                .unwrap()
                .success());
        }
        GuestCommand::BrowserSession { .. } => guard(&mut stream, mode),
        _ => panic!(),
    }
    write_frame(
        &mut stream,
        &GuestEvent::ExecResult {
            exit_code: 0,
            stdout: b"passed".to_vec(),
            stderr: vec![],
            duration_ms: 20,
        },
    )
    .unwrap();
}
#[test]
fn clone_test_and_projection() {
    let g = Gate::default();
    assert!(
        matches!(g.run("approved",None).unwrap(),GuestEvent::ExecResult{stdout,..} if stdout==b"passed")
    );
    assert_eq!(g.sent.get(), 1);
}
#[test]
fn denies_egress_and_echo() {
    for (mode, calls, sent) in [
        ("connect", 0, 0),
        ("proxy", 0, 0),
        ("unapproved", 1, 0),
        ("revoked", 1, 0),
        ("echo", 1, 1),
    ] {
        let g = Gate::default();
        assert!(g.run(mode, None).is_err());
        assert_eq!((g.calls.get(), g.sent.get()), (calls, sent), "{mode}");
    }
}
#[test]
fn revoked_or_secret_before_launch() {
    for mode in ["secret", "session", "handle", "wrong"] {
        let g = Gate::default();
        if mode == "session" {
            wait_for(g.registry.revoke_session(&tenant(1), &session())).unwrap()
        }
        if mode == "handle" {
            wait_for(g.registry.revoke_handle(&tenant(1), mode)).unwrap()
        }
        assert!(g.run(mode, None).is_err());
        assert!(g.dir.borrow().as_os_str().is_empty());
    }
}
#[test]
fn kill_on_deadline_and_drain_on_revoke() {
    for mode in ["timeout", "race"] {
        let g = Gate::default();
        let start = Instant::now();
        assert!(matches!(g.run(mode, None), Err(PosixLaneError::Stopped)));
        assert!(start.elapsed() < Duration::from_secs(4));
        assert!(g.scratch.borrow().is_some());
    }
}

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}
fn unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}
struct Operator<'a>(&'a str, usize, Arc<AtomicBool>);
impl CheckpointStore for Operator<'_> {
    fn append_and_sync(
        &mut self,
        _: &IntentCheckpointRecord,
    ) -> std::result::Result<(), ReasonCode> {
        if self.0 == "storage" {
            return Err(ReasonCode::DependencyUnavailable);
        }
        if self.0 == "disable_ack" {
            self.2.store(false, Ordering::SeqCst);
        }
        self.1 += 1;
        Ok(())
    }
}
impl BrowserOperator for Operator<'_> {
    fn assert_user(
        &mut self,
        _: &GuestEvent,
        a: &BrowserApprovalV1,
    ) -> Result<HardwareAssertionEnvelope> {
        assert!(!matches!(self.0, "spoof" | "preview" | "body" | "badtool"));
        if self.0 == "disable" {
            self.2.store(false, Ordering::SeqCst);
        }
        let mut proof = HardwareAssertionEnvelope {
            purpose: HardwareAssertionPurpose::HeldMutationApproval,
            principal_id: "operator".into(),
            unit_id: "g".into(),
            target_id: a.pause_handle.clone(),
            challenge: a.challenge().unwrap(),
            exp_unix: unix() + 60,
            user_verified: self.0 != "uv",
            signature_base64: String::new(),
        };
        proof.signature_base64 = standard_encode(&key(3).sign(&proof.signing_bytes()).to_bytes());
        if self.0 == "proof" {
            proof.challenge.push('0')
        }
        Ok(proof)
    }
}
fn policy() -> GrantPolicy {
    GrantPolicy {
        grant_id: "g".into(),
        issuer_kid: "issuer".into(),
        allowed_origins: vec!["https://example.org".into()],
        allowed_subresource_origins: vec![],
        allowed_read_path_prefixes: vec!["/".into()],
        allowed_ip_cidrs: vec![],
        allowed_actions: vec!["browser.submit".into()],
        max_tool_calls: 3,
        max_navigations: 1,
        max_mutations: 1,
        max_snapshot_bytes: 1024,
        issued_at_unix: unix(),
        max_session_duration_secs: 300,
        allow_screenshots: false,
    }
}
fn test_hash(bytes: &[u8]) -> Digest {
    use neuronedge_os_crypto_traits::Hasher;
    Digest::parse(&format!(
        "sha-256:{}",
        hex::encode(neuronedge_os_crypto_fips::FipsHasher.sha256(bytes))
    ))
    .unwrap()
}
fn receipt(s: &mut UnixStream, mut value: Value) -> Digest {
    let mut msg = format!("{}\0", value["schema"].as_str().unwrap()).into_bytes();
    msg.extend(canonical::bytes(&value).unwrap());
    value["signature_b64"] = json!(standard_encode(&key(2).sign(&msg).to_bytes()));
    let head = test_hash(&canonical::bytes(&value).unwrap());
    write_frame(s, &GuestEvent::BrowserReceipt(value)).unwrap();
    head
}
fn guard(s: &mut UnixStream, mode: &str) {
    if mode == "bypass" {
        write_frame(s, &request(mode)).unwrap();
        return;
    }
    let mut nonce = [0; 16];
    let token = if mode == "replay" { "ok" } else { mode };
    nonce[..token.len()].copy_from_slice(token.as_bytes());
    let hello = BrowserHello::new(&key(2).verifying_key(), nonce);
    write_frame(&mut *s, &GuestEvent::BrowserHello(hello.clone())).unwrap();
    let GuestCommand::BrowserGrant(g) = read_frame(&mut *s).unwrap() else {
        panic!()
    };
    if mode == "signature" {
        let invalid = json!({"schema":"oags.browser.genesis.v1","ledger_id":"ledger","seq":0,
            "prev_receipt_sha256":null,"session_nonce":hello.session_nonce,
            "session_pubkey_b64":hello.session_pubkey_b64,"audience_sha256":hello.audience_sha256,
            "grant":g,"grant_sha256":g.digest().unwrap(),"signature_b64":standard_encode(&[0;64])});
        write_frame(s, &GuestEvent::BrowserReceipt(invalid)).unwrap();
        return;
    }
    let prev = receipt(
        s,
        json!({"schema":"oags.browser.genesis.v1","ledger_id":"ledger","seq":0,"prev_receipt_sha256":null,"session_nonce":hello.session_nonce,"session_pubkey_b64":hello.session_pubkey_b64,"audience_sha256":hello.audience_sha256,"grant":g,"grant_sha256":g.digest().unwrap(),"readonly_policy_sha256":null,"attestation_ref":null}),
    );
    let origin = match mode {
        "origin" => "https://other.org",
        "http" => "http://example.org",
        _ => "https://example.org",
    };
    if matches!(
        mode,
        "read" | "outcomes" | "failed" | "extra" | "missing" | "egress"
    ) {
        if mode == "egress" {
            write_frame(&mut *s, &request(mode)).unwrap();
            assert!(matches!(
                read_frame(&mut *s),
                Ok(GuestCommand::EgressResponse(_))
            ));
        }
        let mut r = json!({"schema":"oags.browser.receipt.v1","ledger_id":"ledger","seq":1,"prev_receipt_sha256":prev,"approval":null,"origin":null,"tool_call_id":"c","action_digest":null,"outcome":"executed","reason_code":null,"tool_call_digest":null});
        if mode == "outcomes" {
            for (i, outcome) in [
                "approval_required",
                "aborted",
                "uncertain",
                "denied",
                "session_terminated",
            ]
            .into_iter()
            .enumerate()
            {
                r["seq"] = json!(i + 1);
                r["outcome"] = json!(outcome);
                r["prev_receipt_sha256"] = json!(receipt(s, r.clone()));
            }
            return;
        }
        match mode {
            "failed" => r["outcome"] = json!("failed"),
            "extra" => r["unknown"] = json!(1),
            "missing" => {
                r.as_object_mut().unwrap().remove("origin");
            }
            _ => {}
        }
        receipt(s, r);
        return;
    }
    // Published oags-browser-v1 approval vector, including the query and auth presence.
    let mutation = matches!(mode, "send" | "resend" | "changed");
    let digest = if mutation {
        test_hash(&canonical::bytes(&json!({"method":"POST","url":"https://example.org/repository","semantic_headers":{"content_type":"application/json","x_http_method_override":null,"x_method_override":null,"has_authorization_header":true},"body_sha256":test_hash(b"{}"),"initiating_origin":origin,"tool_call_id":"call-1"})).unwrap())
    } else {
        Digest::parse("sha-256:547e554972fb95ebe78e3c333a925eff9127fc0516b7c4908c66a0606fe54a17")
            .unwrap()
    };
    write_frame(
        &mut *s,
        &GuestEvent::BrowserMutationHeld {
            pause_handle: "pause".into(),
            action_digest: digest.clone(),
            origin: origin.into(),
            method: "POST".into(),
            url: if mutation {
                format!("{origin}/repository")
            } else {
                format!("{origin}/save?q={}", if mode == "spoof" { 2 } else { 1 })
            },
            tool_name: if mode == "badtool" {
                "browser.click"
            } else {
                "browser.submit"
            }
            .into(),
            tool_call_id: "call-1".into(),
            headers: SemanticHeaders {
                content_type: Some("application/json".into()),
                x_http_method_override: None,
                x_method_override: None,
                has_authorization_header: true,
            },
            body_sha256: Digest::parse(
                "sha-256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a",
            )
            .unwrap(),
            body: if mode == "body" {
                b"[]".to_vec()
            } else {
                b"{}".to_vec()
            },
            body_preview: if mode == "preview" {
                json!({"json":[]})
            } else {
                json!({"json":{}})
            },
        },
    )
    .unwrap();
    let GuestCommand::BrowserApproval(mut a) = read_frame(&mut *s).unwrap() else {
        panic!()
    };
    match mode {
        "approval" => a.signature_b64.push('0'),
        "nonce" => a.session_nonce.push('0'),
        "digest" => a.action_digest = test_hash(b"other"),
        "early" => {
            write_frame(s, &request(mode)).unwrap();
            return;
        }
        _ => {}
    }
    let mut intent = json!({"schema":"oags.browser.receipt.v1","ledger_id":"ledger","seq":1,"prev_receipt_sha256":prev,"approval":a,"origin":null,"tool_call_id":"call-1","action_digest":digest,"outcome":"intent","reason_code":null,"tool_call_digest":null});
    if mode == "chain" {
        intent["prev_receipt_sha256"] = Value::Null
    }
    let head = receipt(s, intent.clone());
    let GuestCommand::Checkpoint(ack) = read_frame(&mut *s).unwrap() else {
        panic!()
    };
    assert_eq!(ack.head_digest, head);
    if mutation {
        let mut outbound = request("call-1");
        if let GuestEvent::EgressRequest {
            method,
            body,
            headers,
            ..
        } = &mut outbound
        {
            *method = "POST".into();
            *body = if mode == "changed" {
                b"[]".to_vec()
            } else {
                b"{}".to_vec()
            };
            headers.push(("content-type".into(), "application/json".into()));
        }
        write_frame(&mut *s, &outbound).unwrap();
        assert!(matches!(
            read_frame(&mut *s),
            Ok(GuestCommand::EgressResponse(_))
        ));
        if mode == "resend" {
            write_frame(&mut *s, &outbound).unwrap();
            return;
        }
    }
    intent["seq"] = json!(2);
    intent["prev_receipt_sha256"] = json!(head);
    intent["approval"] = Value::Null;
    intent["outcome"] = json!("executed");
    receipt(s, intent);
}
#[test]
fn disabled_pack() {
    let issuer = key(1);
    let approver = Approver {
        principal_id: "operator".into(),
        key: key(3).verifying_key(),
    };
    let mut op = Operator("", 0, Arc::new(AtomicBool::new(false)));
    assert!(matches!(
        BrowserGuardFederation::new(
            tenant(1),
            session(),
            Arc::new(BrowserCapabilityGate(op.2.clone())),
            policy(),
            &issuer,
            &approver,
            &mut op
        ),
        Err(PosixLaneError::CapabilityPackDisabled("cap_browser"))
    ));
}
#[test]
fn guard_checkpoint_and_tampering() {
    for mode in [
        "ok",
        "signature",
        "replay",
        "send",
        "resend",
        "changed",
        "disable_ack",
        "outcomes",
        "spoof",
        "body",
        "badtool",
        "preview",
        "disable",
        "read",
        "extra",
        "missing",
        "failed",
        "egress",
        "mismatch",
        "off",
        "bypass",
        "early",
        "origin",
        "http",
        "uv",
        "proof",
        "approval",
        "digest",
        "nonce",
        "chain",
        "storage",
    ] {
        let issuer = key(1);
        let approver = Approver {
            principal_id: "operator".into(),
            key: key(3).verifying_key(),
        };
        let mut op = Operator(mode, 0, Arc::new(AtomicBool::new(true)));
        let switch = op.2.clone();
        let mut b = BrowserGuardFederation::new(
            tenant(if mode == "mismatch" { 2 } else { 1 }),
            session(),
            Arc::new(BrowserCapabilityGate(switch.clone())),
            policy(),
            &issuer,
            &approver,
            &mut op,
        )
        .unwrap();
        let g = Gate::default();
        if mode == "off" {
            switch.store(false, Ordering::SeqCst)
        }
        let result = g.run(mode, Some(&mut b));
        if matches!(mode, "disable" | "off" | "disable_ack") {
            assert!(matches!(
                result,
                Err(PosixLaneError::CapabilityPackDisabled("cap_browser"))
            ))
        }
        if matches!(mode, "off" | "mismatch") {
            assert!(g.dir.borrow().as_os_str().is_empty())
        }
        assert_eq!(
            result.is_ok(),
            matches!(mode, "ok" | "read" | "egress" | "send" | "outcomes"),
            "{mode} {result:?}"
        );
        if mode == "ok" {
            assert_eq!(b.summaries().len(), 3)
        }
        assert_eq!(
            g.calls.get(),
            usize::from(matches!(mode, "egress" | "send" | "resend"))
        );
        assert_eq!(
            op.1,
            usize::from(matches!(
                mode,
                "ok" | "send" | "resend" | "changed" | "disable_ack"
            ))
        );
    }
}
#[test]
fn revocation_and_quota_are_tenant_local() {
    let g = Gate {
        registry: RevocationRegistry::new(1),
        ..Default::default()
    };
    wait_for(g.registry.revoke_handle(&tenant(2), "handle")).unwrap();
    wait_for(g.registry.revoke_session(&tenant(2), &session())).unwrap();
    for _ in 0..2 {
        g.run("approved", None).unwrap();
    }
}
