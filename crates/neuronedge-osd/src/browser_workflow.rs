#![cfg(test)]
//! Signed BrowserGuard federation over the test-only guest transport.
use crate::{
    ipc::*,
    tests::{config, private, proof, request, uid},
    NeuronEdgeOsDaemon, UnixSocketServer,
};
use neuronedge_os_lane_wasm::sha256;
use neuronedge_os_types::*;
use serde_json::{json, Value};
use std::{path::PathBuf, sync::Arc, time::Duration};
use task_runtime_core::ed25519::{Signer, SigningKey};
fn tenant(n: u32) -> TenantId {
    TenantId::parse(&format!("org_{n:032x}")).unwrap()
}
fn session() -> SessionId {
    SessionId::parse(&format!("sess_{:032x}", 1)).unwrap()
}
use base64::Engine;
use neuronedge_os_lane_posix::{browser::*, *};
use std::{
    os::unix::net::UnixStream as GuestSocket,
    time::{Instant, SystemTime, UNIX_EPOCH},
};
use task_runtime_core::{
    base64::standard_encode,
    browser_authority::{HardwareAssertionEnvelope, HardwareAssertionPurpose},
    browser_guard_v1::*,
    canonical,
    digest::Digest,
    reason::ReasonCode,
};
struct EmptyVault;
impl KnownSecrets for EmptyVault {
    fn check(&self, _: &[u8]) -> Result<()> {
        Ok(())
    }
    fn permits(&self, _: &TenantId, _: &SessionId, _: &SecretRef) -> bool {
        false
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

struct Operator<'a>(&'a str, usize, PathBuf);
impl CheckpointStore for Operator<'_> {
    fn append_and_sync(
        &mut self,
        _: &IntentCheckpointRecord,
    ) -> std::result::Result<(), ReasonCode> {
        self.1 += 1;
        if self.0 == "disable" {
            let res = tokio::runtime::Handle::current().block_on(request(
                &self.2,
                DaemonRequest::CapabilityDisable {
                    pack_id: "cap_browser".into(),
                },
            ));
            assert!(
                matches!(res,DaemonResponse::Ok{payload:ResponsePayload::CapabilityUpdated(p)} if !p.enabled)
            );
        }
        Ok(())
    }
}
impl BrowserOperator for Operator<'_> {
    fn assert_user(
        &mut self,
        _: &GuestEvent,
        a: &BrowserApprovalV1,
    ) -> Result<HardwareAssertionEnvelope> {
        assert_ne!(self.0, "spoof");
        let mut proof = HardwareAssertionEnvelope {
            purpose: HardwareAssertionPurpose::HeldMutationApproval,
            principal_id: "operator".into(),
            unit_id: "g".into(),
            target_id: a.pause_handle.clone(),
            challenge: a.challenge().unwrap(),
            exp_unix: unix() + 60,
            user_verified: true,
            signature_base64: String::new(),
        };
        proof.signature_base64 = standard_encode(&key(3).sign(&proof.signing_bytes()).to_bytes());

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
fn receipt(s: &mut GuestSocket, mut value: Value) -> Digest {
    let mut msg = format!("{}\0", value["schema"].as_str().unwrap()).into_bytes();
    msg.extend(canonical::bytes(&value).unwrap());
    value["signature_b64"] = json!(standard_encode(&key(2).sign(&msg).to_bytes()));
    let head = test_hash(&canonical::bytes(&value).unwrap());
    write_frame(s, &GuestEvent::BrowserReceipt(value)).unwrap();
    head
}
fn guard(s: &mut GuestSocket, mode: &str) {
    let mut nonce = [0; 16];
    nonce[..mode.len()].copy_from_slice(mode.as_bytes());
    let hello = BrowserHello::new(&key(2).verifying_key(), nonce);
    write_frame(&mut *s, &GuestEvent::BrowserHello(hello.clone())).unwrap();
    let GuestCommand::BrowserGrant(g) = read_frame(&mut *s).unwrap() else {
        unreachable!()
    };
    let prev = receipt(
        s,
        json!({"schema":"oags.browser.genesis.v1","ledger_id":"ledger","seq":0,"prev_receipt_sha256":null,"session_nonce":hello.session_nonce,"session_pubkey_b64":hello.session_pubkey_b64,"audience_sha256":hello.audience_sha256,"grant":g,"grant_sha256":g.digest().unwrap(),"readonly_policy_sha256":null,"attestation_ref":null}),
    );

    let origin = "https://example.org";
    let digest =
        Digest::parse("sha-256:547e554972fb95ebe78e3c333a925eff9127fc0516b7c4908c66a0606fe54a17")
            .unwrap();
    write_frame(
        &mut *s,
        &GuestEvent::BrowserMutationHeld {
            pause_handle: "pause".into(),
            action_digest: digest.clone(),
            origin: origin.into(),
            method: "POST".into(),
            url: if mode == "spoof" {
                format!("{origin}/changed?q=1")
            } else {
                format!("{origin}/save?q=1")
            },
            tool_name: "browser.submit".into(),
            tool_call_id: "call-1".into(),
            headers: SemanticHeaders {
                content_type: Some("application/json".into()),
                x_http_method_override: None,
                x_method_override: None,
                has_authorization_header: true,
            },
            body_sha256: test_hash(b"{}"),
            body: b"{}".to_vec(),
            body_preview: json!({"json":{}}),
        },
    )
    .unwrap();
    if mode == "spoof" {
        return;
    }
    let GuestCommand::BrowserApproval(mut a) = read_frame(&mut *s).unwrap() else {
        unreachable!()
    };
    assert_eq!(a.action_digest, digest);
    if mode == "digest" {
        a.action_digest = test_hash(b"tampered")
    }
    let mut intent = json!({"schema":"oags.browser.receipt.v1","ledger_id":"ledger","seq":1,"prev_receipt_sha256":prev,"approval":a,"origin":null,"tool_call_id":"call-1","action_digest":digest,"outcome":"intent","reason_code":null,"tool_call_digest":null});

    let head = receipt(s, intent.clone());
    if mode != "ok" {
        return;
    }
    let GuestCommand::Checkpoint(ack) = read_frame(&mut *s).unwrap() else {
        unreachable!()
    };
    assert_eq!(ack.head_digest, head);
    intent["seq"] = json!(2);
    intent["prev_receipt_sha256"] = json!(head);
    intent["approval"] = Value::Null;
    intent["outcome"] = json!("executed");
    receipt(s, intent);
}

#[test]
fn browser_guest() {
    let args = std::env::args().collect::<Vec<_>>();
    let Some(path) = args.last().filter(|s| s.ends_with("agent.sock")) else {
        return;
    };
    let mut socket = GuestSocket::connect(path).unwrap();
    assert!(matches!(
        read_frame(&mut socket),
        Ok(GuestCommand::BrowserSession { .. })
    ));
    guard(&mut socket, &args[args.len() - 2]);
    let _ = write_frame(
        &mut socket,
        &GuestEvent::ExecResult {
            exit_code: 0,
            stdout: args[args.len() - 3].as_bytes().to_vec(),
            stderr: args[args.len() - 3].as_bytes().to_vec(),
            duration_ms: 1,
        },
    );
}
#[tokio::test]
async fn live_signed_pack_and_held_mutation() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = config(dir.path());
    private(
        &dir.path().join("role-map.toml"),
        format!(
            "[[entries]]\nuid={}\nroles=[\"runtime_administrator\"]\nperson_subject=\"local:operator-4\"\norg_ids=[\"{}\"]\n",
            uid(),
            tenant(1).as_str()
        )
        .as_bytes(),
    );
    cfg.lane_b = Some(Arc::new(PosixLaneSupervisor {
        registry: Box::leak(Box::new(RevocationRegistry::new(128))),
        timeout: Duration::from_secs(8),
        max_output_bytes: 4096,
    }));
    let d = Arc::new(
        NeuronEdgeOsDaemon::build(cfg, |store, a, c| {
            crate::tests::configure_workflow(
                dir.path(),
                store,
                a,
                c,
                task_runtime_adapters::fakes::target::Script::Accept,
            );
            crate::defense_control_plane::roles(dir.path());
        })
        .unwrap(),
    );
    d.runtime()
        .create_task(
            &task_runtime_runtime::runtime::Principal { uid: 90001 },
            crate::tests::create_request(1),
        )
        .await
        .unwrap();
    let task = TaskId::parse(crate::tests::task_id(1).as_str()).unwrap();
    let real = crate::defense_control_plane::mint(&d, 1).await;
    let real_token = d.issue_session_decoy(&tenant(1), &real, None).unwrap();
    let token = d
        .placeholder_tripwire()
        .issue_decoy_placeholder(
            &tenant(1),
            &session(),
            None,
            &neuronedge_os_crypto_fips::FipsCsprng,
        )
        .unwrap();
    let server = UnixSocketServer::bind(&dir.path().join("ipc"), false).unwrap();
    tokio::spawn(server.serve(d.clone(), std::future::pending()));
    let path = dir.path().join("ipc");
    let pack = |sig| {
        CapabilityPackManifest::new(
            CapabilityPackId::parse("cap-browser").unwrap(),
            "1.0.0".into(),
            CapabilityAbiVersion { major: 1, minor: 0 },
            CapabilityRiskClass::SideEffecting,
            sha256(b"guard"),
            "customer".into(),
            sig,
        )
        .unwrap()
    };
    let sig = key(7).sign(&pack("00".repeat(64)).signing_bytes().unwrap());
    d.capability_host()
        .register(
            pack(hex::encode(sig.to_bytes())),
            b"guard",
            true,
            true,
            true,
        )
        .unwrap();
    let gate = Arc::new(d.capability_host().live_gate());
    let issuer = key(1);
    let approver = Approver {
        principal_id: "operator".into(),
        key: key(3).verifying_key(),
    };
    let mut op = Operator("off", 0, path.clone());
    assert!(matches!(
        BrowserGuardFederation::new(
            tenant(1),
            session(),
            gate.clone(),
            policy(),
            &issuer,
            &approver,
            &mut op
        ),
        Err(PosixLaneError::CapabilityPackDisabled("cap_browser"))
    ));
    let pack_id = "cap_browser".to_owned();
    let DaemonResponse::Ok {
        payload: ResponsePayload::CapabilityChallenge { challenge, .. },
    } = request(
        &path,
        DaemonRequest::CapabilityChallenge {
            pack_id: pack_id.clone(),
        },
    )
    .await
    else {
        unreachable!()
    };
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(challenge)
        .unwrap();
    assert!(
        matches!(request(&path,DaemonRequest::CapabilityEnable{pack_id,hardware_assertion:Some(proof(9,"approve",bytes.try_into().unwrap(),1))}).await,DaemonResponse::Ok{payload:ResponsePayload::CapabilityUpdated(p)} if p.enabled)
    );
    for mode in ["ok", "spoof", "digest", "disable"] {
        let token = format!("{} {}", token.as_str(), real_token.as_str());
        let d = d.clone();
        let path = path.clone();
        let gate = Arc::new(BrowserCapabilityGate(Arc::new(true.into())));
        tokio::task::spawn_blocking(move || {
            let mut op = Operator(mode, 0, path);
            let issuer = key(1);
            let approver = Approver {
                principal_id: "operator".into(),
                key: key(3).verifying_key(),
            };
            let mut b = BrowserGuardFederation::new(
                tenant(1),
                session(),
                gate.clone(),
                policy(),
                &issuer,
                &approver,
                &mut op,
            )
            .unwrap();
            let driver = VsockSessionDriver {
                program: std::env::current_exe().unwrap(),
                args: vec!["--exact".into(), "gate3::browser_guest".into(), token, mode.into()],
            };
            let id = |prefix| {
                task_runtime_core::ids::Id::parse(&format!("{prefix}_{:032x}", 1)).unwrap()
            };
            let authority = d
                .lane_b_bridge(tenant(1), id("task"), id("act"), None)
                .unwrap();
            let result = authority.run(
                PosixRunRequest {
                    authorized_at: Instant::now(),
                    tenant: &tenant(1),
                    session: &session(),
                    handle: mode,
                    input: PosixWorkspaceInput {
                        command: PosixToolCommand::BrowserGuard,
                        ..Default::default()
                    },
                },
                &driver,
                &EmptyVault,
                Some(&mut b),
            );
            assert_eq!(result.is_ok(), mode == "ok", "{mode} {result:?}");
            if mode == "ok" {
                assert_eq!(b.summaries().len(), 3);
                assert!(matches!(&result,Ok(GuestEvent::ExecResult{stdout,stderr,..}) if stdout==b"[REDACTED] [REDACTED]" && stderr==b"[REDACTED] [REDACTED]"));
                assert!(d.runtime().task_taint_classes(&id("task")).unwrap().0.contains(&TaintClass::UntrustedToolOutput));
                assert!(!d.egress_broker().containment_fence().is_fenced(&tenant(1),None,Some(&session())));
            }
            if mode == "disable" {
                assert!(matches!(
                    result,
                    Err(PosixLaneError::CapabilityPackDisabled("cap_browser"))
                ))
            }
            assert_eq!(op.1, usize::from(matches!(mode, "ok" | "disable")));
        })
        .await
        .unwrap();
    }
    assert_eq!(d.active_task(&tenant(1), &real).unwrap(), task);
    assert!(
        matches!(d.handle_request(uid(),DaemonRequest::DefenseStatus{tenant_id:tenant(1),task_id:Some(task)}).await,
        DaemonResponse::Ok{payload:ResponsePayload::DefenseStatus(status)} if status.lane_scrub_hits==Some(4))
    );
    assert!(!gate.is_enabled(&tenant(1), &session(), "cap_browser"));
}
