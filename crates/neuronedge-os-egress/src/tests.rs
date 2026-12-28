#![allow(clippy::unwrap_used)]
use super::{EgressError::*, *};
use base64::{engine::general_purpose::*, Engine};
use neuronedge_os_crypto_fips::{
    tls::*, FipsCsprng, FipsEd25519Signer, FipsEd25519Verifier, FipsHasher, FipsPolicy,
};
use neuronedge_os_crypto_traits::{Ed25519Signer, Hasher, SecretBytes};
use neuronedge_os_policy::{
    CredentialScope::{self, Reusable, SingleUseOperationScoped},
    ImmutableActionRecord,
    RecipientTrust::{self, *},
};
use neuronedge_os_receipts::*;
use neuronedge_os_types::*;
use std::sync::Arc;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};
const POLICY: FipsPolicy = FipsPolicy::BestEffort;
const SECRET: &[u8] = b"test-Token99";
#[derive(Debug)]
struct Fixed;
impl BrokerClock for Fixed {
    fn now_ms(&self) -> Result<TimestampMs, EgressError> {
        Ok(ts(42))
    }
}
fn vault_fixture() -> SecretVault {
    let mut v = SecretVault::default();
    v.clock = Arc::new(Fixed);
    v
}
fn ts(n: u64) -> TimestampMs {
    TimestampMs::new(n).unwrap()
}
fn meta(scope: CredentialScope) -> SecretBindingMeta {
    SecretBindingMeta {
        tenant_id: TenantId::parse(&format!("ten_{:032x}", 1)).unwrap(),
        session_id: SessionId::parse(&format!("sess_{:032x}", 1)).unwrap(),
        grant_id: GrantId::parse(&format!("grt_{:032x}", 1)).unwrap(),
        connector_id: "api".into(),
        operation_name: "send".into(),
        credential_slot: CredentialSlot::AuthorizationBearer,
        credential_scope: scope,
        credential_version: 1,
        expires_at_ms: ts(100),
    }
}
fn scope(m: &SecretBindingMeta) -> CallScope {
    CallScope {
        tenant_id: m.tenant_id.clone(),
        session_id: m.session_id.clone(),
        grant_id: m.grant_id.clone(),
        connector_id: m.connector_id.clone(),
        operation_name: m.operation_name.clone(),
        credential_slot: m.credential_slot.clone(),
        credential_scope: m.credential_scope,
        credential_version: m.credential_version,
    }
}
fn issue(v: &SecretVault, m: &SecretBindingMeta) -> SecretRef {
    v.issue_fixture(m.clone(), SecretBytes::new(SECRET.to_vec()), &FipsCsprng)
        .unwrap()
}
#[test]
fn isolation_and_expiry() {
    let m = meta(Reusable);
    let c = scope(&m);
    for i in 0..9 {
        let v = vault_fixture();
        let key = issue(&v, &m);
        assert_eq!(key.as_str().len(), 78);
        let mut wrong = c.clone();
        match i {
            0 => wrong.tenant_id = TenantId::parse(&format!("ten_{:032x}", 2)).unwrap(),
            1 => wrong.session_id = SessionId::parse(&format!("sess_{:032x}", 2)).unwrap(),
            2 => wrong.grant_id = GrantId::parse(&format!("grt_{:032x}", 2)).unwrap(),
            3 => wrong.connector_id.push('x'),
            4 => wrong.operation_name.push('x'),
            5 => wrong.credential_slot = CredentialSlot::Header("X-Key".into()),
            6 => wrong.credential_scope = SingleUseOperationScoped,
            7 => wrong.credential_version += 1,
            _ => {}
        }
        assert_eq!(
            v.resolve_for_call(&key, &wrong, ts(if i == 8 { 100 } else { 42 }))
                .unwrap_err(),
            CredentialDenied
        );
        if i == 8 {
            assert!(v.resolve_for_call(&key, &c, ts(42)).is_err());
            continue;
        }
        let lease = v.resolve_for_call(&key, &c, ts(42)).unwrap();
        v.revoke_session(&c.tenant_id, &c.session_id);
        assert!(lease.0.storage_empty());
        assert_eq!(
            v.resolve_for_call(&key, &c, ts(42)).unwrap_err(),
            CredentialDenied
        );
    }
}
#[test]
fn lockout() {
    let v = vault_fixture();
    let m = meta(Reusable);
    let k = issue(&v, &m);
    let c = scope(&m);
    let bad = SecretRef::parse(&format!("NE_SECRET_REF_{:064x}", 0)).unwrap();
    for _ in 0..6 {
        assert_eq!(
            v.resolve_for_call(&bad, &c, ts(42)).unwrap_err(),
            CredentialDenied
        )
    }
    assert_eq!(
        v.resolve_for_call(&k, &c, ts(42)).unwrap_err(),
        CredentialDenied
    );
}
#[test]
fn atomic_consumption() {
    let v = vault_fixture();
    let m = meta(SingleUseOperationScoped);
    let k = issue(&v, &m);
    let c = scope(&m);
    std::thread::scope(|s| {
        let jobs: Vec<_> = (0..8)
            .map(|_| s.spawn(|| v.resolve_for_call(&k, &c, ts(42)).is_ok()))
            .collect();
        assert_eq!(
            jobs.into_iter()
                .filter_map(|j| j.join().ok())
                .filter(|x| *x)
                .count(),
            1
        )
    });
}
#[test]
fn wipe_registry() {
    let reg = SecretRegistry::default();
    let s = reg.register(SecretBytes::new(SECRET.to_vec()));
    reg.wipe_all();
    assert!(s.storage_empty());
}
#[test]
fn echo_and_projection() {
    let s = b"~~~???x";
    let fields = ["ok".to_string()].into();
    for echo in [
        "~~~???x".to_owned(),
        STANDARD.encode(s),
        STANDARD_NO_PAD.encode(s),
        URL_SAFE.encode(s),
        URL_SAFE_NO_PAD.encode(s),
        "7e7e7e3f3f3f78".into(),
        "7E7E7E3F3F3F78".into(),
        "%7e%7e%7e%3f%3f%3f%78".into(),
        "%7E%7E%7E%3F%3F%3F%78".into(),
    ] {
        let body = serde_json::json!({"hidden":echo}).to_string();
        let e = project_json_response(body.as_bytes(), &fields, &[s]).unwrap_err();
        assert_eq!(e, SecretEchoDetected);
        assert!(!format!("{e:?}").contains("~~~???x"));
    }
    assert_eq!(
        project_json_response(br#"{"ok":"\u007e~~???x"}"#, &fields, &[s]).unwrap_err(),
        SecretEchoDetected
    );
    for body in [
        r#"{"ok":{"x":1,"x":2}}"#.into(),
        "[]".into(),
        format!(r#"{{"ok":{}0{}}}"#, "[".repeat(140), "]".repeat(140)),
    ] {
        assert_eq!(
            project_json_response(body.as_bytes(), &fields, &[]).unwrap_err(),
            InvalidResponse
        )
    }
}
#[test]
fn reject_ssrf() {
    for ip in [
        "127.0.0.1",
        "169.254.169.254",
        "10.0.0.1",
        "192.168.1.1",
        "::1",
        "::ffff:127.0.0.1",
        "fe80::1",
        "100.64.0.1",
        "172.31.0.1",
        "0.0.0.0",
        "fc00::1",
        "::ffff:8.8.8.8",
    ] {
        assert_eq!(
            validate_resolved_ip(ip.parse().unwrap(), false),
            Err(AddressDenied)
        )
    }
    assert!(validate_resolved_ip("8.8.8.8".parse().unwrap(), false).is_ok());
}
#[tokio::test]
async fn framing() {
    for response in [
        "HTTP/2 200 OK\r\nContent-Length: 0",
        "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nContent-Length: 0",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 0",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1;ext=true",
        "HTTP/1.1 200 OK\r\nContent-Length: +1",
    ] {
        assert!(matches!(
            http::read(&mut format!("{response}\r\n\r\n").as_bytes(), 4).await,
            Err(InvalidResponse)
        ));
    }
    let mut wire =
        &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nab\r\n3\r\nxyz\r\n0\r\n\r\n"[..];
    assert!(matches!(
        http::read(&mut wire, 4).await,
        Err(ResponseTooLarge)
    ));
    assert!(wire.starts_with(b"xyz"));
    let mut wire = &b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nabcde"[..];
    assert!(matches!(
        http::read(&mut wire, 4).await,
        Err(ResponseTooLarge)
    ));
    assert_eq!(wire, b"abcde");
    let mut wire =
        &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n"[..];
    assert_eq!(
        http::read(&mut wire, 2).await.unwrap().body.as_slice(),
        b"{}"
    );
}
struct Sink;
impl ChallengeSink for Sink {
    fn consume(&mut self, c: &[u8; 32]) -> bool {
        c == &[7; 32]
    }
}
fn permit(record: &ImmutableActionRecord) -> DispatchPermit {
    signed_permit(record, record.digest(&FipsHasher).unwrap())
}
fn signed_permit(record: &ImmutableActionRecord, approval: Sha256Digest) -> DispatchPermit {
    let hash = record.digest(&FipsHasher).unwrap();
    let writer = FipsEd25519Signer::generate("writer").unwrap().0;
    let cp = FipsEd25519Signer::generate("external").unwrap().0;
    let mut entries = vec![];
    let zero = Sha256Digest::from_bytes([0; 32]);
    let mut prev = zero;
    for (i, kind) in [
        ReceiptKind::IntentRecorded,
        ReceiptKind::BudgetReserved,
        ReceiptKind::ApprovalConsumed,
        ReceiptKind::DispatchStarted,
    ]
    .into_iter()
    .enumerate()
    {
        let entry = ReceiptEntry {
            seq: i as u64 + 1,
            ledger_id: LedgerId::parse(&format!("ldg_{:032x}", 1)).unwrap(),
            database_epoch: DatabaseEpoch::parse(&format!("ep_{:032x}", 1)).unwrap(),
            action_id: record.action_id.clone(),
            kind,
            consumed_nonce: (i == 2).then(|| "approved".into()),
            timestamp_ms: ts(42),
            payload_digest: if i == 2 { approval } else { hash },
            prev_hash: prev,
            entry_hash: zero,
            signer_key_id: String::new(),
            signature: [0; 64],
        }
        .sign(&FipsHasher, &writer)
        .unwrap();
        prev = entry.entry_hash;
        entries.push(entry);
    }
    let (a, b) = state_roots(&entries, None, &FipsHasher);
    let first = &entries[0];
    let checkpoint = ExternalCheckpoint {
        ledger_id: first.ledger_id.clone(),
        database_epoch: first.database_epoch.clone(),
        confirmed_seq: 4,
        head_hash: prev,
        consumed_approvals_digest: a,
        active_reservations_digest: b,
        checkpointed_at: ts(42),
        checkpoint_key_id: String::new(),
        sink_challenge: [7; 32],
        epoch_link: None,
        previous_confirmed: None,
        signature: [0; 64],
    }
    .sign(None, &FipsHasher, &cp)
    .unwrap();
    verify_pre_dispatch_checkpoint(
        Some(&checkpoint),
        &entries,
        &first.ledger_id,
        &first.database_epoch,
        None,
        None,
        None,
        &record.action_id,
        &approval,
        &hash,
        &hash,
        &[7; 32],
        &DispatchRequirements {
            min_confirmed_seq: 4,
            now_ms: ts(42),
            max_checkpoint_age_ms: 1,
            live_consumed_approvals_digest: a,
            live_active_reservations_digest: b,
        },
        DispatchOrigin::FreshLocalWriter,
        &mut Sink,
        TrustKeys {
            writer: TrustedKey {
                id: "writer",
                public_key: &writer.public_key(),
            },
            checkpoint: TrustedKey {
                id: "external",
                public_key: &cp.public_key(),
            },
        },
        &FipsHasher,
        &FipsEd25519Verifier,
    )
    .unwrap()
}
fn request(key: &SecretRef) -> TypedCallRequest {
    TypedCallRequest {
        connector_id: "api".into(),
        operation_name: "send".into(),
        method: HttpMethod::Post,
        route: "/send".into(),
        headers: vec![("Accept".into(), "application/json".into())],
        body: b"{}".to_vec(),
        secret_ref: Some(key.clone()),
    }
}
struct Fixture {
    spec: ConnectorSpec,
    roots: rustls::RootCertStore,
    binding: Option<AttestationBinding>,
    pin: Sha256Digest,
    broker: EgressBroker,
    vault: Arc<SecretVault>,
    record: ImmutableActionRecord,
    key: SecretRef,
    server: tokio_rustls::TlsAcceptor,
    listener: TcpListener,
}
impl Fixture {
    async fn new(trust: RecipientTrust, scope: CredentialScope) -> Self {
        Self::with_vault(trust, scope, vault_fixture()).await
    }
    async fn with_vault(trust: RecipientTrust, scope: CredentialScope, vault: SecretVault) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let id = rcgen::generate_simple_self_signed(vec!["example.org".into()]).unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(id.cert.der().clone()).unwrap();
        let server = tokio_rustls::TlsAcceptor::from(Arc::new(
            server_config(
                POLICY,
                vec![id.cert.der().clone()],
                &SecretBytes::new(id.key_pair.serialize_der()),
            )
            .unwrap(),
        ));
        let spec = ConnectorSpec {
            connector_id: "api".into(),
            canonical_host: "example.org".into(),
            port: addr.port(),
            recipient_trust: trust,
            attested_identity: Some(AttestedIdentity {
                expected_owner: "owner".into(),
                workload_digest: Sha256Digest::from_bytes([5; 32]),
            }),
            allowed_operations: [(
                "send".into(),
                OperationSpec {
                    method: HttpMethod::Post,
                    route_pattern: "/send".into(),
                    credential_slot: Some(CredentialSlot::AuthorizationBearer),
                    max_request_bytes: 4,
                    max_response_bytes: 128,
                    allowed_request_headers: ["accept".into()].into(),
                    allowed_response_fields: ["ok".into()].into(),
                    tls_pins: SpkiPinSet::new(vec![
                        FipsHasher.sha256(&id.key_pair.public_key_der())
                    ])
                    .unwrap(),
                },
            )]
            .into(),
        };
        let vault = Arc::new(vault);
        let mut broker = EgressBroker::new(
            ConnectorRegistry::new([spec.clone()]).unwrap(),
            vault.clone(),
            POLICY,
            roots.clone(),
        );
        broker.test_addr = Some(addr);
        let m = meta(scope);
        let key = issue(&vault, &m);
        let digest = Sha256Digest::from_bytes(FipsHasher.sha256(key.as_str().as_bytes()));
        let record = ImmutableActionRecord {
            tenant_id: m.tenant_id,
            session_id: m.session_id,
            grant_id: m.grant_id,
            operator_role: "operator".into(),
            caller_subject: "subject".into(),
            grant_version: 1,
            grant_digest: digest,
            policy_version: 1,
            policy_digest: digest,
            expires_at: ts(10000),
            single_use_nonce: "once".into(),
            cost_ceiling: BudgetValues::new([(BudgetUnit::CALLS, 1)]).unwrap(),
            action_id: ActionId::parse(&format!("act_{}", &key.as_str()[14..46])).unwrap(),
            destination: EndpointId::parse(&format!("example.org/{}", addr.port())).unwrap(),
            method: "POST".into(),
            route: "/send".into(),
            payload_digest: request(&key).payload_digest(),
            credential_ref_digest: Some(digest),
            credential_scope: scope,
            data_class: DataClass::Public,
            credential_version: 1,
        };
        Self {
            spec,
            binding: None,
            roots,
            pin: Sha256Digest::from_bytes(FipsHasher.sha256(&id.key_pair.public_key_der())),
            broker,
            vault,
            record,
            key,
            server,
            listener,
        }
    }
    async fn call(&self, p: &DispatchPermit) -> Result<TypedCallResponse, EgressError> {
        self.broker
            .execute_typed_call_fenced(
                p,
                &self.record,
                None,
                request(&self.key),
                self.binding.as_ref(),
                || Ok(()),
            )
            .await
    }
    async fn denied_after_tls(&self, p: &DispatchPermit) -> Result<TypedCallResponse, EgressError> {
        tokio::join!(self.call(p), async {
            let _ = self
                .server
                .accept(self.listener.accept().await.unwrap().0)
                .await;
        })
        .0
    }
    async fn serve(&self, status: &str, body: &str) {
        let mut stream = self
            .server
            .accept(self.listener.accept().await.unwrap().0)
            .await
            .unwrap();
        assert_eq!(
            stream.get_ref().1.protocol_version(),
            Some(rustls::ProtocolVersion::TLSv1_3)
        );
        let mut bytes = vec![];
        while !bytes.ends_with(b"\r\n\r\n{}") {
            bytes.push(stream.read_u8().await.unwrap());
            assert!(bytes.len() < 1024)
        }
        let expected=format!("POST /send HTTP/1.1\r\nHost: example.org:{}\r\nContent-Length: 2\r\nConnection: close\r\nAuthorization: Bearer test-Token99\r\nAccept: application/json\r\n\r\n{{}}",self.listener.local_addr().unwrap().port());
        assert!(bytes == expected.as_bytes());
        stream
            .write_all(
                format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        stream.flush().await.unwrap();
    }
    async fn exchange(
        &self,
        p: &DispatchPermit,
        status: &str,
        body: &str,
    ) -> Result<TypedCallResponse, EgressError> {
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            tokio::join!(self.call(p), self.serve(status, body)).0
        })
        .await
        .unwrap()
    }
}
#[tokio::test]
async fn pinned_projection_and_replay() {
    let f = Fixture::new(Trusted, Reusable).await;
    let p = permit(&f.record);
    let out = f
        .exchange(&p, "200 OK", r#"{"ok":true,"trace":"internal"}"#)
        .await
        .unwrap();
    assert_eq!(out.fields.len(), 1);
    assert_eq!(out.fields["ok"], true);
    assert_eq!(
        tokio::time::timeout(std::time::Duration::from_secs(2), f.denied_after_tls(&p))
            .await
            .unwrap(),
        Err(CredentialDenied)
    );
}
#[tokio::test]
async fn single_use() {
    let mut f = Fixture::new(Untrusted, SingleUseOperationScoped).await;
    f.exchange(&permit(&f.record), "200 OK", "{}")
        .await
        .unwrap();
    f.record.action_id = ActionId::parse(&format!("act_{:032x}", 2)).unwrap();
    assert_eq!(
        f.denied_after_tls(&permit(&f.record)).await,
        Err(CredentialDenied)
    );
}
#[tokio::test]
async fn redirect() {
    let f = Fixture::new(Trusted, Reusable).await;
    assert_eq!(
        f.exchange(&permit(&f.record), "302 Found", "{}").await,
        Err(OutcomeUnknownAfterSend)
    );
}
#[tokio::test]
async fn session_echo() {
    let f = Fixture::new(Trusted, Reusable).await;
    f.vault
        .issue_fixture(
            meta(Reusable),
            SecretBytes::new(b"otherSecret".to_vec()),
            &FipsCsprng,
        )
        .unwrap();
    assert_eq!(
        f.exchange(&permit(&f.record), "200 OK", r#"{"trace":"otherSecret"}"#)
            .await,
        Err(OutcomeUnknownAfterSend)
    );
}
#[tokio::test]
async fn denial_before_lookup() {
    let mut f = Fixture::new(Untrusted, Reusable).await;
    assert_eq!(
        f.call(&permit(&f.record)).await,
        Err(UntrustedRecipientForReusableCredential)
    );
    f.record.data_class = DataClass::LocalOnly;
    assert_eq!(f.call(&permit(&f.record)).await, Err(RequestDenied));
    assert_eq!(f.vault.lookup_count(), 0);
    let mut f = Fixture::new(Trusted, Reusable).await;
    let p = permit(&f.record);
    for (k, v) in [
        ("Impersonate-User", "admin"),
        ("Sudo", "yes"),
        ("X-Auth", "other"),
        ("Host", "a"),
        ("Authorization", "bad"),
        ("Transfer-Encoding", "chunked"),
        ("X-Test", "a\r\nb"),
        ("Content-Length", "2"),
        ("TE", "trailers"),
    ] {
        let mut req = request(&f.key);
        req.headers.push((k.into(), v.into()));
        assert_eq!(
            f.broker
                .execute_typed_call_fenced(&p, &f.record, None, req, None, || Ok(()))
                .await,
            Err(ForbiddenHeader)
        );
    }
    f.record.method = "CONNECT".into();
    assert_eq!(f.call(&permit(&f.record)).await, Err(RequestDenied));
    f.record.method = "POST".into();
    f.record.grant_version = 2;
    assert_eq!(f.call(&p).await, Err(RequestDenied));
    f.broker.test_addr = Some("169.254.169.254:443".parse().unwrap());
    assert_eq!(f.call(&permit(&f.record)).await, Err(AddressDenied));
    assert_eq!(f.vault.lookup_count(), 0);
}
#[test]
fn decoded_echo() {
    for s in [r#"ab"cd"#, r"ab\cd"] {
        let body = serde_json::json!({"ok":[s]}).to_string();
        assert_eq!(
            project_json_response(body.as_bytes(), &["ok".into()].into(), &[s.as_bytes()])
                .unwrap_err(),
            SecretEchoDetected
        );
    }
}

#[test]
#[allow(clippy::panic)]
fn panic_wipes_busy_secret() {
    // Isolate the process-wide hook from concurrent tests.
    if std::env::var_os("NEURONEDGE_OS_WIPE_CHILD").is_none() {
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "tests::panic_wipes_busy_secret"])
            .env("NEURONEDGE_OS_WIPE_CHILD", "1")
            .status()
            .unwrap();
        assert!(status.success());
        return;
    }
    SecretRegistry::install_panic_wipe_hook();
    let v = vault_fixture();
    let m = meta(Reusable);
    let key = issue(&v, &m);
    let lease = v.resolve_for_call(&key, &scope(&m), ts(42)).unwrap();
    let result = std::panic::catch_unwind(|| {
        let _guard = lease.0.lock().unwrap();
        panic!("synthetic panic")
    });
    assert!(result.is_err());
    assert!(lease.0.storage_empty());
}

#[test]
fn invalid_connectors_and_reserved_slots() {
    let op = OperationSpec {
        method: HttpMethod::Post,
        route_pattern: "/send".into(),
        credential_slot: Some(CredentialSlot::Header("X-Api-Key".into())),
        max_request_bytes: 2,
        max_response_bytes: 128,
        allowed_request_headers: ["accept".into()].into(),
        allowed_response_fields: ["ok".into()].into(),
        tls_pins: SpkiPinSet::new(vec![[1; 32]]).unwrap(),
    };
    let spec = ConnectorSpec {
        connector_id: "api".into(),
        canonical_host: "example.org".into(),
        port: 443,
        recipient_trust: Trusted,
        attested_identity: Some(AttestedIdentity {
            expected_owner: "owner".into(),
            workload_digest: Sha256Digest::from_bytes([5; 32]),
        }),
        allowed_operations: [("send".into(), op.clone())].into(),
    };
    assert!(ConnectorRegistry::new([spec.clone()]).is_ok());
    for name in [
        "Authorization",
        "authorization",
        "host",
        "x-api-key",
        "x_api_key",
        "Accept",
        "bad name",
    ] {
        let mut c = spec.clone();
        c.allowed_operations
            .get_mut("send")
            .unwrap()
            .allowed_request_headers
            .insert(name.into());
        assert!(ConnectorRegistry::new([c]).is_err());
    }
    for host in [
        "127.0.0.1",
        "[::1]",
        "Example.org",
        "example.org:443",
        "example.org\n",
        "a..org",
        "-a.org",
    ] {
        assert!(ConnectorRegistry::new([ConnectorSpec {
            canonical_host: host.into(),
            ..spec.clone()
        }])
        .is_err());
    }
    for path in ["//evil", "/a/../b", "/a?b", "/a#b", "/%2e", "/a\r\nb"] {
        let mut c = spec.clone();
        c.allowed_operations.get_mut("send").unwrap().route_pattern = path.into();
        assert!(ConnectorRegistry::new([c]).is_err());
    }
    for header in [
        "Host",
        "Content-Length",
        "transfer_encoding",
        "cookie",
        "X:\r\n",
        "Connection",
        "Proxy-Authorization",
    ] {
        assert!(!CredentialSlot::Header(header.into()).valid())
    }
    let mut req = request(&issue(&vault_fixture(), &meta(Reusable)));
    req.headers.push(("X-API-KEY".into(), "spoof".into()));
    assert_eq!(http::validate(&req, &op), Err(ForbiddenHeader));
    req.headers.clear();
    req.body.push(0);
    assert_eq!(http::validate(&req, &op), Err(RequestDenied));
}

#[test]
fn special_destinations() {
    for ip in ["3fff::", "3fff:fff::1", "192.88.99.255", "168.63.129.16"] {
        assert_eq!(
            validate_resolved_ip(ip.parse().unwrap(), false),
            Err(AddressDenied),
            "{ip}"
        );
    }
    assert!(validate_resolved_ip("3fff:1000::1".parse().unwrap(), false).is_ok());
}

#[test]
fn embedded_and_mixed_encodings() {
    let s = b"~~~???x";
    for prefix in ["", "Bearer ", "ab"] {
        for engine in [STANDARD, URL_SAFE, STANDARD_NO_PAD, URL_SAFE_NO_PAD] {
            let echo = engine.encode([prefix.as_bytes(), s, b"suffix"].concat());
            assert_eq!(
                SecretScrubber::check(echo.as_bytes(), &[s]),
                Err(SecretEchoDetected)
            );
        }
    }
    for echo in ["~~~%3f%3F%3fx", "7e7E7e3F3f3F78"] {
        assert_eq!(
            SecretScrubber::check(echo.as_bytes(), &[s]),
            Err(SecretEchoDetected)
        );
    }
}

#[test]
fn workflow_requires_read_only_and_fips_egress() {
    let ci = include_str!("../../../.github/workflows/ci.yml");
    assert!(ci.contains("\npermissions:\n  contents: read\n"));
    let gate = ci.split_once("\n  fips-capable-gate:").unwrap().1;
    for check in [
        "cargo clippy --locked -p neuronedge-os-egress --features fips --all-targets -- -D warnings",
        "cargo test --locked -p neuronedge-os-egress --features fips",
    ] {
        assert!(gate.contains(check));
    }
}

#[tokio::test]
async fn attestation_before_connection_and_live_key_before_claim() {
    let mut f = Fixture::new(Trusted, SingleUseOperationScoped).await;
    for class in [DataClass::Restricted, DataClass::Confidential] {
        f.record.data_class = class;
        assert_eq!(f.call(&permit(&f.record)).await, Err(AttestationRequired));
    }
    let p = permit(&f.record);
    let good = AttestationBinding {
        endpoint_id: f.record.destination.clone(),
        deployment_owner: "owner".into(),
        workload_digest: Sha256Digest::from_bytes([5; 32]),
        bound_channel_key_digest: f.pin,
        attested_at_ms: ts(40),
        expires_at_ms: ts(100),
        fresh_nonce: Sha256Digest::from_bytes([3; 32]),
    };
    for i in 0..5 {
        let mut a = good.clone();
        match i {
            0 => a.deployment_owner.push('x'),
            1 => a.workload_digest = f.pin,
            2 => a.endpoint_id = EndpointId::parse("other.org/443").unwrap(),
            3 => a.expires_at_ms = ts(42),
            _ => a.attested_at_ms = ts(43),
        }
        f.binding = Some(a);
        assert_eq!(f.call(&p).await, Err(AttestationRequired));
    }
    let mut bad = good.clone();
    bad.bound_channel_key_digest = good.workload_digest;
    f.binding = Some(bad);
    assert_eq!(f.denied_after_tls(&p).await, Err(AttestationRequired));
    assert_eq!(f.vault.lookup_count(), 0);
    f.binding = Some(good);
    assert!(f
        .exchange(&p, "204 No Content", "")
        .await
        .unwrap()
        .fields
        .is_empty());
}
#[tokio::test]
async fn failed_handshake_preserves_single_use() {
    let f = Fixture::new(Trusted, SingleUseOperationScoped).await;
    let p = permit(&f.record);
    let (out, _) = tokio::join!(f.call(&p), async {
        drop(f.listener.accept().await.unwrap());
    });
    assert_eq!(out, Err(Transport));
    assert_eq!(f.vault.lookup_count(), 0);
    f.exchange(&p, "200 OK", "{}").await.unwrap();
}
#[tokio::test]
async fn approval_must_cover_record() {
    let f = Fixture::new(Trusted, Reusable).await;
    assert_eq!(
        f.call(&signed_permit(&f.record, Sha256Digest::from_bytes([8; 32])))
            .await,
        Err(RequestDenied)
    );
    assert_eq!(f.vault.lookup_count(), 0);
}
#[tokio::test]
async fn bounded_body_and_no_content() {
    let mut wire = &b"HTTP/1.1 204 No Content\r\n\r\n"[..];
    assert!(http::read(&mut wire, 0).await.unwrap().no_content);
    let mut wire = &b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}"[..];
    assert!(
        http::read(&mut wire, 16 * 1024 * 1024)
            .await
            .unwrap()
            .body
            .capacity()
            <= 65536
    );
    for body in ["broken", &"a".repeat(129)] {
        let f = Fixture::new(Trusted, Reusable).await;
        assert_eq!(
            f.exchange(&permit(&f.record), "200 OK", body).await,
            Err(OutcomeUnknownAfterSend)
        );
    }
}

#[test]
fn vault_caps_expiry_and_lease_revocation() {
    let v = vault_fixture();
    let m = meta(SingleUseOperationScoped);
    let first = issue(&v, &m);
    let lease = v.resolve_for_call(&first, &scope(&m), ts(42)).unwrap();
    for _ in 1..256 {
        issue(&v, &m);
    }
    assert_eq!(
        v.issue_synthetic_placeholder(m.clone(), &FipsCsprng)
            .unwrap_err(),
        CredentialDenied
    );
    assert!(!lease.0.storage_empty());
    drop(lease);
    let next = issue(&v, &m);
    let lease = v.resolve_for_call(&next, &scope(&m), ts(42)).unwrap();
    let mut other = m.clone();
    other.session_id = SessionId::parse(&format!("sess_{:032x}", 2)).unwrap();
    let k = v
        .issue_synthetic_placeholder(other.clone(), &FipsCsprng)
        .unwrap();
    let preview = v.resolve_for_call(&k, &scope(&other), ts(42)).unwrap();
    assert_eq!(
        preview.0.lock().unwrap().as_slice(),
        b"NE_SYNTHETIC_PREVIEW"
    );
    v.revoke_session(&m.tenant_id, &m.session_id);
    assert!(lease.0.storage_empty());
    for n in 3..300 {
        let mut wrong = scope(&m);
        wrong.session_id = SessionId::parse(&format!("sess_{n:032x}")).unwrap();
        assert!(v.resolve_for_call(&k, &wrong, ts(42)).is_err());
    }
    assert_eq!(v.counts().unwrap(), (1, 0));
    assert!(v.resolve_for_call(&k, &scope(&other), ts(42)).is_err());
    assert_eq!(v.counts().unwrap(), (1, 1));
    assert!(v.resolve_for_call(&k, &scope(&other), ts(100)).is_err());
    assert!(preview.0.storage_empty());
    assert_eq!(v.counts().unwrap(), (0, 0));
}
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[test]
fn preview_report_cannot_issue_live_credentials() {
    use neuronedge_os_sandbox::*;
    let p = ConfinementPolicy {
        allowed_fds: (0..4096).collect(),
        ..Default::default()
    };
    let report = apply_daemon_confinement(&p).unwrap();
    assert_eq!(
        report.posture(),
        PlatformPosture::MacOsUncredentialedPreview
    );
    assert!(!report.live_credentials_permitted());
    assert_eq!(
        vault_fixture()
            .issue_live_placeholder(
                &report,
                meta(Reusable),
                SecretBytes::new(SECRET.to_vec()),
                &FipsCsprng
            )
            .unwrap_err(),
        LiveCredentialsNotPermitted
    );
}

#[derive(Debug)]
struct Advancing(std::sync::atomic::AtomicUsize);
impl BrokerClock for Advancing {
    fn now_ms(&self) -> Result<TimestampMs, EgressError> {
        let mut cur = self.0.load(std::sync::atomic::Ordering::SeqCst);
        let expired = loop {
            let Some(next) = cur.checked_sub(1) else {
                break true;
            };
            match self.0.compare_exchange_weak(
                cur,
                next,
                std::sync::atomic::Ordering::SeqCst,
                std::sync::atomic::Ordering::SeqCst,
            ) {
                Ok(_) => break false,
                Err(actual) => cur = actual,
            }
        };
        Ok(ts(if expired { 10000 } else { 42 }))
    }
}
#[tokio::test]
async fn expiry_before_lookup_and_before_write() {
    // Issuance, initial validation, connection, claim, lookup, snapshot, write.
    for (valid_reads, lookups) in [(4, 0), (6, 1)] {
        let mut v = vault_fixture();
        v.clock = Arc::new(Advancing(valid_reads.into()));
        let f = Fixture::with_vault(Trusted, Reusable, v).await;
        let p = permit(&f.record);
        let (result, ()) = tokio::join!(f.call(&p), async {
            let mut stream = f
                .server
                .accept(f.listener.accept().await.unwrap().0)
                .await
                .unwrap();
            assert!(stream.read_u8().await.is_err());
        });
        assert_eq!(result, Err(RequestDenied));
        assert_eq!(f.vault.lookup_count(), lookups);
    }
}

#[tokio::test]
async fn relay_requires_one_bounded_content_length() {
    for (headers, expected) in [
        ("302 Found\r\nContent-Length: 0", RedirectNotPermitted),
        ("200 OK\r\nTransfer-Encoding: chunked", InvalidResponse),
        (
            "200 OK\r\nContent-Length: 0\r\nContent-Length: 0",
            InvalidResponse,
        ),
        (
            "200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 0",
            InvalidResponse,
        ),
        ("200 OK\r\nContent-Length: 1048577", ResponseTooLarge),
        ("200 OK\r\nConnection: close", InvalidResponse),
    ] {
        let wire = format!("HTTP/1.1 {headers}\r\n\r\n0\r\n\r\n");
        assert_eq!(
            http::read_framed(&mut wire.as_bytes(), MAX_RELAY_RESPONSE_BYTES, false)
                .await
                .err(),
            Some(expected)
        );
    }
}

#[tokio::test]
async fn final_fence_denies_after_tls_without_http_bytes() {
    let f = Fixture::new(Trusted, Reusable).await;
    let p = permit(&f.record);
    let mut checked = false;
    let call =
        f.broker
            .execute_typed_call_fenced(&p, &f.record, None, request(&f.key), None, || {
                checked = true;
                Err(RequestDenied)
            });
    let server = async {
        let mut tls = f
            .server
            .accept(f.listener.accept().await.unwrap().0)
            .await
            .unwrap();
        assert!(tls.read_u8().await.is_err());
    };
    let (result, ()) = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        tokio::join!(call, server)
    })
    .await
    .unwrap();
    assert!(checked);
    assert_eq!(result, Err(RequestDenied));
}

#[test]
fn containment_counts_distinct_sends_and_links_aliases() -> Result<(), EgressError> {
    use ContainmentDisposition::*;
    let fence = Arc::new(ContainmentFence::new());
    let m = meta(Reusable);
    let t = &m.tenant_id;
    let s = &m.session_id;
    let task = TaskId::parse(&format!("task_{:032x}", 2)).map_err(|_| RequestDenied)?;
    let alias = SessionId::parse(&format!("sess_{:032x}", 2)).map_err(|_| RequestDenied)?;
    let other = TenantId::parse(&format!("ten_{:032x}", 2)).map_err(|_| RequestDenied)?;
    let both = fence.try_acquire_send_guard(t, Some(&task), Some(s))?;
    let direct = fence.try_acquire_send_guard(t, None, Some(s))?;
    let lane = fence.try_acquire_send_guard(t, None, Some(&alias))?;
    assert_eq!(fence.disposition(t, Some(&task), Some(s)), None);
    assert_eq!(
        fence.fence_pair(t.clone(), Some(task.clone()), Some(s.clone()))?,
        FenceSnapshot {
            in_flight_sends: 3,
            disposition: Draining
        }
    );
    assert!(fence.is_fenced(t, None, Some(&alias)));
    assert!(!fence.is_fenced(&other, Some(&task), Some(s)));
    drop((direct, lane));
    assert_eq!(fence.in_flight_sends(t, Some(&task), Some(s)), 1);
    drop(both);
    assert_eq!(fence.disposition(t, Some(&task), Some(s)), Some(Contained));
    fence.fence_session(other.clone(), alias);
    assert!(matches!(
        fence.try_acquire_send_guard(&other, Some(&task), None),
        Err(RequestDenied)
    ));
    Ok(())
}

impl Fixture {
    // A fresh broker shares the process claim table, but has an open fence.
    async fn retry_unfenced(mut self, permit: &DispatchPermit) -> TestResult {
        self.broker = EgressBroker::new(
            ConnectorRegistry::new([self.spec.clone()]).unwrap(),
            self.vault.clone(),
            POLICY,
            self.roots.clone(),
        );
        self.broker.test_addr = Some(self.listener.local_addr()?);
        self.exchange(permit, "200 OK", "{}").await.unwrap();
        Ok(())
    }

    async fn assert_no_connection(&self) {
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(30), self.listener.accept())
                .await
                .is_err()
        );
    }

    async fn assert_no_request(&self) -> std::io::Result<()> {
        let mut tls = self.server.accept(self.listener.accept().await?.0).await?;
        let mut bytes = Vec::new();
        let result = tls.read_to_end(&mut bytes).await;
        assert!(bytes.is_empty());
        if let Err(e) = result {
            assert!(matches!(
                e.kind(),
                std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::ConnectionReset
            ));
        }
        Ok(())
    }
}

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[tokio::test]
async fn containment_precedes_admission_and_blocks_all_routes() -> TestResult {
    use ContainmentDisposition::Contained;
    let task = TaskId::parse(&format!("task_{:032x}", 1)).map_err(|_| "task")?;
    for mode in ["pair", "alias", "session", "halt"] {
        let f = Fixture::new(Trusted, Reusable).await;
        let fence = f.broker.containment_fence();
        let t = &f.record.tenant_id;
        let s = &f.record.session_id;
        match mode {
            "pair" => {
                assert_eq!(
                    fence
                        .fence_pair(t.clone(), Some(task.clone()), Some(s.clone()))
                        .unwrap()
                        .disposition,
                    Contained
                );
            }
            "alias" => {
                fence.fence_task(t.clone(), task.clone());
            }
            "session" => {
                fence.fence_session(t.clone(), s.clone());
            }
            _ => {
                fence.halt_all_dispatch();
                assert!(fence.is_globally_halted());
                let other = TenantId::parse(&format!("ten_{:032x}", 9)).map_err(|_| "tenant")?;
                let session =
                    SessionId::parse(&format!("sess_{:032x}", 9)).map_err(|_| "session")?;
                assert!(matches!(
                    fence.try_acquire_send_guard(&other, None, Some(&session)),
                    Err(RequestDenied)
                ));
            }
        }
        let p = permit(&f.record);
        let mut checked = false;
        let call = f.broker.execute_typed_call_fenced(
            &p,
            &f.record,
            (mode == "pair").then_some(&task),
            request(&f.key),
            None,
            || {
                checked = true;
                Ok(())
            },
        );
        let result = tokio::time::timeout(std::time::Duration::from_secs(1), call).await?;
        f.assert_no_connection().await;
        assert!(!checked);
        assert_eq!(result, Err(RequestDenied));
        assert_eq!(fence.disposition(t, None, Some(s)), Some(Contained));
        f.retry_unfenced(&p).await?;
    }
    Ok(())
}

#[tokio::test]
async fn admitted_send_drains_until_response_and_denies_second_permit() -> TestResult {
    use ContainmentDisposition::*;
    let f = Fixture::new(Trusted, Reusable).await;
    let task = TaskId::parse(&format!("task_{:032x}", 2)).map_err(|_| "task")?;
    let fence = f.broker.containment_fence();
    let t = &f.record.tenant_id;
    let s = &f.record.session_id;
    let p = permit(&f.record);
    let call = f.broker.execute_typed_call_fenced(
        &p,
        &f.record,
        Some(&task),
        request(&f.key),
        None,
        || {
            assert_eq!(fence.in_flight_sends(t, Some(&task), Some(s)), 1);
            Ok(())
        },
    );
    let peer = async {
        let mut tls = f.server.accept(f.listener.accept().await?.0).await?;
        // Receipt of the request is the barrier. Hold the response until the second denial.
        let mut bytes = Vec::new();
        while !bytes.ends_with(b"\r\n\r\n{}") {
            bytes.push(tls.read_u8().await?);
            assert!(bytes.len() < 1024);
        }
        assert_eq!(
            fence
                .fence_pair(t.clone(), Some(task.clone()), Some(s.clone()))
                .unwrap(),
            FenceSnapshot {
                in_flight_sends: 1,
                disposition: Draining
            }
        );
        let mut second = f.record.clone();
        second.action_id = ActionId::parse(&format!("act_{:032x}", 98765)).map_err(|_| "action")?;
        let permit = permit(&second);
        let denied = f.broker.execute_typed_call_fenced(
            &permit,
            &second,
            None,
            request(&f.key),
            None,
            || Ok(()),
        );
        let result = denied.await;
        f.assert_no_connection().await;
        assert_eq!(result, Err(RequestDenied));
        assert_eq!(fence.disposition(t, Some(&task), Some(s)), Some(Draining));
        tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")
            .await?;
        tls.flush().await?;
        TestResult::Ok(())
    };
    let (result, peer) = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        tokio::join!(call, peer)
    })
    .await?;
    peer?;
    assert!(result.is_ok());
    assert_eq!(fence.in_flight_sends(t, Some(&task), Some(s)), 0);
    assert_eq!(fence.disposition(t, Some(&task), Some(s)), Some(Contained));
    Ok(())
}

#[tokio::test]
async fn cancelled_response_releases_admission() -> TestResult {
    let f = Fixture::new(Trusted, Reusable).await;
    let fence = f.broker.containment_fence();
    let p = permit(&f.record);
    let t = &f.record.tenant_id;
    let s = &f.record.session_id;
    let mut call = Box::pin(f.call(&p));
    let peer = async {
        let mut tls = f.server.accept(f.listener.accept().await?.0).await?;
        assert_eq!(tls.read_u8().await?, b'P');
        Ok::<_, std::io::Error>(tls)
    };
    let _connection = tokio::select! {
        result = &mut call => return Err(format!("unexpected completion {result:?}").into()),
        peer = tokio::time::timeout(std::time::Duration::from_secs(5),peer) => peer??,
    };
    assert_eq!(fence.fence_session(t.clone(), s.clone()).in_flight_sends, 1);
    drop(call);
    assert_eq!(
        fence.disposition(t, None, Some(s)),
        Some(ContainmentDisposition::Contained)
    );
    Ok(())
}

type Reports = std::collections::BTreeMap<EndpointId, RemoteAttestationEvidence>;
fn relay_fixture(
    f: &Fixture,
    clock: Arc<dyn BrokerClock>,
) -> Result<(AttestedInferenceRelay, RemoteInferenceRequest, Reports), Box<dyn std::error::Error>> {
    use neuronedge_os_crypto_fips::RecipientKeypair;
    use neuronedge_os_crypto_traits::{channel_key_binding_digest, TlsSpkiSha256};
    use neuronedge_os_oips::*;
    struct VerifyDigest;
    impl AttestationVerifier for VerifyDigest {
        fn verify(&self, digest: &[u8; 32], evidence: &[u8]) -> bool {
            digest == evidence
        }
    }
    let addr = f.listener.local_addr()?;
    let id = EndpointId::parse("remote").map_err(|_| "endpoint")?;
    let hash = |b| Sha256Digest::from_bytes([b; 32]);
    let ep = RemoteInferenceEndpoint {
        id: id.clone(),
        canonical_host: "example.org".into(),
        port: addr.port(),
        owner: "owner".into(),
        deployment_id: "deployment".into(),
        route: "/infer".into(),
        tls_pins: SpkiPinSet::new(vec![*f.pin.as_bytes()]).map_err(|_| "pin")?,
        protocol: Protocol::Responses,
        available: true,
        quality_bps: 9000,
        cost_micro_usd: Some(1),
        expected_workload_digest: hash(1),
        loopback_addr: Some(addr),
    };
    let hpke_public_key = RecipientKeypair::generate()
        .map_err(|_| "key")?
        .public_key()
        .public_key();
    let binding = AttestationBinding {
        endpoint_id: id.clone(),
        deployment_owner: ep.owner.clone(),
        workload_digest: ep.expected_workload_digest,
        bound_channel_key_digest: Sha256Digest::from_bytes(channel_key_binding_digest(
            &FipsHasher,
            &TlsSpkiSha256::from_bytes(*f.pin.as_bytes()),
            &hpke_public_key,
        )),
        fresh_nonce: hash(3),
        attested_at_ms: ts(10),
        expires_at_ms: ts(100),
    };
    let evidence = FipsHasher
        .sha256(
            &binding
                .canonical_bytes(&ep.deployment_id)
                .map_err(|_| "binding")?,
        )
        .to_vec();
    let reports = [(
        id.clone(),
        RemoteAttestationEvidence {
            binding,
            evidence,
            hpke_public_key,
        },
    )]
    .into();
    let data_class = DataClass::Confidential;
    let custody = CustodyPolicy {
        remote_rules: vec![RemoteRule {
            owner: ep.owner.clone(),
            deployment_id: ep.deployment_id.clone(),
            data_class,
            workload_digest: ep.expected_workload_digest,
        }],
    };
    let relay = AttestedInferenceRelay::new(
        [ep],
        custody,
        Arc::new(VerifyDigest),
        clock,
        POLICY,
        f.roots.clone(),
    )
    .map_err(|_| "relay")?
    .with_containment_fence(f.broker.containment_fence());
    let req = RemoteInferenceRequest {
        tenant_id: f.record.tenant_id.clone(),
        session_id: f.record.session_id.clone(),
        data_class,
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
            data_class,
            floor_bps: 8000,
            now_ms: ts(42),
            fresh_nonce: hash(3),
        },
        prompt: zeroize::Zeroizing::new("hello".into()),
        max_new_tokens: 4,
        target_endpoint_id: Some(id),
    };
    Ok((relay, req, reports))
}

#[derive(Debug, Default)]
struct FenceClock {
    trigger: std::sync::Mutex<Option<(usize, Arc<ContainmentFence>)>>,
}
impl FenceClock {
    fn arm(&self, reads_before_fence: usize, fence: Arc<ContainmentFence>) {
        *self.trigger.lock().unwrap() = Some((reads_before_fence, fence));
    }
}
impl BrokerClock for FenceClock {
    fn now_ms(&self) -> Result<TimestampMs, EgressError> {
        let mut trigger = self.trigger.lock().unwrap();
        if let Some((left, fence)) = trigger.as_mut() {
            if *left == 0 {
                let m = meta(Reusable);
                fence.fence_pair(m.tenant_id, None, Some(m.session_id))?;
                *trigger = None;
            } else {
                *left -= 1;
            }
        }
        Ok(ts(42))
    }
}

const WAIT: std::time::Duration = std::time::Duration::from_secs(5);

#[tokio::test]
async fn broker_fenced_after_tls_preserves_claim_and_sends_nothing() -> TestResult {
    let clock = Arc::new(FenceClock::default());
    let mut vault = vault_fixture();
    vault.clock = clock.clone();
    let f = Fixture::with_vault(Trusted, Reusable, vault).await;
    let p = permit(&f.record);
    // Skip initial validation and connection deadline. Next read is after TLS.
    clock.arm(2, f.broker.containment_fence());
    let (result, peer) = tokio::time::timeout(WAIT, async {
        tokio::join!(f.call(&p), f.assert_no_request())
    })
    .await?;
    peer?;
    assert_eq!(result, Err(RequestDenied));
    assert_eq!(f.vault.lookup_count(), 0);
    f.retry_unfenced(&p).await
}

#[tokio::test]
async fn live_broker_isolates_tenants_until_global_halt() -> TestResult {
    let f = Fixture::new(Trusted, Reusable).await;
    let fence = f.broker.containment_fence();
    let other = TenantId::parse(&format!("ten_{:032x}", 2)).unwrap();
    fence.fence_session(other, f.record.session_id.clone());
    f.exchange(&permit(&f.record), "200 OK", "{}")
        .await
        .unwrap();
    assert_eq!(fence.halt_all_dispatch().in_flight_sends, 0);
    let p = permit(&f.record);
    assert_eq!(
        tokio::time::timeout(WAIT, f.call(&p)).await?,
        Err(RequestDenied)
    );
    f.assert_no_connection().await;
    Ok(())
}

#[test]
fn global_halt_counts_guards_once_across_tenants() -> Result<(), EgressError> {
    use ContainmentDisposition::*;
    let f = Arc::new(ContainmentFence::new());
    let m = meta(Reusable);
    let t = &m.tenant_id;
    let other = TenantId::parse(&format!("ten_{:032x}", 2)).unwrap();
    let task = TaskId::parse(&format!("task_{:032x}", 2)).unwrap();
    assert_eq!(f.fence_pair(t.clone(), None, None), Err(RequestDenied));
    let a = f.try_acquire_send_guard(t, Some(&task), Some(&m.session_id))?;
    let b = f.try_acquire_send_guard(&other, None, Some(&m.session_id))?;
    assert_eq!(f.disposition(t, None, None), None);
    assert_eq!(
        f.halt_all_dispatch(),
        FenceSnapshot {
            in_flight_sends: 2,
            disposition: Draining
        }
    );
    drop(a);
    assert_eq!(f.disposition(t, None, None), Some(Draining));
    drop(b);
    assert_eq!(f.disposition(&other, None, None), Some(Contained));
    assert_eq!(f.halt_all_dispatch().disposition, Contained);
    Ok(())
}

#[tokio::test]
async fn relay_denies_before_connect_or_after_tls_without_consuming_nonce() -> TestResult {
    for mode in ["session", "alias", "halt", "after_tls"] {
        let f = Fixture::new(Trusted, Reusable).await;
        let clock = Arc::new(FenceClock::default());
        let (relay, r, reports) = relay_fixture(&f, clock.clone())?;
        let fence = relay.containment_fence();
        match mode {
            "session" => {
                fence.fence_session(r.tenant_id.clone(), r.session_id.clone());
            }
            "alias" => {
                fence.fence_task(
                    r.tenant_id.clone(),
                    TaskId::parse(&format!("task_{:032x}", 1)).unwrap(),
                );
            }
            "halt" => {
                fence.halt_all_dispatch();
            }
            _ => clock.arm(0, fence.clone()),
        }
        let call = relay.execute_remote_inference(&r, &reports);
        let result = if mode == "after_tls" {
            let (result, peer) =
                tokio::time::timeout(WAIT, async { tokio::join!(call, f.assert_no_request()) })
                    .await?;
            peer?;
            result
        } else {
            let result = tokio::time::timeout(WAIT, call).await?;
            f.assert_no_connection().await;
            result
        };
        assert!(matches!(result, Err(RequestDenied)));
        assert!(fence.is_fenced(&r.tenant_id, None, Some(&r.session_id)));
        // Retry on the same nonce table. Receiving a POST proves admission.
        let relay = relay.with_containment_fence(Arc::default());
        let mut retry = Box::pin(relay.send_fenced(&r, &reports, None));
        tokio::select! {
            _ = &mut retry => return Err("nonce retry failed before POST".into()),
            peer = tokio::time::timeout(WAIT,f.accept_post()) => {peer??;}
        }
    }
    Ok(())
}

impl Fixture {
    async fn accept_post(
        &self,
    ) -> std::io::Result<tokio_rustls::server::TlsStream<tokio::net::TcpStream>> {
        let mut peer = self.server.accept(self.listener.accept().await?.0).await?;
        let mut method = [0; 4];
        peer.read_exact(&mut method).await?;
        assert_eq!(&method, b"POST");
        Ok(peer)
    }
}

#[tokio::test]
async fn relay_drains_until_response_or_cancellation() -> TestResult {
    use ContainmentDisposition::*;
    for mode in ["response", "cancel", "halt"] {
        let f = Fixture::new(Trusted, Reusable).await;
        let (relay, r, reports) = relay_fixture(&f, Arc::new(Fixed))?;
        let fence = relay.containment_fence();
        let t = &r.tenant_id;
        let s = &r.session_id;
        let mut call = Box::pin(relay.send_fenced(&r, &reports, None));
        let mut peer = tokio::select! {
            _ = &mut call => return Err("relay completed before response".into()),
            peer = tokio::time::timeout(WAIT,f.accept_post()) => peer??,
        };
        let snapshot = if mode == "halt" {
            let snapshot = fence.halt_all_dispatch();
            assert_eq!(fence.disposition(t, None, None), Some(Draining));
            assert!(matches!(
                tokio::time::timeout(WAIT, relay.send_fenced(&r, &reports, None)).await?,
                Err(RequestDenied)
            ));
            f.assert_no_connection().await;
            snapshot
        } else {
            fence.fence_session(t.clone(), s.clone())
        };
        assert_eq!(
            snapshot,
            FenceSnapshot {
                in_flight_sends: 1,
                disposition: Draining
            }
        );
        if mode == "cancel" {
            drop(call);
        } else {
            peer.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")
                .await?;
            peer.flush().await?;
            // A framed response with an invalid envelope ends the exchange.
            assert!(matches!(
                tokio::time::timeout(WAIT, call).await?,
                Err(OutcomeUnknownAfterSend)
            ));
        }
        assert_eq!(fence.disposition(t, None, Some(s)), Some(Contained));
        if mode == "halt" {
            assert_eq!(fence.disposition(t, None, None), Some(Contained));
        }
    }
    Ok(())
}

#[tokio::test]
async fn broker_releases_guard_on_write_response_and_timeout_errors() -> TestResult {
    use ContainmentDisposition::*;
    for mode in ["write", "malformed", "oversized", "timeout"] {
        let mut f = Fixture::new(Trusted, Reusable).await;
        f.broker.close_write_half = mode == "write";
        if mode == "timeout" {
            f.record.expires_at = ts(1042);
        }
        let p = permit(&f.record);
        let fence = f.broker.containment_fence();
        let t = &f.record.tenant_id;
        let s = &f.record.session_id;
        let call =
            f.broker
                .execute_typed_call_fenced(&p, &f.record, None, request(&f.key), None, || {
                    assert_eq!(
                        fence.fence_session(t.clone(), s.clone()).disposition,
                        Draining
                    );
                    Ok(())
                });
        let peer = async {
            if mode == "write" {
                return f.assert_no_request().await;
            }
            let mut peer = f.accept_post().await?;
            assert_eq!(fence.disposition(t, None, Some(s)), Some(Draining));
            if mode == "timeout" {
                let mut buf = [0; 1024];
                while let Ok(n) = peer.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                }
            } else {
                let response: &[u8] = if mode == "oversized" {
                    b"HTTP/1.1 200 OK\r\nContent-Length: 129\r\n\r\n"
                } else {
                    b"bad status\r\n\r\n"
                };
                peer.write_all(response).await?;
                peer.flush().await?;
            }
            Ok(())
        };
        let (result, peer) = tokio::time::timeout(WAIT, async { tokio::join!(call, peer) }).await?;
        peer?;
        assert_eq!(result, Err(OutcomeUnknownAfterSend), "{mode}");
        assert_eq!(fence.disposition(t, None, Some(s)), Some(Contained));
    }
    Ok(())
}

#[test]
fn fence_capacity_halts_globally_only_for_new_keys() -> Result<(), EgressError> {
    let tenant = |i: usize| TenantId::parse(&format!("ten_{i:032x}")).unwrap();
    let session = |i: usize| SessionId::parse(&format!("sess_{i:032x}")).unwrap();
    for tenants in [1, 4] {
        let fence = Arc::new(ContainmentFence::new());
        let active = fence.try_acquire_send_guard(&tenant(9), None, Some(&session(1)))?;
        for i in 1..=tenants {
            for j in 1..=65_536 {
                fence.fence_session(tenant(i), session(j));
            }
        }
        // The task alias of an existing session costs no additional capacity.
        fence.fence_task(
            tenant(1),
            TaskId::parse(&format!("task_{:032x}", 1)).unwrap(),
        );
        assert!(!fence.is_globally_halted());
        let target = if tenants == 1 { 1 } else { 5 };
        let snapshot = fence.fence_session(tenant(target), session(65_537));
        assert!(fence.is_globally_halted());
        assert_eq!(snapshot.in_flight_sends, 1);
        assert_eq!(snapshot.disposition, ContainmentDisposition::Draining);
        assert!(fence.is_fenced(&tenant(8), None, Some(&session(1))));
        drop(active);
        assert_eq!(
            fence.disposition(&tenant(9), None, None),
            Some(ContainmentDisposition::Contained)
        );
    }
    Ok(())
}
