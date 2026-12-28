//! NeuronEdge OS Phase 0 conformance suite.
#![forbid(unsafe_code)]
#![deny(missing_docs)]

use neuronedge_os_crypto_fips::{
    tls, FipsEd25519Signer, FipsEd25519Verifier, FipsHasher, FipsPolicy,
};
use neuronedge_os_crypto_traits::{Ed25519Signer, SecretBytes};
use neuronedge_os_oips::*;
use neuronedge_os_policy::*;
use neuronedge_os_receipts::*;
use neuronedge_os_types::*;
use std::sync::Arc;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

/// Select the same startup policy as the daemon.
pub fn policy() -> FipsPolicy {
    if cfg!(feature = "fips") {
        FipsPolicy::Required
    } else {
        FipsPolicy::RequiredOrDevOverride {
            allow_unvalidated_dev: true,
        }
    }
}
fn cost(n: u64) -> Result<BudgetValues, PolicyError> {
    Ok(BudgetValues::new([(BudgetUnit::OPERATIONS, n)])?)
}
fn hash(n: u8) -> Sha256Digest {
    Sha256Digest::from_bytes([n; 32])
}
fn binding() -> Result<ApprovalBindingV1, PolicyError> {
    Ok(ApprovalBindingV1 {
        scope: Scope {
            org_id: TenantId::parse("org_11111111111111111111111111111111")?,
            task_id: TaskId::parse("task_22222222222222222222222222222222")?,
            operation_id: OperationId::parse("op_55555555555555555555555555555555")?,
            action_id: ActionId::parse("act_44444444444444444444444444444444")?,
            run_epoch: 3,
        },
        execution_profile: ExecutionProfile {
            id: ProfileId::parse("prof_33333333333333333333333333333333")?,
            version: "2.4.1".into(),
            execution_profile_acceptance_ref: format!(
                "acc_{}@7#{}",
                "a".repeat(32),
                "a".repeat(64)
            ),
            digest: hash(0x11),
        },
        actor: Actor {
            audience: "adapter:merge\"queue".into(),
            effective_subject: "person|local\noperator".into(),
        },
        context: Context {
            version: 1,
            digest: hash(0x22),
        },
        adapter: Adapter {
            id: "merge_change".into(),
            version: "1.3.0".into(),
        },
        action: Action {
            method: "merge".into(),
            normalized_target: "repository/example/change/17".into(),
            schema_version: "1.0".into(),
            parameters: object([
                ("defaults", object([("review_mode", "safe".into())])),
                ("attempts", CanonicalValue::Int(2)),
            ]),
        },
        grant: GrantBinding {
            id: GrantId::parse("grant_66666666666666666666666666666666")?,
            version: 4,
            digest: hash(0x33),
        },
        policy: PolicyBinding {
            id: PolicyId::parse("pol_77777777777777777777777777777777")?,
            version: 8,
            digest: hash(0x44),
        },
        budget: BudgetBinding {
            mode: BudgetMode::HardCap,
            values: cost(100)?,
        },
        approval: ApprovalEvidence::Required {
            id: ApprovalId::parse("apr_88888888888888888888888888888888")?,
            nonce: "nonce|approval:7".into(),
            approved_at: TimestampMs::parse("2026-09-16T12:00:00.000+00:00")?,
            expires_at: TimestampMs::parse("2026-09-16T13:00:00.000+00:00")?,
            assertion_ref: "assertion:local|7".into(),
            identity_source: "local".into(),
            approver_subject: "person:approver".into(),
        },
    })
}

const ZERO: Sha256Digest = Sha256Digest::from_bytes([0; 32]);
fn manifest_fixture() -> Result<EvidenceBundleManifestV1, ReceiptError> {
    Ok(EvidenceBundleManifestV1 {
        bundle_id: BundleId::parse(&format!("bun_{:032x}", 1))?,
        schema_version: "1.0".into(),
        task_id: TaskId::parse(&format!("task_{:032x}", 1))?,
        database_epoch: DatabaseEpoch::parse(&format!("ep_{:032x}", 1))?,
        exported_at: TimestampMs::new(0)?,
        software_version: "1".into(),
        redaction: vec![Redaction {
            path: "records/task/000001.json".into(),
            members: vec!["/name".into()],
        }],
        records: vec![EvidenceRecord {
            path: "records/task/000001.json".into(),
            kind: "task".into(),
            key: vec![KeyPart::Number(1)],
            object_version: 1,
            sha256: ZERO,
            bytes: 1,
            entry_seq: None,
        }],
        chain: None,
        manifest_digest: ZERO,
        signature: None,
    })
}

/// Check the published binding and manifest digests and a fresh Ed25519 signature.
pub fn verify_oags() -> Result<(), String> {
    let b = binding().map_err(|e| format!("{e:?}"))?;
    if b.canonical_bytes().map_err(|e| format!("{e:?}"))?
        != include_bytes!("../../neuronedge-os-policy/src/required.json")
        || b.digest(&FipsHasher)
            .map_err(|e| format!("{e:?}"))?
            .to_oags_string()
            != "sha-256:2812d78f8c8032c8b623107a4e1ac6bc45f4e52f0b8f3755bb4ebbf5c0683493"
    {
        return Err("approval binding mismatch".into());
    }
    let signer = FipsEd25519Signer::generate("writer")
        .map_err(|e| format!("{e:?}"))?
        .0;
    let mut m = manifest_fixture()
        .and_then(|m| m.sign(&FipsHasher, &signer))
        .map_err(|e| format!("{e:?}"))?;
    let public = signer.public_key();
    let verify = |m: &EvidenceBundleManifestV1| {
        m.verify(
            TrustedKey {
                id: "writer",
                public_key: &public,
            },
            &FipsHasher,
            &FipsEd25519Verifier,
        )
    };
    verify(&m).map_err(|e| format!("{e:?}"))?;
    if m.manifest_digest.to_oags_string()
        != "sha-256:03cdcc4eead34e417cebbdd9af518ea196b59bfee509d70fe50a3dbf53e0e54e"
    {
        return Err("manifest digest mismatch".into());
    }
    let mut corrupt = m.clone();
    let signature = corrupt.signature.as_mut().ok_or("missing signature")?;
    signature.ed25519[0] ^= 1;
    if verify(&corrupt).is_ok() {
        return Err("accepted modified signature".into());
    }
    m.software_version.push('2');
    if verify(&m).is_ok() {
        return Err("accepted modified manifest".into());
    }
    Ok(())
}
// The fixture supplies a digest of the exact attestation bytes. The placement
// engine must still verify the endpoint and the negotiated channel separately.
struct Provider;
impl AttestationVerifier for Provider {
    fn verify(&self, d: &[u8; 32], e: &[u8]) -> bool {
        e == d
    }
}
fn fixture() -> Result<(PlacementInput, SupplyEndpoint, CustodyPolicy), Error> {
    let r = PlacementInput {
        request: PlacementRequestV1 {
            schema_version: 1,
            workload: Default::default(),
            protocol: Protocol::Responses,
            declared_task_class: Some(TaskClass::Mechanical),
            est_input_tokens: 1,
            est_output_tokens: 2,
            stage: None,
        },
        decision_id: hash(4),
        policy_digest: hash(5),
        registry_digest: hash(6),
        data_class: DataClass::Confidential,
        floor_bps: 8000,
        now_ms: TimestampMs::new(20)?,
        fresh_nonce: hash(3),
    };
    let a = AttestationBinding {
        endpoint_id: EndpointId::parse("A")?,
        workload_digest: hash(1),
        deployment_owner: "owner".into(),
        bound_channel_key_digest: hash(2),
        attested_at_ms: TimestampMs::new(10)?,
        expires_at_ms: TimestampMs::new(21)?,
        fresh_nonce: hash(3),
    };
    let e = SupplyEndpoint {
        id: a.endpoint_id.clone(),
        location: SupplyLocation::Remote {
            owner: "owner".into(),
            deployment_id: "dep".into(),
        },
        protocol: r.request.protocol,
        available: true,
        quality_bps: 8000,
        cost_micro_usd: Some(1),
        active_channel_key_digest: Some(hash(2)),
        evidence: neuronedge_os_crypto_traits::Hasher::sha256(
            &FipsHasher,
            &a.canonical_bytes("dep")?,
        )
        .to_vec(),
        attestation: Some(a),
    };
    let p = CustodyPolicy {
        remote_rules: vec![RemoteRule {
            owner: "owner".into(),
            deployment_id: "dep".into(),
            data_class: r.data_class,
            workload_digest: hash(1),
        }],
    };
    Ok((r, e, p))
}

/// Compare exact content-free wire vectors and reject remote custody mismatches.
pub fn verify_oips() -> Result<(), String> {
    let (mut r, e, mut p) = fixture().map_err(|e| format!("{e:?}"))?;
    r.request.workload.api_key_digest = Some(hash(1));
    r.request.workload.route = Some("/v1".into());
    r.request.stage = Some(PlacementStage {
        route_id: "r".into(),
        task_id: "t".into(),
        step_id: 1,
        signals: vec![RoutingSignal::TestPassed],
        context_tokens: None,
    });
    const REQUEST: &[u8] = br#"{"declared_task_class":"mechanical","est_input_tokens":1,"est_output_tokens":2,"protocol":"responses","schema_version":1,"stage":{"context_tokens":null,"route_id":"r","signals":["test-passed"],"step_id":1,"task_id":"t"},"workload":{"api_key_digest":"sha256:0101010101010101010101010101010101010101010101010101010101010101","app":null,"cost_center":null,"environment":null,"route":"/v1","tags":[],"team":null}}"#;
    if r.request.wire_bytes().map_err(|e| format!("{e:?}"))? != REQUEST {
        return Err("OIPS request mismatch".into());
    }
    let response =
        PlacementEngine::evaluate(&r, std::slice::from_ref(&e), &p, &FipsHasher, &Provider);
    const RESPONSE: &[u8] = br#"{"authority":"advisory-only","decision_id":"sha256:0404040404040404040404040404040404040404040404040404040404040404","feasible_supply_ids":["A"],"policy_digest":"sha256:0505050505050505050505050505050505050505050505050505050505050505","recommended_supply_id":"A","registry_digest":"sha256:0606060606060606060606060606060606060606060606060606060606060606","schema_version":1,"stage_decision":null,"task_class":"mechanical","unplaceable_reason":null,"floor":0.8000,"recommended_est_cost_usd":0.000001}"#;
    if response.wire_bytes().map_err(|e| format!("{e:?}"))? != RESPONSE {
        return Err("OIPS response mismatch".into());
    }

    let denied = |r: &PlacementInput, e: SupplyEndpoint, p: &CustodyPolicy| {
        let reply = PlacementEngine::evaluate(r, &[e], p, &FipsHasher, &Provider);
        reply.authority == AuthorityKind::AdvisoryOnly
            && reply.recommended_supply_id.is_none()
            && reply.feasible_supply_ids.is_empty()
    };
    let mut other = e.clone();
    other.id = EndpointId::parse("B").map_err(|e| format!("{e:?}"))?;
    let mut rekeyed = e.clone();
    rekeyed.active_channel_key_digest = Some(hash(9));
    if !denied(&r, other, &p) || !denied(&r, rekeyed, &p) {
        return Err("attestation mismatch accepted".into());
    }
    r.data_class = DataClass::LocalOnly;
    for rule in &mut p.remote_rules {
        rule.data_class = r.data_class
    }
    if !denied(&r, e, &p) {
        return Err("local-only spill".into());
    }
    Ok(())
}

/// A loopback TLS 1.3 endpoint. The caller supplies an ephemeral certificate.
pub struct TestServer {
    listener: TcpListener,
    acceptor: tokio_rustls::TlsAcceptor,
}
impl TestServer {
    /// Bind an ephemeral port without changing process-wide trust.
    pub async fn bind(
        cert: rustls::pki_types::CertificateDer<'static>,
        key: &SecretBytes,
    ) -> std::io::Result<Self> {
        let cfg = tls::server_config(policy(), vec![cert], key).map_err(std::io::Error::other)?;
        Ok(Self {
            listener: TcpListener::bind("127.0.0.1:0").await?,
            acceptor: tokio_rustls::TlsAcceptor::from(Arc::new(cfg)),
        })
    }
    /// Connect a pinned client to this endpoint.
    pub async fn connect(
        &self,
        config: rustls::ClientConfig,
    ) -> std::io::Result<tokio_rustls::client::TlsStream<TcpStream>> {
        let tcp = TcpStream::connect(self.listener.local_addr()?).await?;
        let name = "example.org".try_into().map_err(std::io::Error::other)?;
        tokio_rustls::TlsConnector::from(Arc::new(config))
            .connect(name, tcp)
            .await
    }
    /// Read one bounded POST with an empty JSON object. None drops the response after receipt.
    pub async fn serve(&self, response: Option<&[u8]>) -> std::io::Result<()> {
        let mut stream = self
            .acceptor
            .accept(self.listener.accept().await?.0)
            .await?;
        if stream.get_ref().1.protocol_version() != Some(rustls::ProtocolVersion::TLSv1_3) {
            return Err(std::io::Error::other("TLS downgrade"));
        }
        let mut bytes = Vec::new();
        while !bytes.ends_with(b"\r\n\r\n{}") {
            if bytes.len() >= 4096 {
                return Err(std::io::Error::other("oversized request"));
            }
            bytes.push(stream.read_u8().await?);
        }
        if let Some(reply) = response {
            stream.write_all(reply).await?;
            stream.shutdown().await?
        }
        Ok(())
    }
}
impl std::fmt::Debug for TestServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TestServer").finish_non_exhaustive()
    }
}
