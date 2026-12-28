use super::*;
use crate::test_sha256::Hash;
use alloc::vec;
use neuronedge_os_types::*;
use UnplaceableReason::*;
struct Provider;
impl AttestationVerifier for Provider {
    fn verify(&self, d: &[u8; 32], e: &[u8]) -> bool {
        e == d
    }
}
fn d(n: u8) -> Sha256Digest {
    Sha256Digest::from_bytes([n; 32])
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
        decision_id: d(4),
        policy_digest: d(5),
        registry_digest: d(6),
        data_class: DataClass::Confidential,
        floor_bps: 8000,
        now_ms: TimestampMs::new(20)?,
        fresh_nonce: d(3),
    };
    let a = AttestationBinding {
        endpoint_id: EndpointId::parse("A")?,
        workload_digest: d(1),
        deployment_owner: "owner".into(),
        bound_channel_key_digest: d(2),
        attested_at_ms: TimestampMs::new(10)?,
        expires_at_ms: TimestampMs::new(21)?,
        fresh_nonce: d(3),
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
        active_channel_key_digest: Some(d(2)),
        evidence: neuronedge_os_crypto_traits::Hasher::sha256(&Hash, &a.canonical_bytes("dep")?)
            .to_vec(),
        attestation: Some(a),
    };
    let p = CustodyPolicy {
        remote_rules: vec![RemoteRule {
            owner: "owner".into(),
            deployment_id: "dep".into(),
            data_class: r.data_class,
            workload_digest: d(1),
        }],
    };
    Ok((r, e, p))
}
fn choose(
    r: &PlacementInput,
    e: &[SupplyEndpoint],
    p: &CustodyPolicy,
) -> Result<EndpointId, UnplaceableReason> {
    let reply = PlacementEngine::evaluate(r, e, p, &Hash, &Provider);
    assert_eq!(reply.authority, AuthorityKind::AdvisoryOnly);
    reply
        .recommended_supply_id
        .ok_or(reply.unplaceable_reason.unwrap_or(NoPolicyFeasibleSupply))
}
#[test]
fn endpoint_and_channel_binding() -> Result<(), Error> {
    let (mut r, e, mut p) = fixture()?;
    for class in [DataClass::Confidential, DataClass::Restricted] {
        r.data_class = class;
        p.remote_rules[0].data_class = class;
        assert_eq!(choose(&r, core::slice::from_ref(&e), &p), Ok(e.id.clone()));
        {
            let mut bad = e.clone();
            bad.id = EndpointId::parse("B")?;
            assert_eq!(choose(&r, &[bad], &p), Err(NoPolicyFeasibleSupply));
        }
        {
            let mut bad = e.clone();
            bad.active_channel_key_digest = Some(d(4));
            assert_eq!(choose(&r, &[bad], &p), Err(NoPolicyFeasibleSupply));
        }
        {
            let mut bad = e.clone();
            bad.active_channel_key_digest = None;
            assert_eq!(choose(&r, &[bad], &p), Err(NoPolicyFeasibleSupply));
        }
        {
            let mut bad = e.clone();
            bad.evidence[0] ^= 1;
            assert_eq!(choose(&r, &[bad], &p), Err(NoPolicyFeasibleSupply));
        }
        {
            let mut bad = e.clone();
            bad.attestation = None;
            assert_eq!(choose(&r, &[bad], &p), Err(NoPolicyFeasibleSupply));
        }
        {
            let mut bad = e.clone();
            bad.location = SupplyLocation::Remote {
                owner: "owner".into(),
                deployment_id: "other".into(),
            };
            assert_eq!(choose(&r, &[bad], &p), Err(NoPolicyFeasibleSupply));
        }
        {
            let mut bad = e.clone();
            bad.location = SupplyLocation::Remote {
                owner: "other".into(),
                deployment_id: "dep".into(),
            };
            assert_eq!(choose(&r, &[bad], &p), Err(NoPolicyFeasibleSupply));
        }
    }
    r.now_ms = TimestampMs::new(21)?;
    assert_eq!(
        choose(&r, core::slice::from_ref(&e), &p),
        Err(NoPolicyFeasibleSupply)
    );
    r.now_ms = TimestampMs::new(9)?;
    assert_eq!(
        choose(&r, core::slice::from_ref(&e), &p),
        Err(NoPolicyFeasibleSupply)
    );
    r.now_ms = TimestampMs::new(20)?;
    r.fresh_nonce = d(9);
    assert_eq!(choose(&r, &[e], &p), Err(NoPolicyFeasibleSupply));
    Ok(())
}
#[test]
fn no_spill() -> Result<(), Error> {
    let (mut r, e, mut p) = fixture()?;
    r.data_class = DataClass::LocalOnly;
    p.remote_rules[0].data_class = r.data_class;
    let mut local = e.clone();
    local.id = EndpointId::parse("L")?;
    local.location = SupplyLocation::Local;
    local.cost_micro_usd = Some(99);
    assert_eq!(
        choose(&r, core::slice::from_ref(&e), &p),
        Err(NoPolicyFeasibleSupply)
    );
    assert_eq!(
        choose(&r, &[e.clone(), local.clone()], &p),
        Ok(local.id.clone())
    );
    local.available = false;
    assert_eq!(choose(&r, &[local, e], &p), Err(NoAvailableSupply));
    Ok(())
}
#[test]
fn deterministic_ranking() -> Result<(), Error> {
    let (r, mut a, p) = fixture()?;
    a.location = SupplyLocation::Local;
    let mut b = a.clone();
    b.id = EndpointId::parse("B")?;
    assert_eq!(choose(&r, &[b.clone(), a.clone()], &p), Ok(a.id.clone()));
    b.cost_micro_usd = Some(0);
    assert_eq!(choose(&r, &[a.clone(), b.clone()], &p), Ok(b.id.clone()));
    b.quality_bps = 7999;
    assert_eq!(
        choose(&r, core::slice::from_ref(&b), &p),
        Err(NoSupplyClearsFloor)
    );
    a.cost_micro_usd = None;
    assert_eq!(choose(&r, &[a.clone(), b], &p), Err(NoModeledCost));
    a.cost_micro_usd = Some(MAX_SAFE_INT + 1);
    assert_eq!(
        choose(&r, core::slice::from_ref(&a), &p),
        Err(NoModeledCost)
    );
    a.protocol = Protocol::Embeddings;
    assert_eq!(choose(&r, &[a], &p), Err(NoPolicyFeasibleSupply));
    Ok(())
}
#[test]
fn labels_and_stage() -> Result<(), Error> {
    let (mut r, e, p) = fixture()?;
    r.request.workload.tags = vec!["label".into(); 17];
    assert_eq!(choose(&r, &[e], &p), Err(NoPolicyFeasibleSupply));
    for t in [RoutingTarget::Capable, RoutingTarget::Efficient] {
        for reason in [
            RoutingReason::RecentProgress,
            RoutingReason::DefaultCapable,
            RoutingReason::RecentErrors,
        ] {
            assert_eq!(
                StageDecision::new(t, reason, EndpointId::parse("A")?, true, d(1), [2; 32]).is_ok(),
                (t == RoutingTarget::Efficient) == (reason == RoutingReason::RecentProgress)
            )
        }
    }
    Ok(())
}
#[test]
fn wire_shapes_and_safe_counts() -> Result<(), Error> {
    let (mut r, e, p) = fixture()?;
    r.request.workload.api_key_digest = Some(d(1));
    r.request.workload.route = Some("/v1".into());
    r.request.stage = Some(PlacementStage {
        route_id: "r".into(),
        task_id: "t".into(),
        step_id: 1,
        signals: vec![RoutingSignal::TestPassed],
        context_tokens: None,
    });
    assert_eq!(r.request.wire_bytes()?,br#"{"declared_task_class":"mechanical","est_input_tokens":1,"est_output_tokens":2,"protocol":"responses","schema_version":1,"stage":{"context_tokens":null,"route_id":"r","signals":["test-passed"],"step_id":1,"task_id":"t"},"workload":{"api_key_digest":"sha256:0101010101010101010101010101010101010101010101010101010101010101","app":null,"cost_center":null,"environment":null,"route":"/v1","tags":[],"team":null}}"#);
    let mut response = PlacementEngine::evaluate(&r, &[e], &p, &Hash, &Provider);
    assert_eq!(response.wire_bytes()?,br#"{"authority":"advisory-only","decision_id":"sha256:0404040404040404040404040404040404040404040404040404040404040404","feasible_supply_ids":["A"],"policy_digest":"sha256:0505050505050505050505050505050505050505050505050505050505050505","recommended_supply_id":"A","registry_digest":"sha256:0606060606060606060606060606060606060606060606060606060606060606","schema_version":1,"stage_decision":null,"task_class":"mechanical","unplaceable_reason":null,"floor":0.8000,"recommended_est_cost_usd":0.000001}"#);
    response.unplaceable_reason = Some(NoAvailableSupply);
    assert!(response.wire_bytes().is_err());
    r.request.est_input_tokens = MAX_SAFE_INT + 1;
    assert!(r.request.wire_bytes().is_err());
    r.request.est_input_tokens = 0;
    r.request.workload.route = Some("unscoped".into());
    assert!(r.request.validate().is_err());
    r.request.workload.route = None;
    if let Some(stage) = &mut r.request.stage {
        stage.signals = vec![RoutingSignal::Write; 33]
    }
    assert!(r.request.validate().is_err());
    Ok(())
}

#[test]
fn l4_only_feasible_selections() -> Result<(), Error> {
    let (r, e, p) = fixture()?;
    let response = PlacementEngine::evaluate(&r, &[e], &p, &Hash, &Provider);
    let mut bad = response.clone();
    bad.recommended_supply_id = Some(EndpointId::parse("B")?);
    assert!(bad.wire_bytes().is_err());
    let mut bad = response;
    bad.stage_decision = Some(StageDecision::new(
        RoutingTarget::Capable,
        RoutingReason::DefaultCapable,
        EndpointId::parse("B")?,
        true,
        d(1),
        [2; 32],
    )?);
    assert!(bad.wire_bytes().is_err());
    Ok(())
}

#[test]
fn h3_preserve_verified_channel() -> Result<(), Error> {
    let (r, e, p) = fixture()?;
    let reply = PlacementEngine::evaluate(&r, &[e], &p, &Hash, &Provider);
    assert_eq!(
        reply.selected_attestation,
        Some(AttestationChannelSummary {
            endpoint_id: EndpointId::parse("A")?,
            bound_channel_key_digest: d(2),
            fresh_nonce: d(3),
            expires_at_ms: TimestampMs::new(21)?
        })
    );
    Ok(())
}
