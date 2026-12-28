use super::*;
use crate::test_sha256::Hash;
use alloc::{collections::BTreeMap, format, vec};
use neuronedge_os_crypto_traits::*;
use neuronedge_os_types::{
    object, ActionId, ApprovalId, BudgetUnit, BudgetValues, CanonicalValue, DataClass, EndpointId,
    GrantId, OperationId, PolicyId, ProfileId, SessionId, Sha256Digest, TaskId, TenantId,
    TimestampMs, MAX_SAFE_INT,
};
type ResultTest = Result<(), PolicyError>;
fn cost(n: u64) -> Result<BudgetValues, PolicyError> {
    Ok(BudgetValues::new([(BudgetUnit::OPERATIONS, n)])?)
}
fn id(n: u32) -> Result<ActionId, PolicyError> {
    Ok(ActionId::parse(&format!("act_{n:032x}"))?)
}
fn tenant(n: u32) -> Result<TenantId, PolicyError> {
    Ok(TenantId::parse(&format!("org_{n:032x}"))?)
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
#[test]
fn published_grant_binding_digest() -> ResultTest {
    let mut b = binding()?;
    b.grant.id = GrantId::parse("grt_66666666666666666666666666666666")?;
    assert_eq!(
        b.canonical_bytes()?,
        include_str!("required.json")
            .replace("grant_", "grt_")
            .as_bytes()
    );
    assert_eq!(
        b.digest(&Hash)?.to_oags_string(),
        "sha-256:6446874064afa967095f55103723d9808019f0653984b57d3d9cc5fb752a54f4"
    );
    Ok(())
}
#[test]
fn m7_oags_required_golden_and_bound_waiver() -> ResultTest {
    let mut b = binding()?;
    assert_eq!(
        b.canonical_bytes()?,
        include_bytes!("required.json").as_slice()
    );
    assert_eq!(
        b.digest(&Hash)?.to_oags_string(),
        "sha-256:2812d78f8c8032c8b623107a4e1ac6bc45f4e52f0b8f3755bb4ebbf5c0683493"
    );
    b.scope.run_epoch = 0;
    assert!(b.canonical_bytes().is_ok());
    b.context.version = 2;
    assert!(b.canonical_bytes().is_err());
    b.context.version = 1;
    b.approval = ApprovalEvidence::NotRequired {
        policy_rule_ref: "waiver".into(),
    };
    assert!(b.canonical_bytes().is_err());
    for rule in ["", " ", "#"] {
        b.approval = ApprovalEvidence::NotRequired {
            policy_rule_ref: format!("{}@8#{rule}", b.policy.id.as_str()),
        };
        assert!(b.canonical_bytes().is_err());
    }
    b.approval = ApprovalEvidence::NotRequired {
        policy_rule_ref: format!("{}@8#waiver", b.policy.id.as_str()),
    };
    assert!(b.canonical_bytes().is_ok());
    b.action.parameters = object([("k", true.into()), ("k", false.into())]);
    assert!(b.canonical_bytes().is_err());
    Ok(())
}
fn quote(n: u32, v: u64) -> Result<ReservationRequest, PolicyError> {
    Ok(ReservationRequest {
        action_id: id(n)?,
        mode: BudgetMode::HardCap,
        worst_case: cost(v)?,
        enforceable_bound: true,
        estimate_opted_in: false,
    })
}
#[test]
fn competing_reservations_and_crash() -> ResultTest {
    let mut l = BudgetLedger::new(cost(10)?);
    reserve(&mut l, quote(1, 7)?)?;
    assert_eq!(
        reserve(&mut l, quote(2, 4)?),
        Err(PolicyError::BudgetUnavailable)
    );
    assert_eq!(
        reserve(&mut l, quote(1, 1)?),
        Err(PolicyError::DuplicateReservation)
    );
    l.settle(&id(1)?, Settlement::Unknown)?;
    assert_eq!(l.available(), cost(3)?);
    assert!(reserve(&mut l, quote(1, 1)?).is_err());
    assert!(l.settle(&id(1)?, Settlement::Known(cost(0)?)).is_err());
    assert_eq!(
        reserve(&mut l, quote(2, 4)?),
        Err(PolicyError::BudgetUnavailable)
    );
    l.reconcile(&id(1)?, cost(12)?)?;
    assert_eq!(l.settled(), &cost(12)?);
    assert_eq!(l.available(), cost(0)?);
    assert!(l.reconcile(&id(1)?, cost(1)?).is_err());
    Ok(())
}
#[test]
fn incomplete_unbounded_and_overflow() -> ResultTest {
    let mut l = BudgetLedger::new(cost(10)?);
    let mut q = quote(1, 5)?;
    q.enforceable_bound = false;
    assert_eq!(reserve(&mut l, q.clone()), Err(PolicyError::PriceUnknown));
    q.mode = BudgetMode::Estimate;
    q.enforceable_bound = true;
    assert!(reserve(&mut l, q.clone()).is_err());
    q.estimate_opted_in = true;
    reserve(&mut l, q)?;
    reserve(&mut l, quote(2, 5)?)?;
    l.settle(&id(1)?, Settlement::Known(cost(MAX_SAFE_INT)?))?;
    assert_eq!(
        l.settle(&id(2)?, Settlement::Known(cost(1)?)),
        Err(PolicyError::Arithmetic)
    );
    assert_eq!(
        l.reservation(&id(2)?).map(|r| r.status),
        Some(ReservationStatus::Active)
    );
    let mut l = BudgetLedger::new(BudgetValues::new([
        (BudgetUnit::CALLS, 1),
        (BudgetUnit::OPERATIONS, 1),
    ])?);
    assert_eq!(
        reserve(&mut l, quote(1, 1)?),
        Err(PolicyError::PriceUnknown)
    );
    Ok(())
}
#[test]
fn transitions() {
    use ActionAttemptState::*;
    let mut a = Proposed;
    assert!(a.apply_action_event(ActionEvent::StartDispatch).is_err());
    assert_eq!(a, Proposed);
    assert!(!ReconcileNeeded.can_transition_to(Dispatching));
    assert!(ReconcileNeeded.can_transition_to(KnownNoEffect));
    assert!(!TaskLifecycleState::Succeeded.can_transition_to(TaskLifecycleState::Running))
}
fn inputs() -> Result<(Grant, ImmutableActionRecord, ActionRequest<'static>), PolicyError> {
    let (r, _, _) = fixture()?;
    let g = Grant {
        id: r.grant_id.clone(),
        version: r.grant_version,
        digest: r.grant_digest,
        tenant_id: r.tenant_id.clone(),
        subject: r.caller_subject.clone(),
        expires_at: TimestampMs::new(30)?,
        operations: vec![AllowedOperation {
            destination: r.destination.clone(),
            method: r.method.clone(),
            route: r.route.clone(),
            remote: true,
            recipient_trust: RecipientTrust::Untrusted,
        }],
        authority_source: AuthoritySource::ImportedControlPlane,
        requires_hardware_approval: false,
    };
    let ctx = ActionRequest {
        session_tenant: tenant(1)?,
        approval_tenant: Some(tenant(1)?),
        caller_subject: "agent".into(),
        worst_case: Some(cost(1)?),
        local_policy_allows: true,
        imported_online_allow: Some(ImportedOnlineAllow {
            record_digest: r.digest(&Hash)?,
            grant_id: g.id.clone(),
            action_id: r.action_id.clone(),
            nonce: r.single_use_nonce.clone(),
            confirmed_at_ms: TimestampMs::new(8)?,
            expires_at_ms: TimestampMs::new(11)?,
        }),
        now_ms: TimestampMs::new(9)?,
        attestation: None,
        active_channel_key_digest: None,
        expected_owner: None,
        expected_workload_digest: Some(hash(1)),
        expected_fresh_nonce: Some(hash(3)),
    };
    Ok((g, r, ctx))
}
#[test]
fn local_denial_and_scope() -> ResultTest {
    use DenyReason::*;
    use EvaluationOutcome::*;
    let (mut g, r, mut c) = inputs()?;
    let empty = RevocationSet::new();
    let check =
        |r: &ImmutableActionRecord, c: &ActionRequest| evaluate_action(&g, r, c, &empty, &Hash);
    assert!(matches!(check(&r, &c), Allow(_)));
    c.local_policy_allows = false;
    assert_eq!(check(&r, &c), Deny(LocalPolicy));
    assert_eq!(
        evaluate_action(&g, &r, &c, &[g.id.clone()].into(), &Hash),
        Deny(Revoked)
    );
    c.local_policy_allows = true;
    for i in 0..4 {
        let mut bad = c.clone();
        let reason = match i {
            0 => {
                bad.approval_tenant = Some(tenant(2)?);
                TenantMismatch
            }
            1 => {
                bad.session_tenant = tenant(2)?;
                TenantMismatch
            }
            2 => {
                bad.now_ms = g.expires_at;
                Expired
            }
            _ => {
                bad.worst_case = None;
                PriceUnknown
            }
        };
        assert_eq!(check(&r, &bad), Deny(reason));
    }
    for i in 0..6 {
        let mut bad = r.clone();
        let reason = match i {
            0 => {
                bad.tenant_id = tenant(2)?;
                TenantMismatch
            }
            1 => {
                bad.data_class = DataClass::LocalOnly;
                Egress
            }
            2 => {
                bad.route = "/b".into();
                Operation
            }
            3 => {
                bad.method = "write".into();
                Operation
            }
            4 => {
                bad.destination = EndpointId::parse("other")?;
                Operation
            }
            _ => {
                bad.caller_subject = "stranger".into();
                Subject
            }
        };
        assert_eq!(check(&bad, &c), Deny(reason));
    }
    g.requires_hardware_approval = true;
    assert!(matches!(
        evaluate_action(&g, &r, &c, &empty, &Hash),
        RequireHardwareApproval(_)
    ));
    Ok(())
}
#[test]
fn h2_grant_and_credential_binding() -> ResultTest {
    let (mut g, r, c) = inputs()?;
    assert!(core::str::from_utf8(&r.canonical_bytes()?)
        .is_ok_and(|s| s.contains("neuronedge-os.immutable-action-record.v2")));
    for i in 0..6 {
        let mut bad = r.clone();
        match i {
            0 => bad.grant_version += 1,
            1 => bad.grant_digest = hash(5),
            2 => bad.grant_id = GrantId::parse(&format!("grant_{:032x}", 2))?,
            3 => bad.credential_scope = CredentialScope::Reusable,
            4 => bad.credential_ref_digest = Some(hash(8)),
            _ => bad.data_class = DataClass::Restricted,
        }
        assert_ne!(bad.digest(&Hash)?, r.digest(&Hash)?);
        assert!(matches!(
            evaluate_action(&g, &bad, &c, &RevocationSet::new(), &Hash),
            EvaluationOutcome::Deny(_)
        ));
    }
    g.authority_source = AuthoritySource::Local;
    let mut reusable = r;
    reusable.credential_scope = CredentialScope::Reusable;
    assert_eq!(
        evaluate_action(&g, &reusable, &c, &RevocationSet::new(), &Hash),
        EvaluationOutcome::Deny(DenyReason::Credential)
    );
    g.operations[0].recipient_trust = RecipientTrust::Trusted;
    assert!(matches!(
        evaluate_action(&g, &reusable, &c, &RevocationSet::new(), &Hash),
        EvaluationOutcome::Allow(_)
    ));
    Ok(())
}
#[test]
fn m8_online_allow_scope_and_time() -> ResultTest {
    let (g, r, c) = inputs()?;
    for i in 0..6 {
        let mut bad = c.clone();
        let a = bad
            .imported_online_allow
            .as_mut()
            .ok_or(PolicyError::Invalid)?;
        match i {
            0 => a.action_id = id(2)?,
            1 => a.grant_id = GrantId::parse(&format!("grant_{:032x}", 2))?,
            2 => a.nonce = "wrong".into(),
            3 => a.confirmed_at_ms = TimestampMs::new(10)?,
            4 => a.expires_at_ms = c.now_ms,
            _ => bad.imported_online_allow = None,
        }
        assert_eq!(
            evaluate_action(&g, &r, &bad, &RevocationSet::new(), &Hash),
            EvaluationOutcome::Deny(DenyReason::StaleAuthority)
        );
    }
    Ok(())
}
#[test]
fn h3_authoritative_channel_check() -> ResultTest {
    use neuronedge_os_types::AttestationBinding;
    let (mut g, mut r, mut c) = inputs()?;
    g.authority_source = AuthoritySource::Local;
    let a = AttestationBinding {
        endpoint_id: r.destination.clone(),
        workload_digest: hash(1),
        deployment_owner: "owner".into(),
        bound_channel_key_digest: hash(2),
        attested_at_ms: TimestampMs::new(8)?,
        expires_at_ms: TimestampMs::new(10)?,
        fresh_nonce: hash(3),
    };
    c.expected_owner = Some("owner");
    c.active_channel_key_digest = Some(hash(2));
    c.attestation = Some(&a);
    for class in [DataClass::Confidential, DataClass::Restricted] {
        r.data_class = class;
        assert!(matches!(
            evaluate_action(&g, &r, &c, &RevocationSet::new(), &Hash),
            EvaluationOutcome::Allow(_)
        ));
        for i in 0..9 {
            let mut bad = c.clone();
            let mut att = a.clone();
            match i {
                0 => att.endpoint_id = EndpointId::parse("other")?,
                1 => att.expires_at_ms = c.now_ms,
                2 => att.attested_at_ms = TimestampMs::new(10)?,
                3 => bad.expected_owner = Some("wrong"),
                4 => bad.active_channel_key_digest = None,
                5 => bad.active_channel_key_digest = Some(hash(8)),
                7 => att.workload_digest = hash(9),
                8 => att.fresh_nonce = hash(9),
                _ => {}
            }
            bad.attestation = (i != 6).then_some(&att);
            assert_eq!(
                evaluate_action(&g, &r, &bad, &RevocationSet::new(), &Hash),
                EvaluationOutcome::Deny(DenyReason::AttestationMismatchOrMissing)
            );
        }
    }
    Ok(())
}
struct Provider(bool);
impl HardwareKeyVerifier for Provider {
    fn verify_assertion(
        &self,
        a: &HardwareKeyAssertion,
        d: &[u8; 32],
        p: &HardwareKeyPolicy,
        key: &[u8],
    ) -> Result<(), CryptoError> {
        if self.0 && key == [9] && p.require_user_verified && a.challenge == *d {
            Ok(())
        } else {
            Err(CryptoError::VerificationFailed)
        }
    }
}
fn fixture() -> Result<(ImmutableActionRecord, HardwareKeyAssertion, ApprovalContext), PolicyError>
{
    let r = ImmutableActionRecord {
        tenant_id: tenant(1)?,
        operator_role: "admin".into(),
        session_id: SessionId::parse(&format!("sess_{:032x}", 1))?,
        caller_subject: "agent".into(),
        grant_id: GrantId::parse(&format!("grant_{:032x}", 1))?,
        grant_version: 1,
        grant_digest: hash(1),
        policy_version: 1,
        policy_digest: hash(2),
        expires_at: TimestampMs::new(20)?,
        single_use_nonce: "once".into(),
        cost_ceiling: cost(10)?,
        action_id: id(1)?,
        destination: EndpointId::parse("a")?,
        method: "post".into(),
        route: "/".into(),
        payload_digest: hash(3),
        credential_version: 1,
        credential_ref_digest: Some(hash(6)),
        credential_scope: CredentialScope::SingleUseOperationScoped,
        data_class: DataClass::Public,
    };
    let a = HardwareKeyAssertion {
        credential_id: "key".into(),
        rp_id_hash: [1; 32],
        flags: 5,
        sign_count: 2,
        challenge: *r.digest(&Hash)?.as_bytes(),
        authenticator_data: [&[1u8; 32][..], &[5, 0, 0, 0, 2]].concat(),
        client_data_json: vec![2],
        signature: vec![3],
    };
    let c = ApprovalContext {
        tenant_id: r.tenant_id.clone(),
        session_id: r.session_id.clone(),
        caller_subject: "agent".into(),
        approver_subject: "operator".into(),
        keys: BTreeMap::from([(
            "key".into(),
            OperatorKey {
                enrolled_public_key: vec![9],
                subject: "operator".into(),
                role: "admin".into(),
                policy: HardwareKeyPolicy {
                    allow_zero_counter: false,
                    expected_rp_id_hash: [1; 32],
                    require_user_verified: true,
                    min_sign_count_exclusive: 1,
                },
            },
        )]),
        consumed_nonces: Default::default(),
        now_ms: TimestampMs::new(19)?,
    };
    Ok((r, a, c))
}
#[test]
fn mutations_invalidate_approval() -> ResultTest {
    let (r, a, mut c) = fixture()?;
    {
        let mut bad = r.clone();
        bad.destination = EndpointId::parse("b")?;
        assert!(verify_action_approval(&bad, &a, &mut c, &Hash, &Provider(true)).is_err());
    }
    {
        let mut bad = r.clone();
        bad.method = "get".into();
        assert!(verify_action_approval(&bad, &a, &mut c, &Hash, &Provider(true)).is_err());
    }
    {
        let mut bad = r.clone();
        bad.route = "/b".into();
        assert!(verify_action_approval(&bad, &a, &mut c, &Hash, &Provider(true)).is_err());
    }
    {
        let mut bad = r.clone();
        bad.payload_digest = hash(9);
        assert!(verify_action_approval(&bad, &a, &mut c, &Hash, &Provider(true)).is_err());
    }
    {
        let mut bad = r.clone();
        bad.policy_version = 2;
        assert!(verify_action_approval(&bad, &a, &mut c, &Hash, &Provider(true)).is_err());
    }
    {
        let mut bad = r.clone();
        bad.policy_digest = hash(3);
        assert!(verify_action_approval(&bad, &a, &mut c, &Hash, &Provider(true)).is_err());
    }
    {
        let mut bad = r.clone();
        bad.grant_digest = hash(0);
        assert!(verify_action_approval(&bad, &a, &mut c, &Hash, &Provider(true)).is_err());
    }
    {
        let mut bad = r.clone();
        bad.grant_version = 2;
        assert!(verify_action_approval(&bad, &a, &mut c, &Hash, &Provider(true)).is_err());
    }
    {
        let mut bad = r.clone();
        bad.credential_version = 2;
        assert!(verify_action_approval(&bad, &a, &mut c, &Hash, &Provider(true)).is_err());
    }
    {
        let mut bad = r.clone();
        bad.cost_ceiling = cost(11)?;
        assert!(verify_action_approval(&bad, &a, &mut c, &Hash, &Provider(true)).is_err());
    }
    {
        let mut bad = r.clone();
        bad.expires_at = TimestampMs::new(21)?;
        assert!(verify_action_approval(&bad, &a, &mut c, &Hash, &Provider(true)).is_err());
    }
    {
        let mut bad = r.clone();
        bad.single_use_nonce = "again".into();
        assert!(verify_action_approval(&bad, &a, &mut c, &Hash, &Provider(true)).is_err());
    }
    {
        let mut bad = r.clone();
        bad.action_id = id(2)?;
        assert!(verify_action_approval(&bad, &a, &mut c, &Hash, &Provider(true)).is_err());
    }
    {
        let mut bad = r.clone();
        bad.tenant_id = tenant(2)?;
        assert!(verify_action_approval(&bad, &a, &mut c, &Hash, &Provider(true)).is_err());
    }
    assert!(c.consumed_nonces.is_empty());
    Ok(())
}
#[test]
fn hardware_checks_and_replay() -> ResultTest {
    let (r, a, mut c) = fixture()?;
    {
        let mut bad = a.clone();
        bad.flags = 1;
        assert!(verify_action_approval(&r, &bad, &mut c, &Hash, &Provider(true)).is_err());
    }
    {
        let mut bad = a.clone();
        bad.flags = 4;
        assert!(verify_action_approval(&r, &bad, &mut c, &Hash, &Provider(true)).is_err());
    }
    {
        let mut bad = a.clone();
        bad.sign_count = 1;
        assert!(verify_action_approval(&r, &bad, &mut c, &Hash, &Provider(true)).is_err());
    }
    {
        let mut bad = a.clone();
        bad.sign_count = 0;
        assert!(verify_action_approval(&r, &bad, &mut c, &Hash, &Provider(true)).is_err());
    }
    {
        let mut bad = a.clone();
        bad.rp_id_hash = [0; 32];
        assert!(verify_action_approval(&r, &bad, &mut c, &Hash, &Provider(true)).is_err());
    }
    {
        let mut bad = a.clone();
        bad.challenge = [0; 32];
        assert!(verify_action_approval(&r, &bad, &mut c, &Hash, &Provider(true)).is_err());
    }
    {
        let mut bad = a.clone();
        bad.credential_id = "other".into();
        assert!(verify_action_approval(&r, &bad, &mut c, &Hash, &Provider(true)).is_err());
    }
    c.approver_subject = "agent".into();
    assert_eq!(
        verify_action_approval(&r, &a, &mut c, &Hash, &Provider(true)),
        Err(PolicyError::RoleConflict)
    );
    c.approver_subject = "operator".into();
    c.now_ms = r.expires_at;
    assert_eq!(
        verify_action_approval(&r, &a, &mut c, &Hash, &Provider(true)),
        Err(PolicyError::Expired)
    );
    c.now_ms = TimestampMs::new(19)?;
    assert!(verify_action_approval(&r, &a, &mut c, &Hash, &Provider(false)).is_err());
    verify_action_approval(&r, &a, &mut c, &Hash, &Provider(true))?;
    assert_eq!(
        verify_action_approval(&r, &a, &mut c, &Hash, &Provider(true)),
        Err(PolicyError::Replay)
    );
    assert_eq!(c.keys["key"].policy.min_sign_count_exclusive, 2);
    Ok(())
}
#[test]
fn h4_grant_domain_separation_and_self_grant() -> ResultTest {
    let (r, mut a, mut c) = fixture()?;
    let g = GrantIssuanceRecord {
        tenant_id: r.tenant_id,
        operator_role: r.operator_role,
        session_id: r.session_id,
        caller_subject: r.caller_subject,
        grant_id: r.grant_id,
        grant_version: r.grant_version,
        grant_digest: r.grant_digest,
        policy_version: r.policy_version,
        policy_digest: r.policy_digest,
        expires_at: r.expires_at,
        single_use_nonce: r.single_use_nonce,
        cost_ceiling: r.cost_ceiling,
        grantee_subject: "service".into(),
    };
    assert!(verify_grant_issuance(&g, &a, &mut c, &Hash, &Provider(true)).is_err());
    a.challenge = *g.digest(&Hash)?.as_bytes();
    let mut own = g.clone();
    own.grantee_subject = c.approver_subject.clone();
    let mut assertion = a.clone();
    assertion.challenge = *own.digest(&Hash)?.as_bytes();
    assert_eq!(
        verify_grant_issuance(&own, &assertion, &mut c, &Hash, &Provider(true)),
        Err(PolicyError::RoleConflict)
    );
    verify_grant_issuance(&g, &a, &mut c, &Hash, &Provider(true))
}
#[test]
fn known_settlement_releases_only_unused_capacity() -> ResultTest {
    let mut ledger = BudgetLedger::new(cost(10)?);
    reserve(&mut ledger, quote(1, 8)?)?;
    assert!(ledger.reconcile(&id(1)?, cost(1)?).is_err());
    ledger.settle(&id(1)?, Settlement::Known(cost(3)?))?;
    assert_eq!(ledger.available(), cost(7)?);
    assert!(ledger.settle(&id(1)?, Settlement::Known(cost(1)?)).is_err());
    assert_eq!(ledger.settled(), &cost(3)?);
    reserve(&mut ledger, quote(2, 7)?)?;
    assert_eq!(ledger.available(), cost(0)?);
    Ok(())
}
#[test]
fn enrolled_role_and_session_are_mandatory() -> ResultTest {
    let (mut r, mut a, mut c) = fixture()?;
    let mut other = c.clone();
    other.session_id = SessionId::parse(&format!("sess_{:032x}", 2))?;
    assert_eq!(
        verify_action_approval(&r, &a, &mut other, &Hash, &Provider(true)),
        Err(PolicyError::TenantMismatch)
    );
    r.operator_role = "other".into();
    a.challenge = *r.digest(&Hash)?.as_bytes();
    assert!(verify_action_approval(&r, &a, &mut c, &Hash, &Provider(true)).is_err());
    r.operator_role = "admin".into();
    a.challenge = *r.digest(&Hash)?.as_bytes();
    verify_action_approval(&r, &a, &mut c, &Hash, &Provider(true))?;
    r.single_use_nonce = "next".into();
    a.challenge = *r.digest(&Hash)?.as_bytes();
    assert_eq!(
        verify_action_approval(&r, &a, &mut c, &Hash, &Provider(true)),
        Err(PolicyError::InvalidAssertion)
    );
    a.sign_count = 3;
    a.authenticator_data[36] = 3;
    verify_action_approval(&r, &a, &mut c, &Hash, &Provider(true)).map(drop)
}
#[test]
fn dispatch_requires_intent_and_retries_require_reconciliation() -> ResultTest {
    use ActionAttemptState::*;
    let mut a = Proposed;
    for next in [
        ActionEvent::RequestApproval,
        ActionEvent::Ready,
        ActionEvent::RecordIntent,
        ActionEvent::StartDispatch,
        ActionEvent::RestoreDetected,
        ActionEvent::ConfirmNoEffect,
        ActionEvent::Ready,
    ] {
        a.apply_action_event(next)?;
    }
    assert!(a.apply_action_event(ActionEvent::StartDispatch).is_err());
    assert_eq!(a, Ready);
    Ok(())
}

#[test]
fn m1_approved_ceiling_and_identity() -> ResultTest {
    let (r, a, mut c) = fixture()?;
    let approval = verify_action_approval(&r, &a, &mut c, &Hash, &Provider(true))?;
    assert_eq!(approval.record_digest(), r.digest(&Hash)?);
    let auth = pending()?.authorize(&approval, c.now_ms)?;
    let mut l = BudgetLedger::new(cost(20)?);
    for q in [quote(2, 1)?, quote(1, 11)?] {
        assert_eq!(
            l.reserve(q, &auth, c.now_ms),
            Err(PolicyError::ExceedsApprovedCeiling)
        );
    }
    let mut extra = quote(1, 1)?;
    extra.worst_case = BudgetValues::new([(BudgetUnit::CALLS, 1)])?;
    assert_eq!(
        l.reserve(extra, &auth, c.now_ms),
        Err(PolicyError::ExceedsApprovedCeiling)
    );
    l.reserve(quote(1, 10)?, &auth, c.now_ms)
}
#[test]
fn m2_signed_header_and_enrollment() -> ResultTest {
    let (r, a, c) = fixture()?;
    for i in 0..8 {
        let mut bad = a.clone();
        let mut ctx = c.clone();
        let k = ctx.keys.get_mut("key").ok_or(PolicyError::Invalid)?;
        match i {
            0 => bad.authenticator_data.truncate(36),
            1 => bad.authenticator_data[0] ^= 1,
            2 => bad.authenticator_data[32] ^= 1,
            3 => bad.authenticator_data[36] ^= 1,
            4 => bad.client_data_json.clear(),
            5 => k.enrolled_public_key.clear(),
            6 => k.enrolled_public_key = vec![8],
            _ => bad.challenge = [0; 32],
        }
        assert_eq!(
            verify_action_approval(&r, &bad, &mut ctx, &Hash, &Provider(true)),
            Err(PolicyError::InvalidAssertion)
        );
        assert!(ctx.consumed_nonces.is_empty());
    }
    Ok(())
}
#[test]
fn l3_counterless_opt_in() -> ResultTest {
    let (r, mut a, c) = fixture()?;
    a.sign_count = 0;
    a.authenticator_data[36] = 0;
    let strict = HardwareKeyPolicy::strict([0; 32], 0);
    assert!(!strict.allow_zero_counter && strict.require_user_verified);
    for (prior, allow, ok) in [(0, false, false), (0, true, true), (1, true, false)] {
        let mut ctx = c.clone();
        let p = &mut ctx.keys.get_mut("key").ok_or(PolicyError::Invalid)?.policy;
        p.min_sign_count_exclusive = prior;
        p.allow_zero_counter = allow;
        assert_eq!(
            verify_action_approval(&r, &a, &mut ctx, &Hash, &Provider(true)).is_ok(),
            ok
        );
    }
    Ok(())
}
#[test]
fn m5_restore_holds_after_limit_cut() -> ResultTest {
    let mut l = BudgetLedger::new(cost(20)?);
    for n in 1..=3 {
        reserve(&mut l, quote(n, 5)?)?;
    }
    l.settle(&id(1)?, Settlement::Unknown)?;
    l.settle(&id(3)?, Settlement::Known(cost(4)?))?;
    let mut bad = l.snapshot();
    bad.reservations.remove(&id(1)?);
    assert!(BudgetLedger::restore(bad, cost(6)?).is_err());
    let mut l = BudgetLedger::restore(l.snapshot(), cost(6)?)?;
    assert_eq!(l.available(), cost(0)?);
    assert_eq!(l.settled(), &cost(4)?);
    assert_eq!(
        l.reservation(&id(1)?).map(|r| r.status),
        Some(ReservationStatus::UnknownRetained)
    );
    assert_eq!(
        l.reservation(&id(2)?).map(|r| r.status),
        Some(ReservationStatus::Active)
    );
    l.reconcile(&id(1)?, cost(0)?)?;
    l.settle(&id(2)?, Settlement::Known(cost(1)?))?;
    assert_eq!(l.available(), cost(1)?);
    assert_eq!(
        BudgetLedger::restore(l.snapshot(), cost(6)?)?.available(),
        cost(1)?
    );
    Ok(())
}
#[test]
fn m6_restore_cancel_and_reconciliation() -> ResultTest {
    use ActionAttemptState::*;
    for mut s in [IntentRecorded, Dispatching, Acknowledged] {
        s.apply_action_event(ActionEvent::RestoreDetected)?;
        assert_eq!(s, ReconcileNeeded);
    }
    let mut t = TaskLifecycleState::Running;
    assert_eq!(
        t.apply_task_event(
            TaskEvent::Cancel {
                reconciliation_evidence: None
            },
            true
        ),
        Err(PolicyError::AmbiguousActionOpen)
    );
    t.apply_task_event(TaskEvent::RequireReconciliation, true)?;
    assert!(t.apply_task_event(TaskEvent::Run, false).is_err());
    assert!(t
        .apply_task_event(
            TaskEvent::Reconciled {
                evidence_digest: hash(0)
            },
            false
        )
        .is_err());
    t.apply_task_event(
        TaskEvent::Reconciled {
            evidence_digest: hash(1),
        },
        false,
    )?;
    assert_eq!(t, TaskLifecycleState::Running);
    Ok(())
}
#[test]
fn m9_pack_risk_is_signed() -> ResultTest {
    use neuronedge_os_types::{
        CapabilityAbiVersion, CapabilityPackId, CapabilityPackManifest, CapabilityRiskClass::*,
    };
    struct P(alloc::vec::Vec<u8>);
    impl Ed25519Verifier for P {
        fn verify(&self, k: &[u8; 32], m: &[u8], s: &[u8; 64]) -> Result<(), CryptoError> {
            if k == &[1; 32] && m == self.0 && s == &[2; 64] {
                Ok(())
            } else {
                Err(CryptoError::InvalidSignature)
            }
        }
    }
    let pack = |risk| {
        CapabilityPackManifest::new(
            CapabilityPackId::parse("cap-test")?,
            "1".into(),
            CapabilityAbiVersion { major: 1, minor: 0 },
            risk,
            hash(3),
            "key".into(),
            "02".repeat(64),
        )
    };
    let m = pack(SideEffecting)?;
    let p = P(m.signing_bytes()?);
    assert!(verify_capability_pack(pack(ReadOnlyAdvisory)?, "key", &[1; 32], &p).is_err());
    assert_eq!(
        verify_capability_pack(m, "key", &[1; 32], &p)?
            .manifest()
            .risk_class(),
        SideEffecting
    );
    Ok(())
}

#[test]
fn m8_same_nonce_different_record() -> ResultTest {
    for i in 0..3 {
        let (mut g, mut r, c) = inputs()?;
        match i {
            0 => r.payload_digest = hash(9),
            1 => r.credential_ref_digest = Some(hash(9)),
            _ => {
                g.version += 1;
                r.grant_version = g.version;
                g.digest = hash(7);
                r.grant_digest = g.digest;
            }
        }
        assert_eq!(
            evaluate_action(&g, &r, &c, &RevocationSet::new(), &Hash),
            EvaluationOutcome::Deny(DenyReason::StaleAuthority)
        );
    }
    Ok(())
}

fn allowed(action_id: ActionId) -> Result<ReservationAuthorization, PolicyError> {
    let (mut g, mut r, c) = inputs()?;
    g.authority_source = AuthoritySource::Local;
    r.action_id = action_id;
    match evaluate_action(&g, &r, &c, &RevocationSet::new(), &Hash) {
        EvaluationOutcome::Allow(auth) => Ok(auth),
        _ => Err(PolicyError::Invalid),
    }
}
fn reserve(ledger: &mut BudgetLedger, q: ReservationRequest) -> ResultTest {
    let auth = allowed(q.action_id.clone())?;
    ledger.reserve(q, &auth, TimestampMs::new(9)?)
}
fn pending() -> Result<PendingApproval, PolicyError> {
    let (mut g, r, c) = inputs()?;
    g.authority_source = AuthoritySource::Local;
    g.requires_hardware_approval = true;
    match evaluate_action(&g, &r, &c, &RevocationSet::new(), &Hash) {
        EvaluationOutcome::RequireHardwareApproval(p) => Ok(p),
        _ => Err(PolicyError::Invalid),
    }
}
#[test]
fn evaluated_ceiling_cannot_be_bypassed() -> ResultTest {
    let mut l = BudgetLedger::new(cost(2000)?);
    let auth = allowed(id(1)?)?;
    assert_eq!(auth.cost_ceiling(), &cost(10)?);
    assert_eq!(
        l.reserve(quote(1, 1000)?, &auth, TimestampMs::new(9)?),
        Err(PolicyError::ExceedsApprovedCeiling)
    );
    assert_eq!(l.available(), cost(2000)?);
    Ok(())
}
#[test]
fn same_action_different_record_rejected() -> ResultTest {
    let (mut r, mut a, mut c) = fixture()?;
    r.payload_digest = hash(88);
    a.challenge = *r.digest(&Hash)?.as_bytes();
    let approval = verify_action_approval(&r, &a, &mut c, &Hash, &Provider(true))?;
    assert_eq!(
        pending()?.authorize(&approval, c.now_ms),
        Err(PolicyError::InvalidAssertion)
    );
    Ok(())
}
#[test]
fn expired_reservations_are_rejected() -> ResultTest {
    let mut l = BudgetLedger::new(cost(20)?);
    let (r, a, mut c) = fixture()?;
    let approval = verify_action_approval(&r, &a, &mut c, &Hash, &Provider(true))?;
    assert_eq!(
        pending()?.authorize(&approval, r.expires_at),
        Err(PolicyError::Expired)
    );
    for auth in [allowed(id(1)?)?, pending()?.authorize(&approval, c.now_ms)?] {
        for time in [20, 21] {
            assert_eq!(
                l.reserve(quote(1, 1)?, &auth, TimestampMs::new(time)?),
                Err(PolicyError::Expired)
            );
        }
    }
    assert!(l.reservation(&id(1)?).is_none());
    Ok(())
}
#[test]
fn reconciliation_requires_evidence_to_pause_or_cancel() -> ResultTest {
    use TaskLifecycleState::*;
    let mut t = ReconcileNeeded;
    for event in [
        TaskEvent::PauseDependency,
        TaskEvent::ReconciledToPausedDependency {
            evidence_digest: hash(0),
        },
        TaskEvent::Cancel {
            reconciliation_evidence: None,
        },
        TaskEvent::Cancel {
            reconciliation_evidence: Some(hash(0)),
        },
    ] {
        assert_eq!(
            t.apply_task_event(event, false),
            Err(PolicyError::InvalidTransition)
        );
        assert_eq!(t, ReconcileNeeded);
    }
    for (event, next) in [
        (
            TaskEvent::ReconciledToPausedDependency {
                evidence_digest: hash(1),
            },
            PausedDependency,
        ),
        (
            TaskEvent::Cancel {
                reconciliation_evidence: Some(hash(1)),
            },
            Cancelled,
        ),
    ] {
        t = ReconcileNeeded;
        assert!(t.apply_task_event(event, true).is_err());
        assert_eq!(t, ReconcileNeeded);
        t.apply_task_event(event, false)?;
        assert_eq!(t, next);
    }
    Ok(())
}

#[test]
fn reservation_expires_with_online_authority_or_grant() -> ResultTest {
    let (mut g, r, c) = inputs()?;
    for deadline in [11, 10] {
        if deadline == 10 {
            g.expires_at = TimestampMs::new(deadline)?;
        }
        let EvaluationOutcome::Allow(auth) =
            evaluate_action(&g, &r, &c, &RevocationSet::new(), &Hash)
        else {
            return Err(PolicyError::Invalid);
        };
        assert_eq!(auth.expires_at(), TimestampMs::new(deadline)?);
        let mut l = BudgetLedger::new(cost(20)?);
        assert_eq!(
            l.reserve(quote(1, 1)?, &auth, TimestampMs::new(deadline)?),
            Err(PolicyError::Expired)
        );
    }
    Ok(())
}
