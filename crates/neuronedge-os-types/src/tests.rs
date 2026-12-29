use super::*;
use alloc::{format, string::String, vec};
use serde::Deserialize;
use CanonicalValue as V;
#[test]
fn identifiers_and_deserialization() {
    let s = format!("org_{}", "a".repeat(32));
    assert_eq!(TenantId::parse(&s).map(|x| x.as_str().len()), Ok(36));
    for bad in [
        s.to_uppercase(),
        format!("{s}0"),
        s.replace("org", "op"),
        s.replace('a', "g"),
    ] {
        assert!(
            TenantId::deserialize(serde::de::value::StringDeserializer::<
                serde::de::value::Error,
            >::new(bad))
            .is_err()
        )
    }
    for bad in ["", "/a", "a/", "a..b", "a//b", "a b", "é", &"x".repeat(129)] {
        assert!(EndpointId::parse(bad).is_err())
    }
    assert!(EndpointId::parse("a/B_1.x-y").is_ok());
    assert!(CapabilityPackId::parse("cap-1-a").is_ok());
    for bad in ["cap-", "cap-A", "cap-!"] {
        assert!(CapabilityPackId::parse(bad).is_err())
    }
}
#[test]
fn secret_handles() -> Result<(), Error> {
    let s = format!("NE_SECRET_REF_{}", "a".repeat(128));
    let a = SecretRef::parse(&s)?;
    assert_eq!(a.as_str(), s);
    assert_eq!(format!("{a:?}"), "SecretRef([REDACTED])");
    assert_ne!(a, SecretRef::parse(&s[..46])?);
    for bad in [&s[..45], &format!("{s}a"), &s.to_uppercase()] {
        assert!(SecretRef::parse(bad).is_err())
    }
    Ok(())
}
#[test]
fn digest_namespaces() {
    let d = Sha256Digest::from_bytes([0xaf; 32]);
    assert_eq!(Sha256Digest::parse_oags(&d.to_oags_string()), Ok(d));
    assert_eq!(Sha256Digest::parse_oips(&d.to_oips_string()), Ok(d));
    for bad in [
        d.to_oips_string(),
        d.to_oags_string().to_uppercase(),
        d.to_oags_string().replace('f', "F"),
        format!("{}0", d.to_oags_string()),
    ] {
        assert!(Sha256Digest::parse_oags(&bad).is_err())
    }
}
#[test]
fn utf16_and_control_escaping() -> Result<(), Error> {
    let v = object([
        ("\u{e000}", V::Null),
        ("\u{10000}", "\0\u{8}\t\n\u{c}\r\u{1f}\"\\é".into()),
    ]);
    assert_eq!(
        String::from_utf8(v.canonical_bytes()?).ok().as_deref(),
        Some("{\"𐀀\":\"\\u0000\\b\\t\\n\\f\\r\\u001f\\\"\\\\é\",\"\u{e000}\":null}")
    );
    Ok(())
}
#[test]
fn canonical_limits() {
    assert_eq!(
        object([("x", V::Null), ("x", V::Null)]).canonical_bytes(),
        Err(Error::Duplicate)
    );
    for v in [
        V::Int(i64::MIN),
        V::Uint(MAX_SAFE_INT + 1),
        V::String("x".repeat(65537)),
        V::Array(vec![V::Null; 4097]),
    ] {
        assert_eq!(v.canonical_bytes(), Err(Error::Limit))
    }
    let mut v = V::Int(-(MAX_SAFE_INT as i64));
    for _ in 0..64 {
        v = V::Array(vec![v])
    }
    assert!(v.canonical_bytes().is_ok());
    assert!(V::Array(vec![v]).canonical_bytes().is_err())
}
#[test]
fn utc_calendar() -> Result<(), Error> {
    for (s, t) in [
        (
            "1969-12-31T23:00:00.000-01:00",
            "1970-01-01T00:00:00.000+00:00",
        ),
        (
            "2000-03-01T00:30:00.001+01:00",
            "2000-02-29T23:30:00.001+00:00",
        ),
        (
            "9999-12-31T23:59:59.999+00:00",
            "9999-12-31T23:59:59.999+00:00",
        ),
    ] {
        assert_eq!(TimestampMs::parse(s)?.to_rfc3339()?, t)
    }
    for s in [
        "2100-02-29T00:00:00.000+00:00",
        "1970-01-01T00:00:00.000+00:01",
        "2020-01-01T00:00:60.000+00:00",
        "2020-01-01T00:00:00.000+24:00",
        "2020-01-01T00:00:00.000Z",
    ] {
        assert!(TimestampMs::parse(s).is_err())
    }
    assert!(TimestampMs::new(MAX_SAFE_INT)?.to_rfc3339().is_err());
    assert!(TimestampMs::new(MAX_SAFE_INT + 1).is_err());
    Ok(())
}
#[test]
fn amount_limits() -> Result<(), Error> {
    let u = BudgetUnit::CALLS;
    let a = BudgetValues::new([(u.clone(), MAX_SAFE_INT)])?;
    let b = BudgetValues::new([(u.clone(), 1)])?;
    assert!(a.checked_add(&b).is_err());
    assert!(b.checked_sub(&a).is_err());
    assert_eq!(b.saturating_sub(&a).get(&u), Some(0));
    assert!(BudgetValues::new([(u.clone(), 0), (u, 1)]).is_err());
    let units = (0..65)
        .map(|i| BudgetUnit::parse(&format!("x{i}")).map(|k| (k, 1)))
        .collect::<Result<alloc::vec::Vec<_>, _>>()?;
    assert!(BudgetValues::new(units).is_err());
    assert!(BudgetUnit::parse("1abc").is_err());
    Ok(())
}
#[test]
fn lattice() {
    use DataClass::*;
    assert!(
        Public < Internal
            && Internal < Confidential
            && Confidential < Restricted
            && Restricted < LocalOnly
    );
    assert!(!LocalOnly.allows_remote_egress());
    assert!(Restricted.requires_attested_channel() && Confidential.requires_attested_channel());
}
#[test]
fn exact_prefixes() {
    macro_rules! check_prefix {
        ($id:ty,$prefix:literal) => {
            assert!(<$id>::parse(&format!("{}_{:032x}", $prefix, 1)).is_ok());
            assert!(<$id>::parse(&format!("x{}_{:032x}", $prefix, 1)).is_err());
        };
    }
    check_prefix!(TenantId, "ten");
    check_prefix!(TaskId, "task");
    check_prefix!(OperationId, "op");
    check_prefix!(ActionId, "act");
    check_prefix!(SessionId, "sess");
    check_prefix!(GrantId, "grant");
    check_prefix!(PolicyId, "pol");
    check_prefix!(ApprovalId, "apr");
    check_prefix!(ProfileId, "prof");
    check_prefix!(BundleId, "bun");
    check_prefix!(AttemptId, "att");
    check_prefix!(LedgerId, "ldg");
    check_prefix!(DatabaseEpoch, "ep");
}
#[test]
fn invalid_handle_deserialization() {
    let bad = serde::de::value::StringDeserializer::<serde::de::value::Error>::new(format!(
        "NE_SECRET_REF_{}",
        "A".repeat(32)
    ));
    assert!(SecretRef::deserialize(bad).is_err());
}

#[test]
fn m10_published_ids() -> Result<(), Error> {
    BundleId::parse("bundle_00000000000000000000000000000001")?;
    DatabaseEpoch::parse("db_00000000000000000000000000000001")?;
    Ok(())
}

#[test]
fn boot_session_epoch_identifier() {
    assert!(BootSessionEpoch::parse("boot_00000000000000000000000000000001").is_ok());
    for bad in [
        "boot_",
        "boot_0000000000000000000000000000000A",
        "ep_00000000000000000000000000000001",
    ] {
        assert!(BootSessionEpoch::parse(bad).is_err());
    }
}

#[test]
fn defense_enum_wire_and_serde_round_trips() {
    macro_rules! check {
        ($ty:ty, [$($value:ident => $wire:literal),+ $(,)?]) => {{
            $(
                let value = <$ty>::$value;
                assert_eq!(value.wire(), $wire);
                assert_eq!(<$ty>::parse($wire), Ok(value));
                let json = serde_json::to_string(&value).ok();
                assert_eq!(json.as_deref(), Some(format!("\"{}\"", $wire).as_str()));
                assert_eq!(json.and_then(|text| serde_json::from_str::<$ty>(&text).ok()), Some(value));
            )+
            assert!(<$ty>::parse("invalid").is_err());
        }};
    }
    check!(TaintClass, [
        UntrustedWeb => "untrusted_web",
        UntrustedRepoContent => "untrusted_repo_content",
        UntrustedExternalFeed => "untrusted_external_feed",
        UntrustedToolOutput => "untrusted_tool_output",
        CrossSessionArtifact => "cross_session_artifact",
    ]);
    assert!(serde_json::from_str::<TaintClass>(r#""UntrustedWeb""#).is_err());
    assert_eq!(
        TaintClass::default_unknown_source(),
        TaintClass::UntrustedExternalFeed
    );
    check!(ContainmentDisposition, [Draining => "draining", Contained => "contained"]);
    check!(DefenseEventKind, [
        SessionContained => "session_contained",
        CanaryTripped => "canary_tripped",
        TaintEscalated => "taint_escalated",
        FrictionFreeze => "friction_freeze",
        DefensePolicyChanged => "defense_policy_changed",
    ]);
    check!(DefenseSeverity, [Info => "info", Low => "low", Medium => "medium", High => "high", Critical => "critical"]);
    check!(OperatorErrorCode, [
        SessionContained => "session_contained",
        StaleInspection => "stale_inspection",
        CheckpointUnavailable => "checkpoint_unavailable",
        UnsupportedCapability => "unsupported_capability",
    ]);
}

#[test]
fn published_oags_prefixes_round_trip() -> Result<(), Error> {
    macro_rules! round_trip {
        ($ty:ty, $prefix:literal) => {{
            let wire = format!("{}_{:032x}", $prefix, 1);
            let id = <$ty>::parse(&wire)?;
            let json = serde_json::to_string(&id).map_err(|_| Error::Invalid)?;
            assert_eq!(json, format!("\"{wire}\""));
            assert_eq!(serde_json::from_str::<$ty>(&json).ok(), Some(id));
        }};
    }
    round_trip!(GrantId, "grt");
    round_trip!(BundleId, "bundle");
    round_trip!(DatabaseEpoch, "db");
    Ok(())
}

#[test]
fn workspace_storage_identifiers() -> Result<(), Error> {
    for prefix in ["ws", "wks"] {
        let wire = format!("{prefix}_{}", "ab".repeat(16));
        assert_eq!(WorkspaceStorageId::parse(&wire)?.as_str(), wire);
        for bad in [
            wire.replace('a', "A"),
            wire[..wire.len() - 1].into(),
            format!("{wire}0"),
            wire.replace(prefix, "wk"),
            format!("{prefix}_../{}", "a".repeat(29)),
            format!("{prefix}_{}", "gg".repeat(16)),
        ] {
            assert_eq!(WorkspaceStorageId::parse(&bad), Err(Error::Invalid));
            assert!(serde_json::from_str::<WorkspaceStorageId>(&format!(r#""{bad}""#)).is_err());
        }
    }
    Ok(())
}

#[test]
fn canonical_taint_sets() -> Result<(), Error> {
    use TaintClass::*;
    let classes = [UntrustedWeb, CrossSessionArtifact, UntrustedWeb];
    let golden = br#"{"domain":"neuronedge-os.taint-set.v1","schema_version":1,"taint_classes":["cross_session_artifact","untrusted_web"]}"#;
    assert_eq!(TaintSetDigest::canonical_bytes(&classes)?, golden);
    assert_eq!(
        TaintSetDigest::canonical_bytes(&[CrossSessionArtifact, UntrustedWeb])?,
        golden
    );
    assert_eq!(
        TaintSetDigest::canonical_bytes(&[])?,
        br#"{"domain":"neuronedge-os.taint-set.v1","schema_version":1,"taint_classes":[]}"#
    );
    assert_eq!(
        TaintSetDigest::compute(&classes, |bytes| {
            assert_eq!(bytes, golden);
            [7; 32]
        })?,
        TaintSetDigest::from_bytes([7; 32])
    );
    Ok(())
}

#[test]
fn defense_digests_require_strict_oags() -> Result<(), Error> {
    macro_rules! check {
        ($ty:ty) => {{
            let raw = Sha256Digest::from_bytes([0xab; 32]);
            let digest = <$ty>::from_digest(raw);
            let wire = format!("sha-256:{}", "ab".repeat(32));
            assert_eq!(digest.as_digest(), &raw);
            assert_eq!(digest.as_bytes(), &[0xab; 32]);
            assert_eq!(digest.to_oags_string(), wire);
            assert_eq!(<$ty>::parse_oags(&wire)?, digest);
            assert_eq!(V::from(digest), V::String(wire.clone()));
            let json = format!(r#""{wire}""#);
            assert_eq!(serde_json::to_string(&digest).ok(), Some(json.clone()));
            assert_eq!(serde_json::from_str::<$ty>(&json).ok(), Some(digest));
            for bad in [
                wire.replace("ab", "AB"),
                raw.to_oips_string(),
                wire[..wire.len() - 1].into(),
                format!("{wire}0"),
                format!("sha-256:+a{}", "ab".repeat(31)),
                format!("sha-256:{}", "zz".repeat(32)),
            ] {
                assert_eq!(<$ty>::parse_oags(&bad), Err(Error::Invalid));
                assert!(serde_json::from_str::<$ty>(&format!(r#""{bad}""#)).is_err());
            }
        }};
    }
    check!(TaintSetDigest);
    check!(DefensePolicyDigest);
    Ok(())
}

#[test]
fn strict_policy_canonical_form() -> Result<(), Error> {
    let policy = DefensePolicyV1::strict_default();
    policy.validate()?;
    let golden = br#"{"domain":"neuronedge-os.defense-policy.v1","friction_engine_enabled":true,"friction_freeze_threshold":25,"placeholder_tripwire_enabled":true,"placeholder_tripwire_inference_relay":true,"pre_approval_inspector_enabled":true,"schema_version":1,"taint_step_up_classes":["cross_session_artifact","untrusted_external_feed","untrusted_repo_content","untrusted_tool_output","untrusted_web"]}"#;
    assert_eq!(policy.canonical_bytes()?, golden);
    assert_eq!(
        policy.digest(|bytes| {
            assert_eq!(bytes, golden);
            [8; 32]
        })?,
        DefensePolicyDigest::from_bytes([8; 32])
    );
    let json = serde_json::to_string(&policy).map_err(|_| Error::Invalid)?;
    assert_eq!(
        serde_json::from_str::<DefensePolicyV1>(&json).ok(),
        Some(policy)
    );
    for extra in [
        r#""unknown":true"#,
        r#""schema_version":1"#,
        r#""taint_step_up_classes":[]"#,
    ] {
        assert!(
            serde_json::from_str::<DefensePolicyV1>(&format!("{{{extra},{}", &json[1..])).is_err()
        );
    }
    let duplicate = json.replace(r#""untrusted_web""#, r#""untrusted_web","untrusted_web""#);
    assert!(serde_json::from_str::<DefensePolicyV1>(&duplicate).is_err());
    assert!(serde_json::from_str::<TaintClass>(r#"{"untrusted_web":null}"#).is_err());
    assert!(serde_json::from_str::<DefensePolicyV1>(
        r#"[1,true,true,["untrusted_web"],true,25,true]"#
    )
    .is_err());
    Ok(())
}

#[test]
fn invalid_policies_cannot_be_decoded_or_hashed() -> Result<(), Error> {
    let base = DefensePolicyV1::strict_default();
    for (policy, error) in [
        (
            DefensePolicyV1 {
                schema_version: 2,
                ..base.clone()
            },
            Error::Invalid,
        ),
        (
            DefensePolicyV1 {
                friction_freeze_threshold: 9,
                ..base.clone()
            },
            Error::Limit,
        ),
        (
            DefensePolicyV1 {
                friction_freeze_threshold: 10_001,
                ..base.clone()
            },
            Error::Limit,
        ),
        (
            DefensePolicyV1 {
                placeholder_tripwire_enabled: false,
                ..base.clone()
            },
            Error::Invalid,
        ),
    ] {
        assert_eq!(policy.validate(), Err(error));
        assert_eq!(policy.canonical_bytes(), Err(error));
        let mut called = false;
        assert_eq!(
            policy.digest(|_| {
                called = true;
                [0; 32]
            }),
            Err(error)
        );
        assert!(!called);
        assert!(serde_json::to_string(&policy).is_err());
        assert!(policy.is_relaxation_from(&base));
        assert!(!policy.is_tightening_from(&base));
        assert!(base.is_relaxation_from(&policy));
        assert!(!base.is_tightening_from(&policy));
    }
    for bad_json in [
        r#"{"schema_version":2,"placeholder_tripwire_enabled":true,"placeholder_tripwire_inference_relay":true,"taint_step_up_classes":["untrusted_web"],"friction_engine_enabled":true,"friction_freeze_threshold":25,"pre_approval_inspector_enabled":true}"#,
        r#"{"schema_version":1,"placeholder_tripwire_enabled":true,"placeholder_tripwire_inference_relay":true,"taint_step_up_classes":["untrusted_web"],"friction_engine_enabled":true,"friction_freeze_threshold":9,"pre_approval_inspector_enabled":true}"#,
        r#"{"schema_version":1,"placeholder_tripwire_enabled":true,"placeholder_tripwire_inference_relay":true,"taint_step_up_classes":["untrusted_web"],"friction_engine_enabled":true,"friction_freeze_threshold":10001,"pre_approval_inspector_enabled":true}"#,
        r#"{"schema_version":1,"placeholder_tripwire_enabled":false,"placeholder_tripwire_inference_relay":true,"taint_step_up_classes":["untrusted_web"],"friction_engine_enabled":true,"friction_freeze_threshold":25,"pre_approval_inspector_enabled":true}"#,
    ] {
        assert!(serde_json::from_str::<DefensePolicyV1>(bad_json).is_err());
    }
    let corrupt_baseline = DefensePolicyV1 {
        friction_freeze_threshold: u32::MAX,
        ..base.clone()
    };
    let weakest_valid = DefensePolicyV1 {
        friction_freeze_threshold: MAX_FRICTION_FREEZE_THRESHOLD,
        ..base.clone()
    };
    assert!(weakest_valid.is_relaxation_from(&corrupt_baseline));
    assert!(!weakest_valid.is_tightening_from(&corrupt_baseline));
    let below_floor = DefensePolicyV1 {
        friction_freeze_threshold: 0,
        ..base.clone()
    };
    assert!(below_floor.is_relaxation_from(&base));
    assert!(!below_floor.is_tightening_from(&base));
    Ok(())
}

#[test]
fn policy_changes_preserve_each_protection() -> Result<(), Error> {
    fn weaker(current: &DefensePolicyV1, next: &DefensePolicyV1) {
        assert!(next.is_relaxation_from(current));
        assert!(!next.is_tightening_from(current));
        assert!(!current.is_relaxation_from(next));
        assert!(current.is_tightening_from(next));
    }
    let base = DefensePolicyV1::strict_default();
    assert!(!base.is_relaxation_from(&base));
    assert!(!base.is_tightening_from(&base));
    let no_relay = DefensePolicyV1 {
        placeholder_tripwire_inference_relay: false,
        ..base.clone()
    };
    weaker(&base, &no_relay);
    let no_tripwire = DefensePolicyV1 {
        placeholder_tripwire_enabled: false,
        ..no_relay.clone()
    };
    no_tripwire.validate()?;
    weaker(&no_relay, &no_tripwire);
    weaker(
        &base,
        &DefensePolicyV1 {
            friction_engine_enabled: false,
            ..base.clone()
        },
    );
    weaker(
        &base,
        &DefensePolicyV1 {
            pre_approval_inspector_enabled: false,
            ..base.clone()
        },
    );
    let mut threshold = base.clone();
    threshold.friction_freeze_threshold = 10_000;
    threshold.validate()?;
    weaker(&base, &threshold);
    threshold.friction_freeze_threshold = 10;
    threshold.validate()?;
    weaker(&threshold, &base);
    for class in TaintClass::ALL {
        let mut next = base.clone();
        assert!(next.taint_step_up_classes.remove(&class));
        weaker(&base, &next);
        next.friction_freeze_threshold = 10;
        assert!(next.is_relaxation_from(&base));
        assert!(!next.is_tightening_from(&base));
    }
    Ok(())
}
