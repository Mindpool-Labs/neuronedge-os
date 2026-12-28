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
