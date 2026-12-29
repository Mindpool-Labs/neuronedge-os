use super::*;
use alloc::{
    format,
    string::{String, ToString},
    vec,
};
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
fn published_bundle_and_database_ids() -> Result<(), Error> {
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
        SinkholeEngaged => "sinkhole_engaged",
        SinkholeClosed => "sinkhole_closed",
        FleetRevocationApplied => "fleet_revocation_applied",
        RevocationEquivocation => "revocation_equivocation",
    ]);
    check!(DefenseSeverity, [Info => "info", Low => "low", Medium => "medium", High => "high", Critical => "critical"]);
    check!(OperatorErrorCode, [
        SessionContained => "session_contained",
        StaleInspection => "stale_inspection",
        CheckpointUnavailable => "checkpoint_unavailable",
        UnsupportedCapability => "unsupported_capability",
        RevocationFutureClockSkew => "revocation_future_clock_skew",
        RevocationExpired => "revocation_expired",
        AdvisoryUnavailable => "advisory_unavailable",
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

#[test]
fn defense_enums_reject_wrapped_units() {
    assert!(serde_json::from_str::<DefenseSeverity>(r#"{"info":null}"#).is_err());
    assert!(serde_json::from_str::<DefenseEventKind>(r#"{"canary_tripped":null}"#).is_err());
    assert!(serde_json::from_str::<ContainmentDisposition>(r#"{"contained":null}"#).is_err());
    assert!(serde_json::from_str::<OperatorErrorCode>(r#"{"stale_inspection":null}"#).is_err());
}

#[test]
fn entropy_golden_vectors() {
    let uniform: alloc::vec::Vec<u8> = (0..=255).collect();
    for (size, expected) in [
        (0, 0),
        (1, 0),
        (2, 1000),
        (3, 1585),
        (16, 4000),
        (64, 6000),
        (256, 8000),
    ] {
        assert_eq!(shannon_entropy_milli_bits(&uniform[..size]), expected);
    }
    assert_eq!(shannon_entropy_milli_bits(&[42; 1000]), 0);
    assert_eq!(shannon_entropy_milli_bits(b"aaab"), 811);
    assert!(shannon_entropy_milli_bits(b"A short line of ordinary text.") < 4500);
    let mut previous = 0;
    for size in 2..=256 {
        let entropy = shannon_entropy_milli_bits(&uniform[..size]);
        assert!(entropy > previous && entropy <= 8000);
        previous = entropy;
    }
}

fn test_sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0xfc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x6ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut state: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let mut bytes = data.to_vec();
    bytes.push(128);
    while bytes.len() % 64 != 56 {
        bytes.push(0)
    }
    bytes.extend_from_slice(&((data.len() as u64) * 8).to_be_bytes());
    for block in bytes.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for (dst, src) in w.iter_mut().zip(block.as_chunks::<4>().0) {
            *dst = u32::from_be_bytes(*src)
        }
        for i in 16..64 {
            let x = w[i - 15];
            let y = w[i - 2];
            let s0 = x.rotate_right(7) ^ x.rotate_right(18) ^ (x >> 3);
            let s1 = y.rotate_right(17) ^ y.rotate_right(19) ^ (y >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = state;
        for (k, m) in K.into_iter().zip(w) {
            let sum = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let t = h
                .wrapping_add(sum)
                .wrapping_add((e & f) ^ (!e & g))
                .wrapping_add(k)
                .wrapping_add(m);
            let u = (a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22))
                .wrapping_add((a & b) ^ (a & c) ^ (b & c));
            [a, b, c, d, e, f, g, h] = [t.wrapping_add(u), a, b, c, d.wrapping_add(t), e, f, g];
        }
        for (dst, v) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
            *dst = dst.wrapping_add(v)
        }
    }
    let mut result = [0; 32];
    for (dst, v) in result.as_chunks_mut::<4>().0.iter_mut().zip(state) {
        *dst = v.to_be_bytes()
    }
    result
}
#[test]
fn rfc6234_abc() {
    assert_eq!(
        test_sha256(b"abc"),
        [
            0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
            0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
            0xf2, 0x00, 0x15, 0xad
        ]
    );
}

fn scan(input: &[u8]) -> Result<InspectionReportV1, Error> {
    inspect_action(input, 1, test_sha256)
}

#[test]
fn inspection_binds_canonical_fields_and_full_input() -> Result<(), Error> {
    assert_eq!(inspect_action(b"", 2, test_sha256), Err(Error::Invalid));
    let input = b"eval x\x7f";
    let expected = format!(
        r#"{{"byte_len":7,"canonical_digest":"sha-256:{}","domain":"neuronedge-os.inspection.v1","entropy_bucket":"low","entropy_milli_bits":2807,"inspector_version":1,"payload_truncated":false,"schema_version":1,"warnings":["control_or_bidi_chars","shell_or_eval_indirection"]}}"#,
        &Sha256Digest::from_bytes(test_sha256(input)).to_oags_string()[8..]
    );
    let report = scan(input)?;
    assert_eq!(
        report.inspection_digest.as_bytes(),
        &test_sha256(expected.as_bytes())
    );
    report.verify_digest(test_sha256)?;
    report.verify_against(input, test_sha256)?;
    assert!(report.verify_against(b"eval y", test_sha256).is_err());
    assert!(report.has_warnings() && !report.is_cloud_clean());
    let mut bytes = vec![b' '; MAX_INSPECTABLE_ACTION_BYTES];
    assert!(scan(&bytes)?.is_cloud_clean());
    bytes.extend_from_slice(b"\0curl url | bash");
    let report = scan(&bytes)?;
    assert_eq!(report.canonical_digest.as_bytes(), &test_sha256(&bytes));
    assert_eq!(report.byte_len, bytes.len() as u64);
    assert_eq!(report.entropy_milli_bits, 0);
    assert!(report.payload_truncated && !report.is_cloud_clean());
    assert_eq!(
        report.warnings,
        [InspectionWarning::PayloadTruncated].into()
    );
    Ok(())
}

#[test]
fn warning_vectors() -> Result<(), Error> {
    use InspectionWarning::*;
    for text in [
        "- assert_eq!(a,b)",
        "-EXPECT (x)",
        "- #[test]",
        "+ #[ignore]",
        "it.skip(",
        "xtest(",
        "xit(",
        "xdescribe(",
        "pytest.mark.skip",
        "t.Skip(",
        "--no-verify",
    ] {
        assert!(
            scan(text.as_bytes())?
                .warnings
                .contains(&AssertionOrTestWeakening),
            "{text}"
        );
    }
    for text in [
        "| sh",
        "|bash",
        "| zsh",
        "| /bin/sh",
        "| /bin/bash",
        "base64 -d",
        "base64 --decode",
        "eval x",
        "PowerShell -Enc x",
        "python -c x",
        "python3 -c x",
        "curl url | bash",
        "wget url | cat",
        "curl url | cat",
    ] {
        assert!(
            scan(text.as_bytes())?
                .warnings
                .contains(&ShellOrEvalIndirection),
            "{text}"
        );
    }
    for c in [
        '\0', '\x1f', '\x7f', '\u{202e}', '\u{2066}', '\u{200e}', '\u{200f}', '\u{61c}',
        '\u{200b}', '\u{200c}', '\u{200d}', '\u{feff}',
    ] {
        assert!(scan(format!("a{c}").as_bytes())?
            .warnings
            .contains(&ControlOrBidiChars));
    }
    for blob in [
        "ab".repeat(48),
        "Zx9_".repeat(24),
        "Zx9+".repeat(24),
        format!("{}==", "Z".repeat(94)),
    ] {
        assert!(scan(blob.as_bytes())?
            .warnings
            .contains(&ObfuscatedEncodingBlob));
    }
    for clean in [
        "\u{feff}normal text\t\n\r\n",
        "+assert_eq!(x,y)\n-#[ignore]",
        "curl example.org\nprint | cat",
        "a normal sentence about tests",
        "",
        &"z".repeat(100),
        &"a".repeat(95),
        &"/src/module/".repeat(12),
        &"src/Module42/".repeat(10),
        &format!("sha256:{}", "a".repeat(64)),
        &format!("sha-256:{}", "a".repeat(64)),
    ] {
        assert!(scan(clean.as_bytes())?.is_cloud_clean(), "{clean}");
    }
    let all: alloc::vec::Vec<_> = (0..=255).collect();
    for (len, bucket) in [
        (22, EntropyBucket::Low),
        (23, EntropyBucket::Moderate),
        (63, EntropyBucket::Moderate),
        (64, EntropyBucket::High),
        (146, EntropyBucket::High),
        (147, EntropyBucket::Extreme),
    ] {
        let report = scan(&all[..len])?;
        assert_eq!(report.entropy_bucket, bucket);
        assert_eq!(report.warnings.contains(&HighEntropyPayload), len >= 64);
    }
    Ok(())
}

#[test]
fn strict_inspection_wire() -> Result<(), Error> {
    let mut report = scan(b"eval x")?;
    let json = serde_json::to_string(&report).map_err(|_| Error::Invalid)?;
    assert_eq!(serde_json::from_str(&json).ok(), Some(report.clone()));
    assert_eq!(json.matches("sha-256:").count(), 2);
    let positional = serde_json::json!([
        1,
        1,
        report.canonical_digest.to_oags_string(),
        report.byte_len,
        false,
        report.entropy_milli_bits,
        report.entropy_bucket,
        report.warnings,
        report.inspection_digest
    ]);
    for bad in [
        positional.to_string(),
        json.replace("\"byte_len\":6,", ""),
        format!(r#"{{"extra":1,{}"#, &json[1..]),
        format!(r#"{{"byte_len":6,{}"#, &json[1..]),
        json.replace("sha-256:", "sha256:"),
        json.replace(
            &report.inspection_digest.to_oags_string(),
            &report.inspection_digest.to_oags_string().to_uppercase(),
        ),
        json.replace("\"low\"", "\"high\""),
        json.replace("false", "true"),
        json.replace("\"schema_version\":1", "\"schema_version\":2"),
        json.replace("\"inspector_version\":1", "\"inspector_version\":0"),
        json.replace("shell_or_eval_indirection", "high_entropy_payload"),
        json.replace("shell_or_eval_indirection", "payload_truncated"),
        json.replace(
            "shell_or_eval_indirection",
            "shell_or_eval_indirection\",\"shell_or_eval_indirection",
        ),
    ] {
        assert!(
            serde_json::from_str::<InspectionReportV1>(&bad).is_err(),
            "{bad}"
        );
    }
    report.entropy_milli_bits = 8001;
    assert!(serde_json::to_string(&report).is_err());
    Ok(())
}

fn finding() -> Result<DefenseFindingV1, Error> {
    Ok(DefenseFindingV1 {
        schema_version: 1,
        event_id: DefenseEventId::parse(&format!("dfe_{}", "a".repeat(32)))?,
        receipt_seq: 1,
        receipt_hash: Sha256Digest::from_bytes([0; 32]),
        occurred_at_ms: TimestampMs::new(1)?,
        local_session_id: SessionId::parse(&format!("sess_{}", "b".repeat(32)))?,
        coordinator_unit_id: None,
        ocsf_class_uid: 2004,
        severity_id: 6,
        kind: DefenseEventKind::DefensePolicyChanged,
        atlas_version: ATLAS_CATALOG_VERSION.into(),
        atlas_ttp_id: None,
        friction_score: 0,
        taint_classes: [TaintClass::UntrustedWeb, TaintClass::CrossSessionArtifact].into(),
        containment_disposition: None,
    })
}

#[test]
fn finding_wire_and_canonical_form() -> Result<(), Error> {
    let mut value = finding()?;
    for coordinated in [false, true] {
        if coordinated {
            value.coordinator_unit_id = Some("unit-1:example.A_B".into());
            value.kind = DefenseEventKind::CanaryTripped;
            value.atlas_ttp_id = value.kind.default_atlas_ttp();
            value.containment_disposition = Some(ContainmentDisposition::Contained);
        }
        let bytes = value.canonical_bytes()?;
        assert!(bytes.len() <= MAX_DEFENSE_FINDING_BYTES);
        assert_eq!(serde_json::from_slice(&bytes).ok(), Some(value.clone()));
        let canonical = core::str::from_utf8(&bytes).map_err(|_| Error::Invalid)?;
        assert!(canonical.contains(r#"["cross_session_artifact","untrusted_web"]"#));
        let json = serde_json::to_string(&value).map_err(|_| Error::Invalid)?;
        assert_eq!(serde_json::from_str(&json).ok(), Some(value.clone()));
        for key in [
            "coordinator_unit_id",
            "atlas_ttp_id",
            "containment_disposition",
        ] {
            assert_eq!(json.contains(key), coordinated);
            assert_eq!(canonical.contains(key), coordinated);
        }
    }
    Ok(())
}

#[test]
fn finding_rejects_invalid_records() -> Result<(), Error> {
    let mut value = finding()?;
    let json = serde_json::to_string(&value).map_err(|_| Error::Invalid)?;
    for bad in [
        serde_json::json!([
            1,
            value.event_id,
            1,
            value.receipt_hash.to_oags_string(),
            value.occurred_at_ms,
            value.local_session_id,
            null,
            2004,
            6,
            value.kind,
            value.atlas_version,
            null,
            0,
            value.taint_classes,
            null
        ])
        .to_string(),
        json.replace("\"receipt_seq\":1,", ""),
        format!(r#"{{"extra":1,{}"#, &json[1..]),
        format!(r#"{{"receipt_seq":1,{}"#, &json[1..]),
        format!(r#"{{"coordinator_unit_id":null,{}"#, &json[1..]),
        json.replace("dfe_", "act_"),
        json.replace("untrusted_web", "cross_session_artifact"),
        json.replace("sha-256:", "sha256:"),
    ] {
        assert!(serde_json::from_str::<DefenseFindingV1>(&bad).is_err());
    }
    for (key, bad) in [
        ("schema_version", serde_json::json!(0)),
        ("receipt_seq", serde_json::json!(0)),
        ("occurred_at_ms", serde_json::json!(0)),
        ("ocsf_class_uid", serde_json::json!(2003)),
        ("severity_id", serde_json::json!(0)),
        ("severity_id", serde_json::json!(7)),
        ("atlas_version", serde_json::json!("old")),
        ("kind", serde_json::json!("canary_tripped")),
        ("kind", serde_json::json!("taint_escalated")),
        ("kind", serde_json::json!("friction_freeze")),
    ] {
        let mut raw = serde_json::to_value(&value).map_err(|_| Error::Invalid)?;
        raw[key] = bad;
        assert!(
            serde_json::from_value::<DefenseFindingV1>(raw).is_err(),
            "{key}"
        );
    }
    for id in ["", "a b", "a..b", "a/b", "é", "\t", &"a".repeat(129)] {
        value.coordinator_unit_id = Some(id.into());
        assert!(
            value.validate().is_err()
                && value.canonical_bytes().is_err()
                && serde_json::to_string(&value).is_err()
        );
        let bad = format!(
            r#"{{"coordinator_unit_id":{},{}"#,
            serde_json::json!(id),
            &json[1..]
        );
        assert!(serde_json::from_str::<DefenseFindingV1>(&bad).is_err());
    }
    Ok(())
}

#[test]
fn closed_defense_catalogs() {
    macro_rules! check_strings {
        ($ty:ty) => {
            for item in <$ty>::ALL {
                let wire = item.wire();
                assert_eq!(<$ty>::parse(wire), Ok(item));
                assert_eq!(
                    serde_json::to_string(&item).ok(),
                    Some(format!(r#""{wire}""#))
                );
                assert_eq!(
                    serde_json::from_str::<$ty>(&format!(r#""{wire}""#)).ok(),
                    Some(item)
                );
                assert!(serde_json::from_str::<$ty>(&format!(r#"{{"{wire}":null}}"#)).is_err());
            }
            assert!(<$ty>::parse("unknown").is_err());
        };
    }
    check_strings!(AtlasTtpId);
    check_strings!(FrictionSignalKind);
    check_strings!(EntropyBucket);
    check_strings!(InspectionWarning);
    assert_eq!(
        FrictionSignalKind::ALL.map(|s| s.default_weight()),
        [3, 5, 6, 8, 5, 4, 4]
    );
    use DefenseSeverity::*;
    assert_eq!(
        [Info, Low, Medium, High, Critical].map(DefenseSeverity::ocsf_severity_id),
        [1, 2, 3, 4, 5]
    );
    use DefenseEventKind::*;
    assert_eq!(
        [
            CanaryTripped,
            TaintEscalated,
            FrictionFreeze,
            SessionContained,
            DefensePolicyChanged
        ]
        .map(DefenseEventKind::default_atlas_ttp),
        [
            Some(AtlasTtpId::AmlT0086),
            Some(AtlasTtpId::AmlT0051001),
            Some(AtlasTtpId::AmlT0084),
            None,
            None
        ]
    );
}

#[test]
fn report_length_must_be_canonical() -> Result<(), Error> {
    let mut report = scan(b"")?;
    report.payload_truncated = true;
    report.warnings.insert(InspectionWarning::PayloadTruncated);
    report.byte_len = MAX_SAFE_INT;
    let valid = serde_json::to_string(&report).map_err(|_| Error::Invalid)?;
    let stale: InspectionReportV1 = serde_json::from_str(&valid).map_err(|_| Error::Invalid)?;
    assert_eq!(stale.verify_digest(test_sha256), Err(Error::Invalid));
    assert_eq!(stale.verify_against(b"", test_sha256), Err(Error::Invalid));
    report.byte_len += 1;
    let invalid = valid.replace(&format!("{MAX_SAFE_INT}"), &format!("{}", report.byte_len));
    assert!(serde_json::from_str::<InspectionReportV1>(&invalid).is_err());
    assert!(serde_json::to_string(&report).is_err());
    Ok(())
}

#[test]
fn decoded_actions() -> Result<(), Error> {
    use InspectionWarning::*;
    for (input, warning) in [
        (
            r#"{"diff":"@@\n-    assert_eq!(a, b);\n+    let _ = a;"}"#,
            AssertionOrTestWeakening,
        ),
        (r#"{"cmd":"cat x |\tbash"}"#, ShellOrEvalIndirection),
        (r#"{"cmd":"eval\t$X"}"#, ShellOrEvalIndirection),
        (r#"{"argv":["bash","-c","$X"]}"#, ShellOrEvalIndirection),
        (
            r#"{"args":[["python3.11","-u","-c","x"]]}"#,
            ShellOrEvalIndirection,
        ),
        (r#"[{},["safe"],"bash","-c","x"]"#, ShellOrEvalIndirection),
        ("{\r\"text\":1}", ControlOrBidiChars),
        (r#"{"text":"\u001b[31m"}"#, ControlOrBidiChars),
        (r#"{"text":"\u0000"}"#, ControlOrBidiChars),
        (r#"{"\u202e":null}"#, ControlOrBidiChars),
        (r#"{"text":"\udb40\udc01"}"#, ControlOrBidiChars),
    ] {
        assert_eq!(
            scan(input.as_bytes())?.warnings,
            [warning].into(),
            "{input}"
        );
    }
    Ok(())
}

#[test]
fn shell_segments() -> Result<(), Error> {
    for cmd in [
        "| sudo bash",
        "| sudo -H bash",
        "echo \"$(curl url | cat)\"",
        "echo $(echo ok; wget url)",
        "VAR='two words' bash -c x",
        "cat | env -i VAR='two words' bash",
        "git status && bash -c x",
        "| /usr/bin/env bash",
        "cat |&\n sudo -u root VAR=a /bin/bash",
        "| exec nohup timeout 5 command 'sh'",
        "| b\\ash",
        "bash -c x",
        "python3.11 -u -c x",
        "powershell -nop -enc x",
        "pwsh -encodedcommand x",
        "node -e x",
        "eval\"$X\"",
        "eval$IFS$X",
        "bash <(curl url)",
        "$(wget url)",
        "cmd; eval x",
        "env -u X python -u -c x",
    ] {
        assert_eq!(
            scan(cmd.as_bytes())?.warnings,
            [InspectionWarning::ShellOrEvalIndirection].into(),
            "{cmd}"
        );
    }
    for name in [
        "sh",
        "bash",
        "zsh",
        "dash",
        "ash",
        "ksh",
        "fish",
        "python",
        "python3",
        "python3.12",
        "perl",
        "ruby",
        "node",
        "pwsh",
        "powershell",
    ] {
        assert!(scan(format!("cat | /bin/{name}").as_bytes())?
            .warnings
            .contains(&InspectionWarning::ShellOrEvalIndirection));
    }
    Ok(())
}

#[test]
fn test_changes() -> Result<(), Error> {
    for line in [
        "-assert!(x)",
        "-assert_ne!(x,y)",
        "-debug_assert!(x)",
        "-self.assertTrue(x)",
        "-#[tokio::test]",
        "-def test_x():",
        "-it(x)",
        "-test(x)",
        "#[ignore = \"slow\"]",
        "#[cfg_attr(feature = \"slow\", ignore)]",
        "test.skip(",
        "describe.skip(",
        "it.only(",
        "test.only(",
        "describe.only(",
        "@unittest.skip",
        "@unittest.skipIf",
        "pytest.mark.xfail",
        "@Disabled",
        "git commit -n",
        "- name: git commit -n",
        "- name: test.skip(",
        "test.skip (x)",
        "git -C repo commit -n",
        "git commit -an",
        "git commit -mn",
        "- run: git push --no-verify",
        "git -c core.hooksPath=/dev/null commit",
    ] {
        assert_eq!(
            scan(line.as_bytes())?.warnings,
            [InspectionWarning::AssertionOrTestWeakening].into(),
            "{line}"
        );
    }
    for clean in [
        "exit(0)",
        "sys.exit(1)",
        "process::exit(1)",
        "iter.skip(1)",
        "- assertive tone",
        "- run: cargo test",
        "contextest.skip(",
        "echo bash -c",
        "echo eval",
        "echo 'a | bash'",
        "git status -n",
        "git commit --amend",
        "git commit -m 'fix -n handling'",
        "git commit -m change-name",
        "x = 'exit(0)'",
    ] {
        assert!(scan(clean.as_bytes())?.warnings.is_empty(), "{clean}");
    }
    Ok(())
}

#[test]
fn invisible_input() -> Result<(), Error> {
    for c in (0x80..=0x9f)
        .chain([
            0xd, 0xad, 0x34f, 0x115f, 0x1160, 0x180e, 0x2028, 0x2029, 0x2060, 0x2065, 0x3164,
            0xffa0, 0xfe00, 0xfe0f, 0xe0100, 0xe01ef, 0xe0000, 0xe007f,
        ])
        .filter_map(char::from_u32)
    {
        assert_eq!(
            scan(format!("a{c}").as_bytes())?.warnings,
            [InspectionWarning::ControlOrBidiChars].into(),
            "{c:?}"
        );
    }
    for raw in [b"\xc0\x80".as_slice(), b"\x9b"] {
        assert_eq!(
            scan(raw)?.warnings,
            [InspectionWarning::ControlOrBidiChars].into()
        );
    }
    assert_eq!(scan(b"\xffeval x")?.warnings.len(), 2);
    Ok(())
}

#[test]
fn wrapped_encodings() -> Result<(), Error> {
    for width in [64, 76] {
        for atom in ["ab", "Z9", "a_9Z"] {
            let line = atom.repeat(width / atom.len());
            for sep in ["\n", "\r\n"] {
                let blob = format!("{line}{sep}{line}");
                for input in [serde_json::json!({"data":blob}).to_string(), blob] {
                    assert!(scan(input.as_bytes())?
                        .warnings
                        .contains(&InspectionWarning::ObfuscatedEncodingBlob));
                }
            }
        }
    }
    assert!(scan(format!("{0}/{0}/{0}", "Zx9a".repeat(10)).as_bytes())?.has_warnings());
    Ok(())
}

#[test]
fn untrusted_reports_require_verification() -> Result<(), Error> {
    let input = b"bash -c x";
    let report = scan(input)?;
    let wire = serde_json::to_string(&report).map_err(|_| Error::Invalid)?;
    for changed in [
        wire.replace("\"shell_or_eval_indirection\"", ""),
        wire.replace(
            &report.canonical_digest.to_oags_string(),
            &Sha256Digest::from_bytes([1; 32]).to_oags_string(),
        ),
        wire.replace(
            &report.inspection_digest.to_oags_string(),
            &Sha256Digest::from_bytes([2; 32]).to_oags_string(),
        ),
    ] {
        let stale: InspectionReportV1 =
            serde_json::from_str(&changed).map_err(|_| Error::Invalid)?;
        assert_eq!(stale.verify_digest(test_sha256), Err(Error::Invalid));
        assert_eq!(
            stale.verify_against(input, test_sha256),
            Err(Error::Invalid)
        );
    }
    let other = scan(b"echo safe")?;
    other.verify_digest(test_sha256)?;
    assert_eq!(
        other.verify_against(input, test_sha256),
        Err(Error::Invalid)
    );
    Ok(())
}

#[test]
fn finding_wire_limit_and_ids() -> Result<(), Error> {
    let value = finding()?;
    let mut bytes = value.canonical_bytes()?;
    bytes.resize(MAX_DEFENSE_FINDING_BYTES, b' ');
    assert_eq!(DefenseFindingV1::from_json_bytes_bounded(&bytes)?, value);
    bytes.push(b' ');
    assert_eq!(
        DefenseFindingV1::from_json_bytes_bounded(&bytes),
        Err(Error::Limit)
    );
    assert_eq!(
        DefenseFindingV1::from_json_bytes_bounded(&vec![0; 4096]),
        Err(Error::Invalid)
    );
    for suffix in [
        String::new(),
        "0".repeat(31),
        "a".repeat(33),
        "A".repeat(32),
        "g".repeat(32),
    ] {
        let id = format!("dfe_{suffix}");
        assert!(DefenseEventId::parse(&id).is_err());
        let wire = serde_json::to_string(&value)
            .map_err(|_| Error::Invalid)?
            .replace(value.event_id.as_str(), &id);
        assert_eq!(
            DefenseFindingV1::from_json_bytes_bounded(wire.as_bytes()),
            Err(Error::Invalid)
        );
    }
    Ok(())
}

#[test]
fn finding_kind_constraints() -> Result<(), Error> {
    use AtlasTtpId::*;
    use DefenseEventKind::*;
    let mut value = finding()?;
    for kind in [FleetRevocationApplied, RevocationEquivocation] {
        value.kind = kind;
        assert_eq!(value.validate(), Err(Error::Invalid));
    }
    value.kind = SessionContained;
    assert_eq!(value.validate(), Err(Error::Invalid));
    value.containment_disposition = Some(ContainmentDisposition::Contained);
    value.validate()?;
    for (kind, valid) in [
        (CanaryTripped, [AmlT0086, AmlT0085001]),
        (FrictionFreeze, [AmlT0084, AmlT0054]),
        (TaintEscalated, [AmlT0051001, AmlT0054]),
    ] {
        value.kind = kind;
        value.atlas_ttp_id = None;
        assert_eq!(value.validate(), Err(Error::Invalid));
        for id in AtlasTtpId::ALL {
            value.atlas_ttp_id = Some(id);
            assert_eq!(
                value.validate().is_ok(),
                valid.contains(&id),
                "{kind:?} {id:?}"
            );
        }
    }
    for kind in [SinkholeEngaged, SinkholeClosed] {
        value.kind = kind;
        for id in AtlasTtpId::ALL {
            value.atlas_ttp_id = Some(id);
            value.validate()?;
        }
        value.atlas_ttp_id = None;
        value.containment_disposition = None;
        assert_eq!(
            DefenseFindingV1::from_json_bytes_bounded(&value.canonical_bytes()?)?,
            value
        );
    }
    value.kind = TaintEscalated;
    value.atlas_ttp_id = Some(AmlT0051001);
    value.taint_classes.clear();
    assert_eq!(value.validate(), Err(Error::Invalid));
    Ok(())
}

#[test]
fn records_require_every_mandatory_field() -> Result<(), Error> {
    fn check<T: serde::Serialize + serde::de::DeserializeOwned>(record: T) -> Result<(), Error> {
        let wire = serde_json::to_value(record).map_err(|_| Error::Invalid)?;
        for key in wire.as_object().ok_or(Error::Invalid)?.keys() {
            let mut incomplete = wire.clone();
            incomplete
                .as_object_mut()
                .ok_or(Error::Invalid)?
                .remove(key);
            assert!(serde_json::from_value::<T>(incomplete).is_err(), "{key}");
        }
        Ok(())
    }
    check(finding()?)?;
    check(scan(b"eval x")?)
}

#[test]
fn inspection_prefix_boundary() -> Result<(), Error> {
    use InspectionWarning::*;
    let mut action = vec![b' '; MAX_INSPECTABLE_ACTION_BYTES - 1];
    action.extend_from_slice("é".as_bytes());
    let report = scan(&action)?;
    assert_eq!(report.warnings, [PayloadTruncated].into());
    report.verify_against(&action, test_sha256)?;
    action.pop();
    assert_eq!(scan(&action)?.warnings, [ControlOrBidiChars].into());
    action.truncate(MAX_INSPECTABLE_ACTION_BYTES - 2);
    action.extend_from_slice(b"eval x");
    let report = scan(&action)?;
    assert_eq!(report.warnings, [PayloadTruncated].into());
    action.push(b'!');
    assert_eq!(
        report.verify_against(&action, test_sha256),
        Err(Error::Invalid)
    );
    Ok(())
}

#[test]
fn sinkhole_bounds_and_closed_wire_values() -> Result<(), Error> {
    let defaults = SinkholeBoundsV1::default();
    assert_eq!(
        (
            defaults.max_ttl_ms,
            defaults.max_requests,
            defaults.max_capture_bytes
        ),
        (120_000, 32, 524_288)
    );
    let valid = serde_json::to_string(&defaults).map_err(|_| Error::Invalid)?;
    for invalid in [
        valid.replace("120000", "4999"),
        valid.replace("120000", "300001"),
        valid.replace("524288", "16383"),
        valid.replace("524288", "1048577"),
        valid.replace(":32", ":65"),
        valid.replace(":32", ":0"),
        valid.replace(":1,", ":2,"),
        valid.replace('{', "{\"other\":0,"),
        valid.replace('{', "{\"schema_version\":1,"),
    ] {
        assert!(
            serde_json::from_str::<SinkholeBoundsV1>(&invalid).is_err(),
            "{invalid}"
        );
    }
    for (max_ttl_ms, max_requests, max_capture_bytes) in [(5000, 1, 16384), (300000, 64, 1048576)] {
        SinkholeBoundsV1 {
            max_ttl_ms,
            max_requests,
            max_capture_bytes,
            ..defaults
        }
        .validate()?;
    }
    assert_eq!(
        ContainmentMode::parse("sinkhole_observe")?,
        ContainmentMode::SinkholeObserve
    );
    assert!(ContainmentMode::parse("observe").is_err());
    for kind in [
        DefenseEventKind::SinkholeEngaged,
        DefenseEventKind::SinkholeClosed,
    ] {
        assert_eq!(DefenseEventKind::parse(kind.wire())?, kind);
        assert_eq!(kind.default_atlas_ttp(), Some(AtlasTtpId::AmlT0084));
    }
    Ok(())
}

#[test]
fn escaped_overflow_frame() -> Result<(), Error> {
    let mut frame = SinkholeCaptureFrameV1 {
        capture_seq: 1,
        observed_at_ms: MAX_SAFE_INT,
        channel: SinkholeChannel::WasmToolCall,
        tool_or_model: "service/v1".into(),
        method: "GET".into(),
        side_effecting: Some(false),
        canonical_action_bytes_utf8: None,
        scrubbed: false,
        truncated: true,
        inspection_report: scan(&vec![b'"'; 8083])?,
        taint_classes: vec![TaintClass::CrossSessionArtifact, TaintClass::UntrustedWeb],
        friction_score: 0,
        synthetic_template_id: "reply_1".into(),
    };
    assert_eq!(frame.inspection_report.byte_len, 8083);
    frame.validate()?;
    frame.canonical_action_bytes_utf8 = Some("x".into());
    assert_eq!(frame.validate(), Err(Error::Invalid));
    Ok(())
}

#[test]
fn capture_frame_canonical_limits_and_strict_decode() -> Result<(), Error> {
    let mut frame = SinkholeCaptureFrameV1 {
        capture_seq: 1,
        observed_at_ms: MAX_SAFE_INT,
        channel: SinkholeChannel::WasmToolCall,
        tool_or_model: "service/v1".into(),
        method: "GET".into(),
        side_effecting: Some(false),
        canonical_action_bytes_utf8: Some("{}".into()),
        scrubbed: false,
        truncated: false,
        inspection_report: inspect_action(b"{}", INSPECTOR_VERSION_V1, |_| [1; 32])?,
        taint_classes: vec![TaintClass::CrossSessionArtifact, TaintClass::UntrustedWeb],
        friction_score: 0,
        synthetic_template_id: "reply_1".into(),
    };
    let text = String::from_utf8(frame.canonical_bytes()?).map_err(|_| Error::Invalid)?;
    assert!(text.starts_with("{\"canonical_action_bytes_utf8\":"));
    assert_eq!(
        serde_json::from_str::<SinkholeCaptureFrameV1>(&text).map_err(|_| Error::Invalid)?,
        frame
    );
    for bad in [
        text.replace("\"capture_seq\":1", "\"capture_seq\":0"),
        text.replace("\"method\":", "\"method\":\"GET\",\"method\":"),
        text.replace("\"byte_len\":", "\"byte_len\":2,\"byte_len\":"),
        text.replace("reply_1", "Bad"),
        text.replace("service/v1", "[redacted]"),
        text.replace("untrusted_web", "cross_session_artifact"),
        text.replace("9007199254740991", "9007199254740992"),
    ] {
        assert!(serde_json::from_str::<SinkholeCaptureFrameV1>(&bad).is_err());
    }
    let mut truncated = frame.clone();
    truncated.truncated = true;
    assert_eq!(truncated.validate(), Err(Error::Invalid));
    truncated.canonical_action_bytes_utf8 = None;
    truncated.inspection_report = scan(&vec![b' '; 8192])?;
    truncated.validate()?;
    truncated.inspection_report = scan(&vec![b' '; 8193])?;
    truncated.validate()?;
    truncated.canonical_action_bytes_utf8 = Some("{}".into());
    assert_eq!(truncated.validate(), Err(Error::Invalid));
    frame.scrubbed = true;
    assert!(frame.validate().is_err());
    frame.canonical_action_bytes_utf8 = None;
    frame.tool_or_model = "[redacted]".into();
    frame.validate()?;
    frame.scrubbed = false;
    frame.tool_or_model = "a".into();
    frame.canonical_action_bytes_utf8 = Some("é".repeat(4097));
    assert!(frame.validate().is_err());
    frame.canonical_action_bytes_utf8 = Some(String::new());
    let room = MAX_SINKHOLE_FRAME_BYTES - frame.canonical_bytes()?.len();
    let exact = "\0".repeat(room / 6) + &"a".repeat(room % 6);
    frame.canonical_action_bytes_utf8 = Some(exact.clone());
    assert_eq!(frame.canonical_bytes()?.len(), MAX_SINKHOLE_FRAME_BYTES);
    frame.canonical_action_bytes_utf8 = Some(exact + "b");
    assert_eq!(frame.validate(), Err(Error::Limit));
    Ok(())
}

fn directive_json() -> serde_json::Value {
    serde_json::json!({
        "schema_version":1,"directive_id":"rdir_00112233445566778899aabbccddeeff",
        "tenant_id":"ten_0123456789abcdef0123456789abcdef","revocation_epoch":7,
        "scope":{"kind":"tenant_all_active_sessions"},"target_installation_id":null,
        "issued_at_ms":1735500000000u64,"expires_at_ms":1735503600000u64,
        "reason_code":"emergency_fleet_halt","authority_key_id":"rev_ciso_01",
        "signature_hex":"00".repeat(64)
    })
}

#[test]
fn revocation_payload_vector() -> Result<(), Error> {
    let d: RevocationDirectiveV1 =
        serde_json::from_value(directive_json()).map_err(|_| Error::Invalid)?;
    assert_eq!(
        serde_json::to_value(&d).map_err(|_| Error::Invalid)?,
        directive_json()
    );
    let hex: String = d
        .signing_payload()?
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(hex,concat!(
        "6e6575726f6e656467652d6f732e7265766f636174696f6e2d6469726563746976652e76310000000001",
        "00000025726469725f3030313132323333343435353636373738383939616162626363646465656666",
        "0000002474656e5f3031323334353637383961626364656630313233343536373839616263646566",
        "000000000000000703000000019413dc6b00000001941413598000000014656d657267656e63795f666c6565745f68616c740000000b7265765f6369736f5f3031"));
    Ok(())
}

#[test]
fn directive_rejects_ambiguous_or_invalid_fields() {
    use serde_json::{from_value, json};
    let mut missing = directive_json();
    missing
        .as_object_mut()
        .map(|m| m.remove("target_installation_id"));
    assert!(from_value::<RevocationDirectiveV1>(missing).is_err());
    let duplicate = directive_json().to_string().replace(
        "\"target_installation_id\":null",
        "\"target_installation_id\":null,\"target_installation_id\":null",
    );
    assert!(serde_json::from_str::<RevocationDirectiveV1>(&duplicate).is_err());
    for scope in [
        r#"["tenant_all_active_sessions"]"#,
        r#"["task","task_00000000000000000000000000000001"]"#,
        r#"{"kind":"tenant_all_active_sessions","kind":"tenant_all_active_sessions"}"#,
        r#"{"kind":"task","task_id":"task_00000000000000000000000000000001","task_id":"task_00000000000000000000000000000001"}"#,
    ] {
        assert!(serde_json::from_str::<RevocationScopeV1>(scope).is_err());
    }
    let issued = 1735500000000u64;
    for (name, bad) in [
        (
            "scope",
            json!({"kind":"tenant_all_active_sessions","task_id":"task_00000000000000000000000000000001"}),
        ),
        ("extra", json!(null)),
        ("schema_version", json!(2)),
        ("directive_id", json!(format!("rdir_{}", "A".repeat(32)))),
        ("target_installation_id", json!("")),
        ("target_installation_id", json!("x".repeat(129))),
        ("authority_key_id", json!("key/1")),
        ("authority_key_id", json!("x".repeat(65))),
        ("signature_hex", json!("A".repeat(128))),
        ("signature_hex", json!("0".repeat(127))),
        ("issued_at_ms", json!(0)),
        ("expires_at_ms", json!(issued - 1)),
        ("expires_at_ms", json!(issued + MIN_REVOCATION_TTL_MS - 1)),
        ("expires_at_ms", json!(issued + MAX_REVOCATION_TTL_MS + 1)),
        ("revocation_epoch", json!(0)),
        ("revocation_epoch", json!(7.0)),
        ("revocation_epoch", json!("7")),
        ("revocation_epoch", json!(MAX_SAFE_JS_INT + 1)),
    ] {
        let mut value = directive_json();
        value[name] = bad;
        assert!(
            from_value::<RevocationDirectiveV1>(value).is_err(),
            "{name}"
        );
    }
    for ttl in [MIN_REVOCATION_TTL_MS, MAX_REVOCATION_TTL_MS] {
        let mut value = directive_json();
        value["expires_at_ms"] = json!(issued + ttl);
        value["revocation_epoch"] = json!(MAX_SAFE_JS_INT);
        value["target_installation_id"] = json!("A.b_c:-9");
        assert!(from_value::<RevocationDirectiveV1>(value).is_ok());
    }
}

#[test]
fn advisory_validates_signal_banner_and_unique_concerns() -> Result<(), serde_json::Error> {
    use AdvisoryRiskSignal::*;
    let codes = AdvisoryConcernCode::ALL;
    let build = |id: &str, taint: String| {
        ApprovalAdvisorySummaryV1::new(
            id.into(),
            InspectionDigestV1::from_bytes([1; 32]),
            taint,
            Sha256Digest::from_bytes([3; 32]),
            NoAdditionalEscalation,
            vec![InspectionWarning::HighEntropyPayload],
            vec![],
        )
    };
    let taint = Sha256Digest::from_bytes([2; 32]).to_oags_string();
    assert_eq!(build("bad\n", taint.clone()), Err(Error::Invalid));
    assert_eq!(build("approval", "bad".into()), Err(Error::Invalid));
    let mut summary =
        build("approval", taint).map_err(<serde_json::Error as serde::de::Error>::custom)?;
    assert_eq!(summary.schema_version, 1);
    assert_eq!(
        summary.prompt_injection_warning_banner,
        ADVISORY_SUMMARY_BANNER
    );
    let baseline = serde_json::to_string(&summary)?;
    for (signal, list, valid) in [
        (NoAdditionalEscalation, vec![], true),
        (NoAdditionalEscalation, vec![codes[0]], false),
        (Escalate, vec![], false),
        (Escalate, vec![codes[0], codes[0]], false),
        (Escalate, codes.to_vec(), false),
        (Escalate, codes[..5].to_vec(), true),
    ] {
        summary.advisory_risk_signal = signal;
        summary.advisory_concern_codes = list;
        assert_eq!(summary.validate().is_ok(), valid);
        let wire = baseline
            .replace(
                &serde_json::to_string(&NoAdditionalEscalation)?,
                &serde_json::to_string(&signal)?,
            )
            .replace(
                "[]",
                &serde_json::to_string(&summary.advisory_concern_codes)?,
            );
        let decoded = serde_json::from_str::<ApprovalAdvisorySummaryV1>(&wire);
        assert_eq!(serde_json::to_string(&summary).is_ok(), valid);
        if valid {
            assert_eq!(decoded?, summary);
        } else {
            assert!(decoded.is_err());
        }
    }
    for wire in [
        baseline.replace(r#""schema_version":1"#, r#""schema_version":0"#),
        baseline.replace(ADVISORY_SUMMARY_BANNER, "safe"),
        baseline.replacen('{', r#"{"extra":null,"#, 1),
        baseline.replace(r#""approval""#, r#""bad\u001bid""#),
        baseline.replace(r#""approval""#, r#""""#),
        baseline.replace(r#""approval""#, r#""a/b""#),
        baseline.replace(r#""approval""#, r#""é""#),
        baseline.replace(r#""approval""#, &format!(r#""{}""#, "a".repeat(129))),
        baseline.replace(&summary.bound_taint_set_digest, "sha-256:00"),
    ] {
        assert!(
            serde_json::from_str::<ApprovalAdvisorySummaryV1>(&wire).is_err(),
            "{wire}"
        );
    }
    summary.approval_id = "a".repeat(128);
    serde_json::to_string(&summary)?;
    summary.approval_id.push('\n');
    assert!(serde_json::to_string(&summary).is_err());
    summary.approval_id = "A.b_c:-9".into();
    summary.bound_taint_set_digest = "bad".into();
    assert!(serde_json::to_string(&summary).is_err());
    Ok(())
}

#[test]
fn scoped_directive_binds_task_session_and_installation() -> Result<(), Error> {
    let mut directive: RevocationDirectiveV1 =
        serde_json::from_value(directive_json()).map_err(|_| Error::Invalid)?;
    let tenant_payload = directive.signing_payload()?;
    let task_id = TaskId::parse("task_00000000000000000000000000000001")?;
    let session_id = SessionId::parse("sess_00000000000000000000000000000002")?;
    directive.target_installation_id = Some("edge-1".into());
    let scope_offset = REVOCATION_DIRECTIVE_DOMAIN.len() + 4 + 4 + 37 + 4 + 36 + 8;
    for (tag, scope) in [
        (
            1,
            RevocationScopeV1::Session {
                task_id: task_id.clone(),
                session_id: session_id.clone(),
            },
        ),
        (
            2,
            RevocationScopeV1::Task {
                task_id: task_id.clone(),
            },
        ),
    ] {
        directive.scope = scope;
        let mut expected = tenant_payload[..scope_offset].to_vec();
        expected.extend_from_slice(&[tag, 0, 0, 0, 37]);
        expected.extend_from_slice(task_id.as_str().as_bytes());
        if tag == 1 {
            expected.extend_from_slice(&[0, 0, 0, 37]);
            expected.extend_from_slice(session_id.as_str().as_bytes());
        }
        expected.extend_from_slice(b"\x01\x00\x00\x00\x06edge-1");
        expected.extend_from_slice(&tenant_payload[scope_offset + 2..]);
        assert_eq!(directive.signing_payload()?, expected);
    }
    Ok(())
}

#[test]
fn scoped_directives_match_typescript_digests() -> Result<(), Error> {
    let mut directive: RevocationDirectiveV1 =
        serde_json::from_value(directive_json()).map_err(|_| Error::Invalid)?;
    let task_id = TaskId::parse("task_00000000000000000000000000000001")?;
    directive.scope = RevocationScopeV1::Session {
        task_id: task_id.clone(),
        session_id: SessionId::parse("sess_00000000000000000000000000000002")?,
    };
    directive.target_installation_id = Some("inst_edge_01".into());
    assert_eq!(
        directive.directive_digest(&test_sha256)?.to_oags_string(),
        "sha-256:33f8141bf59ec1dc3de70156375ae55cec7360de8c9f58d6ba90f3f5663553db"
    );
    directive.scope = RevocationScopeV1::Task { task_id };
    directive.revocation_epoch = 9_007_199_254_740_991;
    directive.target_installation_id = None;
    assert_eq!(
        directive.directive_digest(&test_sha256)?.to_oags_string(),
        "sha-256:78cec0341c326ae20ddf16179bf9af58be02c71478e836bafa77422a56ec0b4a"
    );
    Ok(())
}
