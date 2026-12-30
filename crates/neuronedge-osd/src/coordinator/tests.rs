#![allow(clippy::unwrap_used)]
use super::*;
use serde_json::{json, Value};
use task_runtime_adapters::fakes::{
    coordinator::{scripted_client, success},
    transport::ScriptedTransport,
};
use task_runtime_core::{ed25519::SigningKey, motion::StopReason};
use SensorOutcome::*;

fn host() -> (Reporting, Arc<ScriptedTransport>) {
    let (client, http) =
        scripted_client(vec![success(json!({})), success(json!({"results":[]}))]).unwrap();
    (
        Reporting {
            client: Arc::new(Client::from(client)),
            installation: Some("node".into()),
            receivers: [(
                "sim://arm".to_owned(),
                SigningKey::from_bytes(&[3; 32]).verifying_key().to_bytes(),
            )]
            .into(),
        },
        http,
    )
}
fn command() -> SignedMotionCommandV1 {
    SignedMotionCommandV1 {
        receiver_session_id: "session".into(),
        receiver_nonce_hex: "a".repeat(64),
        envelope_id: "env".into(),
        attempt_id: "attempt".into(),
        task_id: "task".into(),
        run_epoch: 1,
        actuator_id: "sim://arm".into(),
        topic: "/robots/arm/cmd_vel".into(),
        publisher_id: "relay".into(),
        seq: 2,
        apply_by_offset_ms: 0,
        hold_until_offset_ms: 0,
        linear_mm_s: 0,
        angular_mrad_s: 0,
        safe_stop: true,
        stop_reason: Some(StopReason::Cancelled),
    }
}
fn payload() -> SafeStopAckV1 {
    SafeStopAckV1 {
        receiver_session_id: "session".into(),
        receiver_nonce_hex: "a".repeat(64),
        envelope_id: "env".into(),
        attempt_id: "attempt".into(),
        task_id: "task".into(),
        run_epoch: 1,
        actuator_id: "sim://arm".into(),
        stop_seq: 2,
        stop_reason: StopReason::Cancelled,
        stop_accepted: true,
        observed_stationary: true,
        observed_linear_mm_s: 0,
        observed_angular_mrad_s: 0,
        observed_offset_ms: 50,
    }
}
fn sign(a: SafeStopAckV1) -> SignedEnvelope<SafeStopAckV1> {
    SignedEnvelope::sign(a, &SigningKey::from_bytes(&[3; 32])).unwrap()
}

#[test]
fn separate_decisions_and_signed_evidence() {
    let (host, _) = host();
    for outcome in [
        ConfirmedStationary,
        Decelerating,
        UnconfirmedTimeout,
        FaultUnobserved,
    ] {
        let mut a = payload();
        a.observed_stationary = outcome == ConfirmedStationary;
        a.stop_accepted = outcome != FaultUnobserved;
        if outcome == Decelerating {
            a.observed_linear_mm_s = -100;
        }
        let b = host
            .verified_stop(&command(), &sign(a.clone()), false, outcome, 123)
            .unwrap();
        let ack = &b.acks[0];
        assert!(!ack.grant_accepted);
        assert_eq!(ack.stop_accepted, a.stop_accepted);
        assert_eq!(ack.sensor_observed_outcome, outcome);
        assert_eq!(ack.observed_stationary, a.observed_stationary);
        assert_eq!(
            ack.observed_linear_mm_s,
            match outcome {
                ConfirmedStationary => Some(0),
                Decelerating => Some(-100),
                _ => None,
            }
        );
        assert_eq!(
            ack.observed_angular_mrad_s,
            ack.observed_linear_mm_s.map(|_| 0)
        );
        if outcome == ConfirmedStationary {
            let jcs=br#"{"actuator_id":"sim://arm","attempt_id":"attempt","envelope_id":"env","observed_angular_mrad_s":0,"observed_linear_mm_s":0,"observed_offset_ms":50,"observed_stationary":true,"receiver_nonce_hex":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","receiver_session_id":"session","run_epoch":1,"stop_accepted":true,"stop_reason":"cancelled","stop_seq":2,"task_id":"task"}"#;
            assert_eq!(ack.ack_payload_digest, Digest::sha256(jcs));
        }
    }
}
#[test]
fn refuse_forgery_mismatches_and_inconsistent_evidence() {
    let (host, _) = host();
    let check = |a: &SignedEnvelope<SafeStopAckV1>| {
        host.verified_stop(&command(), a, true, ConfirmedStationary, 1)
    };
    assert!(
        check(&SignedEnvelope::sign(payload(), &SigningKey::from_bytes(&[4; 32])).unwrap())
            .is_err()
    );
    for (field, value) in [
        ("receiver_session_id", json!("other")),
        ("receiver_nonce_hex", json!("b".repeat(64))),
        ("envelope_id", json!("other")),
        ("task_id", json!("other")),
        ("attempt_id", json!("other")),
        ("run_epoch", json!(2)),
        ("stop_seq", json!(3)),
        ("actuator_id", json!("sim://other")),
        ("stop_reason", json!("grant_revoked")),
        ("stop_accepted", json!(false)),
        ("observed_stationary", json!(false)),
        ("observed_linear_mm_s", json!(1)),
        ("observed_angular_mrad_s", json!(1)),
        ("observed_offset_ms", json!(600001)),
    ] {
        let mut a = json!(payload());
        a[field] = value;
        assert!(
            check(&sign(serde_json::from_value(a).unwrap())).is_err(),
            "{field}"
        );
    }
    let mut missing = command();
    missing.actuator_id = "sim://missing".into();
    missing.topic = "/robots/missing/cmd_vel".into();
    missing.validate().unwrap();
    let mut ack = payload();
    ack.actuator_id.clone_from(&missing.actuator_id);
    let signed = sign(ack);
    signed.verify(&host.receivers["sim://arm"]).unwrap();
    assert_eq!(
        host.verified_stop(&missing, &signed, true, ConfirmedStationary, 1)
            .unwrap_err(),
        AuthorityDenied
    );
    let mut registered = Reporting {
        client: host.client.clone(),
        installation: host.installation.clone(),
        receivers: host.receivers.clone(),
    };
    registered
        .receivers
        .insert(missing.actuator_id.clone(), host.receivers["sim://arm"]);
    registered
        .verified_stop(&missing, &signed, true, ConfirmedStationary, 1)
        .unwrap();
    for id in [
        "sim://Arm",
        "sim://",
        "sim://missing",
        "rtsp://arm",
        "sim://a/b",
        &format!("sim://{}", "a".repeat(65)),
    ] {
        let mut c = command();
        c.actuator_id = id.into();
        assert!(host
            .verified_stop(&c, &sign(payload()), true, ConfirmedStationary, 1)
            .is_err());
    }
    let mut a = payload();
    a.observed_stationary = false;
    a.observed_linear_mm_s = 1_000_001;
    for outcome in [Decelerating, FaultUnobserved, UnconfirmedTimeout] {
        assert!(host
            .verified_stop(&command(), &sign(a.clone()), true, outcome, 1)
            .is_err());
    }
}
fn observation() -> SensorObservationEventV1 {
    serde_json::from_value(json!({"schema_version":1,"frame_seq":(1u64<<53)-1,"recorded_at_ms":99,"modality":"vision_frame","zone_id":4,"alert_class":"zone_intrusion","severity":"warning","confidence_bps":7500})).unwrap()
}
#[test]
fn sensor_projection_is_exact_and_bounded() {
    let mut s = observation();
    for confidence in [0, 2500, 5000, 7500, 10000] {
        s.confidence_bps = confidence;
        assert_eq!(
            json!(sensor(&s, 1).unwrap()),
            json!({"event_id":"evt_00000000000000000000000000000001","schema_version":1,"recorded_at_ms":99,"kind":"edge_sensor_ingest_event","payload":s})
        );
    }
    for (field, bad) in [
        ("severity", json!("info")),
        ("alert_class", json!("nominal")),
        ("confidence_bps", json!(100)),
        ("schema_version", json!(2)),
        ("frame_seq", json!(1u64 << 53)),
        ("frame_seq", json!(u64::MAX)),
    ] {
        let mut v = json!(s);
        v[field] = bad;
        assert!(sensor(&serde_json::from_value(v).unwrap(), 1).is_err());
    }
}
#[test]
fn motion_and_storage_are_closed_records() {
    let (host, _) = host();
    let mut m = MotionEnvelopeEvent {
        event_phase: EventPhase::SafeStopEmitted,
        envelope_id: "env".into(),
        actuator_id: "sim://arm".into(),
        stop_reason: Some(StopReason::Cancelled),
        observed_stationary: None,
        setpoint_count: 1,
        observed_offset_ms: Some(12),
    };
    let wire = json!(host.motion(m.clone(), 1, 2).unwrap());
    assert_eq!(wire["payload"], json!(m));
    assert_eq!(wire["kind"], "edge_motion_envelope_event");
    for id in ["/tmp/file", "rtsp://camera", "cam.example", "free text"] {
        m.envelope_id = id.into();
        assert!(host.motion(m.clone(), 1, 2).is_err());
    }
    m.envelope_id = "env".into();
    m.actuator_id = "sim://unknown".into();
    assert!(host.motion(m, 1, 2).is_err());
    let audit = |n, d| {
        storage(
            HaltReason::AuditStorageExhausted,
            StoreScope::ExternalCheckpoint,
            n,
            d,
            1,
            2,
        )
    };
    for (n, bucket) in [
        (0, "zero"),
        (1, "lt_1m"),
        ((1 << 20) - 1, "lt_1m"),
        (1 << 20, "1m_to_16m"),
        (16 << 20, "16m_to_256m"),
        (256 << 20, "gte_256m"),
        (u64::MAX, "gte_256m"),
    ] {
        let wire = json!(audit(n, 5).unwrap());
        assert_eq!(wire["kind"], "edge_audit_storage_halt_event");
        assert_eq!(
            wire["payload"],
            json!({"halt_reason":"audit_storage_exhausted","store_scope":"external_checkpoint","available_bytes_bucket":bucket,"affected_dispatches_denied":5})
        );
    }
    assert!(audit(1, 1000001).is_err());
}

#[tokio::test]
async fn validated_wire_bodies_only() {
    let (host, http) = host();
    let batch = host
        .verified_stop(&command(), &sign(payload()), true, ConfirmedStationary, 10)
        .unwrap();
    let mut bad = batch.clone();
    bad.acks = vec![batch.acks[0].clone(); 17];
    assert!(host.client.submit_safe_state_acks(&bad).await.is_err());
    let event = sensor(&observation(), 1).unwrap();
    assert!(host
        .client
        .submit_edge_projections(&vec![event.clone(); 21])
        .await
        .is_err());
    assert!(http.requests().is_empty());
    host.client.submit_safe_state_acks(&batch).await.unwrap();
    host.client
        .submit_edge_projections(std::slice::from_ref(&event))
        .await
        .unwrap();
    let requests = http.requests();
    let body =
        |i: usize| serde_json::from_slice::<Value>(requests[i].body.as_ref().unwrap()).unwrap();
    assert_eq!(body(0), json!(batch));
    assert_eq!(body(0)["acks"][0].as_object().unwrap().len(), 18);
    assert!(!body(0).to_string().contains("receiver"));
    assert_eq!(body(1), json!({"schema_version":1,"events":[event]}));
}
