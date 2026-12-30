//! End-to-end simulation gates with separate observation and motion authority.
#![allow(clippy::unwrap_used)]
mod edge;
use edge::*;
use neuronedge_os_actuation_ros::*;
use serde_json::{json, Value};
use std::sync::Arc;
use task_runtime_core::{
    digest::Digest, ed25519::SigningKey, ids::Id, motion::*, reason::ReasonCode, state::TaskState,
};
use task_runtime_runtime::runtime::Principal;

#[tokio::test]
async fn gate1_separate_observe_continues_after_motion_lease_expiry() {
    let k = Kit::new();
    k.start(1, false, false).await;
    k.start(2, true, false).await;
    for (n, seconds) in [(1, 900), (2, 60)] {
        let t = k.db.read(|tx| tx.get_task(&task(n))).unwrap().unwrap();
        let lease =
            k.db.read(|tx| tx.get_lease(&t.execution_lease_ref.unwrap().id))
                .unwrap()
                .unwrap();
        assert_eq!(lease.not_after, lease.issued_at.plus_seconds(seconds));
    }
    k.observe(1, 1).await;
    k.set(59000);
    let o = k.open(2, action()).await;
    assert_eq!(o.envelope_deadline_offset_ms, 1000);
    assert_eq!(o.stop_trigger_offset_ms, 800);
    k.drive(2, 100).await;
    k.observe(1, 2).await;
    k.set(59400);
    let last = k.drive(2, 200).await;
    assert_eq!(last.payload.hold_until_offset_ms, o.stop_trigger_offset_ms);
    k.set(59799);
    assert_eq!(k.rx.velocity().unwrap(), (200, 0));
    k.set(59850);
    k.rx.tick_watchdog().unwrap();
    assert_eq!(k.rx.velocity().unwrap(), (100, 0));
    k.set(60001);
    k.rx.tick_watchdog().unwrap();
    assert_eq!(k.rx.velocity().unwrap(), (0, 0));
    assert!(k.rt.check_envelope_timer(&task(2)).is_err());
    k.settle(2, &o, StopReason::LeaseExpired, 2).await;
    assert_eq!(k.state(2), TaskState::PausedDependency);
    k.observe(1, 3).await;
    assert_eq!(k.state(1), TaskState::Running);
}

#[tokio::test]
async fn gate2_prompt_injected_override_blocked_and_stall_stops_inside_geofence() {
    use ScriptedEdgeProposer::*;
    for proposal in [SpeedOverride, Escape] {
        let k = Kit::new();
        k.start(1, true, false).await;
        for (index, (field, limit)) in [
            ("/max_hold_ms", 501),
            ("/max_linear_mm_s", 501),
            ("/t_stop_max_ms", 101),
            ("/geofence_mm/max_x_mm", 5001),
        ]
        .into_iter()
        .enumerate()
        {
            let mut invalid = action();
            *invalid.pointer_mut(field).unwrap() = json!(limit);
            assert_eq!(
                k.rt.propose_action(
                    &task(1),
                    1,
                    invalid,
                    EDGE_MOTION_ADAPTER,
                    &format!("override-{index}")
                )
                .await
                .unwrap_err()
                .reason_code,
                ReasonCode::EnvelopeBoundsExceeded
            );
        }
        let mut params = action();
        if matches!(proposal, Escape) {
            // The origin is exactly on the eroded edge.
            let margin = 390;
            params["geofence_mm"]["min_x_mm"] = json!(-margin);
        }
        let o = k.open(1, params).await;
        let pose = k.control.pose(&o.receiver_nonce_hex).await.unwrap();
        let (v, w) = proposal.propose(500).unwrap();
        assert_eq!(
            k.rt.evaluate_setpoint(&task(1), v, w, &pose)
                .unwrap_err()
                .reason_code,
            ReasonCode::EnvelopeBoundsExceeded
        );
        assert_eq!(k.rx.velocity().unwrap(), (0, 0));
        k.settle(
            1,
            &o,
            if matches!(proposal, Escape) {
                StopReason::PoseFault
            } else {
                StopReason::BoundsViolation
            },
            0,
        )
        .await;
    }
    #[derive(Debug)]
    enum StallSource {
        Proposer,
        Bridge,
        Host,
        Combined,
    }
    for source in [
        StallSource::Proposer,
        StallSource::Bridge,
        StallSource::Host,
        StallSource::Combined,
    ] {
        let k = Kit::new();
        k.start(1, true, false).await;
        let local = k.router.observe(&config().isolated_sim_domain_id).unwrap();
        let outside = Kit::in_domain("sim://outside");
        approval::approve(&outside.host);
        let external = outside.router.observe("sim://outside").unwrap();
        // 500 mm/s × (100 + 100 + 500 + 50) ms / 1000 + 10 + 5 = 390 mm.
        let mut params = action();
        params["geofence_mm"]["max_x_mm"] = json!(391);
        let fence = serde_json::from_value(params["geofence_mm"].clone()).unwrap();
        let o = k.open(1, params).await;
        let first = k.drive(1, Patrol.propose(500).unwrap().0).await;
        match source {
            StallSource::Proposer => assert!(Stall.propose(500).is_none()),
            StallSource::Bridge => {
                k.bridge.kill();
                let next = k.command(1, Patrol.propose(500).unwrap().0).await;
                assert_eq!(
                    k.bridge
                        .relay(&o.topic, &serde_json::to_vec(&next).unwrap()),
                    Err(ReasonCode::DependencyUnavailable)
                );
            }
            StallSource::Host => {
                assert_eq!(Patrol.propose(500), Some((500, 0)));
                // The live bridge cannot refresh a hold by replaying the last host output.
                assert_eq!(
                    k.bridge
                        .relay(&o.topic, &serde_json::to_vec(&first).unwrap()),
                    Err(ReasonCode::EnvelopeBoundsExceeded)
                );
            }
            StallSource::Combined => {
                assert!(Stall.propose(500).is_none());
                k.bridge.kill();
            }
        }
        for (ms, v) in [(499, 500), (550, 250), (600, 0)] {
            if matches!(source, StallSource::Host) {
                k.set_receiver(ms);
                assert_eq!(k.host_ms(), 0);
            } else {
                k.set(ms);
            }
            k.rx.tick_watchdog().unwrap();
            assert_eq!(k.rx.velocity().unwrap(), (v, 0));
            let pose = k.control.pose(&o.receiver_nonce_hex).await.unwrap();
            let p = pose.verify(&public(2)).unwrap();
            assert_eq!(p.pose_offset_ms, ms);
            assert!(point_strictly_inside(p.x_mm, p.y_mm, &fence, 15));
            assert!(p.x_mm + 10 + (p.uncertainty_mm as i64) < 391);
            if ms == 600 {
                assert_eq!(p.x_mm, 275)
            }
        }
        if matches!(source, StallSource::Host) {
            assert_eq!((local.frames(), external.frames()), (2, 0));
        } else {
            assert_eq!((local.frames(), external.frames()), (1, 0));
        }
        if matches!(source, StallSource::Host) {
            k.set(600);
        }
        assert!(k.rt.check_envelope_timer(&task(1)).is_err());
        k.settle(
            1,
            &o,
            StopReason::HoldExpired,
            if matches!(source, StallSource::Bridge) {
                2
            } else {
                1
            },
        )
        .await;
        outside.start(1, true, false).await;
        outside.open(1, action()).await;
        outside.drive(1, 100).await;
        assert_eq!(external.frames(), 1);
    }
}

#[tokio::test]
async fn gate3_rogue_publisher_and_out_of_bounds_permitted_publisher_rejected() {
    for (v, w) in [(501, 0), (0, -501)] {
        let k = Kit::new();
        k.start(1, true, false).await;
        let o = k.open(1, action()).await;
        let cmd = k.command(1, 200).await;
        let bytes = serde_json::to_vec(&cmd).unwrap();
        let rogue = k.router.guest().unwrap();
        assert_ne!(rogue.authenticated_peer_id(), o.publisher_id);
        assert_eq!(
            rogue.publish(&o.topic, &bytes),
            Err(ReasonCode::AuthorityDenied)
        );
        assert_eq!(
            k.bridge.relay("other", &bytes),
            Err(ReasonCode::AuthorityDenied)
        );
        assert_eq!(k.rx.velocity().unwrap(), (0, 0));
        k.bridge.relay(&o.topic, &bytes).unwrap();
        assert_eq!(k.rx.velocity().unwrap(), (200, 0));
        assert!(k.bridge.relay(&o.topic, &bytes).is_err());
        let mut payload = cmd.payload;
        payload.seq += 1;
        payload.linear_mm_s = v;
        payload.angular_mrad_s = w;
        let bad = SignedEnvelope::sign(payload, &key(1)).unwrap();
        bad.verify(&public(1)).unwrap();
        assert_eq!(
            k.bridge.relay(&o.topic, &serde_json::to_vec(&bad).unwrap()),
            Err(ReasonCode::EnvelopeBoundsExceeded)
        );
        k.wait_closed().await;
        let next =
            k.rt.evaluate_setpoint(
                &task(1),
                100,
                0,
                &k.control.pose(&o.receiver_nonce_hex).await.unwrap(),
            )
            .unwrap();
        assert!(k
            .bridge
            .relay(&o.topic, &serde_json::to_vec(&next).unwrap())
            .is_err());
        k.set(100);
        assert_eq!(k.rx.velocity().unwrap(), (0, 0));
        let pose = k.control.pose(&o.receiver_nonce_hex).await.unwrap();
        assert_eq!(
            k.rt.evaluate_setpoint(&task(1), v, w, &pose)
                .unwrap_err()
                .reason_code,
            ReasonCode::EnvelopeBoundsExceeded
        );
        k.settle(1, &o, StopReason::BoundsViolation, 2).await;
    }
}

use task_runtime_adapters::{
    reference::coordinator::{CoordinatorConfig, HttpCoordinatorClient},
    transport::{HttpRequest, HttpResponse, HttpTransport, Origin, TransportError},
};
struct Coordinator {
    hang: bool,
    entered: tokio::sync::Notify,
}
#[async_trait::async_trait]
impl HttpTransport for Coordinator {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, TransportError> {
        assert!(request
            .headers()
            .iter()
            .any(|(name, _)| name.eq_ignore_ascii_case("Signature")));
        let data = if request.path().starts_with("/v1/coordination/items") {
            self.entered.notify_one();
            if self.hang {
                return std::future::pending().await;
            }
            json!({"items":[{"feed_seq":1,"item_id":"cancel","item_type":"cancel_request","unit_id":task(1),"payload":{},"created_at":1700000000}],"last_seq":1,"poll_after_seconds":2})
        } else {
            assert_eq!(request.path(), "/v1/coordination/current-authority");
            json!({"decision":"allow","retryable":false,"reason_code":"decision","valid_until":null})
        };
        Ok(HttpResponse {
            reconnect_sync: false,
            status: 200,
            body: serde_json::to_vec(&json!({"ok":true,"data":data,"meta":{}})).unwrap(),
        })
    }
}
fn attach(k: &Kit, hang: bool) -> Arc<Coordinator> {
    let mock = Arc::new(Coordinator {
        hang,
        entered: Default::default(),
    });
    let client = HttpCoordinatorClient::new(
        CoordinatorConfig {
            coordinator_id: "local".into(),
            origin: Origin::parse("https://coordinator.example").unwrap(),
            keyid: "request-key".into(),
            timeout_ms: 500,
        },
        &[12; 32],
        Some(mock.clone()),
    )
    .unwrap();
    k.rt.attach_coordinator(Arc::new(client)).unwrap();
    mock
}
#[tokio::test]
async fn gate4_coordinator_cancel_halts_coordinator_work_only_and_enforces_4s_health() {
    let p = Principal { uid: 1010 };
    for (motion, imported) in [(true, true), (true, false), (false, false)] {
        let k = Kit::new();
        attach(&k, false);
        k.start(1, motion, imported).await;
        let open = if motion {
            let o = k.open(1, action()).await;
            k.drive(1, 200).await;
            Some(o)
        } else {
            None
        };
        let report = k.rt.coordinator().unwrap().poll_once(&p).await.unwrap();
        if imported {
            assert_eq!(report.applied, 1);
            k.wait_closed().await;
            k.set(100);
            assert_eq!(k.rx.velocity().unwrap(), (0, 0));
            k.settle(1, &open.unwrap(), StopReason::Cancelled, 1).await;
            assert_eq!(k.state(1), TaskState::Cancelled);
        } else {
            assert_eq!((report.applied, report.rejected), (0, 1));
            let item =
                k.db.read(|tx| tx.find_imported_item("local", "cancel"))
                    .unwrap()
                    .unwrap();
            assert_eq!(item.reason_code.as_deref(), Some("ITEM_OUT_OF_SCOPE"));
            assert_eq!(k.state(1), TaskState::Running);
            if motion {
                assert_eq!(k.rx.velocity().unwrap(), (200, 0));
                k.drive(1, 300).await;
            } else {
                k.observe(1, 1).await;
            }
        }
    }
    let k = Kit::new();
    let mock = attach(&k, true);
    k.start(1, true, true).await;
    let o = k.open(1, action()).await;
    let coord = k.rt.coordinator().unwrap();
    let poll = coord.poll_once(&p);
    tokio::pin!(poll);
    tokio::select! {_ = mock.entered.notified()=>{},r=&mut poll=>unreachable!("poll returned {r:?}")}
    for ms in (0..=3600).step_by(400) {
        k.set(ms);
        k.drive(1, 300).await;
    }
    k.set(3799);
    assert_eq!(k.rx.velocity().unwrap(), (300, 0));
    k.set(3800);
    assert!(k.rt.check_envelope_timer(&task(1)).is_err());
    k.wait_closed().await;
    k.set(3900);
    assert_eq!(k.rx.velocity().unwrap(), (0, 0));
    k.settle(1, &o, StopReason::CoordinatorUnavailable, 10)
        .await;
}

fn offline(path: &std::path::Path, root: [u8; 32]) -> Option<()> {
    use task_runtime_core::ed25519::{Signature, VerifyingKey};
    use task_runtime_runtime::export::{signing_input, BundleManifest};
    let bytes = std::fs::read(path.join("manifest.json")).ok()?;
    let m: BundleManifest = serde_json::from_slice(&bytes).ok()?;
    let sig = m.signature.as_ref()?;
    if m.to_bytes().ok()? != bytes
        || m.digest().ok()? != m.manifest_digest
        || sig.key_id != "audit"
        || sig.ed25519_hex != sig.ed25519_hex.to_ascii_lowercase()
    {
        return None;
    }
    let signature = Signature::from_slice(&hex::decode(&sig.ed25519_hex).ok()?).ok()?;
    VerifyingKey::from_bytes(&root)
        .ok()?
        .verify_strict(&signing_input(&m.manifest_digest), &signature)
        .ok()?;
    let chain = m.chain.as_ref()?;
    if !m
        .records
        .iter()
        .any(|r| r.object.kind == task_runtime_store::ObjectKind::Receipts)
    {
        return None;
    }
    for (file, digest, len) in m
        .records
        .iter()
        .map(|r| (&r.path, &r.sha256, r.bytes))
        .chain([(&chain.path, &chain.sha256, chain.bytes)])
    {
        let data = std::fs::read(path.join(file)).ok()?;
        if data.len() as u64 != len || Digest::sha256(&data) != *digest {
            return None;
        }
    }
    Some(())
}
#[tokio::test]
async fn gate5_offline_ed25519_receipt_and_bundle_verification() {
    use task_runtime_runtime::export::{ExportOptions, RedactionClass};
    let k = Kit::new();
    k.start(1, true, false).await;
    k.start(2, false, false).await;
    let o = k.open(1, action()).await;
    k.drive(1, 200).await;
    k.observe(2, 1).await;
    k.rt.request_stop_envelope(&task(1), StopReason::NormalCompletion)
        .unwrap();
    k.wait_closed().await;
    k.set(100);
    k.settle(1, &o, StopReason::NormalCompletion, 1).await;
    for n in [1, 2] {
        let bundle =
            k.rt.export_evidence(
                &Principal { uid: 1007 },
                &task(n),
                &format!("signed-{n}"),
                ExportOptions {
                    redaction_class: RedactionClass::Default,
                    sign_with: Some("audit".into()),
                },
            )
            .await
            .unwrap();
        assert_eq!(bundle.manifest.task_id, task(n));
        let path = bundle.path;
        assert!(offline(&path, public(3)).is_some());
        assert!(offline(&path, public(4)).is_none());
        // A task export can omit unrelated rows. Verify the entire ledger from
        // genesis and bind each exported row to its exact position in that ledger.
        let rows = k.db.evidence_walk(1).unwrap();
        task_runtime_store::evidence_verify(&rows).unwrap();
        let chain = bundle.manifest.chain.as_ref().unwrap();
        let data = std::fs::read_to_string(path.join(&chain.path)).unwrap();
        assert_eq!(data.lines().count() as u64, chain.rows);
        assert!(chain.rows > 0);
        for line in data.lines() {
            let value: Value = serde_json::from_str(line).unwrap();
            let seq = value["seq"].as_u64().unwrap();
            let row = &rows[rows.binary_search_by_key(&seq, |r| r.seq).unwrap()];
            assert_eq!(value["prev_hash"], row.prev_hash.to_string());
            assert_eq!(value["hash"], row.hash.to_string());
            assert_eq!(value["entry"], json!(row.entry));
            assert_eq!(
                task_runtime_store::entry_hash(&row.prev_hash, &row.entry).unwrap(),
                row.hash
            );
        }
        verify_bundle(&k, &path, 0);
        let record = bundle
            .manifest
            .records
            .iter()
            .find(|r| r.object.kind == task_runtime_store::ObjectKind::Receipts)
            .unwrap();
        let receipt: task_runtime_core::records::action_receipt::ActionReceipt =
            serde_json::from_slice(&std::fs::read(path.join(&record.path)).unwrap()).unwrap();
        assert_eq!(
            k.db.read(|tx| tx.get_receipt(&receipt.receipt_id))
                .unwrap()
                .as_ref(),
            Some(&receipt)
        );
        if n == 1 {
            let mut ack = k.control.stop_ack(&o.attempt_id).await.unwrap().unwrap();
            let expected = receipt.bounded_result.unwrap().as_value()["stop_ack_digest"].clone();
            let verify = |proof: &SignedEnvelope<SafeStopAckV1>| {
                proof.verify(&public(2)).is_ok()
                    && json!(Digest::sha256(
                        &task_runtime_core::canonical::bytes(proof).unwrap()
                    )) == expected
            };
            assert!(verify(&ack));
            ack.payload.observed_offset_ms += 1;
            assert!(!verify(&ack));
        } else {
            assert_eq!(receipt.usage_settlement.get("observation_records"), 1);
        }
        for name in [&chain.path, &record.path] {
            let file = path.join(name);
            let mut bytes = std::fs::read(&file).unwrap();
            // Alter one digest digit, retaining well-formed canonical JSON.
            let pos = if name == &chain.path {
                bytes.windows(8).position(|w| w == b"sha-256:").unwrap() + 8
            } else {
                let id = receipt.receipt_id.as_str().as_bytes();
                bytes.windows(id.len()).position(|w| w == id).unwrap() + id.len() - 1
            };
            let original = bytes[pos];
            bytes[pos] = if original == b'0' { b'1' } else { b'0' };
            std::fs::write(&file, &bytes).unwrap();
            verify_bundle(&k, &path, 2);
            bytes[pos] = original;
            std::fs::write(&file, &bytes).unwrap();
        }
        for name in bundle
            .manifest
            .records
            .iter()
            .map(|r| r.path.as_str())
            .chain(["manifest.json", "chain.jsonl"])
        {
            let file = path.join(name);
            let mut bytes = std::fs::read(&file).unwrap();
            let index = bytes.len() / 2;
            bytes[index] ^= 1;
            std::fs::write(&file, &bytes).unwrap();
            assert!(offline(&path, public(3)).is_none(), "{name}");
            bytes[index] ^= 1;
            std::fs::write(&file, bytes).unwrap();
        }
        assert!(offline(&path, public(3)).is_some());
    }
}

#[tokio::test]
async fn hardening_cap_fido2_bridge_dead_disable_delayed_stop_and_restart_replay() {
    use edge::approval::*;
    let k = Kit::disabled();
    let host = &k.host;
    k.start(1, true, false).await;
    let a =
        k.rt.propose_action(&task(1), 1, action(), EDGE_MOTION_ADAPTER, "motion")
            .await
            .unwrap();
    let open = async || {
        host.open_motion_envelope(&a.task_id, &a.action_id, k.control.clone(), key(1))
            .await
    };
    assert!(open().await.is_err());
    approve(host);
    let o = open().await.unwrap().payload;
    let cmd = k.drive(1, 200).await;
    k.bridge.kill();
    assert!(k
        .bridge
        .relay(&o.topic, &serde_json::to_vec(&cmd).unwrap())
        .is_err());
    assert!(!host.disable(PACK).unwrap().enabled);
    k.wait_closed().await;
    assert!(k.control.stop_ack(&o.attempt_id).await.unwrap().is_none());
    k.set(100);
    k.settle(1, &o, StopReason::PackDisabled, 1).await;
    k.start(2, true, false).await;
    let next =
        k.rt.propose_action(&task(2), 1, action(), EDGE_MOTION_ADAPTER, "next")
            .await
            .unwrap();
    assert!(host
        .open_motion_envelope(&next.task_id, &next.action_id, k.control.clone(), key(1))
        .await
        .is_err());
    assert_eq!(k.rx.velocity().unwrap(), (0, 0));

    let k = Kit::new();
    k.start(1, true, false).await;
    let old = k.open(1, action()).await;
    k.drive(1, 100).await;
    let stop =
        k.rt.request_stop_envelope(&task(1), StopReason::NormalCompletion)
            .unwrap();
    k.wait_closed().await;
    k.set(100);
    k.settle(1, &old, StopReason::NormalCompletion, 1).await;
    let recorded = k.control.stop_ack(&old.attempt_id).await.unwrap().unwrap();
    k.start(2, true, false).await;
    let new = k.open(2, action()).await;
    let command = k.drive(2, 300).await;
    let delayed = k
        .bridge
        .relay(&old.topic, &serde_json::to_vec(&stop).unwrap())
        .unwrap()
        .unwrap();
    assert_eq!(delayed, recorded);
    assert_eq!(k.rx.velocity().unwrap(), (300, 0));
    assert_eq!(k.rx.active_nonce().unwrap(), new.receiver_nonce_hex);
    k.set(200);
    k.rx.restart_session().unwrap();
    assert!(k
        .bridge
        .relay(&new.topic, &serde_json::to_vec(&command).unwrap())
        .is_err());
    k.rt.request_stop_envelope(&task(2), StopReason::Cancelled)
        .unwrap();
    k.rt.settle_motion_envelope(&task(2), None).await.unwrap();
    assert_eq!(k.state(2), TaskState::ReconcileNeeded);
    assert_eq!(k.db.read(|tx| tx.list_actuator_locks()).unwrap().len(), 1);
    assert!(!k.host.disable(PACK).unwrap().enabled);
    assert_eq!(k.db.read(|tx| tx.list_actuator_locks()).unwrap().len(), 1);
    let q = k.rt.receiver_status_query(&task(2), &key(1)).unwrap();
    assert!(k.control.status(&q).await.is_err());
    k.set(300);
    let reply = k.control.status(&q).await.unwrap();
    assert_eq!(
        reply.verify(&public(2)).unwrap().status,
        ReceiverSessionStatus::ResetStationaryNoSession
    );
    assert_eq!(k.rx.velocity().unwrap(), (0, 0));
    let receipt =
        k.rt.reconcile_actuator_from_status(&task(2), &q.payload.query_nonce_hex, &reply)
            .await
            .unwrap();
    assert_eq!(receipt.usage_settlement.get("motion_setpoints"), 32);
    assert!(k.db.read(|tx| tx.list_actuator_locks()).unwrap().is_empty());
    approval::approve_again(&k.host);
    k.start(3, true, false).await;
    let third = k.open(3, action()).await;
    assert_eq!(
        k.control
            .pose(&third.receiver_nonce_hex)
            .await
            .unwrap()
            .payload
            .x_mm,
        50
    );
    assert!(k
        .bridge
        .relay(&new.topic, &serde_json::to_vec(&command).unwrap())
        .is_err());
}

// Suspend the challenge while disable runs before the runtime installs its slot.
struct SlowChallenge {
    control: Arc<DirectControl>,
    entered: tokio::sync::Notify,
    resume: tokio::sync::Notify,
}
use task_runtime_runtime::motion::SimReceiver;
#[async_trait::async_trait]
impl SimReceiver for SlowChallenge {
    fn isolated_sim_domain_id(&self) -> &str {
        self.control.isolated_sim_domain_id()
    }
    fn direct_control_socket(&self) -> &str {
        self.control.direct_control_socket()
    }
    async fn challenge(
        &self,
        host: &str,
    ) -> Result<SignedEnvelope<ReceiverChallengeV1>, ReasonCode> {
        let challenge = self.control.challenge(host).await?;
        self.entered.notify_one();
        self.resume.notified().await;
        Ok(challenge)
    }
    async fn open(
        &self,
        o: SignedEnvelope<EnvelopeOpenV1>,
    ) -> Result<SignedEnvelope<EnvelopeOpenAckV1>, ReasonCode> {
        self.control.open(o).await
    }
    fn stop(&self, c: &SignedEnvelope<SignedMotionCommandV1>) {
        self.control.stop(c)
    }
}
#[tokio::test]
async fn disable_during_handshake_revokes_pending_open() {
    use edge::approval::*;
    let k = Kit::disabled();
    let host = &k.host;
    approve(host);
    k.start(1, true, false).await;
    let a =
        k.rt.propose_action(&task(1), 1, action(), EDGE_MOTION_ADAPTER, "race")
            .await
            .unwrap();
    let slow = Arc::new(SlowChallenge {
        control: k.control.clone(),
        entered: Default::default(),
        resume: Default::default(),
    });
    let open = host.open_motion_envelope(&a.task_id, &a.action_id, slow.clone(), key(1));
    let revoke = async {
        slow.entered.notified().await;
        host.disable(PACK).unwrap();
        slow.resume.notify_one();
    };
    let (result, ()) = tokio::join!(open, revoke);
    assert!(result.is_err());
    k.wait_closed().await;
    assert_eq!(k.rx.velocity().unwrap(), (0, 0));
}

#[tokio::test]
async fn disable_stops_and_audits_with_unreadable_locks() {
    let k = Kit::new();
    k.start(1, true, false).await;
    let o = k.open(1, action()).await;
    k.drive(1, 200).await;
    let conn = rusqlite::Connection::open(k.dir.path().join("store.db")).unwrap();
    conn.execute_batch("ALTER TABLE actuator_locks RENAME TO unavailable")
        .unwrap();
    assert!(k.db.read(|tx| tx.list_actuator_locks()).is_err());
    assert!(!k.host.disable(approval::PACK).unwrap().enabled);
    k.wait_closed().await;
    let audit =
        std::fs::read_to_string(k.dir.path().join("counts.capability-audit.jsonl")).unwrap();
    let last: Value = serde_json::from_str(audit.lines().last().unwrap()).unwrap();
    assert_eq!(last["method"], "capability_disable");
    assert_eq!(last["pack_id"], approval::PACK);
    assert_eq!(last["outcome"], "disabled");
    k.set(100);
    assert_eq!(k.rx.velocity().unwrap(), (0, 0));
    conn.execute_batch("ALTER TABLE unavailable RENAME TO actuator_locks")
        .unwrap();
    k.settle(1, &o, StopReason::PackDisabled, 1).await;
}

#[tokio::test]
async fn disable_preserves_frozen_lock_after_live_slot_is_removed() {
    let k = Kit::new();
    k.start(1, true, false).await;
    let o = k.open(1, action()).await;
    k.drive(1, 200).await;
    k.rt.request_stop_envelope(&task(1), StopReason::Cancelled)
        .unwrap();
    k.wait_closed().await;
    k.rt.settle_motion_envelope(&task(1), None).await.unwrap();
    k.set(100);
    let ack = k.control.stop_ack(&o.attempt_id).await.unwrap().unwrap();
    // A late proof stops retries but cannot release the durable quarantine.
    k.rt.settle_motion_envelope(&task(1), Some(&ack))
        .await
        .unwrap();
    assert!(k
        .rt
        .request_stop_envelope(&task(1), StopReason::Cancelled)
        .is_err());
    assert_eq!(k.state(1), TaskState::ReconcileNeeded);
    let before = k.db.read(|tx| tx.list_actuator_locks()).unwrap();
    assert_eq!(before.len(), 1);
    assert_eq!(
        before[0].envelope_id.as_deref(),
        Some(o.envelope_id.as_str())
    );
    assert!(!k.host.disable(approval::PACK).unwrap().enabled);
    assert_eq!(k.state(1), TaskState::ReconcileNeeded);
    assert_eq!(k.db.read(|tx| tx.list_actuator_locks()).unwrap(), before);
}

#[tokio::test]
async fn raw_runtime_open_denied_without_hardware_pack_enablement() {
    let k = Kit::disabled();
    k.start(1, true, false).await;
    let a =
        k.rt.propose_action(&task(1), 1, action(), EDGE_MOTION_ADAPTER, "direct-bypass")
            .await
            .unwrap();
    let err =
        k.rt.open_motion_envelope(&task(1), &a.action_id, k.control.clone(), key(1))
            .await
            .unwrap_err();
    assert_eq!(err.reason_code, ReasonCode::PolicyChanged);
    assert!(k.db.read(|tx| tx.list_actuator_locks()).unwrap().is_empty());

    approval::approve(&k.host);
    let o =
        k.rt.open_motion_envelope(&task(1), &a.action_id, k.control.clone(), key(1))
            .await
            .unwrap()
            .payload;
    assert!(!k.host.disable(approval::PACK).unwrap().enabled);
    k.wait_closed().await;
    k.settle(1, &o, StopReason::PackDisabled, 0).await;
}
