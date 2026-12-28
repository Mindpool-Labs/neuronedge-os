#![allow(clippy::unwrap_used)]
use super::*;
use alloc::{sync::Arc, vec};
use core::sync::atomic::{AtomicU64, Ordering};
use neuronedge_os_crypto_fips::FipsCsprng;
use neuronedge_os_crypto_nostd::NoStdEd25519Signer;
use neuronedge_os_crypto_traits::{Csprng, Ed25519Signer};
fn key(byte: u8) -> NoStdEd25519Signer {
    NoStdEd25519Signer::from_seed("", &[byte; 32]).unwrap()
}
fn pins() -> Pins {
    Pins {
        client: key(1).public_key(),
        issuer: key(2).public_key(),
    }
}
use neuronedge_os_hal::{clock::*, entropy::*, HalError};
use serde_json::{json, Value};
struct Source(Arc<AtomicU64>);
impl RawClockSource for Source {
    fn read_nanos(&self) -> Result<u64, HalError> {
        Ok(self.0.fetch_add(1, Ordering::SeqCst))
    }
    fn source_kind(&self) -> ClockSourceKind {
        ClockSourceKind::CalibratedTsc
    }
}
struct Entropy;
impl RawEntropySource for Entropy {
    fn fill_raw(&mut self, out: &mut [u8]) -> Result<EntropySourceKind, HalError> {
        FipsCsprng.fill_bytes(out).unwrap();
        Ok(EntropySourceKind::VirtioRng)
    }
}
const NOW: u64 = 1800000000;
const DNS: &str = "neuronedge-os-pvh.local";
fn sources(generation: u64) -> (Arc<SnapshotEntropyGate>, Arc<VerifiedClock<Source>>) {
    let mut clock = VerifiedClock::initialize(Source(Arc::new(AtomicU64::new(0))), None).unwrap();
    clock.invalidate_on_restore(generation);
    clock.rebind_unix_epoch(generation, NOW).unwrap();
    let mut gate = Arc::new(SnapshotEntropyGate::default());
    Arc::get_mut(&mut gate)
        .unwrap()
        .seed_post_restore(&mut Entropy, generation)
        .unwrap();
    (gate, Arc::new(clock))
}
pub(crate) fn app() -> ApplianceLifecycle {
    let mut app = ApplianceLifecycle::default();
    let (gate, clock) = sources(0);
    app.provision(
        &gate,
        &clock,
        0,
        DNS,
        pins(),
        Arc::new(vault::Host::default()),
    )
    .unwrap();
    app
}
#[test]
fn restore_requires_two_fresh_bindings() {
    let mut a = ApplianceLifecycle::default();
    let (g, c) = sources(0);
    let (g1, c1) = sources(1);
    assert!(a.request(b"{}").is_err());
    assert!(a
        .provision(
            &Arc::default(),
            &c,
            0,
            DNS,
            pins(),
            Arc::new(vault::Host::default())
        )
        .is_err());
    let first = a
        .provision(&g, &c, 0, DNS, pins(), Arc::new(vault::Host::default()))
        .unwrap();
    assert_ne!(first["node_pubkey_hex"], first["checkpoint_pubkey_hex"]);
    let weak = Arc::downgrade(&a.live.as_ref().unwrap().config);
    a.on_restore_generation(1);
    assert!(weak.upgrade().is_none());
    assert!(a.live.is_none());
    assert!(a
        .provision(&g, &c1, 1, DNS, pins(), Arc::new(vault::Host::default()))
        .is_err());
    assert!(a
        .provision(&g1, &c, 1, DNS, pins(), Arc::new(vault::Host::default()))
        .is_err());
    assert!(a
        .provision(&g, &c, 0, DNS, pins(), Arc::new(vault::Host::default()))
        .is_err());
    let second = a
        .provision(&g1, &c1, 1, DNS, pins(), Arc::new(vault::Host::default()))
        .unwrap();
    assert_ne!(first["node_pubkey_hex"], second["node_pubkey_hex"]);
    assert_eq!(
        a.request(br#"{"op":"status"}"#).unwrap()["receipt_count"],
        0
    );
    a.on_restore_generation(0);
    assert!(a
        .provision(&g1, &c1, 1, DNS, pins(), Arc::new(vault::Host::default()))
        .is_err());
}

fn grant() -> Value {
    let tenant = "org_11111111111111111111111111111111";
    let mut v = json!({"signed_grant":{"tenant_id":tenant,"subject":"reader","grant_id":"grt_11111111111111111111111111111111","allowed_resources":["sample"],"max_cost_micro_units":10,"expires_at_unix":NOW,"allowed_action_kind":"read"},
        "action_request":{"tenant_id":tenant,"subject":"reader","action_id":"act_33333333333333333333333333333333","action_kind":"read","resource":"sample","requested_cost_micro_units":10,"data_class":"local_only"}});
    issue(&mut v);
    v
}
fn issue(v: &mut Value) {
    let g = &mut v["signed_grant"];
    g["issuer_sig_hex"] =
        hex::encode(key(2).sign(&grant_message(g.clone()).unwrap()).unwrap()).into()
}
fn sign(a: &ApplianceLifecycle, seq: u64, op: &str, mut v: Value, who: u8) -> Value {
    let msg = net::request_message(&a.live.as_ref().unwrap().nonce, seq, op, &v).unwrap();
    v["op"] = op.into();
    v["client_seq"] = seq.into();
    v["client_sig_hex"] = hex::encode(key(who).sign(&msg).unwrap()).into();
    v
}
fn rpc(a: &mut ApplianceLifecycle, v: &Value) -> Value {
    a.request(&serde_json::to_vec(v).unwrap()).unwrap()
}
fn send(a: &mut ApplianceLifecycle, op: &str, v: Value) -> Value {
    let v = sign(a, a.live.as_ref().unwrap().last_seq + 1, op, v, 1);
    rpc(a, &v)
}
#[test]
fn client_binding_and_replay() {
    let mut a = app();
    let valid = sign(&a, 1, "evaluate_grant", grant(), 1);
    let mut changed = valid.clone();
    changed["action_request"]["requested_cost_micro_units"] = 0.into();
    for bad in [
        changed,
        sign(&a, 1, "shutdown", json!({}), 2),
        sign(&a, 0, "shutdown", json!({}), 1),
        sign(&a, 2, "shutdown", json!({}), 1),
        sign(&app(), 1, "shutdown", json!({}), 1),
    ] {
        assert_eq!(rpc(&mut a, &bad)["reason"], "unauthorized_client");
    }
    assert_eq!(rpc(&mut a, &valid)["decision"], "allow");
    assert_eq!(rpc(&mut a, &valid)["reason"], "unauthorized_client");
    assert_eq!(a.live.as_ref().unwrap().ledger.count(), 1);
}
#[test]
fn local_reads_only() {
    let mut a = app();
    let mut eval = |v| send(&mut a, "evaluate_grant", v);
    let r = eval(grant());
    assert_eq!(r["decision"], "allow");
    assert!(r["receipt_entry"].get("tenant_id").is_none());
    assert_eq!(r["request_digest_hex"].as_str().unwrap().len(), 64);
    for kind in ["write", "delete", "execute", "credentialed_write", "other"] {
        let mut g = grant();
        g["action_request"]["action_kind"] = kind.into();
        g["signed_grant"]["expires_at_unix"] = 0.into();
        issue(&mut g);
        assert_eq!(eval(g)["reason"], "denied_no_durable_ledger");
    }
    let mut g = grant();
    g["signed_grant"]["allowed_action_kind"] = "write".into();
    issue(&mut g);
    assert_eq!(eval(g)["reason"], "denied_no_durable_ledger");
    for (k, v, reason) in [
        (
            "tenant_id",
            json!("org_22222222222222222222222222222222"),
            "TenantMismatch",
        ),
        ("subject", json!("other"), "SubjectMismatch"),
        ("resource", json!("other"), "ResourceNotAllowed"),
        (
            "requested_cost_micro_units",
            json!(11),
            "ExceedsApprovedCeiling",
        ),
        ("action_id", json!("bad"), "policy_denied"),
        ("data_class", json!("unknown"), "policy_denied"),
    ] {
        let mut g = grant();
        g["action_request"][k] = v;
        assert_eq!(eval(g)["reason"], reason)
    }
    let mut g = grant();
    g["signed_grant"]["expires_at_unix"] = (NOW - 1).into();
    assert_eq!(eval(g.clone())["reason"], "invalid_grant_signature");
    issue(&mut g);
    assert_eq!(eval(g)["reason"], "Expired");
}
#[test]
fn bounded_inference() {
    let mut a = app();
    assert_eq!(
        send(
            &mut a,
            "infer_local",
            json!({"data_class":"local_only","prompt_tokens":4})
        )["route"],
        "local"
    );
    let bad = sign(
        &a,
        2,
        "infer_local",
        json!({"data_class":"local_only","prompt_tokens":4097}),
        1,
    );
    assert!(a.request(&serde_json::to_vec(&bad).unwrap()).is_err());
    assert!(a.request(&vec![b' '; net::MAX_REQUEST_BYTES + 1]).is_err());
}
#[test]
fn drop_wipes_all_slots() {
    let mut a = ApplianceLifecycle::default();
    let (g, c) = sources(0);
    let store = Arc::new(vault::Host::default());
    let status = a.provision(&g, &c, 0, DNS, pins(), store.clone()).unwrap();
    assert_eq!(status["vault_signing_keys_isolated"], false);
    let slots = [
        VaultKeySlot::NodeReceipt,
        VaultKeySlot::LocalCheckpoint,
        VaultKeySlot::TlsLeaf,
    ];
    for slot in slots {
        assert!(store.sign_slot(slot, b"test").is_ok())
    }
    drop(a);
    for slot in slots {
        assert!(store.sign_slot(slot, b"test").is_err())
    }
}
#[test]
fn full_log_keeps_first_and_last() {
    let mut a = app();
    let g = grant();
    for seq in 1..=256 {
        let r = send(&mut a, "evaluate_grant", g.clone());
        assert_eq!(r["receipt_entry"]["seq"], seq);
    }
    assert_eq!(
        send(&mut a, "evaluate_grant", g)["reason"],
        "receipt_log_full"
    );
    let log = send(&mut a, "export_receipts", json!({}));
    assert_eq!(log["entries"].as_array().unwrap().len(), 256);
    assert_eq!(log["entries"][0]["seq"], 1);
    assert_eq!(
        log["entries"][255]["entry_hash"],
        log["checkpoint"]["head_hash"]
    );
    assert_eq!(
        log["checkpoint_scope"],
        "local_appliance_only_no_anti_rollback"
    );
}
#[test]
fn repeated_generation_cannot_reuse_seed() {
    let mut a = ApplianceLifecycle::default();
    let (mut gate, mut clock) = sources(0);
    a.provision(
        &gate,
        &clock,
        0,
        DNS,
        pins(),
        Arc::new(vault::Host::default()),
    )
    .unwrap();
    a.on_restore_generation(0);
    assert!(a
        .provision(
            &gate,
            &clock,
            0,
            DNS,
            pins(),
            Arc::new(vault::Host::default())
        )
        .is_err());
    a.on_restore_generation(1);
    Arc::get_mut(&mut gate).unwrap().on_restore_generation(1);
    Arc::get_mut(&mut clock).unwrap().invalidate_on_restore(1);
    assert!(a
        .provision(
            &gate,
            &clock,
            1,
            DNS,
            pins(),
            Arc::new(vault::Host::default())
        )
        .is_err());
}

#[test]
fn unsigned_rpc_cannot_mutate() {
    let mut a = app();
    for op in [
        "shutdown",
        "infer_local",
        "evaluate_grant",
        "export_receipts",
    ] {
        let r = a
            .request(&serde_json::to_vec(&json!({"op":op})).unwrap())
            .unwrap();
        assert_eq!(r["reason"], "unauthorized_client");
        assert!(r.get("shutting_down").is_none());
    }
    assert_eq!(a.live.as_ref().unwrap().ledger.count(), 0);
}

#[test]
fn rotation_preserves_pin_and_receipts() {
    use x509_cert::{der::Decode, Certificate};
    let ticks = Arc::new(AtomicU64::new(0));
    let clock = Arc::new(VerifiedClock::initialize(Source(ticks.clone()), Some(NOW)).unwrap());
    let mut a = ApplianceLifecycle::default();
    let (gate, _) = sources(0);
    let initial = a
        .provision(
            &gate,
            &clock,
            0,
            DNS,
            pins(),
            Arc::new(vault::Host::default()),
        )
        .unwrap();
    a.reseed_after_provision(&mut Entropy).unwrap();
    send(&mut a, "evaluate_grant", grant());
    let cert = |v: &Value| {
        Certificate::from_der(&hex::decode(v["tls_cert_der_hex"].as_str().unwrap()).unwrap())
            .unwrap()
            .tbs_certificate
    };
    let before = cert(&initial);
    assert_eq!(
        before.validity.not_after.to_unix_duration().as_secs(),
        NOW + 86400
    );
    let live = a.live.as_mut().unwrap();
    let old_config = live.config.clone();
    ticks.store((86400 - 300) * 1_000_000_000, Ordering::SeqCst);
    live.maybe_rotate_tls_cert().unwrap();
    assert!(Arc::ptr_eq(&old_config, &live.config));
    ticks.store((86400 - 299) * 1_000_000_000, Ordering::SeqCst);
    live.maybe_rotate_tls_cert().unwrap();
    assert!(!Arc::ptr_eq(&old_config, &live.config));
    let status = rpc(&mut a, &json!({"op":"status"}));
    let after = cert(&status);
    assert_eq!(
        before.subject_public_key_info,
        after.subject_public_key_info
    );
    assert_eq!(
        initial["tls_spki_sha256_hex"],
        status["tls_spki_sha256_hex"]
    );
    assert_ne!(before.serial_number, after.serial_number);
    assert_eq!(
        after.validity.not_after.to_unix_duration().as_secs(),
        NOW + 86400 - 299 + 86400
    );
    assert_eq!(status["cert_expires_at_unix"], NOW + 86400 - 299 + 86400);
    assert_eq!(status["receipt_count"], 1);
}

#[test]
fn post_provision_reseed_is_required_and_failure_revokes_output() {
    struct Bad;
    impl RawEntropySource for Bad {
        fn fill_raw(&mut self, _: &mut [u8]) -> Result<EntropySourceKind, HalError> {
            Err(HalError::EntropyUnavailable)
        }
    }
    let mut a = app();
    assert!(!a.live.as_ref().unwrap().reseeded);
    a.reseed_after_provision(&mut Entropy).unwrap();
    assert!(a.live.as_ref().unwrap().reseeded);
    assert!(a.reseed_after_provision(&mut Bad).is_err());
    let live = a.live.as_ref().unwrap();
    assert!(!live.reseeded);
    assert!(live.gate.fill_bytes(&mut [0; 32]).is_err());
}
