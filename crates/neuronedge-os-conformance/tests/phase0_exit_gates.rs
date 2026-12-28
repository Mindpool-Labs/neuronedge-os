//! Observable Phase 0 checks.
#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![allow(clippy::unwrap_used, clippy::expect_used)]
use neuronedge_os_conformance::*;
#[test]
fn gate1_published_vectors() {
    for source in [
        include_str!("../../neuronedge-os-types/src/lib.rs"),
        include_str!("../../neuronedge-os-crypto-traits/src/lib.rs"),
        include_str!("../../neuronedge-os-policy/src/lib.rs"),
        include_str!("../../neuronedge-os-receipts/src/lib.rs"),
        include_str!("../../neuronedge-os-oips/src/lib.rs"),
    ] {
        assert!(source.lines().any(|line| line.trim() == "#![no_std]"));
    }
    verify_oags().unwrap();
    verify_oips().unwrap();
}
use ipc::*;
use neuronedge_os_crypto_fips::{FipsEd25519Verifier, FipsHasher};
use neuronedge_os_crypto_traits::Hasher;
use neuronedge_os_types::*;
use serde_json::{json, Value};
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::Arc,
};
use task_runtime_core::{
    base64::url_encode,
    ed25519::{Signer, SigningKey},
};
use task_runtime_runtime::HardwareKeySubmission;
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::UnixStream,
};

use aws_lc_rs::{
    rand::SystemRandom,
    signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING},
};
use neuronedge_os_crypto_fips::{startup_self_test, tls::*};
use neuronedge_os_crypto_traits::SecretBytes;
use neuronedge_osd::*;
use std::os::unix::fs::MetadataExt;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use task_runtime_adapters::{
    capabilities::Capabilities,
    reference::*,
    traits::{ActionAdapter, DispatchError, DispatchResult, ResolvedAction, Secret, TrustedTime},
};
use task_runtime_core::{
    reason::ReasonCode,
    records::{action_intent::ActionIntent, action_receipt::OutcomeState},
};
use task_runtime_runtime::{
    config::ApprovalScopeConfig, runtime::Runtime, statelock::StateDirLock, *,
};
fn public(n: u8) -> [u8; 32] {
    SigningKey::from_bytes(&[n; 32]).verifying_key().to_bytes()
}
enum Key {
    Ed(u8),
    Ec(EcdsaKeyPair),
}
impl Key {
    fn new(ec: bool, n: u8) -> Self {
        if ec {
            Self::Ec(EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING).unwrap())
        } else {
            Self::Ed(n)
        }
    }
    fn enrollment(&self, name: &str, owner: &str, role: Role) -> (String, EnrolledHardwareKey) {
        let (algorithm, public_key) = match self {
            Self::Ed(n) => (HardwareKeyAlgorithm::Ed25519, public(*n).to_vec()),
            Self::Ec(k) => (
                HardwareKeyAlgorithm::Es256,
                k.public_key().as_ref().to_vec(),
            ),
        };
        (
            name.into(),
            EnrolledHardwareKey {
                credential_id: name.into(),
                owner_subject: owner.into(),
                algorithm,
                public_key,
                allowed_roles: [role].into(),
            },
        )
    }
    fn assertion(&self, id: &str, c: [u8; 32], count: u32) -> HardwareKeySubmission {
        let client_data_json=serde_json::to_vec(&json!({"type":"webauthn.get","origin":"https://runtime.example","challenge":url_encode(&c)})).unwrap();
        let mut authenticator_data = FipsHasher.sha256(b"runtime.example").to_vec();
        authenticator_data.push(5);
        authenticator_data.extend(count.to_be_bytes());
        let signed = [
            authenticator_data.as_slice(),
            &FipsHasher.sha256(&client_data_json),
        ]
        .concat();
        let signature = match self {
            Self::Ed(n) => SigningKey::from_bytes(&[*n; 32])
                .sign(&signed)
                .to_bytes()
                .to_vec(),
            Self::Ec(k) => k
                .sign(&SystemRandom::new(), &signed)
                .unwrap()
                .as_ref()
                .to_vec(),
        };
        HardwareKeySubmission {
            credential_id: id.into(),
            authenticator_data,
            client_data_json,
            signature,
        }
    }
}
fn private(path: &Path, bytes: &[u8]) {
    fs::write(path, bytes).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap()
}

fn uid(root: &Path) -> u32 {
    fs::metadata(root.join("writer")).unwrap().uid()
}
fn config(root: &Path, approver: &Key, pack: Option<CapabilityPackManifest>) {
    fs::set_permissions(root, fs::Permissions::from_mode(0o700)).unwrap();
    if !root.join("role-map.toml").exists() {
        private(&root.join("role-map.toml"), b"entries=[]\n");
    }
    let packs: Vec<_> = pack.into_iter().map(|m| {
        private(&root.join("artifact"), b"artifact");
        json!({"pack_id":m.pack_id().as_str(),"version":m.version(),"abi_major":m.abi_version().major,
        "abi_minor":m.abi_version().minor,"risk_class":"side_effecting","binary_sha256":m.binary_sha256().to_oags_string(),
        "signer_key_id":m.signer_key_id(),"signature_hex":m.ed25519_sig_hex(),"artifact":root.join("artifact"),
        "entitled":true,"console_enabled":true,"local_allowed":true})
    }).collect();
    let key = approver
        .enrollment("approve", "local:operator-4", Role::Approver)
        .1;
    let alg = match key.algorithm {
        HardwareKeyAlgorithm::Ed25519 => "ed25519",
        HardwareKeyAlgorithm::Es256 => "es256",
    };
    for (name, n) in [("writer", 30), ("checkpoint", 31)] {
        private(&root.join(name), &[n; 32]);
    }
    let read_paths = if cfg!(target_os = "linux") {
        vec!["/proc/sys/kernel/random"]
    } else {
        vec![]
    };
    #[cfg(target_os = "linux")]
    let groups: Vec<u32> = fs::read_to_string("/proc/self/status")
        .unwrap()
        .lines()
        .find_map(|line| line.strip_prefix("Groups:"))
        .unwrap()
        .split_whitespace()
        .map(|g| g.parse().unwrap())
        .collect();
    #[cfg(not(target_os = "linux"))]
    let groups: Vec<u32> = vec![];
    let settings = json!({
    "supplementary_gids":groups,
    "packs":packs,"state_dir":root.join("state"),"checkpoint_path":root.join("anchor"),"sources_dir":root,
    "writer_seed":root.join("writer"),"checkpoint_seed":root.join("checkpoint"),
    "writer_key_id":"writer","checkpoint_key_id":"checkpoint",
    "expected_uid":uid(root),"expected_gid":fs::metadata(root.join("writer")).unwrap().gid(),"read_only_paths":read_paths,"read_write_paths":[root],
    "rp_id":"runtime.example","expected_origin":"https://runtime.example","pack_roots":{"customer":hex::encode(public(7))},
    "hardware_keys":[{"credential_id":"issue","owner_subject":"local:issuer","algorithm":"ed25519","public_key_hex":hex::encode(public(8)),"allowed_roles":["issuer"]},
    {"credential_id":"approve","owner_subject":"local:operator-4","algorithm":alg,"public_key_hex":hex::encode(key.public_key),"allowed_roles":["approver","runtime_administrator"]}],
    "approval_scopes":{uid(root).to_string():{"methods":["merge"],"targets":["https://changes.example.com/group/project/42"]}}
    });
    private(
        &root.join("config"),
        &serde_json::to_vec(&settings).unwrap(),
    );
}
fn manifest(major: u16, bad: bool) -> CapabilityPackManifest {
    let build = |sig| {
        CapabilityPackManifest::new(
            CapabilityPackId::parse("cap-1-a").unwrap(),
            "1.0.0".into(),
            CapabilityAbiVersion { major, minor: 0 },
            CapabilityRiskClass::SideEffecting,
            Sha256Digest::from_bytes(FipsHasher.sha256(b"artifact")),
            "customer".into(),
            sig,
        )
        .unwrap()
    };
    let mut sig = SigningKey::from_bytes(&[7; 32])
        .sign(&build("00".repeat(64)).signing_bytes().unwrap())
        .to_bytes();
    if bad {
        sig[0] ^= 1
    }
    build(hex::encode(sig))
}
async fn wire(path: &Path, bytes: Vec<u8>) -> DaemonResponse {
    let mut client = UnixStream::connect(path).await.unwrap();
    client.write_all(&bytes).await.unwrap();
    let mut response = vec![];
    BufReader::new(client)
        .read_until(b'\n', &mut response)
        .await
        .unwrap();
    clean(&response);
    serde_json::from_slice(&response).unwrap()
}
async fn request(path: &Path, r: DaemonRequest) -> DaemonResponse {
    let mut bytes = serde_json::to_vec(&r).unwrap();
    bytes.push(b'\n');
    wire(path, bytes).await
}

// Serialize spawning with the broker test runner. The daemon audits its
// descriptors before opening a socket. Dispatch itself remains concurrent.
static CHILD_START: std::sync::Mutex<()> = std::sync::Mutex::new(());
struct Daemon(std::process::Child);
impl Drop for Daemon {
    fn drop(&mut self) {
        drop(self.0.stdin.take());
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while matches!(self.0.try_wait(), Ok(None)) {
            if std::time::Instant::now() >= deadline {
                let _ = self.0.kill();
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        let status = self.0.wait();
        if !std::thread::panicking() {
            assert!(status.unwrap().success())
        }
    }
}
fn launch(root: &Path) -> Option<Arc<Daemon>> {
    use std::{
        io::BufRead,
        process::{Command, Stdio},
    };
    let guard = CHILD_START.lock().unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_neuronedge-os-conformance"))
        .current_dir(root)
        .arg("--fixture-daemon")
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let stdout = child.stdout.take().unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut line = String::new();
        let result = std::io::BufReader::new(stdout)
            .read_line(&mut line)
            .map(|_| line);
        let _ = tx.send(result);
    });
    let ready = rx.recv_timeout(std::time::Duration::from_secs(15));
    if ready.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    drop(guard);
    let line = ready.expect("daemon readiness timeout").unwrap();
    if line.is_empty() {
        let error = child.wait_with_output().unwrap();
        assert!(!error.status.success());
        clean(&error.stderr);
        assert_eq!(
            String::from_utf8(error.stderr).unwrap().trim(),
            "Error: Denied"
        );
        return None;
    }
    assert_eq!(line, "ready\n");
    Some(Arc::new(Daemon(child)))
}
async fn ipc(_daemon: Arc<Daemon>, root: &Path, r: DaemonRequest) -> DaemonResponse {
    tokio::time::timeout(
        std::time::Duration::from_secs(10),
        request(&root.join("ipc"), r),
    )
    .await
    .unwrap()
}
fn clean(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    for value in [
        "NE_SYNTHETIC_PREVIEW",
        "NE_SECRET_REF_",
        "conformance-canary",
        env!("CARGO_MANIFEST_DIR"),
        concat!("/", "Users", "/"),
        concat!("/", "home", "/"),
    ] {
        assert!(!text.contains(value), "unsafe public output")
    }
}

fn daemon(root: &Path, key: &Key) -> Arc<Daemon> {
    config(root, key, None);
    launch(root).unwrap()
}
#[test]
fn gate1_signed_pack_abi() {
    for (major, bad) in [(1, false), (2, false), (1, true)] {
        let dir = tempfile::tempdir().unwrap();
        config(dir.path(), &Key::Ed(9), Some(manifest(major, bad)));
        assert_eq!(launch(dir.path()).is_some(), major == 1 && !bad);
    }
}
#[tokio::test]
async fn gate5_side_effecting_pack() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let key = Key::Ed(9);
    config(root, &key, Some(manifest(1, false)));
    let d = launch(root).unwrap();
    private(
        &root.join("role-map.toml"),
        format!(
            "[[entries]]\nuid={}\nroles=[\"runtime_administrator\"]\nperson_subject=\"local:operator-4\"\n",
            uid(root)
        )
        .as_bytes(),
    );
    let DaemonResponse::Ok {
        payload: ResponsePayload::Status(status),
    } = ipc(d.clone(), root, DaemonRequest::Status {}).await
    else {
        unreachable!()
    };
    assert!(!status.ledger_id.is_empty());
    let DaemonResponse::Ok {
        payload: ResponsePayload::CapabilityChallenge { challenge, .. },
    } = ipc(
        d.clone(),
        root,
        DaemonRequest::CapabilityChallenge {
            pack_id: "cap-1-a".into(),
        },
    )
    .await
    else {
        unreachable!()
    };
    let c = task_runtime_core::base64::url_decode(&challenge)
        .unwrap()
        .try_into()
        .unwrap();
    let enable = |hardware_assertion| DaemonRequest::CapabilityEnable {
        pack_id: "cap-1-a".into(),
        hardware_assertion,
    };
    assert!(matches!(
        ipc(d.clone(), root, enable(None)).await,
        DaemonResponse::Err { .. }
    ));
    let proof = key.assertion("approve", c, 1);
    assert!(
        matches!(ipc(d.clone(),root,enable(Some(proof.clone()))).await,DaemonResponse::Ok{payload:ResponsePayload::CapabilityUpdated(pack)} if pack.enabled)
    );
    assert!(matches!(
        ipc(
            d.clone(),
            root,
            DaemonRequest::CapabilityDisable {
                pack_id: "cap-1-a".into()
            }
        )
        .await,
        DaemonResponse::Ok { .. }
    ));
    assert!(matches!(
        ipc(d, root, enable(Some(proof))).await,
        DaemonResponse::Err { .. }
    ));
}
#[tokio::test]
async fn gate8_public_status() {
    let dir = tempfile::tempdir().unwrap();
    let d = daemon(dir.path(), &Key::Ed(9));
    private(
        &dir.path().join("role-map.toml"),
        format!(
            "[[entries]]\nuid={}\nroles=[\"audit_consumer\"]\n",
            uid(dir.path())
        )
        .as_bytes(),
    );
    let DaemonResponse::Ok {
        payload: ResponsePayload::Status(s),
    } = ipc(d, dir.path(), DaemonRequest::Status {}).await
    else {
        unreachable!()
    };
    assert!(s.untrusted_tool_launch_disabled);
    assert_eq!(
        (s.caller_uid, s.daemon_uid),
        (uid(dir.path()), uid(dir.path()))
    );
    #[cfg(target_os = "macos")]
    assert!(!s.live_credentials_permitted);
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    assert!(s.landlock_active && s.seccomp_active);
    assert_eq!(s.fips_label, startup_self_test(policy()).unwrap().label());
    assert_eq!(s.fips_active, cfg!(feature = "fips"));
    assert_eq!(s.compiled_with_fips_feature, cfg!(feature = "fips"));
}
#[tokio::test]
async fn gate6_confinement() {
    use neuronedge_os_sandbox::*;
    assert_eq!(
        launch_untrusted_tool("tool", &[]),
        Err(SandboxError::UntrustedToolLaunchDisabledInPhase0)
    );
    let dir = tempfile::tempdir().unwrap();
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    {
        config(dir.path(), &Key::Ed(9), None);
        assert!(
            std::process::Command::new(env!("CARGO_BIN_EXE_neuronedge-os-conformance"))
                .current_dir(dir.path())
                .arg("--probe-fd")
                .status()
                .unwrap()
                .success()
        );
    }
    let d = daemon(dir.path(), &Key::Ed(9));
    private(
        &dir.path().join("role-map.toml"),
        format!(
            "[[entries]]\nuid={}\nroles=[\"audit_consumer\"]\n",
            uid(dir.path())
        )
        .as_bytes(),
    );
    assert!(
        matches!(ipc(d.clone(),dir.path(),DaemonRequest::LaunchUntrustedTool{command:"tool".into(),args:vec![]}).await,DaemonResponse::Err{code,..} if code=="untrusted_tool_launch_disabled_in_phase0")
    );
    #[cfg(target_os = "macos")]
    {
        let report = apply_daemon_confinement(&ConfinementPolicy {
            allowed_fds: (0..4096).collect(),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(
            validate_credential_mode(report.posture(), CredentialMode::Live),
            Err(SandboxError::LiveCredentialsRefusedOnMacOsPreview)
        );
        assert_eq!(
            neuronedge_os_egress::SecretVault::default()
                .issue_live_placeholder(
                    &report,
                    egress::meta(),
                    SecretBytes::new(b"conformance-canary".to_vec()),
                    &neuronedge_os_crypto_fips::FipsCsprng
                )
                .unwrap_err(),
            neuronedge_os_egress::EgressError::LiveCredentialsNotPermitted
        );
    }
}
use task_runtime_adapters::{
    config::{MergeChangeConfig, PlacementConfig},
    fakes::{
        inference::FakeInference,
        target::{FakeTarget, Script},
        workspace::ScriptedWorkspace,
    },
    reference::{placement_static::StaticPlacement, policy::FilePolicySource},
    traits::PolicySource,
};
use task_runtime_core::{
    digest::Digest, ids::Id, instant::Instant, profile::*, records::admission::ComponentIdentity,
    roles::Role,
};
use task_runtime_runtime::{
    config::RuntimeConfig,
    runtime::{Adapters, Principal},
};
use task_runtime_store::{DecisionRequest, IdempotencyScope, Peer, Store};
const ORG: &str = "org_00000000000000000000000000000001";
const PROFILE_ID: &str = "prof_00000000000000000000000000000001";
const TARGET: &str = "https://changes.example.com/group/project/42";
fn id(s: &str) -> Id {
    Id::parse(s).unwrap()
}
fn fixture(name: &str) -> PathBuf {
    std::env::var_os("TASK_RUNTIME_FIXTURES")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../task-runtime/fixtures")
        })
        .join(name)
}

fn prepare(root: &Path, store: &Store, now: Instant) {
    fs::set_permissions(root, fs::Permissions::from_mode(0o700)).unwrap();
    let profiles = root.join("profiles").join(PROFILE_ID);
    fs::create_dir_all(&profiles).unwrap();
    fs::set_permissions(root.join("profiles"), fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(&profiles, fs::Permissions::from_mode(0o700)).unwrap();
    // This administrator-accepted profile must cover the daemon's real clock.
    let mut document: Value =
        serde_json::from_slice(&fs::read(fixture("profiles/conformance-process-1.json")).unwrap())
            .unwrap();
    document["valid_from"] = json!(now.to_string());
    document["expires_at"] = json!(now.plus_seconds(86400).to_string());
    let profile = serde_json::from_value(document.clone()).unwrap();
    document["profile_digest"] = json!(profile_digest(&profile).unwrap().to_string());
    let bytes = serde_json::to_vec(&document).unwrap();
    private(&profiles.join("1.0.0.json"), &bytes);
    let profile = parse_profile(&bytes, now).unwrap();
    let trust = fs::read(fixture("trust/reference-1.json")).unwrap();
    private(&root.join("trust.json"), &trust);
    let trust = load_trust_source(&trust).unwrap();
    let actor = "local:operator-3".to_string();
    let decision = decide_acceptance(
        &profile,
        Some(&trust),
        ProvenanceDecision::AdministratorAccepted {
            principal: actor.clone(),
        },
        None,
        None,
        now,
        id("acc_00000000000000000000000000000001"),
    )
    .unwrap();
    let method = "AcceptExecutionProfile";
    store
        .accept_profile(&DecisionRequest {
            profile,
            decision,
            expected_version: None,
            scope: IdempotencyScope {
                org_id: id(ORG),
                method: method.into(),
                principal: "uid:1003".into(),
            },
            key: "accept".into(),
            request_digest: Digest::sha256(b"accept"),
            peer: Peer {
                uid: 1003,
                role: Some(Role::ProfileAdministrator),
                method: method.into(),
            },
            actor,
            now,
        })
        .unwrap();
    let policies = root.join("policies");
    fs::create_dir(&policies).unwrap();
    fs::set_permissions(&policies, fs::Permissions::from_mode(0o700)).unwrap();
    private(
        &policies.join(format!("{ORG}.json")),
        &fs::read(fixture("config/policy-change-review-1.json")).unwrap(),
    );
    for name in ["observations.json", "revocation.json"] {
        private(
            &root.join(name),
            &fs::read(fixture(&format!("config/{name}"))).unwrap(),
        );
    }
    private(
        &root.join("lifecycle.json"),
        br#"{"status_ref":"lifecycle/1","generation":4,"compatible":true,"drain_requested":false}"#,
    );
    private(
        &root.join("role-map.toml"),
        format!(
            r#"
[[entries]]
uid = 90001
roles = ["issuer"]
person_subject = "local:operator-1"
org_ids = ["{ORG}"]
[[entries]]
uid = 90002
roles = ["issuer"]
person_subject = "local:issuer"
org_ids = ["{ORG}"]
[[entries]]
uid = {}
roles = ["approver","audit_consumer"]
person_subject = "local:operator-4"
org_ids = ["{ORG}"]
"#,
            uid(root)
        )
        .as_bytes(),
    );

    let mut observations: Value =
        serde_json::from_slice(&fs::read(root.join("observations.json")).unwrap()).unwrap();
    observations[0]["subject"] = json!(trusted_time::system_boot_generation().unwrap().to_string());
    for field in ["observed_at", "valid_from"] {
        observations[0][field] = json!(now.to_string())
    }
    observations[0]["valid_until"] = json!(now.plus_seconds(3600).to_string());
    private(
        &root.join("observations.json"),
        &serde_json::to_vec(&observations).unwrap(),
    );
}
fn task_id(n: u32) -> Id {
    id(&format!("task_{n:032x}"))
}

/// A context reference identifier for the test number `n` and the slot `k` of the input.
fn context_id(n: u32, slot: u32) -> Id {
    id(&format!("ctx_{:032x}", n * 10 + slot))
}

/// The input bytes of the change review, bound to the task and its context identifiers.
fn input_bytes(n: u32) -> Vec<u8> {
    let mut value: Value = serde_json::from_slice(
        &fs::read(fixture("workflows/change-review-input.json")).expect("the input fixture exists"),
    )
    .expect("the input fixture is JSON");
    for (member, slot) in [("diff_ref", 1), ("policy_ref", 2)] {
        value[member]["task_id"] = json!(task_id(n).as_str());
        value[member]["context_ref_id"] = json!(context_id(n, slot).as_str());
    }
    serde_json::to_vec(&value).expect("the input serializes")
}
fn create_request(n: u32) -> task_runtime_runtime::tasks::CreateTaskRequest {
    task_runtime_runtime::tasks::CreateTaskRequest {
        task_id: task_id(n),
        org_id: id(ORG),
        workflow_id: "change-review".to_owned(),
        workflow_version: 1,
        input: input_bytes(n),
        context_refs: Vec::new(),
        trigger_kind: task_runtime_core::records::task_run::TriggerKind::Person,
        trigger_ref: "person:operator-1".to_owned(),
        retention_class: "default".to_owned(),
        external_refs: Vec::new(),
    }
}
fn grant_request(n: u32, grant_seq: u32) -> task_runtime_runtime::tasks::GrantRequest {
    use task_runtime_core::records::grant::{BudgetValue, BudgetValues, Delegation};
    let start = now();
    task_runtime_runtime::tasks::GrantRequest {
        grant_id: id(&format!("grt_{:032x}", 0x100 + grant_seq)),
        grant_version: 1,
        org_unit_id: None,
        org_id: id(ORG),
        task_id: task_id(n),
        subject: "local:operator-1".to_owned(),
        audience: "merge_change".to_owned(),
        actions: vec!["merge".to_owned()],
        targets: vec![TARGET.to_owned()],
        context_limits: Vec::new(),
        budget_limits: BudgetValues::new(vec![
            BudgetValue {
                unit: "operations".to_owned(),
                amount: 1,
            },
            BudgetValue {
                unit: "tokens".to_owned(),
                amount: 1000,
            },
        ])
        .expect("the budget values are unique"),
        required_approval_class: "required".to_owned(),
        not_before: start,
        expires_at: start.plus_seconds(3600),
        delegation: Delegation::None,
    }
}
fn boot_instance() -> InstanceIdentity {
    let component = |id: &str| ComponentIdentity {
        id: id.to_owned(),
        version: "1.0.0".to_owned(),
        digest: Digest::sha256(id.as_bytes()),
    };
    InstanceIdentity {
        host_subject: "host-a".to_owned(),
        workspace_subject: "workspace-a".to_owned(),
        boot_generation: trusted_time::system_boot_generation().unwrap(),
        configuration_generation: 1,
        runtime_identity: component("runtime-a"),
        model_identity: None,
        adapter_identities: vec![component("adapter-a")],
    }
}

#[derive(Debug)]
struct Endpoint {
    server: TestServer,
    roots: rustls::RootCertStore,
    pin: [u8; 32],
    requests: AtomicUsize,
}
impl Endpoint {
    async fn new() -> Self {
        let id = rcgen::generate_simple_self_signed(vec!["example.org".into()]).unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(id.cert.der().clone()).unwrap();
        let server = TestServer::bind(
            id.cert.der().clone(),
            &SecretBytes::new(id.key_pair.serialize_der()),
        )
        .await
        .unwrap();
        Self {
            server,
            roots,
            pin: FipsHasher.sha256(&id.key_pair.public_key_der()),
            requests: AtomicUsize::new(0),
        }
    }
    fn client(&self, pin: [u8; 32]) -> rustls::ClientConfig {
        client_config(
            policy(),
            self.roots.clone(),
            SpkiPinSet::new(vec![pin]).unwrap(),
        )
        .unwrap()
    }
    async fn exchange(&self, response: Option<&[u8]>) -> std::io::Result<Vec<u8>> {
        use tokio::io::AsyncReadExt;
        let client = async {
            let mut stream = self.server.connect(self.client(self.pin)).await?;
            stream
                .write_all(
                    b"POST /send HTTP/1.1\r\nHost: example.org\r\nContent-Length: 2\r\n\r\n{}",
                )
                .await?;
            let mut reply = Vec::new();
            stream.read_to_end(&mut reply).await?;
            Ok(reply)
        };
        let (served, reply) = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            tokio::join!(self.server.serve(response), client)
        })
        .await
        .unwrap();
        served.unwrap();
        self.requests.fetch_add(1, SeqCst);
        reply
    }
}
const OK: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}";
#[tokio::test]
async fn gate2_posture_pins_and_tls13_only() {
    let status = startup_self_test(policy()).unwrap();
    assert!(status.label().contains("not CMVP-validated"));
    assert_eq!(status.fips_active, cfg!(feature = "fips"));
    if cfg!(feature = "fips") {
        assert!(status.label().contains("FIPS-capable via mindpool-fips"))
    }
    let e = Endpoint::new().await;
    assert_eq!(e.exchange(Some(OK)).await.unwrap(), OK);
    let (server, client) = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        tokio::join!(
            e.server.serve(Some(OK)),
            e.server.connect(e.client([0; 32]))
        )
    })
    .await
    .unwrap();
    assert!(server.is_err());
    let error = client.unwrap_err();
    assert!(matches!(
        error
            .get_ref()
            .and_then(|e| e.downcast_ref::<rustls::Error>()),
        Some(rustls::Error::InvalidCertificate(
            rustls::CertificateError::ApplicationVerificationFailure
        ))
    ));
    let mut client =
        rustls::ClientConnection::new(Arc::new(e.client(e.pin)), "example.org".try_into().unwrap())
            .unwrap();
    let mut hello = vec![];
    client.write_tls(&mut hello).unwrap();
    // supported_versions contains exactly one version, 0x0304.
    assert!(hello.windows(7).any(|w| w == [0, 43, 0, 3, 2, 3, 4]));
}

struct Target {
    inner: Arc<FakeTarget>,
    endpoint: Endpoint,
    shift: AtomicUsize,
}
#[async_trait::async_trait]
impl ActionAdapter for Target {
    fn id(&self) -> &str {
        ActionAdapter::id(&*self.inner)
    }
    fn version(&self) -> &str {
        self.inner.version()
    }
    fn capabilities(&self) -> Capabilities {
        ActionAdapter::capabilities(&*self.inner)
    }
    fn resolve(&self, raw: &Value) -> Result<ResolvedAction, ReasonCode> {
        let mut action = self.inner.resolve(raw)?;
        match self.shift.load(SeqCst) {
            1 => action.normalized_target.push('3'),
            2 => {
                action.parameters.insert("note".into(), json!("changed"));
            }
            _ => {}
        }
        Ok(action)
    }
    async fn dispatch(
        &self,
        resolved: &ResolvedAction,
        operation: &Id,
        attempt: &Id,
        secret: &Secret,
    ) -> Result<DispatchResult, DispatchError> {
        let response = (self.shift.load(SeqCst) != 3).then_some(OK);
        match self.endpoint.exchange(response).await {
            Ok(bytes) if bytes == OK => {
                self.inner
                    .dispatch(resolved, operation, attempt, secret)
                    .await
            }
            _ => Err(DispatchError::Transport),
        }
    }
}
// Keep the credential out of all files, including the SQLite backup.
#[derive(Default)]
struct Credentials(AtomicUsize);
#[async_trait::async_trait]
impl task_runtime_adapters::traits::SecretSource for Credentials {
    fn capabilities(&self) -> Capabilities {
        Capabilities::of(&[task_runtime_adapters::capabilities::Capability::SecretResolve])
    }
    async fn available(&self, name: &str) -> Result<bool, ReasonCode> {
        Ok(matches!(name, "merge-change-token" | "inference-token"))
    }
    async fn resolve(&self, name: &str) -> Result<Secret, ReasonCode> {
        if !self.available(name).await? {
            return Err(ReasonCode::DependencyUnavailable);
        }
        self.0.fetch_add(1, SeqCst);
        Ok(Secret::new(b"conformance-canary".to_vec()))
    }
}

struct World {
    credentials: Arc<Credentials>,
    dir: tempfile::TempDir,
    target: Arc<Target>,
    org: bool,
    issuer: Key,
    clock: Arc<trusted_time::SystemTrustedTime>,
    approver: Key,
}
fn now() -> Instant {
    trusted_time::SystemTrustedTime::new(1000)
        .unwrap()
        .now()
        .unwrap()
        .instant
}
impl World {
    async fn new(ec: bool) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let approver = Key::new(ec, 9);
        let issuer = Key::new(ec, 8);
        drop(daemon(dir.path(), &approver));
        let inner = Arc::new(
            FakeTarget::new(
                MergeChangeConfig {
                    origin: task_runtime_adapters::transport::Origin::parse(
                        "https://changes.example.com",
                    )
                    .unwrap(),
                    merge_methods: vec!["merge".into(), "squash".into()],
                    timeout_ms: 10000,
                    credential_ref: "merge-change-token".into(),
                },
                Script::Accept,
            )
            .unwrap(),
        );
        let target = Arc::new(Target {
            inner,
            endpoint: Endpoint::new().await,
            shift: AtomicUsize::new(0),
        });
        let w = Self {
            credentials: Arc::default(),
            dir,
            target,
            issuer,
            approver,
            org: false,
            clock: Arc::new(trusted_time::SystemTrustedTime::new(1000).unwrap()),
        };
        prepare(w.dir.path(), &w.store(), now());
        w
    }
    fn store(&self) -> Store {
        Store::open(
            &self.dir.path().join("state/store.db"),
            task_runtime_store::OpenOptions {
                busy_timeout_ms: 2000,
                new_epoch: ids::mint("db").unwrap(),
            },
        )
        .unwrap()
    }
    fn runtime(&self) -> Runtime {
        let root = self.dir.path();
        let state = root.join("state");
        let lock = StateDirLock::acquire(&state).unwrap();
        let sink = FileExternalCheckpointSink::open_existing(
            root.join("anchor"),
            &state,
            "checkpoint".into(),
            SecretBytes::new(vec![31; 32]),
        )
        .unwrap();
        let strict = NeuronEdgeOsStrictConfig::new(
            "runtime.example".into(),
            "https://runtime.example".into(),
            [
                self.issuer
                    .enrollment("issue", "local:issuer", Role::Issuer),
                self.approver
                    .enrollment("approve", "local:operator-4", Role::Approver),
            ]
            .into(),
            Arc::new(sink),
            "writer".into(),
            SecretBytes::new(vec![30; 32]),
            "checkpoint".into(),
            public(31),
        );
        let cfg = RuntimeConfig {
            pinned_sim_actuators: Default::default(),
            audit_storage_guard: None,
            motion_activation_gate: None,
            authority_hardening: AuthorityHardening::NeuronEdgeOsStrict(strict),
            state_dir: state,
            harness_command: vec!["test-harness".into()],
            workflows: vec![serde_json::from_slice(
                &fs::read(fixture("workflows/change-review-1.json")).unwrap(),
            )
            .unwrap()],
            workflow_profiles: [("change-review".into(), (id(PROFILE_ID), "1.0.0".into()))].into(),
            max_approval_lifetime_seconds: 300,
            max_action_lifetime_seconds: 600,
            inference_credential_ref: "inference-token".into(),
            action_credential_refs: [("merge_change".into(), "merge-change-token".into())].into(),
            evidence_signing_keys: Default::default(),
            evidence_export_dir: None,
            approval_scopes: [(
                uid(root),
                ApprovalScopeConfig {
                    methods: vec!["merge".into()],
                    targets: vec![TARGET.into()],
                },
            )]
            .into(),
            bridge_max_line_bytes: MAX_IPC_FRAME_BYTES,
            inference_message_overhead_units: 0,
        };
        let mut adapters = Adapters {
            identity: Arc::new(identity::FileIdentitySource {
                path: root.join("role-map.toml"),
            }),
            policy: Arc::new(FilePolicySource {
                dir: root.join("policies"),
            }),
            revocation: Arc::new(revocation::FileRevocationSource {
                path: root.join("revocation.json"),
            }),
            secrets: self.credentials.clone(),
            profile_source: Arc::new(profile_source::FileProfileSource {
                profiles_dir: root.join("profiles"),
                trust_path: root.join("trust.json"),
            }),
            lifecycle: Arc::new(
                task_runtime_adapters::reference::lifecycle::FileLifecycleStatus {
                    path: root.join("lifecycle.json"),
                },
            ),
            time: self.clock.clone(),
            workspace: Arc::new(ScriptedWorkspace::new(boot_instance(), vec![])),
            observations: Arc::new(observations::FileObservationSource {
                path: root.join("observations.json"),
            }),
            placement: Arc::new(StaticPlacement::new(PlacementConfig {
                endpoint_ref: "inference/local-1".into(),
                model_ref: "model/local-1".into(),
                placement_source_revision: "1".into(),
            })),
            inference: Arc::new(FakeInference::new(
                "inference/local-1",
                "answered",
                3,
                4,
                false,
            )),
            actions: Default::default(),
            target_status: Default::default(),
        };
        adapters
            .actions
            .insert("merge_change".into(), self.target.clone());
        adapters
            .target_status
            .insert("merge_change".into(), self.target.inner.clone());
        Runtime::new(self.store(), adapters, cfg, lock).unwrap()
    }
    fn sent(&self) -> usize {
        let count = self.target.endpoint.requests.load(SeqCst);
        assert_eq!(
            self.credentials.0.load(SeqCst),
            count,
            "unexpected credential resolution"
        );
        count
    }
    async fn approved(&self, coordinated: bool, socket: bool) -> (Option<Runtime>, ActionIntent) {
        self.approve_on(self.runtime(), 1, coordinated, socket)
            .await
    }
    async fn approve_on(
        &self,
        rt: Runtime,
        sequence: u32,
        coordinated: bool,
        socket: bool,
    ) -> (Option<Runtime>, ActionIntent) {
        let root = self.dir.path();
        let number = 400 + sequence;
        let nonce = format!("grant-{sequence}");
        let approval_nonce = format!("approve-{sequence}");
        let vote_count = sequence * 2 - 1;
        let operator = Principal { uid: 90001 };
        let issuer = Principal { uid: 90002 };
        let (ledger, epoch) = rt.hardware_identity().unwrap();
        let mut create = create_request(number);
        if coordinated {
            create
                .external_refs
                .push(task_runtime_core::records::task_run::ExternalRef {
                    kind: "coordination".into(),
                    coordinator_id: Some("coordinator-1".into()),
                    proposal_ref: None,
                })
        }
        rt.create_task(&operator, create).await.unwrap();
        let mut grant = grant_request(number, number);
        if self.org {
            grant.org_unit_id = Some(UNIT.into())
        }

        let policy = FilePolicySource {
            dir: root.join("policies"),
        }
        .current(&grant.org_id)
        .await
        .unwrap();
        let c = grant_hardware_challenge(&grant, &policy.policy_digest, &ledger, &epoch, &nonce)
            .unwrap();
        assert_eq!(
            rt.issue_grant(&issuer, &grant.task_id, grant.clone())
                .await
                .unwrap_err()
                .reason_code,
            ReasonCode::AuthorityDenied
        );
        rt.issue_grant_with_hardware_key(
            &issuer,
            grant.clone(),
            &nonce,
            &self.issuer.assertion("issue", c, sequence),
        )
        .await
        .unwrap();
        if self.org && sequence == 1 {
            install_org(self)
        }
        let started = rt.start_task(&operator, &grant.task_id).await.unwrap();
        started.run.abort();
        let _ = started.run.await;
        let raw = json!({"repository":"group/project","change_number":42,"head_revision":"0123456789abcdef0123456789abcdef01234567","merge_method":"squash"});
        let attempt = rt
            .propose_action(
                &grant.task_id,
                1,
                raw,
                "merge_change",
                &format!("proposal-{sequence}"),
            )
            .await
            .unwrap();
        let id = actions::approval_id_for(&attempt.attempt_id);
        let who = Principal { uid: uid(root) };
        let view = rt.get_approval_request(&who, &id).await.unwrap();
        assert_eq!(
            rt.submit_approval(&who, &id, &view.nonce, "approve")
                .await
                .unwrap_err()
                .reason_code,
            ReasonCode::AuthorityDenied
        );
        let expires = now().plus_seconds(120);
        let c = approval_hardware_challenge(
            &view.core_digest,
            &id,
            &view.nonce,
            expires,
            &ledger,
            &epoch,
        )
        .unwrap();
        if !socket {
            if self.org {
                use task_runtime_core::local_api::OrgVote;
                let vote = || OrgVote {
                    action_id: attempt.action_id.clone(),
                    attempt_id: attempt.attempt_id.clone(),
                    binding_core_digest: view.core_digest.clone(),
                };
                assert_eq!(
                    rt.org_approve(&who, vote()).await.unwrap_err().reason_code,
                    ReasonCode::AuthorityDenied
                );
                let challenge = org_vote_hardware_challenge(
                    &attempt.attempt_id,
                    &view.core_digest,
                    &ledger,
                    &epoch,
                )
                .unwrap();
                rt.org_approve_with_hardware_key(
                    &who,
                    vote(),
                    &self.approver.assertion("approve", challenge, vote_count),
                )
                .await
                .unwrap();
                let stale = self.approver.assertion("approve", c, vote_count);
                assert_eq!(
                    rt.submit_approval_with_hardware_key(
                        &who,
                        &id,
                        &view.nonce,
                        &approval_nonce,
                        expires,
                        &stale
                    )
                    .await
                    .unwrap_err()
                    .reason_code,
                    ReasonCode::AuthorityDenied
                );
            }
            let proof = self.approver.assertion(
                "approve",
                c,
                if self.org { vote_count + 1 } else { sequence },
            );
            rt.submit_approval_with_hardware_key(
                &who,
                &id,
                &view.nonce,
                &approval_nonce,
                expires,
                &proof,
            )
            .await
            .unwrap();
            let approved = self
                .store()
                .read(|tx| tx.get_action(&attempt.action_id))
                .unwrap()
                .unwrap();
            return (Some(rt), approved);
        }
        let approve = DaemonRequest::Approve {
            approval_id: id.to_string(),
            nonce_echo: view.nonce,
            request_idempotency_key: "approve".into(),
            expires_at: expires.to_string(),
            hardware_assertion: self.approver.assertion("approve", c, 1),
        };
        drop(rt);
        let d = daemon(root, &self.approver);
        // Startup recovery cancels the orphan before IPC opens. A valid
        // assertion cannot revive it. The live IPC approval path is exercised
        // in neuronedge-osd's hardware_approval_and_signed_export_over_socket.
        let stored = self
            .store()
            .read(|tx| tx.get_action(&attempt.action_id))
            .unwrap()
            .unwrap();
        assert_eq!(
            stored.state,
            task_runtime_core::records::action_intent::ActionState::Cancelled
        );
        assert!(
            matches!(ipc(d.clone(),root,approve.clone()).await,DaemonResponse::Err{code,..} if code=="request_denied")
        );
        assert_eq!(self.sent(), 0);
        assert!(matches!(
            ipc(d, root, approve).await,
            DaemonResponse::Err { .. }
        ));
        (None, attempt)
    }
}
#[tokio::test]
async fn gate5_hardware_approval_and_grant() {
    for ec in [false, true] {
        let w = World::new(ec).await;
        w.approved(false, true).await;
        let w = World::new(ec).await;
        let (rt, a) = w.approved(false, false).await;
        let rt = rt.unwrap();
        let result = rt.dispatch(&a.task_id, &a.action_id).await.unwrap();
        assert_eq!(result.outcome_state, OutcomeState::Succeeded);
        assert!(rt.dispatch(&a.task_id, &a.action_id).await.is_err());
        assert_eq!(w.sent(), 1);
    }
}
mod egress {
    use neuronedge_os_crypto_fips::{
        tls::*, FipsCsprng, FipsEd25519Signer, FipsEd25519Verifier, FipsHasher,
    };
    use neuronedge_os_crypto_traits::{Ed25519Signer, Hasher};
    use neuronedge_os_egress::{EgressError::*, *};
    use neuronedge_os_policy::{
        CredentialScope::Reusable, ImmutableActionRecord, RecipientTrust::*,
    };
    use neuronedge_os_receipts::*;
    use neuronedge_os_types::*;
    use std::sync::Arc;
    fn ts(n: u64) -> TimestampMs {
        TimestampMs::new(n).unwrap()
    }
    pub(super) fn meta() -> SecretBindingMeta {
        SecretBindingMeta {
            tenant_id: TenantId::parse(&format!("ten_{:032x}", 1)).unwrap(),
            session_id: SessionId::parse(&format!("sess_{:032x}", 1)).unwrap(),
            grant_id: GrantId::parse(&format!("grt_{:032x}", 1)).unwrap(),
            connector_id: "api".into(),
            operation_name: "send".into(),
            credential_slot: CredentialSlot::AuthorizationBearer,
            credential_scope: Reusable,
            credential_version: 1,
            expires_at_ms: ts(super::now().unix_ms() + 60000),
        }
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

    #[tokio::test]
    async fn gate4_scope_before_lookup() {
        for trust in [Untrusted, Trusted] {
            let endpoint = super::Endpoint::new().await;
            let spec = ConnectorSpec {
                connector_id: "api".into(),
                canonical_host: "example.org".into(),
                port: 443,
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
                        tls_pins: SpkiPinSet::new(vec![endpoint.pin]).unwrap(),
                    },
                )]
                .into(),
            };

            let vault = Arc::new(SecretVault::default());
            let broker = EgressBroker::new(
                ConnectorRegistry::new([spec]).unwrap(),
                vault.clone(),
                super::policy(),
                endpoint.roots,
            );
            let m = meta();
            let key = vault
                .issue_synthetic_placeholder(m.clone(), &FipsCsprng)
                .unwrap();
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
                expires_at: m.expires_at_ms,
                single_use_nonce: "once".into(),
                cost_ceiling: BudgetValues::new([(BudgetUnit::CALLS, 1)]).unwrap(),
                action_id: ActionId::parse(&format!("act_{}", &key.as_str()[14..46])).unwrap(),
                destination: EndpointId::parse(&format!("example.org/{}", 443)).unwrap(),
                method: "POST".into(),
                route: "/send".into(),
                payload_digest: request(&key).payload_digest(),
                credential_ref_digest: Some(digest),
                credential_scope: Reusable,
                data_class: DataClass::Public,
                credential_version: 1,
            };

            let p = permit(&record);
            if trust == Untrusted {
                assert_eq!(
                    broker
                        .execute_typed_call_fenced(
                            &p,
                            &record,
                            None,
                            request(&key),
                            None,
                            || Ok(())
                        )
                        .await,
                    Err(UntrustedRecipientForReusableCredential)
                );
            } else {
                for case in 0..5 {
                    let mut req = request(&key);
                    let mut r = record.clone();
                    let expected = match case {
                        0 => {
                            r.destination = EndpointId::parse("other.org/443").unwrap();
                            RequestDenied
                        }
                        1 => {
                            req.route = "/other".into();
                            RequestDenied
                        }
                        2 => {
                            req.method = HttpMethod::Get;
                            RequestDenied
                        }
                        3 => {
                            req.headers.push(("Host".into(), "other.org".into()));
                            ForbiddenHeader
                        }
                        _ => {
                            let mut other = meta();
                            other.session_id =
                                SessionId::parse(&format!("sess_{:032x}", 2)).unwrap();
                            req.secret_ref = Some(
                                vault
                                    .issue_synthetic_placeholder(other, &FipsCsprng)
                                    .unwrap(),
                            );
                            CredentialDenied
                        }
                    };
                    let result = broker
                        .execute_typed_call_fenced(&p, &r, None, req, None, || Ok(()))
                        .await;
                    super::clean(format!("{result:?}").as_bytes());
                    assert_eq!(result, Err(expected));
                }
            }
            assert_eq!(vault.lookup_count(), 0);
        }
    }
}

#[tokio::test]
async fn gate3_last_unit_and_unknown_hold() {
    let w = World::new(false).await;
    let (rt, a) = w.approved(false, false).await;
    let rt = rt.unwrap();
    w.target.shift.store(3, SeqCst);
    let barrier = Arc::new(tokio::sync::Barrier::new(2));
    let run = || {
        let rt = rt.clone();
        let a = a.clone();
        let barrier = barrier.clone();
        tokio::spawn(async move {
            barrier.wait().await;
            rt.dispatch(&a.task_id, &a.action_id).await
        })
    };
    let (first, second) = tokio::join!(run(), run());
    let results = [first.unwrap(), second.unwrap()];
    let outcomes: Vec<_> = results
        .into_iter()
        .flatten()
        .map(|r| r.outcome_state)
        .collect();
    assert_eq!(outcomes, [OutcomeState::Unknown]);
    assert!(rt.dispatch(&a.task_id, &a.action_id).await.is_err());
    assert_eq!(w.sent(), 1);
    let ledger = w
        .store()
        .read(|tx| tx.get_ledger_versioned(&a.org_id, &a.grant_ref.id))
        .unwrap()
        .unwrap()
        .ledger;
    assert_eq!(ledger.limits.get("operations"), 1);
    assert_eq!(
        (
            ledger.reserved.get("operations"),
            ledger.settled.get("operations")
        ),
        (1, 0)
    );
    assert_eq!(
        rt.export_neuronedge_os_receipts()
            .await
            .unwrap()
            .0
            .last()
            .unwrap()
            .kind,
        neuronedge_os_receipts::ReceiptKind::DispatchOutcomeUnknown
    );
}
#[tokio::test]
async fn gate5_immutable_after_approval() {
    for shift in 1..=3 {
        let w = World::new(false).await;
        let (rt, a) = w.approved(false, false).await;
        if shift == 3 {
            let path = w.dir.path().join("policies").join(format!("{ORG}.json"));
            let mut value: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
            value["policy_version"] = json!(2);
            let mut body = value.clone();
            body.as_object_mut().unwrap().remove("policy_digest");
            body["domain"] = json!("task-runtime.policy");
            value["policy_digest"] = json!(Digest::sha256(
                &task_runtime_core::canonical::bytes(&body).unwrap()
            )
            .to_string());
            fs::write(path, serde_json::to_vec(&value).unwrap()).unwrap();
        } else {
            w.target.shift.store(shift, SeqCst)
        }
        assert!(rt
            .unwrap()
            .dispatch(&a.task_id, &a.action_id)
            .await
            .is_err());
        assert_eq!(w.sent(), 0);
    }
}

#[tokio::test]
async fn gate7_missing_sink() {
    let w = World::new(false).await;
    let (rt, a) = w.approved(false, false).await;
    fs::remove_file(w.dir.path().join("anchor")).unwrap();
    assert!(rt
        .unwrap()
        .dispatch(&a.task_id, &a.action_id)
        .await
        .is_err());
    assert_eq!(w.sent(), 0);
}
#[tokio::test]
async fn gate7_restore_before_dispatch() {
    let w = World::new(false).await;
    let (rt, a) = w.approved(false, false).await;
    let rt = rt.unwrap();
    let root = w.dir.path();
    let db = w.store();
    db.backup_into(&root.join("before.db")).unwrap();
    clean(&fs::read(root.join("before.db")).unwrap());
    assert_eq!(
        rt.dispatch(&a.task_id, &a.action_id)
            .await
            .unwrap()
            .outcome_state,
        OutcomeState::Succeeded
    );
    assert_eq!(w.sent(), 1);
    // Use SQLite's online restore, preserving open handles and the live lease.
    assert!(std::process::Command::new("sqlite3")
        .current_dir(root)
        .args(["state/store.db", ".restore before.db"])
        .status()
        .unwrap()
        .success());
    assert_eq!(
        db.read(|tx| tx.get_action(&a.action_id))
            .unwrap()
            .unwrap()
            .state,
        a.state
    );
    assert_eq!(
        rt.dispatch(&a.task_id, &a.action_id)
            .await
            .unwrap_err()
            .reason_code,
        ReasonCode::AuthorityDenied
    );
    assert_eq!(w.sent(), 1);
}
#[tokio::test]
async fn gate7_offline_receipt_export() {
    use neuronedge_os_receipts::{verify_receipt_chain, TrustKeys, TrustedKey, VerificationStatus};
    let w = World::new(false).await;
    let (rt, a) = w.approved(false, false).await;
    let rt = rt.unwrap();
    rt.dispatch(&a.task_id, &a.action_id).await.unwrap();
    drop(rt);
    let root = w.dir.path();
    let d = daemon(root, &w.approver);
    let DaemonResponse::Ok {
        payload: ResponsePayload::ReceiptExport(bundle),
    } = ipc(
        d,
        root,
        DaemonRequest::ExportReceipts {
            auditor_nonce_hex: None,
            snapshot_head_seq: None,
            after_seq: None,
            limit: None,
        },
    )
    .await
    else {
        unreachable!()
    };
    // Decode only bytes returned by IPC, independently of the exporter.
    use neuronedge_os_receipts::{ExternalCheckpoint, ReceiptEntry, ReceiptKind};
    let digest = |value: &str| Sha256Digest::parse_oags(value).unwrap();
    let entries: Vec<_> = bundle
        .entries
        .iter()
        .map(|e| ReceiptEntry {
            seq: e.seq,
            ledger_id: LedgerId::parse(&e.ledger_id).unwrap(),
            database_epoch: DatabaseEpoch::parse(&e.database_epoch).unwrap(),
            action_id: ActionId::parse(&e.action_id).unwrap(),
            kind: match e.kind.as_str() {
                "grant_issued" => ReceiptKind::GrantIssued,
                "intent_recorded" => ReceiptKind::IntentRecorded,
                "budget_reserved" => ReceiptKind::BudgetReserved,
                "approval_consumed" => ReceiptKind::ApprovalConsumed,
                "dispatch_started" => ReceiptKind::DispatchStarted,
                "dispatch_outcome_known" => ReceiptKind::DispatchOutcomeKnown,
                _ => unreachable!(),
            },
            timestamp_ms: TimestampMs::new(e.timestamp_ms).unwrap(),
            payload_digest: digest(&e.payload_digest),
            consumed_nonce: e.consumed_nonce.clone(),
            prev_hash: digest(&e.prev_hash),
            entry_hash: digest(&e.entry_hash),
            signer_key_id: e.signer_key_id.clone(),
            signature: hex::decode(&e.signature_hex).unwrap().try_into().unwrap(),
        })
        .collect();
    let c = bundle.checkpoint.as_ref().unwrap();
    assert!(c.previous_confirmed.is_none() && c.epoch_link.is_none());
    assert!(bundle.expected_previous_confirmed.is_none() && bundle.expected_epoch_link.is_none());
    let cp = ExternalCheckpoint {
        ledger_id: LedgerId::parse(&c.ledger_id).unwrap(),
        database_epoch: DatabaseEpoch::parse(&c.database_epoch).unwrap(),
        confirmed_seq: c.confirmed_seq,
        head_hash: digest(&c.head_hash),
        previous_confirmed: None,
        epoch_link: None,
        consumed_approvals_digest: digest(&c.consumed_approvals_digest),
        active_reservations_digest: digest(&c.active_reservations_digest),
        checkpointed_at: TimestampMs::new(c.checkpointed_at).unwrap(),
        checkpoint_key_id: c.checkpoint_key_id.clone(),
        sink_challenge: hex::decode(&c.sink_challenge_hex)
            .unwrap()
            .try_into()
            .unwrap(),
        signature: hex::decode(&c.signature_hex).unwrap().try_into().unwrap(),
    };
    assert_eq!(bundle.writer_public_key_hex, hex::encode(public(30)));
    assert_eq!(bundle.checkpoint_public_key_hex, hex::encode(public(31)));
    let writer = hex::decode(bundle.writer_public_key_hex)
        .unwrap()
        .try_into()
        .unwrap();
    let signer = hex::decode(bundle.checkpoint_public_key_hex)
        .unwrap()
        .try_into()
        .unwrap();
    let keys = TrustKeys {
        writer: TrustedKey {
            id: &bundle.writer_key_id,
            public_key: &writer,
        },
        checkpoint: TrustedKey {
            id: &bundle.checkpoint_key_id,
            public_key: &signer,
        },
    };
    let verified = verify_receipt_chain(
        &entries,
        Some(&cp),
        &LedgerId::parse(&bundle.ledger_id).unwrap(),
        &DatabaseEpoch::parse(&bundle.database_epoch).unwrap(),
        None,
        None,
        None,
        keys,
        &FipsHasher,
        &FipsEd25519Verifier,
    );
    assert_eq!(
        verified.status,
        VerificationStatus::VerifiedWithUnconfirmedSuffix
    );
    assert_eq!(verified.confirmed_checkpoint_seq, Some(cp.confirmed_seq));

    assert_eq!(verified.checkpoint_key_id.as_deref(), Some("checkpoint"));
    assert_eq!(verified.verified_head_seq, entries.len() as u64);
    assert_eq!(verified.unconfirmed_suffix_count, 1);
    assert_eq!(verified.verified_head_seq, cp.confirmed_seq + 1);
    assert_eq!(
        entries.last().unwrap().kind,
        ReceiptKind::DispatchOutcomeKnown
    );
}

#[tokio::test]
async fn gate7_p01_import_requires_online_authority() {
    use task_runtime_adapters::{
        reference::coordinator::{CoordinatorConfig, HttpCoordinatorClient},
        transport::{HttpRequest, HttpResponse, HttpTransport, Origin, TransportError},
    };
    use task_runtime_core::coordinator::*;
    use task_runtime_runtime::coordinator::CredentialAcceptance;
    use task_runtime_store::KeyAlgorithm;
    struct Coordinator {
        item: CoordinatorFeedItem,
        queries: AtomicUsize,
    }
    #[async_trait::async_trait]
    impl HttpTransport for Coordinator {
        async fn send(&self, request: HttpRequest) -> Result<HttpResponse, TransportError> {
            if request.path().starts_with("/v1/coordination/items?") {
                let body = json!({"ok":true,"data":{"items":[self.item],"last_seq":1,"poll_after_seconds":5},"meta":{}});
                return Ok(HttpResponse {
                    status: 200,
                    body: serde_json::to_vec(&body).unwrap(),
                });
            }
            assert_eq!(request.path(), "/v1/coordination/current-authority");
            self.queries.fetch_add(1, SeqCst);
            Err(TransportError::Timeout)
        }
    }
    let w = World::new(false).await;
    let (rt, a) = w.approved(true, false).await;
    let rt = rt.unwrap();
    let roles = w.dir.path().join("role-map.toml");
    let base = fs::read_to_string(&roles).unwrap();
    fs::write(
        roles,
        format!(
            r#"{base}
[[entries]]
uid = 90003
roles = ["credential_administrator"]
person_subject = "local:operator-9"
org_ids = ["{ORG}"]
[[entries]]
uid = 90004
roles = ["coordinator_adapter"]
person_subject = "local:operator-10"
org_ids = ["{ORG}"]
"#
        ),
    )
    .unwrap();
    let approval = &a.approval_ref.as_ref().unwrap().id;
    let digest = w
        .store()
        .read(|tx| tx.get_approval(approval))
        .unwrap()
        .unwrap()
        .binding
        .core()
        .digest()
        .unwrap()
        .to_string();
    let challenge = statement_challenge(&ApprovalStatementV1 {
        statement_kind: "ApprovalStatementV1",
        tenant_id: ORG.into(),
        unit_id: a.task_id.to_string(),
        approval_id: approval.to_string(),
        decision: StatementDecision::Approve,
        expected_core_digest: digest.clone(),
    })
    .unwrap();
    let client =
        json!({"type":"webauthn.get","challenge":challenge,"origin":"https://runtime.example"})
            .to_string();
    let mut auth = FipsHasher.sha256(b"runtime.example").to_vec();
    auth.extend([5, 0, 0, 0, 1]);
    let signed = [auth.as_slice(), &FipsHasher.sha256(client.as_bytes())].concat();
    let signature = SigningKey::from_bytes(&[21; 32]).sign(&signed).to_bytes();
    let item = CoordinatorFeedItem {
        feed_seq: 1,
        item_id: "item-1".into(),
        item_type: FeedItemType::ApprovalDecision,
        unit_id: a.task_id.to_string(),
        created_at: 1_700_000_000,
        payload: json!({"tenant_id":ORG,"approval_id":approval.as_str(),"decision":"approve","expected_core_digest":digest,"credential_id":"cred-1","assertion":{
 "client_data_json":url_encode(client.as_bytes()),"authenticator_data":url_encode(&auth),"signature":url_encode(&signature)}}),
    };
    let transport = Arc::new(Coordinator {
        item,
        queries: AtomicUsize::new(0),
    });
    let client = HttpCoordinatorClient::new(
        CoordinatorConfig {
            coordinator_id: "coordinator-1".into(),
            origin: Origin::parse("https://coordinator.example").unwrap(),
            keyid: "request-1".into(),
            timeout_ms: 5000,
        },
        &[11; 32],
        Some(transport.clone()),
    )
    .unwrap();
    rt.attach_coordinator(Arc::new(client)).unwrap();
    let service = rt.coordinator().unwrap();
    service
        .accept_credential(
            &Principal { uid: 90003 },
            &CredentialAcceptance {
                credential_id: "cred-1".into(),
                identity_source: "identity-source-1".into(),
                person_subject: "local:operator-4".into(),
                key_algorithm: KeyAlgorithm::Ed25519,
                public_key: public(21).to_vec(),
                rp_id: "runtime.example".into(),
                origin: "https://runtime.example".into(),
            },
        )
        .await
        .unwrap();
    let report = service.poll_once(&Principal { uid: 90004 }).await.unwrap();
    assert_eq!((report.applied, report.rejected), (1, 0));
    assert_eq!(
        rt.dispatch(&a.task_id, &a.action_id)
            .await
            .unwrap_err()
            .reason_code,
        ReasonCode::DependencyUnavailable
    );
    assert_eq!(transport.queries.load(SeqCst), 1);
    assert_eq!(w.sent(), 0);
}

#[tokio::test]
async fn gate4_pinned_response_scrubbing() {
    use neuronedge_os_egress::{project_json_response, EgressError};
    use task_runtime_core::base64::standard_encode;
    let endpoint = Endpoint::new().await;
    let fields = ["ok".into()].into();
    for secret in [b"NE_SYNTHETIC_PREVIEW".as_slice(), b"conformance-canary"] {
        let encoded = secret
            .iter()
            .map(|b| format!("%{b:02X}"))
            .collect::<String>();
        for value in [
            String::from_utf8(secret.to_vec()).unwrap(),
            standard_encode(secret),
            hex::encode(secret),
            encoded,
        ] {
            let body = json!({"ok":true,"trace":value}).to_string();
            let reply = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            let bytes = endpoint.exchange(Some(reply.as_bytes())).await.unwrap();
            let (_, payload) = std::str::from_utf8(&bytes)
                .unwrap()
                .split_once("\r\n\r\n")
                .unwrap();
            let error = project_json_response(payload.as_bytes(), &fields, &[secret]).unwrap_err();
            assert_eq!(error, EgressError::SecretEchoDetected);
            clean(format!("{error:?}").as_bytes());
        }
        let result =
            project_json_response(br#"{"ok":true,"trace":"discard"}"#, &fields, &[secret]).unwrap();
        assert_eq!(json!(result), json!({"ok":true}));
        clean(&serde_json::to_vec(&result).unwrap());
    }
}

const UNIT: &str = "ou_00000000000000000000000000000001";
fn install_org(w: &World) {
    use task_runtime_core::org_policy::*;
    let key = SigningKey::from_bytes(&[42; 32]);
    let config = OrgConfig {
        org_id: id(ORG),
        min_policy_revision: 1,
        trust_roots: vec![OrgTrustRoot {
            key_id: "local".into(),
            purpose: "org_policy".into(),
            public_key_hex: hex::encode(key.verifying_key().to_bytes()),
        }],
    };

    let writer = w.store().with_org_config(vec![config]).unwrap();
    let period = now().to_string()[..7].to_owned();
    let raw=json!({
    "org_id":ORG,"schema_version":"1.0","policy_revision":1,
    "effective_at_unix":1,"expires_at_unix":now().unix_seconds()+86400,
    "org_units":[{"org_unit_id":UNIT,"status":"active","parent_unit_id":null}],
    "role_bindings":[
      {"org_unit_id":UNIT,"person_subject":"local:issuer","org_role":"unit_owner"},
      {"org_unit_id":UNIT,"person_subject":"local:operator-4","org_role":"risk_officer"}
    ],
    "budget_envelopes":[{"org_unit_id":UNIT,"period_id":period,"unit":"operations","hard_cap":1}],
    "threshold_rules":[{"org_unit_id":UNIT,"threshold_id":"tr_00000000000000000000000000000001",
      "action_class":"merge","unit":"operations","min_amount":1,"required_approvals":1,
      "required_roles":["risk_officer"],"allow_ancestor_approval":false}]
 }).to_string();
    let (_, digest) = OrgPolicyBundle::parse(raw.as_bytes()).unwrap();
    let sig = OrgSignature {
        key_id: "local".into(),
        signature_hex: hex::encode(
            key.sign(format!("{DOMAIN}\n{digest}").as_bytes())
                .to_bytes(),
        ),
    };
    writer
        .immediate(|tx| tx.apply_org_policy(&id(ORG), raw.as_bytes(), &sig, now()))
        .unwrap();
}
#[tokio::test]
async fn gate5_org_vote_requires_fresh_counter() {
    let mut w = World::new(false).await;
    w.org = true;
    let (rt, a) = w.approved(false, false).await;
    let rt = rt.unwrap();
    assert_eq!(
        rt.dispatch(&a.task_id, &a.action_id)
            .await
            .unwrap()
            .outcome_state,
        OutcomeState::Succeeded
    );
    assert_eq!(w.sent(), 1);
}

#[tokio::test]
async fn gate3_independent_actions_share_last_unit() {
    let mut w = World::new(false).await;
    w.org = true;
    let (rt, a) = w.approved(false, false).await;
    let (rt, b) = w.approve_on(rt.unwrap(), 2, false, false).await;
    let rt = rt.unwrap();
    assert_ne!(a.action_id, b.action_id);
    assert_ne!(a.approval_ref, b.approval_ref);
    let barrier = Arc::new(tokio::sync::Barrier::new(2));
    let run = |a: ActionIntent| {
        let rt = rt.clone();
        let barrier = barrier.clone();
        tokio::spawn(async move {
            barrier.wait().await;
            rt.dispatch(&a.task_id, &a.action_id)
                .await
                .map(|r| r.outcome_state)
                .map_err(|e| e.reason_code)
        })
    };
    let (first, second) = tokio::join!(run(a), run(b));
    let answers = [first.unwrap(), second.unwrap()];
    assert!(
        answers.contains(&Ok(OutcomeState::Succeeded)),
        "{answers:?}"
    );
    assert!(
        answers.contains(&Err(ReasonCode::OrgBudgetExceeded)),
        "{answers:?}"
    );
    assert_eq!(w.sent(), 1);
}

/// The broker's loopback resolver exists only in its own test build. Run those
/// exact cases offline, without enabling a production exception for loopback.
/// A 302 and a session echo arrive after the send. The broker exposes only
/// OutcomeUnknownAfterSend, while its projection layer identifies the echo.
#[test]
fn gate4_broker_loopback_redirect_echo_and_session_isolation() {
    let cases = [
        "tests::pinned_projection_and_replay",
        "tests::redirect",
        "tests::session_echo",
        "tests::isolation_and_expiry",
    ];
    let mut command = std::process::Command::new(env!("CARGO"));
    if let Some(config) = std::env::var_os("CARGO_TEST_CONFIG") {
        command.arg("--config").arg(config);
    }
    command.current_dir(env!("CARGO_MANIFEST_DIR")).args([
        "test",
        // Preserve the workspace path Cargo used, even through a symlink.
        "--manifest-path",
        concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml"),
        "--lib",
        "--locked",
        "--offline",
        "-p",
        "neuronedge-os-egress",
    ]);
    if cfg!(feature = "fips") {
        command.args(["--features", "fips"]);
    }
    // Inherit the caller's isolated CARGO_TARGET_DIR. Only this dependency's
    // library tests run, so the conformance target cannot recurse.
    let guard = CHILD_START.lock().unwrap();
    let result = command
        .args(["--", "--exact", "--color", "never", "--format", "pretty"])
        .args(cases)
        .output()
        .unwrap();
    drop(guard);
    assert!(
        result.status.success(),
        "broker tests failed: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    let output = String::from_utf8(result.stdout).unwrap();
    for case in cases {
        assert!(
            output
                .lines()
                .any(|line| line == format!("test {case} ... ok")),
            "missing broker check {case}"
        );
    }
}
