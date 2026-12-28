//! Synthetic WebAuthn credentials exercise the production assertion verifier.
use super::*;
use neuronedge_os_crypto_fips::FipsHasher;
use neuronedge_os_crypto_traits::{Hasher, SecretBytes};
use neuronedge_os_types::{
    CapabilityAbiVersion, CapabilityPackId, CapabilityPackManifest, CapabilityRiskClass,
    Sha256Digest,
};
use neuronedge_osd::CapabilityHost;
use task_runtime_core::{base64::url_encode, ed25519::Signer};
use task_runtime_runtime::{
    EnrolledHardwareKey, FileExternalCheckpointSink, HardwareKeyAlgorithm, HardwareKeySubmission,
    NeuronEdgeOsStrictConfig,
};

pub const PACK: &str = "cap-actuation-ros";
fn manifest(risk: CapabilityRiskClass) -> CapabilityPackManifest {
    let build = |signature| {
        CapabilityPackManifest::new(
            CapabilityPackId::parse(PACK).unwrap(),
            "1.0.0".into(),
            CapabilityAbiVersion { major: 1, minor: 0 },
            risk,
            Sha256Digest::from_bytes(FipsHasher.sha256(b"relay")),
            "publisher".into(),
            signature,
        )
        .unwrap()
    };
    let bytes = build("00".repeat(64)).signing_bytes().unwrap();
    build(hex::encode(key(7).sign(&bytes).to_bytes()))
}
pub fn registry(root: &Path) -> CapabilityHost {
    let ledger = format!("ldg_{:032x}", 1);
    let epoch = format!("ep_{:032x}", 1);
    let sink = FileExternalCheckpointSink::provision_new(
        root.join("anchor"),
        &root.join("state"),
        "checkpoint".into(),
        SecretBytes::new(vec![31; 32]),
        &ledger,
        &epoch,
    )
    .unwrap();
    let enrollment = EnrolledHardwareKey {
        credential_id: "approve".into(),
        owner_subject: "local:operator-4".into(),
        algorithm: HardwareKeyAlgorithm::Ed25519,
        public_key: public(9).to_vec(),
        allowed_roles: [Role::RuntimeAdministrator].into(),
    };
    let strict = NeuronEdgeOsStrictConfig::new(
        "runtime.example".into(),
        "https://runtime.example".into(),
        [("approve".into(), enrollment)].into(),
        Arc::new(sink),
        "writer".into(),
        SecretBytes::new(vec![30; 32]),
        "checkpoint".into(),
        public(31),
    );
    let host = CapabilityHost::new(
        [("publisher".into(), public(7))].into(),
        &strict,
        (ledger, epoch),
        root.join("counts"),
        true,
    )
    .unwrap();
    let register = |risk| host.register(manifest(risk), b"relay", true, true, true);
    assert!(register(CapabilityRiskClass::ReadOnlyAdvisory).is_err());
    register(CapabilityRiskClass::SideEffecting).unwrap();
    host
}
pub fn approve(host: &CapabilityHost) {
    assertion(host, 1)
}
pub fn approve_again(host: &CapabilityHost) {
    assertion(host, 2)
}
fn assertion(host: &CapabilityHost, counter: u32) {
    let challenge = host.challenge(PACK).unwrap().0;
    assert!(host.enable(PACK, None).is_err());
    let client_data_json=serde_json::to_vec(&json!({"type":"webauthn.get","origin":"https://runtime.example","challenge":url_encode(&challenge)})).unwrap();
    let mut authenticator_data = FipsHasher.sha256(b"runtime.example").to_vec();
    authenticator_data.push(5);
    authenticator_data.extend(counter.to_be_bytes());
    let data = [
        authenticator_data.as_slice(),
        &FipsHasher.sha256(&client_data_json),
    ]
    .concat();
    let mut proof = HardwareKeySubmission {
        credential_id: "approve".into(),
        authenticator_data,
        client_data_json,
        signature: key(9).sign(&data).to_bytes().to_vec(),
    };
    proof.signature[0] ^= 1;
    assert!(host.enable(PACK, Some(&proof)).is_err());
    proof.signature[0] ^= 1;
    assert!(host.enable(PACK, Some(&proof)).unwrap().enabled);
}
