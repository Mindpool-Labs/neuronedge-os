//! Advisory placement and a single finite f32 GGUF tensor. No model execution.
use crate::PvhError;
use neuronedge_os_crypto_nostd::NoStdHasher;
use neuronedge_os_crypto_traits::Hasher;
use neuronedge_os_oips::*;
use neuronedge_os_types::{DataClass, EndpointId, Sha256Digest, TimestampMs};

struct NoRemote;
impl AttestationVerifier for NoRemote {
    fn verify(&self, _: &[u8; 32], _: &[u8]) -> bool {
        false
    }
}
pub(crate) fn local(class: DataClass, now: TimestampMs, tokens: u32) -> Result<(), PvhError> {
    if !(1..=4096).contains(&tokens) {
        return Err(PvhError::Request);
    }
    let digest = |data: &[u8]| Sha256Digest::from_bytes(NoStdHasher.sha256(data));
    let input = PlacementInput {
        request: PlacementRequestV1 {
            schema_version: 1,
            workload: Default::default(),
            protocol: Protocol::Responses,
            declared_task_class: Some(TaskClass::Mechanical),
            est_input_tokens: tokens.into(),
            est_output_tokens: 1,
            stage: None,
        },
        data_class: class,
        floor_bps: 1,
        now_ms: now,
        fresh_nonce: digest(b"no-remote-channel"),
        decision_id: digest(&now.get().to_be_bytes()),
        policy_digest: digest(b"local-only"),
        registry_digest: digest(b"pvh"),
    };
    let id = EndpointId::parse("pvh")?;
    let endpoint = SupplyEndpoint {
        id: id.clone(),
        location: SupplyLocation::Local,
        protocol: Protocol::Responses,
        available: true,
        quality_bps: 10000,
        cost_micro_usd: Some(0),
        active_channel_key_digest: None,
        attestation: None,
        evidence: alloc::vec![],
    };
    let result = PlacementEngine::evaluate(
        &input,
        &[endpoint],
        &CustodyPolicy {
            remote_rules: alloc::vec![],
        },
        &NoStdHasher,
        &NoRemote,
    );
    if result.recommended_supply_id != Some(id) {
        return Err(PvhError::Request);
    }
    Ok(())
}
pub(crate) fn infer(now: TimestampMs, tokens: u32) -> Result<(), PvhError> {
    local(DataClass::LocalOnly, now, tokens)?;
    let mut bytes = [0u8; 68];
    bytes[..4].copy_from_slice(b"GGUF");
    bytes[4] = 3; // version
    bytes[8] = 1; // tensor count
    bytes[24] = 1;
    bytes[32] = b'w'; // name
    bytes[33] = 1;
    bytes[37] = 1; // rank and width
    bytes[64..].copy_from_slice(&1f32.to_le_bytes());
    neuronedge_os_infer::GgufFile::parse(&bytes).map_err(|_| PvhError::Request)?;
    if neuronedge_os_infer::GgufFile::parse(&bytes[..67]).is_ok() {
        return Err(PvhError::Request);
    }
    Ok(())
}
