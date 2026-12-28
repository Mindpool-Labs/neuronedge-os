use crate::{object, EndpointId, Error, Sha256Digest, TimestampMs};
use alloc::string::String;

/// Ordered from least to most restrictive.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
pub enum DataClass {
    /// Public.
    Public,
    /// Internal.
    Internal,
    /// Confidential.
    Confidential,
    /// Restricted.
    Restricted,
    /// Local Only.
    LocalOnly,
}

impl DataClass {
    /// Whether remote processing can be authorized.
    pub fn allows_remote_egress(&self) -> bool {
        *self != Self::LocalOnly
    }
    /// Whether a remote endpoint needs channel attestation.
    pub fn requires_attested_channel(&self) -> bool {
        matches!(self, Self::Confidential | Self::Restricted)
    }
}

/// Claims authenticated by the evidence provider.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttestationBinding {
    /// endpoint id.
    pub endpoint_id: EndpointId,
    /// workload digest.
    pub workload_digest: Sha256Digest,
    /// deployment owner.
    pub deployment_owner: String,
    /// bound channel key digest.
    pub bound_channel_key_digest: Sha256Digest,
    /// attested at ms.
    pub attested_at_ms: TimestampMs,
    /// expires at ms.
    pub expires_at_ms: TimestampMs,
    /// fresh nonce.
    pub fresh_nonce: Sha256Digest,
}

impl AttestationBinding {
    /// Challenge bound to this deployment, endpoint, workload and transport.
    pub fn canonical_bytes(&self, deployment_id: &str) -> Result<alloc::vec::Vec<u8>, Error> {
        object([
            ("domain", "neuronedge-os.attestation.v1".into()),
            ("endpoint_id", self.endpoint_id.as_str().into()),
            (
                "workload_digest",
                self.workload_digest.to_oips_string().into(),
            ),
            ("deployment_owner", self.deployment_owner.as_str().into()),
            ("deployment_id", deployment_id.into()),
            (
                "bound_channel_key_digest",
                self.bound_channel_key_digest.to_oips_string().into(),
            ),
            ("attested_at_ms", self.attested_at_ms.get().into()),
            ("expires_at_ms", self.expires_at_ms.get().into()),
            ("fresh_nonce", self.fresh_nonce.to_oips_string().into()),
        ])
        .canonical_bytes()
    }
}
