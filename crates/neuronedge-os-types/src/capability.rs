use crate::{CapabilityPackId, Sha256Digest};
use alloc::string::String;
/// Capability protocol version.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapabilityAbiVersion {
    /// major.
    pub major: u16,
    /// minor.
    pub minor: u16,
}

/// Maximum effect of a pack.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CapabilityRiskClass {
    /// Read Only Advisory.
    ReadOnlyAdvisory,
    /// Side Effecting.
    SideEffecting,
}

/// Signed metadata for an isolated capability process.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapabilityPackManifest {
    /// pack id.
    pack_id: CapabilityPackId,
    /// version.
    version: String,
    /// abi version.
    abi_version: CapabilityAbiVersion,
    /// risk class.
    risk_class: CapabilityRiskClass,
    /// binary sha256.
    binary_sha256: Sha256Digest,
    /// signer key id.
    signer_key_id: String,
    /// ed25519 sig hex.
    ed25519_sig_hex: String,
}

impl CapabilityPackManifest {
    /// Validate metadata before signature verification.
    pub fn validate(&self) -> Result<(), crate::Error> {
        if [&self.version, &self.signer_key_id]
            .iter()
            .all(|s| !s.trim().is_empty() && s.len() <= 128)
            && self.ed25519_sig_hex.len() == 128
            && crate::lower_hex(&self.ed25519_sig_hex)
        {
            Ok(())
        } else {
            Err(crate::Error::Invalid)
        }
    }
}

impl CapabilityPackManifest {
    /// Validate all fields of a signed pack before use.
    pub fn new(
        pack_id: CapabilityPackId,
        version: String,
        abi_version: CapabilityAbiVersion,
        risk_class: CapabilityRiskClass,
        binary_sha256: Sha256Digest,
        signer_key_id: String,
        ed25519_sig_hex: String,
    ) -> Result<Self, crate::Error> {
        let m = Self {
            pack_id,
            version,
            abi_version,
            risk_class,
            binary_sha256,
            signer_key_id,
            ed25519_sig_hex,
        };
        m.validate()?;
        Ok(m)
    }
    /// RFC 8785 encoding of all metadata except the signature.
    pub fn signing_bytes(&self) -> Result<alloc::vec::Vec<u8>, crate::Error> {
        self.validate()?;
        crate::object([
            ("domain", "neuronedge-os.capability-pack-manifest.v1".into()),
            ("pack_id", self.pack_id.as_str().into()),
            ("version", (&self.version).into()),
            (
                "abi_version",
                crate::object([
                    ("major", u64::from(self.abi_version.major).into()),
                    ("minor", u64::from(self.abi_version.minor).into()),
                ]),
            ),
            (
                "risk_class",
                match self.risk_class {
                    CapabilityRiskClass::ReadOnlyAdvisory => "read_only_advisory",
                    CapabilityRiskClass::SideEffecting => "side_effecting",
                }
                .into(),
            ),
            ("binary_sha256", self.binary_sha256.into()),
            ("signer_key_id", (&self.signer_key_id).into()),
        ])
        .canonical_bytes()
    }
    /// Read the pack id.
    pub fn pack_id(&self) -> &CapabilityPackId {
        &self.pack_id
    }
    /// Read the version.
    pub fn version(&self) -> &str {
        &self.version
    }
    /// Read the abi version.
    pub fn abi_version(&self) -> &CapabilityAbiVersion {
        &self.abi_version
    }
    /// Read the risk class.
    pub fn risk_class(&self) -> CapabilityRiskClass {
        self.risk_class
    }
    /// Read the binary sha256.
    pub fn binary_sha256(&self) -> Sha256Digest {
        self.binary_sha256
    }
    /// Read the signer key id.
    pub fn signer_key_id(&self) -> &str {
        &self.signer_key_id
    }
    /// Read the ed25519 sig hex.
    pub fn ed25519_sig_hex(&self) -> &str {
        &self.ed25519_sig_hex
    }
}
