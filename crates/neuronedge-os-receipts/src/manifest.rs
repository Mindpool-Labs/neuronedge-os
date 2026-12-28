use crate::*;
use alloc::string::String;
use alloc::{format, vec::Vec};
use neuronedge_os_crypto_traits::{Ed25519Signer, Ed25519Verifier, Hasher};
use neuronedge_os_types::*;
use CanonicalValue as V;
/// One component of a record key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeyPart {
    /// String component.
    Text(String),
    /// Integer component.
    Number(u64),
}

/// A file in the evidence index.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvidenceRecord {
    /// path.
    pub path: String,
    /// kind.
    pub kind: String,
    /// key.
    pub key: Vec<KeyPart>,
    /// object version.
    pub object_version: u64,
    /// sha256.
    pub sha256: Sha256Digest,
    /// bytes.
    pub bytes: u64,
    /// entry seq.
    pub entry_seq: Option<u64>,
}

/// Redacted JSON pointers for one record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Redaction {
    /// path.
    pub path: String,
    /// members.
    pub members: Vec<String>,
}

/// Metadata for chain.jsonl.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainFile {
    /// sha256.
    pub sha256: Sha256Digest,
    /// bytes.
    pub bytes: u64,
    /// rows.
    pub rows: u64,
    /// head seq.
    pub head_seq: u64,
    /// head hash.
    pub head_hash: Sha256Digest,
}

/// Ed25519 signature over the domain-separated digest string.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManifestSignature {
    /// key id.
    pub key_id: String,
    /// ed25519.
    pub ed25519: [u8; 64],
}

/// OAGS v1 index, with default redaction class.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvidenceBundleManifestV1 {
    /// schema version.
    pub schema_version: String,
    /// bundle id.
    pub bundle_id: BundleId,
    /// task id.
    pub task_id: TaskId,
    /// database epoch.
    pub database_epoch: DatabaseEpoch,
    /// exported at.
    pub exported_at: TimestampMs,
    /// software version.
    pub software_version: String,
    /// redaction.
    pub redaction: Vec<Redaction>,
    /// records.
    pub records: Vec<EvidenceRecord>,
    /// chain.
    pub chain: Option<ChainFile>,
    /// manifest digest.
    pub manifest_digest: Sha256Digest,
    /// signature.
    pub signature: Option<ManifestSignature>,
}

fn valid_path(path: &str, kind: &str) -> bool {
    !kind.is_empty()
        && kind.len() <= 128
        && kind.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
        && path
            .strip_prefix("records/")
            .and_then(|s| s.strip_prefix(kind))
            .and_then(|s| s.strip_prefix('/'))
            .and_then(|s| s.strip_suffix(".json"))
            .is_some_and(|n| n.len() == 6 && n.bytes().all(|c| c.is_ascii_digit()))
}
impl EvidenceRecord {
    fn value(&self) -> Result<V, ReceiptError> {
        if !valid_path(&self.path, &self.kind)
            || self.key.is_empty()
            || self.key.len() > 64
            || self
                .key
                .iter()
                .any(|k| matches!(k,KeyPart::Text(s) if s.len()>1024))
        {
            return Err(ReceiptError::Invalid);
        }
        let key = V::Array(
            self.key
                .iter()
                .map(|part| match part {
                    KeyPart::Text(s) => s.into(),
                    KeyPart::Number(n) => (*n).into(),
                })
                .collect(),
        );
        Ok(object([
            ("path", (&self.path).into()),
            (
                "object",
                object([("kind", (&self.kind).into()), ("key", key)]),
            ),
            ("object_version", self.object_version.into()),
            ("sha256", self.sha256.into()),
            ("bytes", self.bytes.into()),
            ("entry_seq", self.entry_seq.map_or(V::Null, V::Uint)),
        ]))
    }
}
impl EvidenceBundleManifestV1 {
    fn members(&self) -> Result<Vec<(String, V)>, ReceiptError> {
        if !self.schema_version.strip_prefix("1.").is_some_and(|s| {
            !s.is_empty()
                && s.len() <= 32
                && (s == "0" || !s.starts_with('0'))
                && s.bytes().all(|b| b.is_ascii_digit())
        }) || self.software_version.is_empty()
            || self.software_version.chars().count() > 64
            || self.records.len() > 4096
            || self.redaction.len() > 4096
            || self.records.windows(2).any(|w| w[0].path >= w[1].path)
            || self.redaction.windows(2).any(|w| w[0].path >= w[1].path)
        {
            return Err(ReceiptError::Invalid);
        }
        let mut records = Vec::new();
        let mut redacted = Vec::new();
        let mut remaining = 1_048_576usize;
        for r in &self.records {
            let value = r.value()?;
            remaining = remaining
                .checked_sub(value.canonical_bytes()?.len())
                .ok_or(ReceiptError::Invalid)?;
            records.push(value)
        }
        for r in &self.redaction {
            if self
                .records
                .binary_search_by(|f| f.path.cmp(&r.path))
                .is_err()
                || r.members.is_empty()
                || r.members.len() > 4096
                || r.members
                    .iter()
                    .any(|s| !s.starts_with('/') || s.len() > 1024)
            {
                return Err(ReceiptError::Invalid);
            }
            for s in &r.members {
                remaining = remaining
                    .checked_sub(s.len())
                    .ok_or(ReceiptError::Invalid)?
            }
            redacted.push(object([
                ("path", (&r.path).into()),
                ("members", V::Array(r.members.iter().map(V::from).collect())),
            ]))
        }
        let chain = match &self.chain {
            None => V::Null,
            Some(c) if c.rows > 0 && c.bytes > 0 => object([
                ("path", "chain.jsonl".into()),
                ("sha256", c.sha256.into()),
                ("bytes", c.bytes.into()),
                ("rows", c.rows.into()),
                (
                    "head",
                    object([("seq", c.head_seq.into()), ("hash", c.head_hash.into())]),
                ),
            ]),
            _ => return Err(ReceiptError::Invalid),
        };
        Ok(alloc::vec![
            ("schema_version".into(), (&self.schema_version).into()),
            ("bundle_id".into(), self.bundle_id.as_str().into()),
            ("task_id".into(), self.task_id.as_str().into()),
            ("database_epoch".into(), self.database_epoch.as_str().into()),
            ("exported_at".into(), self.exported_at.to_rfc3339()?.into()),
            ("software_version".into(), (&self.software_version).into()),
            (
                "redaction".into(),
                object([("class", "default".into()), ("records", V::Array(redacted))])
            ),
            ("records".into(), V::Array(records)),
            ("chain".into(), chain)
        ])
    }
    /// Domain-separated digest input, excluding signature and manifest_digest.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, ReceiptError> {
        let mut fields = self.members()?;
        fields.push((
            "domain".into(),
            "task-runtime.evidence-bundle-manifest".into(),
        ));
        Ok(V::Object(fields).canonical_bytes()?)
    }
    /// Complete canonical manifest file, including either a signature or null.
    pub fn file_bytes(&self) -> Result<Vec<u8>, ReceiptError> {
        let mut fields = self.members()?;
        fields.push(("manifest_digest".into(), self.manifest_digest.into()));
        let signature = match &self.signature {
            Some(s) if key_valid(&s.key_id) => {
                let mut hex = String::new();
                use core::fmt::Write;
                for b in s.ed25519 {
                    write!(hex, "{b:02x}").map_err(|_| ReceiptError::Invalid)?
                }
                object([("key_id", (&s.key_id).into()), ("ed25519_hex", hex.into())])
            }
            None => V::Null,
            _ => return Err(ReceiptError::Invalid),
        };
        fields.push(("signature".into(), signature));
        Ok(V::Object(fields).canonical_bytes()?)
    }
    /// Recompute the manifest digest.
    pub fn digest(&self, h: &dyn Hasher) -> Result<Sha256Digest, ReceiptError> {
        Ok(Sha256Digest::from_bytes(h.sha256(&self.canonical_bytes()?)))
    }
    fn message(&self) -> String {
        format!(
            "task-runtime/evidence-bundle/v1\n{}",
            self.manifest_digest.to_oags_string()
        )
    }
    /// Sign the OAGS message without a trailing newline.
    pub fn sign(mut self, h: &dyn Hasher, s: &dyn Ed25519Signer) -> Result<Self, ReceiptError> {
        if !key_valid(s.key_id()) {
            return Err(ReceiptError::Invalid);
        }
        self.manifest_digest = self.digest(h)?;
        self.signature = Some(ManifestSignature {
            key_id: s.key_id().into(),
            ed25519: s.sign(self.message().as_bytes())?,
        });
        Ok(self)
    }
    /// Require a signature from the pinned key.
    pub fn verify(
        &self,
        key: TrustedKey<'_>,
        h: &dyn Hasher,
        v: &dyn Ed25519Verifier,
    ) -> Result<(), ReceiptError> {
        let sig = self.signature.as_ref().ok_or(ReceiptError::Signature)?;
        if !key_valid(key.id) || sig.key_id != key.id || self.manifest_digest != self.digest(h)? {
            return Err(ReceiptError::Invalid);
        }
        Ok(v.verify(key.public_key, self.message().as_bytes(), &sig.ed25519)?)
    }
}
