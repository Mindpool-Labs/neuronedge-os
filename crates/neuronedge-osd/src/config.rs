//! Local startup file and disabled execution backends.
use crate::{DaemonError, NeuronEdgeOsDaemonConfig};
use neuronedge_os_crypto_traits::SecretBytes;
use neuronedge_os_sandbox::{ConfinementPolicy, CredentialMode};
use neuronedge_os_types::TenantId;
use serde::Deserialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    sync::Arc,
};
use task_runtime_adapters::{
    capabilities::{Capabilities, Capability},
    config::PlacementConfig,
    reference::*,
    traits::*,
};
use task_runtime_core::coordinator::{PinnedSyncAttestationKey, ReconnectSyncConfig};
use task_runtime_core::{profile::InstanceIdentity, reason::ReasonCode, roles::Role};
use task_runtime_runtime::{runtime::Adapters, EnrolledHardwareKey, HardwareKeyAlgorithm};
use DaemonError::Denied;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RevocationAuthorityKeyConfig {
    pub tenant_id: TenantId,
    pub key_id: String,
    pub public_key_hex: String,
}

#[derive(Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct AdvisorySettings {
    pub enabled: bool,
    pub max_duration_secs: u64,
    pub max_output_tokens: u32,
}
impl Default for AdvisorySettings {
    fn default() -> Self {
        Self {
            enabled: false,
            max_duration_secs: 10,
            max_output_tokens: 128,
        }
    }
}
pub(crate) type Pins = BTreeMap<(TenantId, String), [u8; 32]>;
fn identifier(s: &str, max: usize) -> bool {
    (1..=max).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b))
}
impl Settings {
    fn validate_extensions(&mut self) -> Result<(), DaemonError> {
        let a = &mut self.advisory_summarizer;
        a.max_duration_secs = a.max_duration_secs.clamp(1, 15);
        a.max_output_tokens = a.max_output_tokens.clamp(32, 128);
        if a.enabled
            && self
                .local_model
                .as_ref()
                .is_none_or(|m| m.max_seq_len < a.max_output_tokens as usize + 512)
            || self
                .installation_id
                .as_ref()
                .is_some_and(|v| !identifier(v, 128))
            || self.coordinator.is_some()
                && !self.revocation_opt_in_tenants.is_empty()
                && self.installation_id.is_none()
            || !(10..=300).contains(&self.revocation_relay_poll_interval_secs.unwrap_or(30))
        {
            return Err(Denied);
        }
        let mut used = BTreeSet::new();
        for key in self
            .pack_roots
            .values()
            .chain(
                self.wasm_lane
                    .iter()
                    .flat_map(|w| w.compiler_roots.values()),
            )
            .chain(
                self.hardware_keys
                    .iter()
                    .filter(|k| k.algorithm == "ed25519")
                    .map(|k| &k.public_key_hex),
            )
        {
            let mut bytes = [0; 32];
            hex::decode_to_slice(key, &mut bytes).map_err(|_| Denied)?;
            used.insert(bytes);
        }
        for k in &self.revocation_authority_keys {
            let mut bytes = [0; 32];
            hex::decode_to_slice(&k.public_key_hex, &mut bytes).map_err(|_| Denied)?;
            neuronedge_os_crypto_fips::validate_ed25519_public_key(&bytes).map_err(|_| Denied)?;
            if !identifier(&k.key_id, 64)
                || hex::encode(bytes) != k.public_key_hex
                || task_runtime_core::ed25519::VerifyingKey::from_bytes(&bytes).is_err()
                || !used.insert(bytes)
                || self
                    .pins
                    .insert((k.tenant_id.clone(), k.key_id.clone()), bytes)
                    .is_some()
            {
                return Err(Denied);
            }
        }
        if self
            .revocation_opt_in_tenants
            .iter()
            .any(|t| !self.pins.keys().any(|(tenant, _)| tenant == t))
        {
            return Err(Denied);
        }
        if let Some(c) = &self.coordinator {
            self.sync_config = c
                .reconnect_sync
                .as_ref()
                .map(|sync| self.prepare_sync(sync, &c.key_id, used))
                .transpose()?;
        }
        Ok(())
    }

    fn prepare_sync(
        &self,
        sync: &SyncSettings,
        transport_id: &str,
        mut used: BTreeSet<[u8; 32]>,
    ) -> Result<ReconnectSyncConfig, DaemonError> {
        if self.installation_id.as_deref() != Some(sync.installation_id.as_str())
            || !self
                .revocation_opt_in_tenants
                .iter()
                .any(|tenant| tenant == &sync.tenant_id)
            || !identifier(&sync.installation_id, 128)
            || sync.coordinator_sync_attestation_keys.is_empty()
            || sync.revoked_sync_attestation_kids.iter().any(|kid| {
                !identifier(kid, 128)
                    || !sync
                        .coordinator_sync_attestation_keys
                        .iter()
                        .any(|key| key.kid == *kid)
            })
            || sync.revoked_sync_attestation_kids.len()
                == sync.coordinator_sync_attestation_keys.len()
        {
            return Err(Denied);
        }
        let roots = self
            .pack_roots
            .iter()
            .chain(self.wasm_lane.iter().flat_map(|w| &w.compiler_roots));
        let mut ids = BTreeSet::from([
            transport_id,
            self.writer_key_id.as_str(),
            self.checkpoint_key_id.as_str(),
        ]);
        ids.extend(self.hardware_keys.iter().map(|k| k.credential_id.as_str()));
        ids.extend(self.pinned_sim_actuators.keys().map(String::as_str));
        ids.extend(self.pins.keys().map(|(_, kid)| kid.as_str()));
        used.extend(self.pins.values().copied());
        used.extend(
            self.pinned_sim_actuators
                .values()
                .map(|a| a.receiver_pubkey_ed25519),
        );
        let mut other_role_keys = Vec::new();
        for (kid, value) in roots {
            ids.insert(kid);
            let mut public_key = [0; 32];
            hex::decode_to_slice(value, &mut public_key).map_err(|_| Denied)?;
            other_role_keys.push(PinnedSyncAttestationKey {
                kid: kid.clone(),
                public_key,
            });
        }
        let mut keys = Vec::new();
        for pin in &sync.coordinator_sync_attestation_keys {
            let mut public_key = [0; 32];
            hex::decode_to_slice(&pin.pubkey_hex, &mut public_key).map_err(|_| Denied)?;
            neuronedge_os_crypto_fips::primitives::validate_ed25519_public_key(&public_key)
                .map_err(|_| Denied)?;
            if !identifier(&pin.kid, 128)
                || hex::encode(public_key) != pin.pubkey_hex
                || !ids.insert(&pin.kid)
                || !used.insert(public_key)
            {
                return Err(Denied);
            }
            keys.push(PinnedSyncAttestationKey {
                kid: pin.kid.clone(),
                public_key,
            });
        }
        // Runtime checks live transport, receipt, hardware and receiver keys at attachment.
        Ok(ReconnectSyncConfig {
            tenant_id: sync.tenant_id.as_str().to_owned(),
            installation_id: sync.installation_id.clone(),
            coordinator_sync_attestation_keys: keys,
            revoked_sync_attestation_kids: sync.revoked_sync_attestation_kids.clone(),
            revocation_keys: Vec::new(),
            other_role_keys,
        })
    }

    // Read the final host pins before startup. A different tenant's key must
    // never authorize a directive for this installation.
    pub(crate) fn take_sync_config(&mut self) -> Result<Option<ReconnectSyncConfig>, DaemonError> {
        let Some(mut sync) = self.sync_config.take() else {
            return Ok(None);
        };
        for ((tenant, kid), key) in &self.pins {
            if sync
                .coordinator_sync_attestation_keys
                .iter()
                .any(|pin| pin.kid == *kid || pin.public_key == *key)
            {
                return Err(Denied);
            }
            let pins = if tenant.as_str() == sync.tenant_id {
                &mut sync.revocation_keys
            } else {
                &mut sync.other_role_keys
            };
            pins.push(PinnedSyncAttestationKey {
                kid: kid.clone(),
                public_key: *key,
            });
        }
        Ok(Some(sync))
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ModelSettings {
    #[serde(default)]
    pub infer_threads: Option<usize>,
    pub path: PathBuf,
    pub expected_sha256: String,
    pub max_sessions: usize,
    pub max_kv_bytes_per_session: usize,
    pub max_seq_len: usize,
    #[serde(default)]
    pub max_sessions_per_tenant: Option<usize>,
    #[serde(default)]
    pub session_idle_ttl_secs: Option<u64>,
    #[serde(default)]
    pub max_infer_duration_secs: Option<u64>,
}
impl ModelSettings {
    pub fn load(self) -> Result<Arc<crate::InferenceRouter>, DaemonError> {
        let mut digest = [0; 32];
        hex::decode_to_slice(self.expected_sha256, &mut digest).map_err(|_| Denied)?;
        let weights = neuronedge_os_infer::SealedWeights::load_from_file(
            &self.path,
            16usize.saturating_mul(1 << 30),
            &neuronedge_os_crypto_fips::FipsHasher,
            Some(neuronedge_os_types::Sha256Digest::from_bytes(digest)),
        )
        .map_err(|_| Denied)?;
        let defaults = crate::LocalInferenceConfig::default();
        let max_sessions_per_tenant = self
            .max_sessions_per_tenant
            .unwrap_or_else(|| defaults.max_sessions_per_tenant.min(self.max_sessions));
        let session_idle_ttl = self
            .session_idle_ttl_secs
            .map(std::time::Duration::from_secs)
            .unwrap_or(defaults.session_idle_ttl);
        let max_infer_duration = self
            .max_infer_duration_secs
            .map(std::time::Duration::from_secs)
            .unwrap_or(defaults.max_infer_duration);
        let local = crate::LocalInferenceEngine::new(
            Arc::new(weights),
            crate::LocalInferenceConfig {
                infer_threads: self.infer_threads.unwrap_or(defaults.infer_threads),
                max_sessions: self.max_sessions,
                max_sessions_per_tenant,
                session_idle_ttl,
                max_infer_duration,
                max_kv_bytes_per_session: self.max_kv_bytes_per_session,
                max_seq_len: self.max_seq_len,
            },
        )?;
        Ok(Arc::new(crate::InferenceRouter::new(
            Some(Arc::new(local)),
            None,
            None,
        )))
    }
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct WasmSettings {
    worker: PathBuf,
    worker_sha256: String,
    compiler_roots: BTreeMap<String, String>,
    #[serde(default)]
    allow_dev_confinement: bool,
    wasm_module_root: Option<PathBuf>,
    #[serde(default)]
    allowed_modules_by_tenant: Option<BTreeMap<neuronedge_os_types::TenantId, BTreeSet<String>>>,
    max_concurrent_executions: usize,
    max_concurrent_per_tenant: Option<usize>,
    limits: neuronedge_os_lane_wasm::ExecutionLimits,
    max_host_calls: usize,
    max_host_call_bytes: usize,
}
impl WasmSettings {
    fn supervisor(self) -> Result<Arc<neuronedge_os_lane_wasm::WasmLaneSupervisor>, DaemonError> {
        use neuronedge_os_lane_wasm::*;
        let mut roots = TrustRoots::new();
        for (name, key) in self.compiler_roots {
            let mut bytes = [0; 32];
            hex::decode_to_slice(key, &mut bytes).map_err(|_| Denied)?;
            roots.insert(name, bytes);
        }
        if self
            .allowed_modules_by_tenant
            .as_ref()
            .is_some_and(BTreeMap::is_empty)
            || roots.is_empty()
            || !self
                .wasm_module_root
                .as_ref()
                .is_some_and(|p| p.is_absolute())
        {
            return Err(Denied);
        }
        WasmLaneSupervisor::with_config(
            self.worker,
            roots,
            WasmLanePolicy {
                max_concurrent_executions: self.max_concurrent_executions,
                max_concurrent_per_tenant: self
                    .max_concurrent_per_tenant
                    .unwrap_or(self.max_concurrent_executions.div_ceil(2)),
                max_revoked_sessions_per_tenant: 256,
                wasm_module_root: self.wasm_module_root,
                allowed_modules_by_tenant: self.allowed_modules_by_tenant.unwrap_or_default(),
                limits: self.limits,
                max_host_calls: self.max_host_calls,
                max_host_call_bytes: self.max_host_call_bytes,
            },
            WasmSupervisorConfig {
                worker_sha256: Some(
                    neuronedge_os_types::Sha256Digest::parse_oags(&self.worker_sha256)
                        .map_err(|_| Denied)?,
                ),
                allow_dev_confinement: self.allow_dev_confinement,
                ..Default::default()
            },
        )
        .map(Arc::new)
        .map_err(|_| Denied)
    }
}
pub(crate) fn anchor_interval(seconds: Option<u64>) -> Result<std::time::Duration, DaemonError> {
    match seconds.unwrap_or(300) {
        n @ 60..=86_400 => Ok(std::time::Duration::from_secs(n)),
        _ => Err(Denied),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Settings {
    #[serde(default)]
    pub revocation_opt_in_tenants: BTreeSet<TenantId>,
    #[serde(default)]
    pub installation_id: Option<String>,
    #[serde(default)]
    pub revocation_relay_poll_interval_secs: Option<u64>,
    #[serde(default)]
    pub revocation_authority_keys: Vec<RevocationAuthorityKeyConfig>,
    #[serde(skip)]
    pub pins: Pins,
    #[serde(skip)]
    sync_config: Option<ReconnectSyncConfig>,
    #[serde(default)]
    pub advisory_summarizer: AdvisorySettings,
    #[serde(default)]
    pub export_head_anchor_opt_in_tenant: Option<neuronedge_os_types::TenantId>,
    #[serde(default)]
    pub export_head_anchor_interval_secs: Option<u64>,
    pub defense_telemetry_opt_in_tenant: Option<neuronedge_os_types::TenantId>,
    #[serde(default)]
    pub defense_policies:
        BTreeMap<neuronedge_os_types::TenantId, neuronedge_os_types::DefensePolicyV1>,
    #[serde(default)]
    pub operator_gid: Option<u32>,
    #[serde(default)]
    pub uid_groups: BTreeMap<u32, Vec<u32>>,
    #[serde(default)]
    pub pinned_sim_actuators: BTreeMap<String, task_runtime_core::motion::PinnedSimActuatorConfig>,
    pub local_model: Option<ModelSettings>,
    pub wasm_lane: Option<WasmSettings>,
    pub state_dir: PathBuf,
    pub forensic_dir: Option<PathBuf>,
    #[serde(default = "tenant_limit")]
    pub max_per_tenant_sinkholes: u16,
    #[serde(default = "global_limit")]
    pub max_concurrent_sinkholes: u16,
    #[serde(default = "storage_limit")]
    pub max_total_forensic_bytes: u64,
    pub checkpoint_path: PathBuf,
    pub writer_seed: PathBuf,
    pub checkpoint_seed: PathBuf,
    pub writer_key_id: String,
    pub checkpoint_key_id: String,
    pub rp_id: String,
    pub expected_origin: String,
    pub hardware_keys: Vec<Key>,
    pub sources_dir: PathBuf,
    #[serde(default)]
    pub approval_scopes: BTreeMap<u32, Scope>,
    #[serde(default)]
    pub pack_roots: BTreeMap<String, String>,
    #[serde(default)]
    pub packs: Vec<Pack>,
    pub coordinator: Option<Coordinator>,
    pub expected_uid: u32,
    pub expected_gid: u32,
    #[serde(default)]
    pub supplementary_gids: BTreeSet<u32>,
    #[serde(default)]
    pub read_only_paths: Vec<PathBuf>,
    pub read_write_paths: Vec<PathBuf>,
    #[serde(default)]
    pub live_credentials: bool,
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Pack {
    pub(crate) pack_id: String,
    version: String,
    abi_major: u16,
    abi_minor: u16,
    risk_class: String,
    pub(crate) binary_sha256: String,
    signer_key_id: String,
    signature_hex: String,
    pub(crate) artifact: PathBuf,
    entitled: bool,
    console_enabled: bool,
    local_allowed: bool,
}
impl Pack {
    pub fn register(self, host: &crate::CapabilityHost) -> Result<(), DaemonError> {
        use neuronedge_os_types::{
            CapabilityAbiVersion, CapabilityPackId, CapabilityPackManifest, CapabilityRiskClass,
            Sha256Digest,
        };
        let manifest = CapabilityPackManifest::new(
            CapabilityPackId::parse(&self.pack_id).map_err(|_| Denied)?,
            self.version,
            CapabilityAbiVersion {
                major: self.abi_major,
                minor: self.abi_minor,
            },
            match self.risk_class.as_str() {
                "read_only_advisory" => CapabilityRiskClass::ReadOnlyAdvisory,
                "side_effecting" => CapabilityRiskClass::SideEffecting,
                _ => return Err(Denied),
            },
            Sha256Digest::parse_oags(&self.binary_sha256).map_err(|_| Denied)?,
            self.signer_key_id,
            self.signature_hex,
        )
        .map_err(|_| Denied)?;
        if !fs::symlink_metadata(&self.artifact)?.is_file() {
            return Err(Denied);
        }
        host.register_with_path(
            manifest,
            self.artifact,
            self.entitled,
            self.console_enabled,
            self.local_allowed,
        )
    }
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Scope {
    pub methods: Vec<String>,
    pub targets: Vec<String>,
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Coordinator {
    #[serde(default)]
    pub allow_legacy_unsigned_reconnect: bool,
    pub reconnect_sync: Option<SyncSettings>,
    pub coordinator_id: String,
    pub origin: String,
    pub key_id: String,
    pub seed: PathBuf,
    pub timeout_ms: u64,
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SyncSettings {
    tenant_id: TenantId,
    installation_id: String,
    coordinator_sync_attestation_keys: Vec<SyncKey>,
    #[serde(default)]
    revoked_sync_attestation_kids: BTreeSet<String>,
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SyncKey {
    kid: String,
    pubkey_hex: String,
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Key {
    credential_id: String,
    owner_subject: String,
    algorithm: String,
    public_key_hex: String,
    allowed_roles: BTreeSet<Role>,
}
impl Settings {
    pub fn enrollment(&self) -> Result<BTreeMap<String, EnrolledHardwareKey>, DaemonError> {
        let mut keys = BTreeMap::new();
        for k in &self.hardware_keys {
            let key = EnrolledHardwareKey {
                credential_id: k.credential_id.clone(),
                owner_subject: k.owner_subject.clone(),
                algorithm: match k.algorithm.as_str() {
                    "ed25519" => HardwareKeyAlgorithm::Ed25519,
                    "es256" => HardwareKeyAlgorithm::Es256,
                    _ => return Err(Denied),
                },
                public_key: hex::decode(&k.public_key_hex).map_err(|_| Denied)?,
                allowed_roles: k.allowed_roles.clone(),
            };
            if keys.insert(key.credential_id.clone(), key).is_some() {
                return Err(Denied);
            }
        }
        Ok(keys)
    }
}
impl NeuronEdgeOsDaemonConfig {
    /// Optional `local_model` requires `path`, hex `expected_sha256`, `max_sessions`,
    /// `max_kv_bytes_per_session` and `max_seq_len`.
    /// Parse trusted JSON or a file with a .toml extension. Optional
    /// `defense_policies` entries pin the effective settings per tenant.
    /// Seeds are paths to owner-only raw 32-byte files.
    /// Required JSON keys are `state_dir`, `checkpoint_path`, `writer_seed`,
    /// `checkpoint_seed`, `writer_key_id`, `checkpoint_key_id`, `rp_id`,
    /// `expected_origin`, `hardware_keys`, `sources_dir`, `expected_uid`,
    /// `expected_gid` and `read_write_paths`. A hardware key has `credential_id`,
    /// `owner_subject`, `algorithm` (ed25519 or es256), `public_key_hex` and
    /// `allowed_roles`. Use `approval_scopes` to map UIDs to methods and targets.
    /// The sources directory holds role-map.toml, policies/, profiles/, trust.json,
    /// revocation.json, observations.json and lifecycle.json. Optional `pack_roots`
    /// maps signer IDs to public key hex. Each entry of `packs` uses the pack
    /// summary fields except enabled, plus artifact (file path) and signature_hex.
    pub fn load(path: &Path) -> Result<Self, DaemonError> {
        let mut file = trusted_file(path)?;
        let mut bytes = Vec::new();
        std::io::Read::read_to_end(&mut file, &mut bytes)?;
        if path.extension().is_some_and(|v| v == "toml") {
            Self::from_settings(
                toml::from_str(std::str::from_utf8(&bytes).map_err(|_| Denied)?)
                    .map_err(|_| Denied)?,
            )
        } else {
            Self::from_json(&bytes)
        }
    }
    /// Parse strict JSON. Only descriptors 0 through 2 are admitted by default.
    pub fn from_json(bytes: &[u8]) -> Result<Self, DaemonError> {
        Self::from_settings(serde_json::from_slice(bytes).map_err(|_| Denied)?)
    }
    fn from_settings(mut settings: Settings) -> Result<Self, DaemonError> {
        settings.validate_extensions()?;
        anchor_interval(settings.export_head_anchor_interval_secs)?;
        if !(1..=2).contains(&settings.max_per_tenant_sinkholes)
            || !(1..=4).contains(&settings.max_concurrent_sinkholes)
            || !(1_048_576..=67_108_864).contains(&settings.max_total_forensic_bytes)
        {
            return Err(Denied);
        }
        let confinement_policy = ConfinementPolicy {
            expected_uid: settings.expected_uid,
            expected_gid: settings.expected_gid,
            allowed_supplementary_gids: settings.supplementary_gids.clone(),
            read_only_paths: {
                #[cfg(target_os = "linux")]
                {
                    let mut paths = settings.read_only_paths.clone();
                    if settings.operator_gid.is_some() {
                        paths.extend([PathBuf::from("/etc/passwd"), PathBuf::from("/etc/group")]);
                    }
                    paths
                }
                #[cfg(not(target_os = "linux"))]
                settings.read_only_paths.clone()
            },
            read_write_paths: settings.read_write_paths.clone(),
            credential_mode: if settings.live_credentials {
                CredentialMode::Live
            } else {
                CredentialMode::SyntheticPreview
            },
            ..Default::default()
        };
        let lane_a = settings
            .wasm_lane
            .take()
            .map(WasmSettings::supervisor)
            .transpose()?;
        Ok(Self {
            export_head_anchor_opt_in_tenant: settings.export_head_anchor_opt_in_tenant.take(),
            export_head_anchor_interval_secs: settings.export_head_anchor_interval_secs,
            defense_telemetry_opt_in_tenant: settings.defense_telemetry_opt_in_tenant.take(),
            defense_policies: std::mem::take(&mut settings.defense_policies),
            pinned_sim_actuators: std::mem::take(&mut settings.pinned_sim_actuators),
            settings,
            confinement_policy,
            connectors: Default::default(),
            bindings: Vec::new(),
            #[cfg(test)]
            test_transport: None,
            #[cfg(test)]
            coordinator_transport: None,
            inference_router: None,
            edge_workspace: None,
            workflows: Default::default(),
            workflow_profiles: Default::default(),
            lane_a,
            lane_b: None,
            tls_roots: rustls::RootCertStore::empty(),
        })
    }
}
pub(crate) fn seed(path: &Path) -> Result<SecretBytes, DaemonError> {
    let mut file = trusted_file(path)?;
    let m = file.metadata()?;
    if !m.is_file()
        || m.uid() != rustix::process::geteuid().as_raw()
        || m.mode() & 0o077 != 0
        || m.len() != 32
    {
        return Err(Denied);
    }
    let mut bytes = zeroize::Zeroizing::new([0u8; 32]);
    std::io::Read::read_exact(&mut file, &mut *bytes)?;
    Ok(SecretBytes::new(bytes.to_vec()))
}
struct Disabled;
#[async_trait::async_trait]
impl WorkspaceAdapter for Disabled {
    fn capabilities(&self) -> Capabilities {
        Capabilities::of(&[Capability::WorkspaceStart])
    }
    fn instance(&self) -> Result<InstanceIdentity, ReasonCode> {
        Err(ReasonCode::AuthorityDenied)
    }
    async fn start(&self, _: WorkspaceSpec) -> Result<Box<dyn WorkspaceHandle>, ReasonCode> {
        Err(ReasonCode::AuthorityDenied)
    }
}
#[async_trait::async_trait]
impl InferenceAdapter for Disabled {
    fn capabilities(&self) -> Capabilities {
        Capabilities::none()
    }
    async fn complete(
        &self,
        _: &InferenceRequest,
        _: &Secret,
    ) -> Result<InferenceResult, DispatchError> {
        Err(DispatchError::NotSent(ReasonCode::AuthorityDenied))
    }
}
#[async_trait::async_trait]
impl SecretSource for Disabled {
    fn capabilities(&self) -> Capabilities {
        Capabilities::none()
    }
    async fn available(&self, _: &str) -> Result<bool, ReasonCode> {
        Ok(false)
    }
    async fn resolve(&self, _: &str) -> Result<Secret, ReasonCode> {
        Err(ReasonCode::AuthorityDenied)
    }
}
pub(crate) fn trusted_file(path: &Path) -> Result<fs::File, DaemonError> {
    use rustix::fs::{open, Mode, OFlags};
    let file = fs::File::from(
        open(
            path,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::empty(),
        )
        .map_err(|_| Denied)?,
    );
    let m = file.metadata()?;
    if !m.is_file()
        || m.mode() & 0o022 != 0
        || (m.uid() != 0 && m.uid() != rustix::process::geteuid().as_raw())
    {
        return Err(Denied);
    }
    Ok(file)
}
fn check_source(path: &Path) -> Result<(), ReasonCode> {
    protected_directory(path.parent().ok_or(ReasonCode::AuthorityDenied)?)
        .map_err(|_| ReasonCode::AuthorityDenied)?;
    trusted_file(path).map_err(|_| ReasonCode::AuthorityDenied)?;
    Ok(())
}
struct LocalPolicy(policy::FilePolicySource);
#[async_trait::async_trait]
impl PolicySource for LocalPolicy {
    fn capabilities(&self) -> Capabilities {
        self.0.capabilities()
    }
    async fn current(
        &self,
        org: &task_runtime_core::ids::Id,
    ) -> Result<task_runtime_core::records::policy::PolicyRecord, ReasonCode> {
        check_source(&self.0.dir.join(format!("{org}.json")))?;
        self.0.current(org).await
    }
}
pub(crate) fn bind_host_keys(
    sync: &mut ReconnectSyncConfig,
    sources: &Path,
    lane: Option<&neuronedge_os_lane_wasm::WasmLaneSupervisor>,
) -> Result<(), DaemonError> {
    // Only the daemon can complete revocation containment.
    sync.other_role_keys.append(&mut sync.revocation_keys);
    if let Some(lane) = lane {
        for (kid, public_key) in lane.compiler_roots() {
            let pin = PinnedSyncAttestationKey {
                kid: kid.clone(),
                public_key: *public_key,
            };
            if !sync.other_role_keys.contains(&pin) {
                sync.other_role_keys.push(pin);
            }
        }
    }
    let path = sources.join("trust.json");
    if path.symlink_metadata().is_ok() || path.try_exists()? {
        use std::io::Read;
        let mut bytes = Vec::new();
        trusted_file(&path)?.read_to_end(&mut bytes)?;
        let trust = task_runtime_core::profile::load_trust_source(&bytes).map_err(|_| Denied)?;
        check_publishers(&trust, &sync.coordinator_sync_attestation_keys).map_err(|_| Denied)?;
    }
    Ok(())
}

fn check_publishers(
    trust: &task_runtime_core::profile::TrustSource,
    keys: &[PinnedSyncAttestationKey],
) -> Result<(), ReasonCode> {
    if trust.publishers.iter().any(|publisher| {
        keys.iter().any(|key| {
            publisher.publisher == key.kid
                || publisher.ed25519_public_key_hex == hex::encode(key.public_key)
        })
    }) {
        return Err(ReasonCode::AuthorityDenied);
    }
    Ok(())
}

struct LocalProfiles(
    profile_source::FileProfileSource,
    Vec<PinnedSyncAttestationKey>,
);
#[async_trait::async_trait]
impl ExecutionProfileSource for LocalProfiles {
    fn capabilities(&self) -> Capabilities {
        self.0.capabilities()
    }
    async fn load(
        &self,
        id: &task_runtime_core::ids::Id,
        version: &str,
    ) -> Result<Vec<u8>, ReasonCode> {
        if version.contains('/') {
            return Err(ReasonCode::AuthorityDenied);
        }
        protected_directory(&self.0.profiles_dir).map_err(|_| ReasonCode::AuthorityDenied)?;
        check_source(
            &self
                .0
                .profiles_dir
                .join(id.as_str())
                .join(format!("{version}.json")),
        )?;
        self.0.load(id, version).await
    }
    async fn trust_source(&self) -> Result<task_runtime_core::profile::TrustSource, ReasonCode> {
        check_source(&self.0.trust_path)?;
        let trust = self.0.trust_source().await?;
        check_publishers(&trust, &self.1)?;
        Ok(trust)
    }
}
struct LocalRevocations(revocation::FileRevocationSource);
impl LocalRevocations {
    fn check(&self) -> Result<(), ReasonCode> {
        check_source(&self.0.path)?;
        let side = self.0.path.with_file_name("runtime-revocations.json");
        match fs::symlink_metadata(&side) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            _ => check_source(&side),
        }
    }
}
#[async_trait::async_trait]
impl RevocationSource for LocalRevocations {
    fn capabilities(&self) -> Capabilities {
        self.0.capabilities()
    }
    async fn version(&self, id: &task_runtime_core::ids::Id) -> Result<u64, ReasonCode> {
        self.check()?;
        self.0.version(id).await
    }
    async fn is_revoked(&self, id: &task_runtime_core::ids::Id) -> Result<bool, ReasonCode> {
        self.check()?;
        self.0.is_revoked(id).await
    }
    async fn revoke(&self, id: &task_runtime_core::ids::Id) -> Result<(), ReasonCode> {
        self.check()?;
        self.0.revoke(id).await
    }
}

struct LocalLifecycle(lifecycle::FileLifecycleStatus);
#[async_trait::async_trait]
impl LifecycleStatus for LocalLifecycle {
    fn capabilities(&self) -> Capabilities {
        self.0.capabilities()
    }
    async fn current(&self) -> Result<LifecycleReading, ReasonCode> {
        check_source(&self.0.path)?;
        self.0.current().await
    }
    async fn acknowledge_drain(
        &self,
        generation: u64,
        state: task_runtime_core::records::lease::DrainState,
    ) -> Result<(), ReasonCode> {
        check_source(&self.0.path)?;
        let ack = self.0.path.with_file_name("lifecycle.json.ack.json");
        if !matches!(fs::symlink_metadata(&ack),Err(e) if e.kind()==std::io::ErrorKind::NotFound) {
            check_source(&ack)?;
        }
        self.0.acknowledge_drain(generation, state).await
    }
}
struct LocalObservations(observations::FileObservationSource);
#[async_trait::async_trait]
impl AdmissionEvidenceSource for LocalObservations {
    fn capabilities(&self) -> Capabilities {
        self.0.capabilities()
    }
    async fn observations(
        &self,
        instance: &InstanceIdentity,
    ) -> Result<Vec<task_runtime_core::records::admission::Observation>, ReasonCode> {
        check_source(&self.0.path)?;
        self.0.observations(instance).await
    }
}
pub(crate) struct LocalRoles {
    source: identity::FileIdentitySource,
    operator_gid: Option<u32>,
    uid_groups: BTreeMap<u32, Vec<u32>>,
    supplementary_gids: BTreeSet<u32>,
    validated: std::sync::Mutex<Option<RoleMap>>,
}
#[async_trait::async_trait]
impl IdentitySource for LocalRoles {
    fn capabilities(&self) -> Capabilities {
        self.source.capabilities()
    }
    async fn role_map(&self) -> Result<RoleMap, ReasonCode> {
        check_source(&self.source.path)?;
        let map = self.source.role_map().await?;
        let mut validated = self
            .validated
            .lock()
            .map_err(|_| ReasonCode::AuthorityDenied)?;
        if validated.as_ref() != Some(&map) {
            self.validate(&map)
                .map_err(|_| ReasonCode::AuthorityDenied)?;
            *validated = Some(map.clone());
        }
        Ok(map)
    }
}
pub(crate) fn adapters(
    dir: &Path,
    identity: Arc<LocalRoles>,
    sync: Option<&ReconnectSyncConfig>,
) -> Result<Adapters, DaemonError> {
    Ok(Adapters {
        identity,
        policy: Arc::new(LocalPolicy(policy::FilePolicySource {
            dir: dir.join("policies"),
        })),
        revocation: Arc::new(LocalRevocations(revocation::FileRevocationSource {
            path: dir.join("revocation.json"),
        })),
        secrets: Arc::new(Disabled),
        profile_source: Arc::new(LocalProfiles(
            profile_source::FileProfileSource {
                profiles_dir: dir.join("profiles"),
                trust_path: dir.join("trust.json"),
            },
            sync.map(|s| s.coordinator_sync_attestation_keys.clone())
                .unwrap_or_default(),
        )),
        lifecycle: Arc::new(LocalLifecycle(lifecycle::FileLifecycleStatus {
            path: dir.join("lifecycle.json"),
        })),
        time: Arc::new(trusted_time::SystemTrustedTime::new(1000).map_err(|_| Denied)?),
        workspace: Arc::new(Disabled),
        observations: Arc::new(LocalObservations(observations::FileObservationSource {
            path: dir.join("observations.json"),
        })),
        placement: Arc::new(placement_static::StaticPlacement::new(PlacementConfig {
            endpoint_ref: "disabled".into(),
            model_ref: "disabled".into(),
            placement_source_revision: "disabled".into(),
        })),
        inference: Arc::new(Disabled),
        actions: BTreeMap::new(),
        target_status: BTreeMap::new(),
    })
}

/// Resolve platform aliases, then check the directory chain from the root down.
/// A sticky shared ancestor can protect an existing service-owned child.
pub(crate) fn protected_directory(path: &Path) -> std::io::Result<PathBuf> {
    let denied = || std::io::Error::from(std::io::ErrorKind::PermissionDenied);
    let original = fs::symlink_metadata(path)?;
    let uid = rustix::process::geteuid().as_raw();
    if !original.is_dir() || original.uid() != uid || original.mode() & 0o022 != 0 {
        return Err(denied());
    }
    let resolved = path.canonicalize()?;
    for part in resolved.ancestors().collect::<Vec<_>>().into_iter().rev() {
        let m = fs::symlink_metadata(part)?;
        if !m.is_dir()
            || (m.uid() != 0 && m.uid() != uid)
            || (m.mode() & 0o022 != 0 && m.mode() & 0o1000 == 0)
        {
            return Err(denied());
        }
        if part == resolved && (m.dev(), m.ino()) != (original.dev(), original.ino()) {
            return Err(denied());
        }
    }
    Ok(resolved)
}
pub(crate) fn state_directory(path: &Path) -> Result<PathBuf, DaemonError> {
    use std::os::unix::fs::DirBuilderExt;
    if !path.is_absolute() {
        return Err(Denied);
    }
    if !path.try_exists()? {
        let parent = protected_directory(path.parent().ok_or(Denied)?)?;
        fs::DirBuilder::new()
            .mode(0o700)
            .create(parent.join(path.file_name().ok_or(Denied)?))?;
    }
    let root = protected_directory(path)?;
    if root.metadata()?.mode() & 0o077 != 0 {
        return Err(Denied);
    }
    for name in [
        "lock",
        "store.db",
        "store.db-wal",
        "store.db-shm",
        "store.db-journal",
    ] {
        match fs::symlink_metadata(root.join(name)) {
            Ok(m)
                if m.is_file()
                    && m.nlink() == 1
                    && m.uid() == rustix::process::geteuid().as_raw()
                    && m.mode() & 0o022 == 0 => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            _ => return Err(Denied),
        }
    }
    Ok(root)
}

/// Open a single-link trust anchor relative to verified directory descriptors.
/// A sticky shared directory may contain a protected directory, never the anchor itself.
pub fn open_trust_anchor(path: &Path) -> std::io::Result<fs::File> {
    use rustix::fs::{open, openat, Mode, OFlags};
    use std::path::Component;
    let denied = || std::io::Error::from(std::io::ErrorKind::PermissionDenied);
    let path = std::path::absolute(path)?;
    // These system aliases are fixed by macOS. Never resolve a caller-supplied link.
    #[cfg(target_os = "macos")]
    let path = if path.starts_with("/var") || path.starts_with("/tmp") {
        Path::new("/private").join(path.strip_prefix("/").map_err(|_| denied())?)
    } else {
        path
    };
    let uid = rustix::process::geteuid().as_raw();
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let mut dir = fs::File::from(open("/", flags | OFlags::DIRECTORY, Mode::empty())?);
    let mut prefix = PathBuf::from("/");
    let mut parts = path.components().skip(1).peekable();
    while let Some(part) = parts.next() {
        let Component::Normal(name) = part else {
            return Err(denied());
        };
        prefix.push(name);
        let last = parts.peek().is_none();
        let file = fs::File::from(openat(
            &dir,
            name,
            if last {
                flags
            } else {
                flags | OFlags::DIRECTORY
            },
            Mode::empty(),
        )?);
        let m = file.metadata()?;
        if m.uid() != 0 && m.uid() != uid {
            return Err(denied());
        }
        if last {
            if !m.is_file() || m.nlink() != 1 || m.mode() & 0o022 != 0 {
                return Err(denied());
            }
            return Ok(file);
        }
        if m.mode() & 0o022 != 0
            && (m.mode() & 0o1000 == 0
                || parts.clone().count() == 1
                || !(prefix == Path::new("/tmp") || prefix == Path::new("/private/tmp")))
        {
            return Err(denied());
        }
        dir = file;
    }
    Err(denied())
}

impl Settings {
    pub(crate) fn roles(&self) -> Result<Arc<LocalRoles>, DaemonError> {
        let path = protected_directory(&self.sources_dir)?.join("role-map.toml");
        Ok(Arc::new(LocalRoles {
            source: identity::FileIdentitySource { path },
            operator_gid: self.operator_gid,
            uid_groups: self.uid_groups.clone(),
            supplementary_gids: self.supplementary_gids.clone(),
            validated: Default::default(),
        }))
    }
    pub(crate) fn validate_roles(&self) -> Result<Arc<LocalRoles>, DaemonError> {
        let source = self.roles()?;
        std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    tokio::runtime::Builder::new_current_thread()
                        .build()?
                        .block_on(source.role_map())
                        .map_err(|_| Denied)
                })
                .join()
                .map_err(|_| Denied)
        })??;
        Ok(source)
    }
}
impl LocalRoles {
    fn validate(&self, map: &RoleMap) -> Result<(), DaemonError> {
        let mut seen = BTreeSet::new();
        for entry in &map.entries {
            if !seen.insert(entry.uid) {
                return Err(Denied);
            }
            if entry.roles.contains(&Role::RuntimeAdministrator)
                && entry
                    .person_subject
                    .as_ref()
                    .is_none_or(|s| s.trim().is_empty())
            {
                return Err(Denied);
            }
            if !entry.roles.contains(&Role::HarnessBridge) {
                continue;
            }
            if entry.roles.len() != 1 {
                return Err(Denied);
            }
            let gid = self.operator_gid.filter(|g| *g != u32::MAX).ok_or(Denied)?;
            let uid = entry.uid;
            if self.uid_groups.get(&uid).is_some_and(|v| v.contains(&gid)) {
                return Err(Denied);
            }
            if uid == rustix::process::geteuid().as_raw()
                && (self.supplementary_gids.contains(&gid)
                    || rustix::process::getegid().as_raw() == gid
                    || rustix::process::getgid().as_raw() == gid
                    || rustix::process::getgroups()
                        .map_err(|_| Denied)?
                        .iter()
                        .any(|g| g.as_raw() == gid))
            {
                return Err(Denied);
            }
            use nix::unistd::{Uid, User};
            let account = User::from_uid(Uid::from_raw(uid))
                .map_err(|_| Denied)?
                .ok_or(Denied)?;
            #[cfg(target_os = "linux")]
            let member = {
                let name = std::ffi::CString::new(account.name).map_err(|_| Denied)?;
                nix::unistd::getgrouplist(&name, account.gid)
                    .map_err(|_| Denied)?
                    .iter()
                    .any(|group| group.as_raw() == gid)
            };
            #[cfg(not(target_os = "linux"))]
            let member = nix::unistd::Group::from_gid(nix::unistd::Gid::from_raw(gid))
                .map_err(|_| Denied)?
                .is_some_and(|group| group.mem.contains(&account.name));
            if account.gid.as_raw() == gid || member {
                return Err(Denied);
            }
        }
        Ok(())
    }
}

fn tenant_limit() -> u16 {
    1
}
fn global_limit() -> u16 {
    2
}
fn storage_limit() -> u64 {
    16_777_216
}
