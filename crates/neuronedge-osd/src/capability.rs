//! Signed ABI v1 manifests. Hardware approval gates side effects.
use crate::{ipc::*, DaemonError};
use neuronedge_os_crypto_fips::{FipsEd25519Verifier, FipsHardwareKeyVerifier, FipsHasher};
use neuronedge_os_crypto_traits::{
    Csprng, HardwareKeyAssertion, HardwareKeyPolicy, HardwareKeyVerifier, Hasher,
};
use neuronedge_os_policy::{verify_capability_pack, VerifiedCapabilityPack};
use neuronedge_os_sensor_ingest::{AuditLedgerSink, CapabilityGate, WorkerControl};
use neuronedge_os_types::{CapabilityPackManifest, CapabilityRiskClass, Sha256Digest};
use std::{
    collections::BTreeMap,
    fs,
    io::{Read, Write},
    os::unix::fs::OpenOptionsExt,
    path::PathBuf,
    sync::{Arc, Mutex},
};
use task_runtime_core::roles::Role;
use task_runtime_runtime::{
    EnrolledHardwareKey, HardwareKeyAlgorithm, HardwareKeySubmission, NeuronEdgeOsStrictConfig,
};
use DaemonError::Denied;

/// Bind the registered artifact and epoch to a fresh single-use server nonce and expiry.
/// Use the nonce and deadline issued by the host for this attempt.
pub fn capability_enable_hardware_challenge(
    pack_id: &str,
    version: &str,
    binary_sha256: &Sha256Digest,
    ledger_id: &str,
    database_epoch: &str,
    nonce: &str,
    expires_at_ms: u64,
) -> Result<[u8; 32], DaemonError> {
    let bytes = task_runtime_core::canonical::bytes(&(
        "neuronedge-os.capability-enable.v2",
        pack_id,
        version,
        binary_sha256.to_oags_string(),
        ledger_id,
        database_epoch,
        nonce,
        expires_at_ms,
    ))
    .map_err(|_| Denied)?;
    Ok(FipsHasher.sha256(&bytes))
}

#[derive(Debug, Default)]
struct State {
    sensor: Option<(PathBuf, Sha256Digest)>,
    workers: Vec<std::sync::Weak<WorkerControl>>,
    honeypot: Option<(PathBuf, Sha256Digest)>,
    activation: Option<Arc<()>>,
    packs: BTreeMap<String, (VerifiedCapabilityPack, CapabilityPackSummary)>,
    counts: BTreeMap<String, u32>,
    challenges: BTreeMap<String, ([u8; 32], u64, std::time::Instant)>,
}
/// Trust roots and hardware enrollment are fixed for the lifetime of the host.
#[derive(Debug)]
pub struct CapabilityHost {
    pub(crate) observer: std::sync::OnceLock<std::sync::Weak<crate::daemon::defense::Observer>>,
    roots: BTreeMap<String, [u8; 32]>,
    keys: BTreeMap<String, EnrolledHardwareKey>,
    verifier: FipsHardwareKeyVerifier,
    rp: [u8; 32],
    identity: (String, String),
    counters: PathBuf,
    state: Arc<Mutex<State>>,
    motion: Option<MotionStop>,
    pub(crate) pending: Arc<crate::daemon::PendingTaint>,
}
// Keep at most the most recent accepted envelope per pinned actuator.
#[derive(Clone)]
pub(crate) struct MotionRecord {
    pub action: task_runtime_core::ids::Id,
    pub confirmed_offset: Arc<std::sync::OnceLock<u64>>,
    pub open: EnvelopeOpenV1,
    pub stop: Arc<std::sync::OnceLock<(SignedMotionCommandV1, u64)>>,
}
struct MotionStop {
    records: Mutex<BTreeMap<String, MotionRecord>>,
    runtime: task_runtime_runtime::runtime::Runtime,
    reader: Arc<task_runtime_store::Store>,
    // The receiver keeps its tenant binding alive until motion ends.
    owners: Mutex<BTreeMap<String, std::sync::Weak<str>>>,
}
impl std::fmt::Debug for MotionStop {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MotionStop")
    }
}
/// Read-only view of the current signed pack registry.
#[derive(Clone)]
pub struct LivePackGate(Arc<Mutex<State>>, Arc<crate::daemon::PendingTaint>);
const SENSOR: &str = "cap-sensor-ingest";
impl State {
    fn sensor_artifact(&self) -> Option<(PathBuf, Sha256Digest)> {
        let (_, s) = self.packs.get(SENSOR)?;
        if s.enabled && s.entitled && s.console_enabled && s.local_allowed {
            self.sensor.clone()
        } else {
            None
        }
    }
}
impl CapabilityGate for LivePackGate {
    fn subscribe(&self, worker: std::sync::Weak<WorkerControl>) -> Option<(PathBuf, Sha256Digest)> {
        let mut state = self.0.lock().ok()?;
        let artifact = state.sensor_artifact()?;
        state.workers.retain(|w| w.strong_count() > 0);
        state.workers.push(worker);
        Some(artifact)
    }
}
impl neuronedge_os_lane_posix::browser::LiveCapabilityGate for LivePackGate {
    fn is_enabled(
        &self,
        _: &neuronedge_os_types::TenantId,
        _: &neuronedge_os_types::SessionId,
        pack_id: &str,
    ) -> bool {
        self.0.lock().is_ok_and(|state| {
            state.packs.get(pack_id).is_some_and(|(_, s)| {
                s.enabled && s.entitled && s.console_enabled && s.local_allowed
            })
        })
    }
}
impl task_runtime_runtime::motion::MotionActivationGate for LivePackGate {
    fn is_motion_active(&self) -> bool {
        self.1.motion_permitted()
            && self.0.lock().is_ok_and(|state| {
                state.activation.is_some()
                    && state.packs.get("cap-actuation-ros").is_some_and(|(_, s)| {
                        s.enabled && s.entitled && s.console_enabled && s.local_allowed
                    })
            })
    }
}
// ABI v1 signed identifiers use hyphens. Only this reserved side-effecting
// pack maps to the browser protocol's underscore spelling.
fn registry_id(id: &str) -> &str {
    if id == "cap-browser" {
        "cap_browser"
    } else {
        id
    }
}
impl CapabilityHost {
    /// Open through the current hardware-approved activation. The runtime installs
    /// its durable lock before the final receiver check, so disable either sees
    /// the owner or revokes admission before the open can reach the simulator.
    pub async fn open_motion_envelope(
        &self,
        task: &task_runtime_core::ids::Id,
        action: &task_runtime_core::ids::Id,
        receiver: Arc<dyn SimReceiver>,
        key: task_runtime_core::ed25519::SigningKey,
    ) -> Result<SignedEnvelope<EnvelopeOpenV1>, DaemonError> {
        if !self.pending.permits(task.as_str()) {
            return Err(Denied);
        }
        let motion = self.motion.as_ref().ok_or(Denied)?;
        let org = motion
            .reader
            .read(|tx| tx.get_task(task))?
            .ok_or(Denied)?
            .org_id;
        let owner = {
            let mut owners = motion.owners.lock().map_err(|_| Denied)?;
            owners.retain(|_, v| v.strong_count() > 0);
            let owner = owners
                .get(task.as_str())
                .and_then(std::sync::Weak::upgrade)
                .unwrap_or_else(|| Arc::<str>::from(org.as_str()));
            owners.insert(task.to_string(), Arc::downgrade(&owner));
            owner
        };
        let activation = {
            let state = self.state.lock().map_err(|_| Denied)?;
            Arc::downgrade(state.activation.as_ref().ok_or(Denied)?)
        };
        let stop = Arc::new(std::sync::OnceLock::new());
        let endpoint = Arc::new(ApprovedReceiver {
            start: tokio::time::Instant::now(),
            stop: stop.clone(),
            fault_reported: Default::default(),
            pending: self.pending.clone(),
            task: task.to_string(),
            activation,
            owner,
            receiver,
        });
        let signed = motion
            .runtime
            .open_motion_envelope(task, action, endpoint, key)
            .await?;
        motion
            .records
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(
                signed.payload.actuator_id.clone(),
                MotionRecord {
                    action: action.clone(),
                    confirmed_offset: Default::default(),
                    open: signed.payload.clone(),
                    stop,
                },
            );
        Ok(signed)
    }

    pub(crate) fn motion_record(
        &self,
        actuator: &str,
        envelope: &str,
    ) -> Result<MotionRecord, ReasonCode> {
        let denied = ReasonCode::AuthorityDenied;
        self.motion
            .as_ref()
            .ok_or(denied)?
            .records
            .lock()
            .map_err(|_| denied)?
            .get(actuator)
            .filter(|record| record.open.envelope_id == envelope)
            .cloned()
            .ok_or(denied)
    }
    /// Check the live registry on each browser operation.
    pub fn live_gate(&self) -> LivePackGate {
        LivePackGate(self.state.clone(), self.pending.clone())
    }
    pub(crate) fn with_motion_owner<T>(
        &self,
        task: &str,
        tenant: &str,
        stop: impl FnOnce() -> Result<T, DaemonError>,
    ) -> Result<T, DaemonError> {
        let motion = self.motion.as_ref().ok_or(Denied)?;
        let owners = motion.owners.lock().map_err(|_| Denied)?;
        // An existing task has an immutable tenant. Otherwise serialize the
        // stop with registration so a new foreign envelope cannot slip in.
        if let Some(org) = owners.get(task).and_then(std::sync::Weak::upgrade) {
            if org.as_ref() != tenant {
                return Err(Denied);
            }
            drop(owners);
        }
        stop()
    }

    /// Bind the runtime and the reader used to identify motion owners at open.
    pub fn bind_motion(
        &mut self,
        runtime: task_runtime_runtime::runtime::Runtime,
        reader: Arc<task_runtime_store::Store>,
    ) {
        self.motion = Some(MotionStop {
            runtime,
            reader,
            owners: Default::default(),
            records: Default::default(),
        });
    }
    /// Create a registry with installation trust roots and durable counter storage.
    pub fn new(
        roots: BTreeMap<String, [u8; 32]>,
        strict: &NeuronEdgeOsStrictConfig,
        identity: (String, String),
        counters: PathBuf,
        provision: bool,
    ) -> Result<Self, DaemonError> {
        let counts = if provision {
            let mut f = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&counters)?;
            f.write_all(b"{}")?;
            f.sync_all()?;
            BTreeMap::new()
        } else {
            use rustix::fs::{open, Mode, OFlags};
            use std::os::unix::fs::MetadataExt;
            let file = fs::File::from(
                open(
                    &counters,
                    OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
                    Mode::empty(),
                )
                .map_err(|_| Denied)?,
            );
            let m = file.metadata()?;
            if !m.is_file()
                || m.nlink() != 1
                || m.mode() & 0o077 != 0
                || m.uid() != rustix::process::geteuid().as_raw()
            {
                return Err(Denied);
            }
            let mut bytes = Vec::new();
            const LIMIT: u64 = 1024 * 1024;
            file.take(LIMIT + 1).read_to_end(&mut bytes)?;
            if bytes.len() as u64 > LIMIT {
                return Err(Denied);
            }
            serde_json::from_slice(&bytes).map_err(|_| Denied)?
        };
        Ok(Self {
            observer: Default::default(),
            roots,
            keys: strict.enrolled_keys.clone(),
            verifier: FipsHardwareKeyVerifier::new(&strict.expected_origin).map_err(|_| Denied)?,
            rp: FipsHasher.sha256(strict.rp_id.as_bytes()),
            identity,
            counters,
            motion: None,
            pending: Default::default(),
            state: Arc::new(Mutex::new(State {
                counts,
                ..State::default()
            })),
        })
    }
    pub(crate) fn set_identity(&mut self, identity: (String, String)) {
        self.identity = identity;
    }
    /// Verify signed metadata and the exact artifact bytes before registration.
    pub fn register(
        &self,
        m: CapabilityPackManifest,
        artifact: &[u8],
        entitled: bool,
        console_enabled: bool,
        local_allowed: bool,
    ) -> Result<(), DaemonError> {
        self.register_reader(m, artifact, entitled, console_enabled, local_allowed)
    }
    /// Verify the signed artifact and retain its location for a fresh check at launch.
    pub fn register_with_path(
        &self,
        m: CapabilityPackManifest,
        path: PathBuf,
        entitled: bool,
        console_enabled: bool,
        local_allowed: bool,
    ) -> Result<(), DaemonError> {
        let f = if m.pack_id().as_str() == SENSOR {
            neuronedge_os_sensor_ingest::open_sensor_pack(&path)?
        } else if m.pack_id().as_str() == "cap-defense-honeypot" {
            neuronedge_os_sandbox::open_pack(&path)?
        } else {
            fs::File::open(&path)?
        };
        self.register_source(m, f, entitled, console_enabled, local_allowed, Some(path))
    }
    /// Return the installation only while all sensor permissions are active.
    pub fn sensor_ingest_artifact(&self) -> Option<(PathBuf, Sha256Digest)> {
        self.state.lock().ok()?.sensor_artifact()
    }
    pub(crate) fn honeypot(&self) -> Option<(PathBuf, Sha256Digest)> {
        let state = self.state.lock().ok()?;
        let (_, s) = state.packs.get("cap-defense-honeypot")?;
        if s.enabled && s.entitled && s.console_enabled && s.local_allowed {
            state.honeypot.clone()
        } else {
            None
        }
    }
    pub(crate) fn register_reader(
        &self,
        m: CapabilityPackManifest,
        artifact: impl Read,
        entitled: bool,
        console_enabled: bool,
        local_allowed: bool,
    ) -> Result<(), DaemonError> {
        self.register_source(m, artifact, entitled, console_enabled, local_allowed, None)
    }
    fn register_source(
        &self,
        m: CapabilityPackManifest,
        artifact: impl std::io::Read,
        entitled: bool,
        console_enabled: bool,
        local_allowed: bool,
        path: Option<PathBuf>,
    ) -> Result<(), DaemonError> {
        use neuronedge_os_crypto_traits::StreamingHasher;
        let signer = m.signer_key_id().to_owned();
        let root = self.roots.get(&signer).ok_or(Denied)?;
        if (m.abi_version().major, m.abi_version().minor)
            != (CAPABILITY_ABI_MAJOR, CAPABILITY_ABI_MINOR)
        {
            return Err(Denied);
        }
        let pack =
            verify_capability_pack(m, &signer, root, &FipsEd25519Verifier).map_err(|_| Denied)?;
        let m = pack.manifest();
        if matches!(
            m.pack_id().as_str(),
            "cap-browser" | "cap-actuation-ros" | "cap-defense-honeypot"
        ) && m.risk_class() != CapabilityRiskClass::SideEffecting
        {
            return Err(Denied);
        }
        const LIMIT: u64 = 256 * 1024 * 1024;
        let mut artifact = artifact.take(LIMIT + 1);
        let mut digest = neuronedge_os_crypto_fips::FipsStreamingHasher::new();
        let mut buf = [0; 8192];
        loop {
            let n = artifact.read(&mut buf)?;
            if n == 0 {
                break;
            }
            digest.update(&buf[..n]);
        }
        if artifact.limit() == 0 || m.binary_sha256().as_bytes() != &digest.finalize() {
            return Err(Denied);
        }
        let summary = CapabilityPackSummary {
            pack_id: registry_id(m.pack_id().as_str()).into(),
            version: m.version().into(),
            abi_major: m.abi_version().major,
            abi_minor: m.abi_version().minor,
            risk_class: match m.risk_class() {
                CapabilityRiskClass::ReadOnlyAdvisory => "read_only_advisory",
                CapabilityRiskClass::SideEffecting => "side_effecting",
            }
            .into(),
            binary_sha256: m.binary_sha256().to_oags_string(),
            signer_key_id: signer,
            entitled,
            console_enabled,
            local_allowed,
            enabled: false,
        };
        let mut state = self.state.lock().map_err(|_| Denied)?;
        if summary.pack_id == "cap-actuation-ros" && state.activation.is_some() {
            return Err(Denied);
        }
        if summary.pack_id == SENSOR {
            if m.risk_class() != CapabilityRiskClass::ReadOnlyAdvisory
                || state.packs.get(SENSOR).is_some_and(|(_, s)| s.enabled)
            {
                return Err(Denied);
            }
            state.sensor = Some((path.ok_or(Denied)?, m.binary_sha256()));
        } else if summary.pack_id == "cap-defense-honeypot" {
            if state
                .packs
                .get(&summary.pack_id)
                .is_some_and(|(_, s)| s.enabled)
            {
                return Err(Denied);
            }
            state.honeypot = path.map(|path| (path, m.binary_sha256()));
        }
        state.challenges.remove(&summary.pack_id);
        state.packs.insert(summary.pack_id.clone(), (pack, summary));
        Ok(())
    }
    /// List the verified records in pack ID order.
    pub fn list(&self) -> Result<Vec<CapabilityPackSummary>, DaemonError> {
        Ok(self
            .state
            .lock()
            .map_err(|_| Denied)?
            .packs
            .values()
            .map(|(_, s)| s.clone())
            .collect())
    }
    /// Issue one challenge for a registered pack. A new challenge cancels its predecessor.
    pub fn challenge(&self, id: &str) -> Result<([u8; 32], u64), DaemonError> {
        let mut state = self.state.lock().map_err(|_| Denied)?;
        let id = registry_id(id);
        let m = state.packs.get(id).ok_or(Denied)?.0.manifest();
        let expires_at_ms = now_ms()?.checked_add(60_000).ok_or(Denied)?;
        let mut nonce = [0; 32];
        neuronedge_os_crypto_fips::FipsCsprng
            .fill_bytes(&mut nonce)
            .map_err(|_| Denied)?;
        let challenge = capability_enable_hardware_challenge(
            id,
            m.version(),
            &m.binary_sha256(),
            &self.identity.0,
            &self.identity.1,
            &hex::encode(nonce),
            expires_at_ms,
        )?;
        state.challenges.insert(
            id.into(),
            (
                challenge,
                expires_at_ms,
                std::time::Instant::now() + std::time::Duration::from_secs(60),
            ),
        );
        Ok((challenge, expires_at_ms))
    }
    fn audit(
        &self,
        method: &str,
        uid: u32,
        id: &str,
        credential: Option<&str>,
        outcome: &str,
    ) -> Result<(), DaemonError> {
        let safe = |s: &str| {
            s.len() <= 128
                && s.bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"._-:".contains(&c))
        };
        let pack_id = if safe(id) { id } else { "invalid" };
        let credential_id = credential.filter(|s| outcome == "enabled" && safe(s));
        tracing::info!(
            method,
            caller_uid = uid,
            pack_id,
            credential_id,
            outcome,
            "capability change"
        );
        let record = serde_json::json!({"timestamp_ms":now_ms()?,"method":method,"caller_uid":uid,"pack_id":pack_id,"credential_id":credential_id,"outcome":outcome});
        let path = self.counters.with_extension("capability-audit.jsonl");
        AuditLedgerSink::open(&path)
            .map_err(|_| Denied)?
            .append(&record)?;
        Ok(())
    }
    /// Revoke enablement without clearing hardware counter floors.
    pub fn disable(&self, id: &str) -> Result<CapabilityPackSummary, DaemonError> {
        self.disable_as(id, rustix::process::geteuid().as_raw())
    }
    pub(crate) fn disable_as(
        &self,
        id: &str,
        uid: u32,
    ) -> Result<CapabilityPackSummary, DaemonError> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let id = registry_id(id);
        if !state.packs.contains_key(id) {
            self.audit("capability_disable", uid, id, None, "denied")?;
            return Err(Denied);
        }
        if id == "cap-actuation-ros" {
            state.activation = None;
        }
        let mut revoked = Vec::new();
        if id == SENSOR {
            // Collect live worker handles under the lock, flip enabled=false,
            // and drop the registry lock BEFORE killing/waiting on workers so
            // the motion watchdog is never stalled by a slow broker reap.
            for worker in state.workers.iter().filter_map(|w| w.upgrade()) {
                revoked.push(worker);
            }
        }
        state.challenges.remove(id);
        let (_, summary) = state.packs.get_mut(id).ok_or(Denied)?;
        summary.enabled = false;
        if id == "cap-actuation-ros" {
            if let Some(MotionStop { runtime, .. }) = &self.motion {
                // Frozen locks have no live slot. Only reconciliation may release them.
                runtime
                    .stop_all_motion_envelopes(task_runtime_core::motion::StopReason::PackDisabled);
            }
        }
        let summary = summary.clone();
        drop(state);
        let mut reaped = true;
        for worker in &revoked {
            reaped &= worker.revoke().is_ok();
        }
        let audit = self.audit(
            "capability_disable",
            uid,
            id,
            None,
            if reaped { "disabled" } else { "reap_pending" },
        );
        for worker in revoked {
            worker.drain();
        }
        if id == "cap-defense-honeypot" {
            if let Some(d) = self
                .observer
                .get()
                .and_then(std::sync::Weak::upgrade)
                .and_then(|o| o.daemon())
            {
                d.disable_sinkholes();
            }
        }
        audit?;
        if !reaped {
            return Err(Denied);
        }
        Ok(summary)
    }
    /// Serialize verification, durable counter advancement and activation.
    pub fn enable(
        &self,
        id: &str,
        proof: Option<&HardwareKeySubmission>,
    ) -> Result<CapabilityPackSummary, DaemonError> {
        self.enable_as(id, proof, rustix::process::geteuid().as_raw())
    }
    pub(crate) fn enable_as(
        &self,
        id: &str,
        proof: Option<&HardwareKeySubmission>,
        uid: u32,
    ) -> Result<CapabilityPackSummary, DaemonError> {
        let mut state = self.state.lock().map_err(|_| Denied)?;
        let id = registry_id(id);
        let result = self.check_enable(&mut state, id, proof);
        // Keep this lock until the audit is durable. An audit failure cannot publish enablement.
        self.audit(
            "capability_enable",
            uid,
            id,
            proof.map(|p| p.credential_id.as_str()),
            if result.is_ok() { "enabled" } else { "denied" },
        )?;
        result?;
        if id == "cap-actuation-ros" {
            state.activation.get_or_insert_with(Arc::default);
        }
        let (_, summary) = state.packs.get_mut(id).ok_or(Denied)?;
        summary.enabled = true;
        Ok(summary.clone())
    }
    fn check_enable(
        &self,
        state: &mut State,
        id: &str,
        proof: Option<&HardwareKeySubmission>,
    ) -> Result<(), DaemonError> {
        let State {
            packs,
            counts,
            challenges,
            ..
        } = state;
        let (pack, summary) = packs.get_mut(id).ok_or(Denied)?;
        if !(summary.entitled && summary.console_enabled && summary.local_allowed) {
            return Err(Denied);
        }
        let m = pack.manifest();
        if m.risk_class() == CapabilityRiskClass::SideEffecting || proof.is_some() {
            let s = proof.ok_or(Denied)?;
            let (challenge, expires_at_ms, deadline) = *challenges.get(id).ok_or(Denied)?;
            if now_ms()? >= expires_at_ms || std::time::Instant::now() >= deadline {
                return Err(Denied);
            }
            let key = self.keys.get(&s.credential_id).ok_or(Denied)?;
            if !key.allowed_roles.contains(&Role::RuntimeAdministrator) {
                return Err(Denied);
            }
            let encoded = match key.algorithm {
                HardwareKeyAlgorithm::Ed25519 => [&[1][..], &key.public_key].concat(),
                HardwareKeyAlgorithm::Es256 => key.public_key.clone(),
            };
            let index = hex::encode(FipsHasher.sha256(&encoded));
            let header = s.authenticator_data.first_chunk::<37>().ok_or(Denied)?;
            let count = u32::from_be_bytes(header[33..].try_into().map_err(|_| Denied)?);
            let assertion = HardwareKeyAssertion {
                credential_id: s.credential_id.clone(),
                rp_id_hash: header[..32].try_into().map_err(|_| Denied)?,
                flags: header[32],
                sign_count: count,
                challenge,
                authenticator_data: s.authenticator_data.clone(),
                client_data_json: s.client_data_json.clone(),
                signature: s.signature.clone(),
            };
            self.verifier
                .verify_assertion(
                    &assertion,
                    &challenge,
                    &HardwareKeyPolicy::strict(
                        self.rp,
                        counts.get(&index).copied().unwrap_or_default(),
                    ),
                    &encoded,
                )
                .map_err(|_| Denied)?;
            challenges.remove(id);
            counts.insert(index, count);
            let parent = self.counters.parent().ok_or(Denied)?;
            let tmp = parent.join(task_runtime_runtime::ids::nonce());
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp)?;
            serde_json::to_writer(&mut file, counts).map_err(|_| Denied)?;
            file.sync_all()?;
            fs::rename(tmp, &self.counters)?;
            fs::File::open(parent)?.sync_all()?;
        }
        Ok(())
    }
}

fn now_ms() -> Result<u64, DaemonError> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| Denied)?
        .as_millis()
        .try_into()
        .map_err(|_| Denied)
}
impl std::fmt::Debug for LivePackGate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LivePackGate")
    }
}

use task_runtime_core::{
    motion::{
        EnvelopeOpenAckV1, EnvelopeOpenV1, ReceiverChallengeV1, SignedEnvelope,
        SignedMotionCommandV1,
    },
    reason::ReasonCode,
};
use task_runtime_runtime::motion::SimReceiver;

struct ApprovedReceiver {
    start: tokio::time::Instant,
    stop: Arc<std::sync::OnceLock<(SignedMotionCommandV1, u64)>>,
    // The runtime may retransmit one terminal stop until acknowledgement.
    fault_reported: std::sync::Mutex<bool>,
    pending: Arc<crate::daemon::PendingTaint>,
    task: String,
    owner: Arc<str>,
    activation: std::sync::Weak<()>,
    receiver: Arc<dyn SimReceiver>,
}
#[async_trait::async_trait]
impl SimReceiver for ApprovedReceiver {
    fn isolated_sim_domain_id(&self) -> &str {
        self.receiver.isolated_sim_domain_id()
    }
    fn direct_control_socket(&self) -> &str {
        self.receiver.direct_control_socket()
    }
    async fn challenge(
        &self,
        nonce: &str,
    ) -> Result<SignedEnvelope<ReceiverChallengeV1>, ReasonCode> {
        self.activation
            .upgrade()
            .ok_or(ReasonCode::AuthorityDenied)?;
        self.receiver.challenge(nonce).await
    }
    async fn open(
        &self,
        open: SignedEnvelope<EnvelopeOpenV1>,
    ) -> Result<SignedEnvelope<EnvelopeOpenAckV1>, ReasonCode> {
        self.activation
            .upgrade()
            .ok_or(ReasonCode::AuthorityDenied)?;
        self.receiver.open(open).await
    }
    fn stop(&self, c: &SignedEnvelope<SignedMotionCommandV1>) {
        let elapsed = self.start.elapsed();
        self.receiver.stop(c);
        self.stop
            .get_or_init(|| (c.payload.clone(), elapsed.as_millis() as u64));
        self.pending.motion_stop(
            &self.owner,
            &self.task,
            c.payload.stop_reason,
            &self.fault_reported,
        );
    }
}
impl crate::daemon::PendingTaint {
    pub(crate) fn motion_stop(
        &self,
        tenant: &str,
        task: &str,
        reason: Option<task_runtime_core::motion::StopReason>,
        reported: &std::sync::Mutex<bool>,
    ) {
        use task_runtime_core::motion::StopReason;
        if matches!(
            reason,
            Some(StopReason::BoundsViolation | StopReason::PoseFault)
        ) {
            let mut reported = reported.lock().unwrap_or_else(|e| e.into_inner());
            if !*reported
                && self.signal(
                    tenant,
                    task,
                    neuronedge_os_types::FrictionSignalKind::GeofenceOrSpeedProbe,
                )
            {
                *reported = true;
            }
        }
    }
}
