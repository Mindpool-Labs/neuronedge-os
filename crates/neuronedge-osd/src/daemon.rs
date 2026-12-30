//! One local authority with independent checkpoint custody.
use crate::SocketPlane;
use crate::{
    config::{self, Settings},
    coordinator::Client,
    ipc::*,
    CapabilityHost,
};
use neuronedge_os_crypto_fips::{startup_self_test, FipsCsprng, FipsPolicy, FipsStatus};
use neuronedge_os_crypto_traits::{Ed25519Signer, SecretBytes};
use neuronedge_os_egress::{
    ConnectorRegistry, EgressBroker, SecretBindingMeta, SecretRegistry, SecretVault,
};
use neuronedge_os_sandbox::{
    self as sandbox, ConfinementPolicy, ConfinementReport, PlatformPosture,
};
use neuronedge_os_types::{OperatorErrorCode, SessionId, TaskId, TenantId};
mod advisory;
mod containment;
mod revocation;
use std::collections::BTreeSet;
pub(crate) mod defense;
mod sinkhole;
pub(crate) use defense::PendingTaint;
use neuronedge_os_egress::PlaceholderTripwire;
use neuronedge_os_types::{DefensePolicyV1, WorkspaceStorageId};
use std::{
    collections::BTreeMap,
    fmt,
    sync::{Arc, Mutex},
};
use task_runtime_core::{
    ed25519::import_seed, ids::Id, instant::Instant, records::approval::ApprovalMember, roles::Role,
};
use task_runtime_runtime::{
    config::{ApprovalScopeConfig, RuntimeConfig},
    runtime::{Principal, Runtime},
    statelock::StateDirLock,
    AuthorityHardening, FileExternalCheckpointSink, NeuronEdgeOsStrictConfig,
};
use task_runtime_store::{OpenOptions, Store};
use DaemonError::Denied;

const APPROVAL_LIFETIME_SECONDS: u64 = 300;

/// Stable errors. No provider message or peer data crosses IPC.
#[derive(Debug, thiserror::Error)]
pub enum DaemonError {
    /// Details for an authorized operator.
    #[error("operator request failed")]
    Operator(OperatorErrorCode),
    /// An input, authorization, or trust check failed.
    #[error("request denied")]
    Denied,
    /// The coordinator did not return a verdict before the IPC deadline.
    #[error("receipt head anchor timed out")]
    AnchorTimeout,
    /// Another manual anchor is in progress.
    #[error("receipt head anchor busy")]
    AnchorBusy,
    /// The coordinator could not complete the exchange.
    #[error("receipt head anchor unavailable")]
    AnchorUnavailable,
    /// The relay started transmission but could not verify completion.
    #[error("remote inference outcome unknown after send")]
    OutcomeUnknownAfterSend,
    /// Local storage or socket failure.
    #[error("local I/O failed")]
    Io(#[from] std::io::Error),
    /// Startup self-test refused this process.
    #[error("cryptographic self-test failed")]
    SelfTest,
    /// The host could not enforce the configured policy.
    #[error("host confinement failed")]
    Confinement,
    /// Phase 0 cannot run tools.
    #[error("untrusted tool launch disabled in phase 0")]
    ToolDisabled,
}
impl From<DaemonError> for DaemonResponse {
    fn from(e: DaemonError) -> Self {
        DaemonResponse::Err {
            code: match e {
                DaemonError::Operator(code) => code.wire(),
                DaemonError::AnchorTimeout => "anchor_timeout",
                DaemonError::AnchorBusy => "anchor_busy",
                DaemonError::AnchorUnavailable => "anchor_unavailable",
                DaemonError::ToolDisabled => "untrusted_tool_launch_disabled_in_phase0",
                DaemonError::OutcomeUnknownAfterSend => "outcome_unknown_after_send",
                _ => "request_denied",
            }
            .into(),
            message: match e {
                DaemonError::ToolDisabled
                | DaemonError::OutcomeUnknownAfterSend
                | DaemonError::AnchorTimeout
                | DaemonError::AnchorBusy
                | DaemonError::AnchorUnavailable => e.to_string(),
                _ => Denied.to_string(),
            },
        }
    }
}
impl From<task_runtime_core::error::RuntimeError> for DaemonError {
    fn from(e: task_runtime_core::error::RuntimeError) -> Self {
        if e.reason_code == task_runtime_core::reason::ReasonCode::StaleInspection {
            Self::Operator(OperatorErrorCode::StaleInspection)
        } else {
            Denied
        }
    }
}
impl From<task_runtime_store::StoreError> for DaemonError {
    fn from(_: task_runtime_store::StoreError) -> Self {
        Denied
    }
}
/// Trusted workspace and harness supplied by the embedding supervisor.
pub struct EdgeWorkspace {
    /// The workspace adapter admitted by the installation.
    pub adapter: Arc<dyn task_runtime_adapters::traits::WorkspaceAdapter>,
    /// Harness arguments for this adapter.
    pub command: Vec<String>,
}
impl fmt::Debug for EdgeWorkspace {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EdgeWorkspace").finish_non_exhaustive()
    }
}
/// Startup settings parsed by [NeuronEdgeOsDaemonConfig::load].
#[derive(Debug)]
pub struct NeuronEdgeOsDaemonConfig {
    /// Sole tenant that permits publication of signed receipt heads.
    pub export_head_anchor_opt_in_tenant: Option<TenantId>,
    /// Seconds between attempts (60 to 86400, default 300).
    pub export_head_anchor_interval_secs: Option<u64>,
    /// Enable defense findings for one tenant at trusted startup only.
    pub defense_telemetry_opt_in_tenant: Option<TenantId>,
    /// Optional pins for authorized tenant policy state.
    pub defense_policies: BTreeMap<TenantId, DefensePolicyV1>,
    /// Installation pins for simulated motion. Empty disables the edge adapters.
    pub pinned_sim_actuators:
        std::collections::BTreeMap<String, task_runtime_core::motion::PinnedSimActuatorConfig>,
    /// Leave unset to refuse workspace launches.
    pub edge_workspace: Option<EdgeWorkspace>,
    /// Installed workflow contracts for the embedded authority.
    pub workflows: Vec<task_runtime_core::records::workflow::WorkflowContract>,
    /// Accepted profile identifier and version for each workflow.
    pub workflow_profiles: std::collections::BTreeMap<String, (task_runtime_core::ids::Id, String)>,
    /// Trusted Wasm supervisor. Disabled by default.
    pub lane_a: Option<Arc<neuronedge_os_lane_wasm::WasmLaneSupervisor>>,
    /// Trusted POSIX supervisor with a process-lifetime registry.
    pub lane_b: Option<Arc<neuronedge_os_lane_posix::PosixLaneSupervisor<'static>>>,
    /// Optional trusted inference plane.
    pub inference_router: Option<Arc<crate::InferenceRouter>>,
    pub(crate) settings: Settings,
    /// Exact allowed descriptors, paths and service identity.
    pub confinement_policy: ConfinementPolicy,
    /// Validated outbound connector policies. Empty by default.
    pub connectors: ConnectorRegistry,
    pub(crate) bindings: Vec<EgressBinding>,
    #[cfg(test)]
    pub(crate) test_transport: Option<TestTransport>,
    #[cfg(test)]
    pub(crate) coordinator_transport:
        Option<fn() -> Arc<dyn task_runtime_adapters::transport::HttpTransport>>,
    /// Trust anchors used in addition to connector pins.
    pub tls_roots: rustls::RootCertStore,
}
#[cfg(test)]
#[derive(Debug, Clone, Copy)]
pub(crate) struct TestTransport {
    pub addr: std::net::SocketAddr,
    pub connect: fn(&mut EgressBroker, std::net::SocketAddr),
    pub clock: fn(&mut SecretVault),
}
pub(crate) struct EgressBinding {
    connector: String,
    resolver: Arc<dyn task_runtime_adapters::traits::ActionAdapter>,
    headers: Vec<(String, String)>,
}
impl fmt::Debug for EgressBinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("EgressBinding")
    }
}
impl NeuronEdgeOsDaemonConfig {
    /// Bind a trusted action resolver to an exact POST connector. Only the broker
    /// sends requests. The resolver's transport is never invoked.
    pub fn bind_egress(
        &mut self,
        connector: String,
        resolver: Arc<dyn task_runtime_adapters::traits::ActionAdapter>,
        headers: Vec<(String, String)>,
    ) {
        self.bindings.push(EgressBinding {
            connector,
            resolver,
            headers,
        });
    }
}
type SessionKey = (TenantId, SessionId);
struct Owner {
    // Only trusted lane admission may interpret a session identifier as a task alias.
    lane_task: Option<TaskId>,
    opened_at_ms: Option<u64>,
    uid: u32,
    in_flight: usize,
}
struct Tombstone {
    owner: Option<u32>,
    admin: bool,
}
#[derive(Default)]
struct Sessions {
    quarantined_tasks: BTreeSet<(TenantId, TaskId)>,
    tenant_cutoff_epoch_ms: BTreeMap<TenantId, u64>,
    halted_tenants: BTreeSet<TenantId>,
    opened: BTreeMap<SessionKey, Option<u64>>,
    active_session_tasks: BTreeMap<SessionKey, TaskId>,
    active_task_sessions: BTreeMap<TaskId, SessionKey>,
    closing: std::collections::BTreeSet<SessionKey>,
    pending_detach: BTreeMap<TaskId, SessionKey>,
    owners: BTreeMap<SessionKey, Owner>,
    // Keep the former UID for a subsequent explicit local wipe.
    revoked: BTreeMap<SessionKey, Tombstone>,
}

impl Sessions {
    fn check_admission(
        &self,
        t: &TenantId,
        k: &TaskId,
        created: Option<u64>,
    ) -> Result<(), DaemonError> {
        if self.halted_tenants.contains(t)
            || self.quarantined_tasks.contains(&(t.clone(), k.clone()))
            || self
                .tenant_cutoff_epoch_ms
                .get(t)
                .is_some_and(|cutoff| created.is_none_or(|v| v <= *cutoff))
        {
            return Err(DaemonError::Operator(OperatorErrorCode::SessionContained));
        }
        Ok(())
    }
    // Only an authorization failure may skip cleanup. A full quota still
    // requires both lanes and the vault to cancel existing work.
    fn revoke(&mut self, key: SessionKey, uid: u32, admin: bool) -> Result<bool, DaemonError> {
        let owner = self.owners.get(&key).map(|o| o.uid);
        if !admin && owner != Some(uid) {
            return Err(Denied);
        }
        if self.revoked.contains_key(&key) {
            return Ok(true);
        }
        let (limit, global) = if admin { (4096, 65536) } else { (128, 32768) };
        let budget = self
            .revoked
            .iter()
            .filter(|(_, entry)| entry.admin == admin);
        if budget.clone().count() >= global
            || budget.filter(|((tenant, _), _)| tenant == &key.0).count() >= limit
        {
            return Ok(false);
        }
        self.owners.remove(&key);
        self.revoked.insert(key, Tombstone { owner, admin });
        Ok(true)
    }
}

// Pin ownership across I/O. The lane and local KV slot enforce concurrency.
pub(crate) struct Admission<'a> {
    daemon: &'a NeuronEdgeOsDaemon,
    key: SessionKey,
}
impl Drop for Admission<'_> {
    fn drop(&mut self) {
        if let Ok(mut state) = self.daemon.sessions.lock() {
            // Revocation may already have removed this owner.
            if let Some(owner) = state.owners.get_mut(&self.key) {
                owner.in_flight -= 1;
                if !self.daemon.keep_owner(&self.key, owner) {
                    state.owners.remove(&self.key);
                }
            }
        }
    }
}

/// Running authority. Each request uses the current role map.
#[derive(Clone)]
pub struct NeuronEdgeOsDaemon {
    /// Trusted Wasm supervisor. Disabled by default.
    pub lane_a: Option<Arc<neuronedge_os_lane_wasm::WasmLaneSupervisor>>,
    /// Trusted POSIX supervisor with a process-lifetime registry.
    pub lane_b: Option<Arc<neuronedge_os_lane_posix::PosixLaneSupervisor<'static>>>,
    /// Optional trusted inference plane.
    pub inference_router: Option<Arc<crate::InferenceRouter>>,
    shared: Arc<DaemonState>,
}
impl std::ops::Deref for NeuronEdgeOsDaemon {
    type Target = DaemonState;
    fn deref(&self) -> &DaemonState {
        &self.shared
    }
}
/// Authority state shared with deferred containment work.
#[doc(hidden)]
pub struct DaemonState {
    #[cfg(test)]
    open_pause: Mutex<
        Option<(
            tokio::sync::oneshot::Sender<()>,
            tokio::sync::oneshot::Receiver<()>,
        )>,
    >,
    revocation_apply_lock: tokio::sync::Mutex<()>,
    relay: revocation::Relay,
    pub(crate) reporting: Option<crate::coordinator::Reporting>,
    advisory: advisory::Advisory,
    sinkholes: sinkhole::SinkholeRouter,
    #[cfg(target_os = "linux")]
    sensor_launcher: Option<neuronedge_os_sensor_ingest::SensorLauncher>,
    #[cfg(target_os = "linux")]
    sensor_storage: neuronedge_os_sensor_ingest::AuditStorageGuard,
    #[cfg(target_os = "linux")]
    launcher: Option<(
        sandbox::launcher::Launcher,
        std::path::PathBuf,
        neuronedge_os_types::Sha256Digest,
    )>,
    tripwire: Arc<PlaceholderTripwire>,
    observer: Arc<defense::Observer>,
    workspaces:
        tokio::sync::Mutex<BTreeMap<SessionKey, std::collections::BTreeSet<WorkspaceStorageId>>>,
    manual_anchor_gate: Arc<tokio::sync::Semaphore>,
    pub(crate) manual_anchor_deadline: std::time::Duration,
    pub(crate) anchor_interval: std::time::Duration,
    telemetry: defense::DefenseTelemetryEmitter,
    store_path: std::path::PathBuf,
    bursts: Mutex<defense::Bursts>,
    scrub_hits: Mutex<BTreeMap<TaskId, u64>>,
    pub(crate) runtime: Runtime,
    #[cfg(not(test))]
    report: ConfinementReport,
    #[cfg(test)]
    report: Option<ConfinementReport>,
    fips: FipsStatus,

    pub(crate) operator_gid: Option<u32>,
    broker: Arc<EgressBroker>,
    vault: Arc<SecretVault>,
    host: CapabilityHost,
    sessions: Mutex<Sessions>,
    pub(crate) sink: Arc<FileExternalCheckpointSink>,
    pub(crate) writer: (String, [u8; 32]),
    pub(crate) checkpoint: (String, [u8; 32]),
    // Opened under the same state lock before Runtime takes ownership of the writer.
    // Directive claims and completion also use this handle for short writer transactions.
    pub(crate) reader: Arc<Store>,
}
impl fmt::Debug for DaemonState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DaemonState").finish_non_exhaustive()
    }
}
impl fmt::Debug for NeuronEdgeOsDaemon {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NeuronEdgeOsDaemon")
            .field("fips", &self.fips)
            .finish_non_exhaustive()
    }
}
impl NeuronEdgeOsDaemon {
    /// Call once before starting an executor or opening any service descriptors.
    pub fn start(config: NeuronEdgeOsDaemonConfig) -> Result<Self, DaemonError> {
        Self::build(config, |_, _, _| {})
    }
    pub(crate) fn build(
        config: NeuronEdgeOsDaemonConfig,
        configure: impl FnOnce(&Store, &mut task_runtime_runtime::runtime::Adapters, &mut RuntimeConfig),
    ) -> Result<Self, DaemonError> {
        let anchor_interval = config::anchor_interval(config.export_head_anchor_interval_secs)?;
        let roles = config.settings.validate_roles()?;
        SecretRegistry::install_panic_wipe_hook();
        let policy = if cfg!(feature = "fips") {
            FipsPolicy::Required
        } else {
            FipsPolicy::RequiredOrDevOverride {
                allow_unvalidated_dev: true,
            }
        };
        let fips = startup_self_test(policy).map_err(|_| DaemonError::SelfTest)?;
        #[cfg(target_os = "linux")]
        let (config, launcher, sensor_launcher) = {
            let mut config = config;
            let daemon = std::path::PathBuf::from("/proc/self/exe");
            #[cfg(test)]
            let daemon = if crate::STANDALONE_FIXTURE
                && config.settings.packs.iter().any(|p| {
                    matches!(
                        p.pack_id.as_str(),
                        "cap-defense-honeypot" | "cap-sensor-ingest"
                    )
                }) {
                std::path::PathBuf::from(std::env::var_os("TEST_PACK_DIR").ok_or(Denied)?)
                    .join("neuronedge-osd")
            } else {
                daemon
            };
            let sensor_launcher = config
                .settings
                .packs
                .iter()
                .find(|p| p.pack_id == "cap-sensor-ingest")
                .map(|p| -> Result<_, DaemonError> {
                    let pin = neuronedge_os_types::Sha256Digest::parse_oags(&p.binary_sha256)
                        .map_err(|_| Denied)?;
                    let l = neuronedge_os_sensor_ingest::SensorLauncher::start(
                        &daemon,
                        &p.artifact,
                        pin,
                        &config.confinement_policy.allowed_supplementary_gids,
                    )?;
                    config.confinement_policy.allowed_fds.insert(l.fd());
                    Ok(l)
                })
                .transpose()?;
            let launcher = config
                .settings
                .packs
                .iter()
                .find(|p| p.pack_id == "cap-defense-honeypot")
                .map(|p| -> Result<_, DaemonError> {
                    let pin = neuronedge_os_types::Sha256Digest::parse_oags(&p.binary_sha256)
                        .map_err(|_| Denied)?;
                    let l = sandbox::launcher::Launcher::start(
                        &daemon,
                        &p.artifact,
                        &p.binary_sha256,
                        &config.confinement_policy.allowed_supplementary_gids,
                    )?;
                    config.confinement_policy.allowed_fds.insert(l.fd());
                    Ok((l, p.artifact.clone(), pin))
                })
                .transpose()?;
            if let Some(lane) = &mut config.lane_a {
                let fd = Arc::make_mut(lane)
                    .prepare_launcher()
                    .map_err(|_| DaemonError::Confinement)?;
                config.confinement_policy.allowed_fds.insert(fd);
            }
            (config, launcher, sensor_launcher)
        };
        let confine = || {
            sandbox::apply_daemon_confinement(&config.confinement_policy)
                .map_err(|_| DaemonError::Confinement)
        };
        #[cfg(not(test))]
        let report = confine()?;
        #[cfg(test)]
        let report = if crate::STANDALONE_FIXTURE {
            if config.confinement_policy.credential_mode
                != sandbox::CredentialMode::SyntheticPreview
                || config.lane_a.is_some()
            {
                return Err(Denied);
            }
            None
        } else {
            Some(confine()?)
        };
        let mut s = config.settings;
        let mut sync_config = s.take_sync_config()?;
        let mut inference_router = match (config.inference_router, s.local_model.take()) {
            (Some(_), Some(_)) => return Err(Denied),
            (None, Some(model)) => Some(model.load()?),
            (router, None) => router,
        };
        s.state_dir = config::state_directory(&s.state_dir)?;
        let sinkholes = sinkhole::SinkholeRouter::new(&s)?;
        let parent = config::protected_directory(s.checkpoint_path.parent().ok_or(Denied)?)?;
        if parent.starts_with(&s.state_dir) {
            return Err(Denied);
        }
        s.checkpoint_path = parent.join(s.checkpoint_path.file_name().ok_or(Denied)?);
        let enrolled = s.enrollment()?;
        let writer_seed = config::seed(&s.writer_seed)?;
        let checkpoint_seed = config::seed(&s.checkpoint_seed)?;
        let writer = (
            s.writer_key_id,
            import_seed("writer", writer_seed.as_slice())
                .map_err(|_| Denied)?
                .public_key(),
        );
        let checkpoint = (
            s.checkpoint_key_id,
            import_seed("checkpoint", checkpoint_seed.as_slice())
                .map_err(|_| Denied)?
                .public_key(),
        );
        if s.pins
            .values()
            .any(|k| k == &writer.1 || k == &checkpoint.1)
            || writer.0 == checkpoint.0
            || writer.1 == checkpoint.1
            || enrolled.is_empty()
        {
            return Err(Denied);
        }
        let sources = config::protected_directory(&s.sources_dir)?;
        if let Some(sync) = &mut sync_config {
            config::bind_host_keys(sync, &sources, config.lane_a.as_deref())?;
        }
        let mut adapters = config::adapters(&sources, roles, sync_config.as_ref())?;
        let harness_command = match config.edge_workspace {
            Some(workspace) if !config.pinned_sim_actuators.is_empty() => {
                adapters.workspace = workspace.adapter;
                workspace.command
            }
            Some(_) => return Err(Denied),
            None => Vec::new(),
        };
        let lock = StateDirLock::acquire(&s.state_dir)?;
        let path = lock.state_dir().join("store.db");
        let provision = !path.try_exists()?;
        if provision == s.checkpoint_path.try_exists()?
            || (!provision && !std::fs::symlink_metadata(&path)?.is_file())
        {
            return Err(Denied);
        }
        let opts = OpenOptions {
            busy_timeout_ms: 1000,
            new_epoch: task_runtime_runtime::ids::mint("db").map_err(|_| Denied)?,
        };
        let store = Store::open(&path, opts.clone())?;
        let reader = Arc::new(Store::open(&path, opts)?);
        let (origin, epoch) = store.read(|tx| Ok((tx.ledger_origin()?, tx.neuron_epoch()?)))?;
        let ledger = format!("ldg_{}", origin.split_once('_').ok_or(Denied)?.1);
        let sink = Arc::new(if provision {
            FileExternalCheckpointSink::provision_new(
                s.checkpoint_path.clone(),
                &s.state_dir,
                checkpoint.0.clone(),
                checkpoint_seed,
                &ledger,
                &epoch,
            )?
        } else {
            FileExternalCheckpointSink::open_existing(
                s.checkpoint_path.clone(),
                &s.state_dir,
                checkpoint.0.clone(),
                checkpoint_seed,
            )?
        });
        let strict = NeuronEdgeOsStrictConfig::new(
            s.rp_id,
            s.expected_origin,
            enrolled,
            sink.clone(),
            writer.0.clone(),
            writer_seed,
            checkpoint.0.clone(),
            checkpoint.1,
        );
        let roots = s
            .pack_roots
            .into_iter()
            .map(|(id, value)| {
                let mut key = [0; 32];
                hex::decode_to_slice(value, &mut key).map_err(|_| Denied)?;
                Ok((id, key))
            })
            .collect::<Result<_, DaemonError>>()?;
        let mut counters = s.checkpoint_path.into_os_string();
        counters.push(".capability-counts");
        let mut host = CapabilityHost::new(
            roots,
            &strict,
            (ledger.clone(), epoch.clone()),
            counters.into(),
            provision,
        )?;
        for pack in s.packs {
            pack.register(&host)?;
        }
        let observer = Arc::new(defense::Observer::new()?);
        host.pending = observer.pending.clone();
        host.observer
            .set(Arc::downgrade(&observer))
            .map_err(|_| Denied)?;
        let pending = s.state_dir.join("restore-pending.json");
        let sensor_storage = daemon_storage(s.state_dir.clone(), parent)?;
        let mut runtime_config = RuntimeConfig {
            pinned_sim_actuators: config.pinned_sim_actuators,
            // Runtime adds its outstanding closure reserve before recording intent.
            audit_storage_guard: Some(Arc::new(sensor_storage.clone())),
            motion_activation_gate: Some(Arc::new(host.live_gate())),
            authority_hardening: AuthorityHardening::NeuronEdgeOsStrict(strict),
            state_dir: s.state_dir,
            harness_command,
            workflows: config.workflows,
            workflow_profiles: config.workflow_profiles,
            max_approval_lifetime_seconds: APPROVAL_LIFETIME_SECONDS,
            max_action_lifetime_seconds: 600,
            inference_credential_ref: String::new(),
            action_credential_refs: Default::default(),
            evidence_signing_keys: Default::default(),
            evidence_export_dir: None,
            approval_scopes: s
                .approval_scopes
                .into_iter()
                .map(|(uid, v)| {
                    (
                        uid,
                        ApprovalScopeConfig {
                            methods: v.methods,
                            targets: v.targets,
                        },
                    )
                })
                .collect(),
            bridge_max_line_bytes: MAX_IPC_FRAME_BYTES,
            inference_message_overhead_units: 0,
        };
        configure(&store, &mut adapters, &mut runtime_config);
        let tripwire = Arc::new(PlaceholderTripwire::new(&FipsCsprng).map_err(|_| Denied)?);
        let lookup = Arc::new(defense::Lookup::default());
        if let Some(router) = inference_router
            .as_mut()
            .filter(|r| r.remote_relay.is_some())
        {
            let router = Arc::get_mut(router).ok_or(Denied)?;
            let relay =
                Arc::try_unwrap(router.remote_relay.take().ok_or(Denied)?).map_err(|_| Denied)?;
            router.remote_relay = Some(Arc::new(
                relay
                    .with_tripwire(tripwire.clone())
                    .with_defense_policy(lookup.clone())
                    .with_tripwire_observer(observer.clone()),
            ));
        }
        let vault = SecretVault::with_tripwire(tripwire.clone());
        #[cfg(test)]
        let vault = {
            let mut vault = vault;
            if let Some(test) = config.test_transport {
                (test.clock)(&mut vault);
            }
            vault
        };
        let vault = Arc::new(vault);
        let fence = inference_router
            .as_ref()
            .and_then(|r| r.containment_fence())
            .unwrap_or_default();
        let broker = EgressBroker::new_with_fence(
            config.connectors,
            vault.clone(),
            policy,
            config.tls_roots,
            fence,
        )
        .with_tripwire(tripwire.clone())
        .with_defense_policy(lookup.clone())
        .with_tripwire_observer(observer.clone());
        #[cfg(test)]
        let broker = {
            let mut broker = broker;
            if let Some(test) = config.test_transport {
                (test.connect)(&mut broker, test.addr);
            }
            broker
        };
        let broker = Arc::new(broker);
        let mut registered = std::collections::BTreeSet::new();
        for binding in config.bindings {
            let id = binding.resolver.id().to_owned();
            if !registered.insert(id.clone()) {
                return Err(Denied);
            }
            let mut adapter =
                crate::EgressActionAdapter::new(broker.clone(), binding.connector, binding.headers);
            adapter.resolver = Some(binding.resolver);
            adapter.pending = Some(observer.pending.clone());
            adapter.reader = Some(reader.clone());
            adapters.actions.insert(id, Arc::new(adapter));
        }
        if !runtime_config.pinned_sim_actuators.is_empty() {
            use task_runtime_adapters::reference::EdgeObserveAdapter;
            use task_runtime_core::motion::{EDGE_MOTION_ADAPTER, EDGE_OBSERVE_ADAPTER};
            if adapters
                .actions
                .insert(
                    EDGE_MOTION_ADAPTER.into(),
                    Arc::new(crate::adapter::MotionEnvelopeAdapter(
                        observer.pending.clone(),
                    )),
                )
                .is_some()
                || adapters
                    .actions
                    .insert(EDGE_OBSERVE_ADAPTER.into(), Arc::new(EdgeObserveAdapter))
                    .is_some()
            {
                return Err(Denied);
            }
        }
        let receivers = runtime_config
            .pinned_sim_actuators
            .values()
            .map(|pin| (pin.actuator_id(), pin.receiver_pubkey_ed25519))
            .collect();
        let runtime = Runtime::new(store, adapters, runtime_config, lock)?;
        runtime
            .enable_export_head_anchor_opt_in(config.export_head_anchor_opt_in_tenant.clone())?;
        runtime.set_defense_telemetry_opt_in(
            config
                .defense_telemetry_opt_in_tenant
                .as_ref()
                .map(TenantId::as_str),
        )?;
        let telemetry =
            defense::DefenseTelemetryEmitter::new(config.defense_telemetry_opt_in_tenant)?;
        host.bind_motion(runtime.clone(), reader.clone());
        let manual_anchor_deadline = s
            .coordinator
            .as_ref()
            .map_or(ANCHOR_DEADLINE, |c| anchor_deadline(c.timeout_ms));
        let client = s
            .coordinator
            .as_ref()
            .map(|c| {
                Client::new(
                    c,
                    &s.pins,
                    #[cfg(test)]
                    config.coordinator_transport.map(|f| f()),
                )
                .map(Arc::new)
            })
            .transpose()?;
        let reporting = client.as_ref().map(|client| crate::coordinator::Reporting {
            client: client.clone(),
            installation: sync_config
                .as_ref()
                .map(|sync| sync.installation_id.clone())
                .or_else(|| s.installation_id.clone()),
            receivers,
        });
        if let Some(c) = &client {
            runtime.attach_coordinator(c.clone())?;
            if let Some(sync) = sync_config {
                runtime.enable_reconnect_sync(sync)?;
            }
        }
        let relay = revocation::Relay::new(
            client,
            s.revocation_opt_in_tenants,
            s.installation_id,
            s.revocation_relay_poll_interval_secs.unwrap_or(30),
            s.pins,
        );
        let mut daemon = Self {
            lane_a: config.lane_a,
            lane_b: config.lane_b,
            inference_router,
            shared: Arc::new(DaemonState {
                #[cfg(test)]
                open_pause: Default::default(),
                revocation_apply_lock: Default::default(),
                relay,
                reporting,
                advisory: advisory::Advisory::new(s.advisory_summarizer),
                sinkholes,
                #[cfg(target_os = "linux")]
                launcher,
                #[cfg(target_os = "linux")]
                sensor_launcher,
                #[cfg(target_os = "linux")]
                sensor_storage,
                tripwire,
                observer: observer.clone(),
                workspaces: Default::default(),
                manual_anchor_gate: Arc::new(tokio::sync::Semaphore::new(1)),
                manual_anchor_deadline,
                anchor_interval,
                telemetry,
                store_path: path.clone(),
                bursts: Default::default(),
                scrub_hits: Default::default(),
                operator_gid: s.operator_gid,
                broker,
                runtime,
                report,
                fips,
                vault,
                host,
                sessions: Mutex::default(),
                sink,
                writer,
                checkpoint,
                reader,
            }),
        };
        // Verify the retained sink before accepting any IPC. No Tokio driver exists yet.
        std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    let executor = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()?;
                    executor.block_on(async {
                        // Only an administrator can finish a pending, sealed restore.
                        // The runtime verifies the marker, database and external snapshot.
                        if pending.try_exists()? {
                            config::trusted_file(&pending)?;
                            daemon
                                .runtime
                                .begin_restore(&Principal {
                                    uid: rustix::process::geteuid().as_raw(),
                                })
                                .await?;
                        }
                        let identity = daemon.runtime.hardware_identity()?;
                        if identity.0 != ledger {
                            return Err(Denied);
                        }
                        daemon.validate_startup(&ledger, &identity.1).await?;
                        Arc::get_mut(&mut daemon.shared)
                            .ok_or(Denied)?
                            .host
                            .set_identity(identity);
                        daemon.verify_policies(&config.defense_policies).await?;
                        observer.bind(&daemon)?;
                        match daemon.recover_sessions().await {
                            Ok(()) => {}
                            Err(containment::RecoveryError::Local(e)) => return Err(e),
                            Err(containment::RecoveryError::Pending(rows)) => {
                                for row in rows {
                                    daemon.retry_tombstone(row);
                                }
                            }
                        }
                        daemon.restore_revocation_barriers()?;
                        daemon.recover_revocations().await?;
                        daemon.enforce_friction(None)?;
                        daemon.release_prior_workspaces(&path).await?;
                        daemon.runtime.recover().await?;
                        Ok::<(), DaemonError>(())
                    })
                })
                .join()
                .map_err(|_| Denied)
        })??;
        lookup.bind(&daemon)?;
        daemon.start_relay();
        Ok(daemon)
    }
    /// Bind an observation transport to the boot-pinned sensor installation.
    #[cfg(target_os = "linux")]
    pub fn sensor_ingest<W: neuronedge_os_sensor_ingest::ObservationWire>(
        &self,
        wire: W,
    ) -> Result<
        neuronedge_os_sensor_ingest::SensorIngestSupervisor<
            crate::capability::LivePackGate,
            W,
            Runtime,
        >,
        DaemonError,
    > {
        Ok(neuronedge_os_sensor_ingest::SensorIngestSupervisor::new(
            self.host.live_gate(),
            wire,
            self.sensor_storage.clone(),
            self.runtime.clone(),
            self.sensor_launcher.clone().ok_or(Denied)?,
        ))
    }
    /// Strict local authority.
    pub fn runtime(&self) -> &Runtime {
        &self.runtime
    }
    /// Kernel enforcement evidence.
    #[cfg(not(test))]
    pub fn confinement_report(&self) -> &ConfinementReport {
        &self.report
    }
    fn verified_report(&self) -> Result<&ConfinementReport, DaemonError> {
        #[cfg(test)]
        return self.report.as_ref().ok_or(Denied);
        #[cfg(not(test))]
        Ok(&self.report)
    }
    /// Actual provider posture.
    pub fn fips_status(&self) -> FipsStatus {
        self.fips
    }
    /// Exact broker shared by the runtime adapters and Lane B.
    pub fn egress_broker(&self) -> &Arc<EgressBroker> {
        &self.broker
    }
    /// Local secret custody.
    pub fn secret_vault(&self) -> &Arc<SecretVault> {
        &self.vault
    }
    /// Signed pack registry.
    pub fn capability_host(&self) -> &CapabilityHost {
        &self.host
    }
    /// A supplied secret always requires live confinement. Preview uses a fixed value.
    pub fn issue_placeholder(
        &self,
        meta: SecretBindingMeta,
        secret: Option<SecretBytes>,
    ) -> Result<neuronedge_os_types::SecretRef, DaemonError> {
        // Serialize issuance with publication of the tombstone. Revocation
        // then removes every placeholder issued before that point.
        let sessions = self.sessions.lock().map_err(|_| Denied)?;
        let key = (meta.tenant_id.clone(), meta.session_id.clone());
        if sessions.halted_tenants.contains(&key.0)
            || sessions.revoked.contains_key(&key)
            || sessions.closing.contains(&key)
        {
            return Err(Denied);
        }
        match secret {
            Some(secret) => self.vault.issue_live_placeholder(
                self.verified_report()?,
                meta,
                secret,
                &FipsCsprng,
            ),
            None => self.vault.issue_synthetic_placeholder(meta, &FipsCsprng),
        }
        .map_err(|_| Denied)
    }
    fn keep_owner(&self, key: &SessionKey, owner: &Owner) -> bool {
        owner.in_flight != 0
            || self
                .inference_router
                .as_ref()
                .and_then(|r| r.local.as_ref())
                .is_some_and(|l| l.has_session(&key.0, owner.uid, &key.1))
    }

    fn session_state(&self) -> Result<std::sync::MutexGuard<'_, Sessions>, DaemonError> {
        let mut state = self.sessions.lock().map_err(|_| Denied)?;
        // Local cache entries can expire between requests.
        state
            .owners
            .retain(|key, owner| self.keep_owner(key, owner));
        Ok(state)
    }

    // Lane B is launched by the embedded supervisor, without an IPC caller.
    // Reserve its service UID only for the lifetime of this synchronous run.
    pub(crate) fn admit_lane_b(
        &self,
        tenant: &TenantId,
        session: &SessionId,
    ) -> Result<Admission<'_>, DaemonError> {
        let key = (tenant.clone(), session.clone());
        let known = {
            let state = self.sessions.lock().map_err(|_| Denied)?;
            state
                .active_session_tasks
                .get(&key)
                .map(|task| (task.clone(), state.owners.get(&key).map(|o| o.uid)))
        };
        let (task, owner) = match known {
            Some(pair) => pair,
            None => (revocation::alias_task(session).ok_or(Denied)?, None),
        };
        let created = self
            .reader
            .task_created_at_ms(&Id::parse(task.as_str()).map_err(|_| Denied)?)?
            .and_then(|ms| ms.try_into().ok());
        let admission = self
            .try_admit_scoped(
                &key,
                owner.unwrap_or_else(|| rustix::process::geteuid().as_raw()),
                Some((&task, created)),
            )?
            .ok_or(Denied)?;
        Ok(admission)
    }

    async fn admit(&self, key: SessionKey, uid: u32) -> Result<Admission<'_>, DaemonError> {
        if let Some(admission) = self.try_admit(&key, uid)? {
            return Ok(admission);
        }
        // The engine normally expires idle entries on a cache miss. At the
        // ownership limit that miss cannot reach the engine until we reclaim space.
        let local = self
            .inference_router
            .as_ref()
            .and_then(|r| r.local.clone())
            .ok_or(Denied)?;
        tokio::task::spawn_blocking(move || local.retire_idle())
            .await
            .map_err(|_| Denied)??;
        self.try_admit(&key, uid)?.ok_or(Denied)
    }

    fn try_admit(&self, key: &SessionKey, uid: u32) -> Result<Option<Admission<'_>>, DaemonError> {
        self.try_admit_scoped(key, uid, None)
    }

    fn try_admit_scoped(
        &self,
        key: &SessionKey,
        uid: u32,
        lane: Option<(&TaskId, Option<u64>)>,
    ) -> Result<Option<Admission<'_>>, DaemonError> {
        let mut sessions = self.session_state()?;
        if let Some((task, created)) = lane {
            sessions.check_admission(&key.0, task, created)?;
        }
        if sessions.halted_tenants.contains(&key.0)
            || sessions.revoked.contains_key(key)
            || sessions.closing.contains(key)
        {
            return Err(Denied);
        }
        if let Some(owner) = sessions.owners.get_mut(key) {
            if owner.uid != uid {
                return Err(Denied);
            }
            if let Some((task, created)) = lane {
                owner.lane_task = Some(task.clone());
                owner.opened_at_ms = created;
            }
            owner.in_flight += 1;
        } else {
            if sessions.owners.len() >= 4096
                || sessions.owners.values().filter(|v| v.uid == uid).count() >= 128
            {
                return Ok(None);
            }
            let opened_at_ms = lane.map_or_else(
                || sessions.opened.get(key).copied().flatten(),
                |(_, created)| created,
            );
            sessions.owners.insert(
                key.clone(),
                Owner {
                    lane_task: lane.map(|(task, _)| task.clone()),
                    uid,
                    in_flight: 1,
                    opened_at_ms,
                },
            );
        }
        Ok(Some(Admission {
            daemon: self,
            key: key.clone(),
        }))
    }

    pub(crate) async fn is_runtime_admin(&self, uid: u32) -> bool {
        self.runtime
            .peer(&Principal { uid })
            .await
            .is_ok_and(|p| p.roles.contains(&Role::RuntimeAdministrator))
    }

    #[cfg(test)]
    pub(crate) fn session_counts(&self) -> (usize, usize, usize) {
        let sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        (
            sessions.owners.len(),
            sessions.active_session_tasks.len(),
            sessions.revoked.len(),
        )
    }

    /// Handle a request for a kernel-identified peer.
    pub async fn handle_request(&self, caller_uid: u32, req: DaemonRequest) -> DaemonResponse {
        let plane = if self
            .runtime
            .peer(&Principal { uid: caller_uid })
            .await
            .is_ok_and(|p| p.roles.contains(&Role::HarnessBridge))
        {
            SocketPlane::Agent
        } else {
            SocketPlane::Operator
        };
        self.handle_request_on_plane(plane, caller_uid, req).await
    }
    /// Authorize a kernel peer on the listener that accepted the request.
    pub async fn handle_request_on_plane(
        &self,
        plane: SocketPlane,
        caller_uid: u32,
        req: DaemonRequest,
    ) -> DaemonResponse {
        let started = tokio::time::Instant::now();
        let method = req.method();
        let result = self
            .dispatch(plane, Principal { uid: caller_uid }, req)
            .await;
        let outcome = match &result {
            Ok(_) => "ok",
            Err(DaemonError::OutcomeUnknownAfterSend | DaemonError::AnchorTimeout) => {
                "unknown_after_send"
            }
            Err(_) => "denied",
        };
        tracing::info!(caller_uid, method, outcome, "IPC decision");
        match result {
            Ok(payload) => DaemonResponse::Ok { payload },
            Err(_) if plane == SocketPlane::Agent => {
                tokio::time::sleep_until(started + crate::socket::AGENT_DENIAL_FLOOR).await;
                Denied.into()
            }
            Err(e) => e.into(),
        }
    }
    async fn dispatch(
        &self,
        plane: SocketPlane,
        p: Principal,
        req: DaemonRequest,
    ) -> Result<ResponsePayload, DaemonError> {
        use DaemonRequest::*;
        let peer = self.runtime.peer(&p).await?;
        let admin = peer.roles.contains(&Role::RuntimeAdministrator);
        let harness = peer.roles.contains(&Role::HarnessBridge);
        let audit = peer.roles.contains(&Role::AuditConsumer);
        let issuer = peer.roles.contains(&Role::Issuer);
        let scoped = |t: &TenantId| peer.org_ids.iter().any(|o| o.as_str() == t.as_str());
        let agent = plane == SocketPlane::Agent;
        if agent != harness || (harness && peer.roles.len() != 1) || peer.roles.is_empty() {
            return Err(Denied);
        }
        let allowed = match &req {
            ApplyRevocationDirective {
                tenant_id,
                directive,
            } => !agent && admin && scoped(tenant_id) && directive.tenant_id == *tenant_id,
            SyncRevocations { tenant_id } => !agent && admin && scoped(tenant_id),
            ApprovalAdvisorySummarize { .. } => !agent && peer.roles.contains(&Role::Approver),
            DefenseStatus { tenant_id, .. } => !agent && (admin || audit) && scoped(tenant_id),
            DefensePolicyTighten { tenant_id, .. }
            | DefensePolicyChallenge { tenant_id, .. }
            | RelaxDefensePolicy { tenant_id, .. } => !agent && admin && scoped(tenant_id),
            OpenSession { tenant_id, .. }
            | CloseSession { tenant_id, .. }
            | Infer { tenant_id, .. }
            | RunWasmTool { tenant_id, .. } => agent && scoped(tenant_id),
            WipeSession { tenant_id, .. } | RevokeLaneSession { tenant_id, .. } => {
                (agent || admin) && scoped(tenant_id)
            }
            AnchorReceiptHead { tenant_id }
            | EngageSinkhole { tenant_id, .. }
            | EscalateSinkhole { tenant_id, .. }
            | SinkholeStatus { tenant_id, .. }
            | ExportSinkholeCapture { tenant_id, .. }
            | ContainSession { tenant_id, .. } => !agent && admin && scoped(tenant_id),
            CapabilityChallenge { .. } | CapabilityDisable { .. } | CapabilityEnable { .. } => {
                admin
            }
            ApprovalList { .. } | ApprovalInspect { .. } | Approve { .. } | ApprovalDeny { .. } => {
                peer.roles.contains(&Role::Approver)
            }
            TaskCreate { org_id, .. } => {
                issuer && peer.org_ids.iter().any(|o| o.as_str() == org_id)
            }
            TaskStart { .. } => issuer,
            GrantInspect { .. } => admin || audit || issuer,
            ModelStatus {}
            | Status {}
            | CapabilityList {}
            | ExportReceipts { .. }
            | LaunchUntrustedTool { .. } => admin || audit,
        };
        if !allowed {
            return Err(Denied);
        }
        let boot = self.runtime.boot_session_epoch();
        if agent {
            if let Some(route) = self.sinkholes.route(p.uid, &req, boot)? {
                let daemon = self.observer.daemon().ok_or(Denied)?;
                // A disconnected caller cannot cancel an accepted reservation or leave a stale pipe reply.
                return tokio::spawn(async move { daemon.intercept(route, req).await })
                    .await
                    .map_err(|_| Denied)?;
            }
        }
        // Pin the caller before validation. A successful clean close cannot
        // race a validated request that has not yet acquired its slot.
        let admission = match &req {
            Infer {
                tenant_id,
                session_id,
                ..
            }
            | RunWasmTool {
                tenant_id,
                session_id,
                ..
            } => Some(
                self.admit((tenant_id.clone(), session_id.clone()), p.uid)
                    .await?,
            ),
            _ => None,
        };
        let task = match &req {
            Infer {
                tenant_id,
                session_id,
                ..
            }
            | RunWasmTool {
                tenant_id,
                session_id,
                ..
            }
            | CloseSession {
                tenant_id,
                session_id,
            } => {
                let s = self
                    .runtime
                    .validate_active_session(&p, tenant_id, session_id, boot)
                    .await?;
                if !self.observer.pending.permits(s.task_id.as_str())
                    || self.broker.containment_fence().is_fenced(
                        tenant_id,
                        Some(&s.task_id),
                        Some(session_id),
                    )
                {
                    return Err(Denied);
                }
                Some(s.task_id)
            }
            _ => None,
        };
        let id = |s: &str| Id::parse(s).map_err(|_| Denied);
        match req {
            ApplyRevocationDirective {
                tenant_id,
                directive,
            } => Ok(ResponsePayload::Revocation {
                status: self
                    .apply_revocation_directive(
                        &tenant_id,
                        &directive,
                        revocation::Source::LocalOfflineImport,
                    )
                    .await?,
            }),
            SyncRevocations { tenant_id } => self.sync_revocations(&tenant_id).await,
            ApprovalAdvisorySummarize {
                approval_id,
                expected_inspection_digest,
            } => {
                self.summarize(&p, approval_id, expected_inspection_digest)
                    .await
            }
            EngageSinkhole {
                tenant_id,
                task_id,
                session_id,
                reason,
                bounds,
                fallback_hard_kill,
            } => {
                self.engage(
                    &p,
                    (tenant_id, task_id, session_id),
                    reason,
                    bounds.unwrap_or_default(),
                    fallback_hard_kill != Some(false),
                )
                .await
            }
            SinkholeStatus {
                tenant_id,
                session_id,
            } => self.sinkhole_status(tenant_id, session_id).await,
            ExportSinkholeCapture {
                tenant_id,
                session_id,
            } => self.export_capture(tenant_id, session_id).await,
            EscalateSinkhole {
                tenant_id,
                task_id,
                session_id,
                reason,
            } => {
                if !self.sinkholes.matches(&tenant_id, &task_id, &session_id) {
                    return Err(Denied);
                }
                self.contain(&p, tenant_id, task_id, session_id, reason)
                    .await
            }
            DefenseStatus { tenant_id, task_id } => self.defense_status(tenant_id, task_id),
            DefensePolicyTighten { tenant_id, policy } => {
                let applied = self
                    .runtime
                    .tighten_defense_policy(&p, &tenant_id, policy)
                    .await
                    .map_err(defense::policy_error);
                // Tightening commits before the external checkpoint is confirmed.
                let enforced = self.enforce_friction(Some(&tenant_id));
                let applied = applied?;
                enforced?;
                Ok(applied.into())
            }
            RelaxDefensePolicy {
                tenant_id,
                challenge_id,
                policy,
                hardware_assertion,
            } => Ok(self
                .runtime
                .relax_defense_policy(&p, &tenant_id, &challenge_id, policy, &hardware_assertion)
                .await
                .map_err(defense::policy_error)?
                .into()),
            DefensePolicyChallenge {
                tenant_id,
                policy,
                ttl_ms,
            } => {
                let challenge = self
                    .runtime
                    .issue_defense_relaxation_challenge(
                        &p,
                        &tenant_id,
                        policy,
                        ttl_ms.unwrap_or(300_000),
                    )
                    .await?;
                let r = challenge.record;
                Ok(ResponsePayload::DefensePolicyChallenge(
                    DefensePolicyChallengePayload {
                        tenant_id,
                        challenge_id: r.challenge_id,
                        old_policy_digest: r.old_policy_digest.to_oags_string(),
                        new_policy_digest: r.new_policy_digest.to_oags_string(),
                        policy_revision: r.policy_revision,
                        nonce: r.nonce,
                        expires_at_ms: r.expires_at_ms,
                        ledger_id: r.ledger_id,
                        database_epoch: r.database_epoch,
                        challenge_hex: hex::encode(challenge.challenge_bytes),
                    },
                ))
            }
            OpenSession { tenant_id, task_id } => {
                let created = self
                    .reader
                    .task_created_at_ms(&id(task_id.as_str())?)?
                    .and_then(|v| v.try_into().ok());
                let fence = self.broker.containment_fence();
                let retry = {
                    let sessions = self.session_state()?;
                    sessions.check_admission(&tenant_id, &task_id, created)?;
                    if sessions.active_task_sessions.contains_key(&task_id)
                        || fence.is_fenced(&tenant_id, Some(&task_id), None)
                    {
                        return Err(Denied);
                    }
                    sessions
                        .pending_detach
                        .get(&task_id)
                        .filter(|(t, _)| t == &tenant_id)
                        .cloned()
                };
                if let Some((tenant, session)) = retry {
                    self.detach_all(&tenant, &session).await?;
                }
                let s = self
                    .runtime
                    .open_session(&p, &tenant_id, &task_id, boot)
                    .await?;
                #[cfg(test)]
                {
                    let pause = self.open_pause.lock().map_err(|_| Denied)?.take();
                    if let Some((ready, go)) = pause {
                        let _ = ready.send(());
                        let _ = go.await;
                    }
                }
                let mut sessions = self.sessions.lock().map_err(|_| Denied)?;
                sessions.check_admission(&tenant_id, &task_id, created)?;
                let key = (tenant_id.clone(), s.session_id.clone());
                if sessions.revoked.contains_key(&key)
                    || fence.is_fenced(&tenant_id, Some(&task_id), Some(&s.session_id))
                {
                    return Err(Denied);
                }
                self.tripwire
                    .link_session_alias(&tenant_id, &s.session_id, &task_id)
                    .map_err(|_| Denied)?;
                sessions
                    .active_task_sessions
                    .insert(task_id.clone(), key.clone());
                let opened_at_ms = s.opened_at_ms.try_into().ok();
                sessions.opened.insert(key.clone(), opened_at_ms);
                sessions.owners.insert(
                    key.clone(),
                    Owner {
                        lane_task: None,
                        uid: p.uid,
                        in_flight: 0,
                        opened_at_ms,
                    },
                );
                sessions.active_session_tasks.insert(key, task_id.clone());
                Ok(ResponsePayload::SessionOpened {
                    tenant_id,
                    task_id,
                    session_id: s.session_id,
                    boot_session_epoch: boot.clone(),
                })
            }
            CloseSession {
                tenant_id,
                session_id,
            } => {
                let alias = containment::alias(task.as_ref().ok_or(Denied)?)?;
                let alias_key = (tenant_id.clone(), alias.clone());
                let key = (tenant_id.clone(), session_id.clone());
                {
                    let mut sessions = self.session_state()?;
                    if sessions
                        .owners
                        .get(&alias_key)
                        .is_some_and(|o| o.in_flight != 0)
                        || sessions.owners.get(&key).is_some_and(|o| o.in_flight != 0)
                        || sessions.revoked.contains_key(&key)
                        || sessions.closing.contains(&alias_key)
                        || !sessions.closing.insert(key.clone())
                    {
                        return Err(Denied);
                    }
                    sessions.closing.insert(alias_key.clone());
                }
                let result = self
                    .runtime
                    .close_session_cleanly(&p, &tenant_id, &session_id, boot)
                    .await;
                let mut detached = Ok(());
                if result.is_ok() {
                    detached = self.detach_all(&tenant_id, &session_id).await;
                    self.vault.revoke_session(&tenant_id, &session_id);
                    self.vault.revoke_session(&tenant_id, &alias);
                    self.tripwire.unlink_session_alias(&tenant_id, &session_id);
                }
                let wiped = result.is_err() || self.drain_inference(&tenant_id, &session_id).await;
                let mut sessions = self.sessions.lock().map_err(|_| Denied)?;
                sessions.closing.remove(&key);
                sessions.closing.remove(&alias_key);
                result?;
                sessions.owners.remove(&key);
                sessions.owners.remove(&alias_key);
                sessions.opened.remove(&key);
                if let Some(task) = sessions.active_session_tasks.remove(&key) {
                    sessions.active_task_sessions.remove(&task);
                    if detached.is_err() {
                        sessions.pending_detach.insert(task, key);
                    }
                }
                detached?;
                if !wiped {
                    return Err(Denied);
                }
                Ok(ResponsePayload::SessionClosed {
                    tenant_id,
                    session_id,
                })
            }
            ContainSession {
                tenant_id,
                task_id,
                session_id,
                reason,
            } => {
                self.contain(&p, tenant_id, task_id, session_id, reason)
                    .await
            }
            ApprovalList { org_id } => {
                let approvals = self
                    .runtime
                    .list_approval_requests(&p, &id(&org_id)?)
                    .await?
                    .into_iter()
                    .map(|a| PendingApprovalSummary {
                        org_id: org_id.clone(),
                        approval_id: a.approval_id.to_string(),
                        task_id: a.task_id.to_string(),
                        action_id: a.action_id.to_string(),
                        attempt_id: a.attempt_id.to_string(),
                        method: a.method,
                        normalized_target: a.normalized_target,
                        expires_at: a.expires_at.to_string(),
                    })
                    .collect();
                Ok(ResponsePayload::ApprovalList { approvals })
            }
            ApprovalInspect { approval_id } => {
                let a = self
                    .runtime
                    .get_approval_request(&p, &id(&approval_id)?)
                    .await?;
                let scope = a.core.scope;
                let pending = self
                    .runtime
                    .list_approval_requests(&p, &scope.org_id)
                    .await?
                    .into_iter()
                    .find(|v| v.approval_id == a.approval_id && v.action_id == scope.action_id)
                    .ok_or(DaemonError::Operator(OperatorErrorCode::StaleInspection))?;
                let expiry = pending
                    .expires_at
                    .min(pending.created_at.plus_seconds(APPROVAL_LIFETIME_SECONDS));
                let challenge_v4 = if !a.stale_inspection && !a.payload_truncated {
                    let (ledger, epoch) = self.runtime.hardware_identity()?;
                    Some(task_runtime_core::base64::url_encode(
                        &task_runtime_runtime::approval_hardware_challenge_with_inspection(
                            &a.core_digest,
                            &a.approval_id,
                            &a.nonce,
                            expiry,
                            &ledger,
                            &epoch,
                            &a.taint_set_digest,
                            a.inspection_digest.as_ref().ok_or(Denied)?,
                            a.inspector_version.ok_or(Denied)?,
                        )?,
                    ))
                } else {
                    None
                };
                Ok(ResponsePayload::ApprovalInspect(ApprovalInspectPayload {
                    challenge_v4,
                    inspection_digest: a.inspection_digest,
                    inspector_version: a.inspector_version,
                    payload_truncated: a.payload_truncated,
                    inspection_warnings: a.inspection_warnings,
                    entropy_milli_bits: a.entropy_milli_bits,
                    cloud_approval_eligible: a.cloud_approval_eligible,
                    taint_classes: a.taint_classes,
                    taint_set_digest: a.taint_set_digest.to_oags_string(),
                    defense_policy_digest: a.defense_policy_digest.to_oags_string(),
                    stale_inspection: a.stale_inspection,
                    approval_id,
                    org_id: scope.org_id.to_string(),
                    task_id: scope.task_id.to_string(),
                    action_id: scope.action_id.to_string(),
                    attempt_id: pending.attempt_id.to_string(),
                    method: pending.method,
                    normalized_target: pending.normalized_target,
                    expires_at: pending.expires_at.to_string(),
                    challenge_expires_at: expiry.to_string(),
                    nonce: a.nonce,
                    canonical_digest: a.core_digest.to_string(),
                    canonical_action: serde_json::to_value(a.core.action).map_err(|_| Denied)?,
                }))
            }
            ApprovalDeny {
                approval_id,
                nonce_echo,
                ..
            } => {
                self.runtime
                    .deny_approval(&p, &id(&approval_id)?, &nonce_echo)
                    .await?;
                Ok(ResponsePayload::ApprovalDenied {
                    approval_id,
                    state: "denied".into(),
                })
            }
            TaskCreate {
                task_id,
                org_id,
                workflow_id,
                workflow_version,
                input,
                context_refs,
                trigger_kind,
                trigger_ref,
                retention_class,
            } => {
                let task = self
                    .runtime
                    .create_task(
                        &p,
                        task_runtime_runtime::tasks::CreateTaskRequest {
                            task_id: id(&task_id)?,
                            org_id: id(&org_id)?,
                            workflow_id,
                            workflow_version,
                            input: serde_json::to_vec(&input).map_err(|_| Denied)?,
                            context_refs: context_refs
                                .into_iter()
                                .map(serde_json::from_value)
                                .collect::<Result<_, _>>()
                                .map_err(|_| Denied)?,
                            trigger_kind: serde_json::from_value(trigger_kind.into())
                                .map_err(|_| Denied)?,
                            trigger_ref,
                            retention_class,
                            external_refs: vec![],
                        },
                    )
                    .await?;
                Ok(ResponsePayload::TaskCreated {
                    task_id,
                    org_id,
                    state: serde_json::to_value(task.state)
                        .map_err(|_| Denied)?
                        .as_str()
                        .ok_or(Denied)?
                        .into(),
                })
            }
            TaskStart { task_id } => {
                let task_key = id(&task_id)?;
                let task = self
                    .reader
                    .read(|tx| tx.get_task(&task_key))?
                    .ok_or(Denied)?;
                if !self.observer.pending.permits(&task_id) || !peer.org_ids.contains(&task.org_id)
                {
                    return Err(Denied);
                }
                if self
                    .reader
                    .read(|tx| tx.is_task_contained_or_quarantined(&task_key))?
                {
                    return Err(DaemonError::Operator(OperatorErrorCode::SessionContained));
                }
                let created = self
                    .reader
                    .task_created_at_ms(&task_key)?
                    .and_then(|v| v.try_into().ok());
                self.session_state()?.check_admission(
                    &TenantId::parse(task.org_id.as_str()).map_err(|_| Denied)?,
                    &TaskId::parse(&task_id).map_err(|_| Denied)?,
                    created,
                )?;
                let started = self.runtime.start_task(&p, &task_key).await?;
                Ok(ResponsePayload::TaskStarted {
                    task_id,
                    state: serde_json::to_value(started.task.state)
                        .map_err(|_| Denied)?
                        .as_str()
                        .ok_or(Denied)?
                        .into(),
                })
            }
            RunWasmTool { .. } => self.run_wasm(req).await,
            RevokeLaneSession {
                tenant_id,
                session_id,
            } => {
                let stored = self.session_state()?.revoke(
                    (tenant_id.clone(), session_id.clone()),
                    p.uid,
                    admin,
                )?;
                let a = async {
                    if let Some(lane) = &self.lane_a {
                        lane.revoke_session(&tenant_id, &session_id).await;
                    }
                };
                let b = async {
                    if let Some(lane) = &self.lane_b {
                        lane.registry
                            .revoke_session(&tenant_id, &session_id)
                            .await
                            .map_err(|_| Denied)?;
                    }
                    Ok::<_, DaemonError>(())
                };
                self.vault.revoke_session(&tenant_id, &session_id);
                let (_, lanes, detached) =
                    tokio::join!(a, b, self.detach_all(&tenant_id, &session_id));
                lanes?;
                detached?;
                if !stored {
                    return Err(Denied);
                }
                Ok(ResponsePayload::LaneSessionRevoked {
                    tenant_id,
                    session_id,
                })
            }
            ModelStatus {} => Ok(ResponsePayload::ModelStatus(
                self.inference_router
                    .as_ref()
                    .and_then(|r| r.local.as_ref())
                    .map(|l| l.status())
                    .unwrap_or_default(),
            )),
            Infer {
                tenant_id,
                session_id,
                data_class,
                prompt,
                max_new_tokens,
                close_session,
            } => {
                let router = self.inference_router.as_ref().ok_or(Denied)?;
                let admission = admission.ok_or(Denied)?;
                let result = router
                    .infer_for_task(
                        task.as_ref(),
                        Some(self.broker.containment_fence()),
                        &tenant_id,
                        p.uid,
                        &session_id,
                        data_class,
                        prompt.as_ref(),
                        max_new_tokens,
                        close_session,
                    )
                    .await?;
                if self
                    .sessions
                    .lock()
                    .map_err(|_| Denied)?
                    .revoked
                    .contains_key(&admission.key)
                {
                    return Err(Denied);
                }
                Ok(ResponsePayload::Infer(result))
            }
            WipeSession {
                tenant_id,
                session_id,
            } => {
                let key = (tenant_id.clone(), session_id.clone());
                let _admission = {
                    let mut sessions = self.session_state()?;
                    if sessions.closing.contains(&key) {
                        return Err(Denied);
                    }
                    if let Some(owner) = sessions.owners.get_mut(&key) {
                        if !admin && owner.uid != p.uid {
                            return Err(Denied);
                        }
                        owner.in_flight += 1;
                        Some(Admission { daemon: self, key })
                    } else {
                        if !admin && sessions.revoked.get(&key).and_then(|r| r.owner) != Some(p.uid)
                        {
                            return Err(Denied);
                        }
                        None
                    }
                };
                let wiped = if let Some(local) =
                    self.inference_router.as_ref().and_then(|r| r.local.clone())
                {
                    tokio::task::spawn_blocking(move || {
                        if admin {
                            local.wipe_for_admin(&tenant_id, &session_id)
                        } else {
                            local.wipe_session(&tenant_id, p.uid, &session_id)
                        }
                    })
                    .await
                    .map_err(|_| Denied)?
                } else {
                    false
                };
                Ok(ResponsePayload::SessionWiped { wiped })
            }
            Status {} => {
                let (ledger_id, database_epoch) = self.runtime.hardware_identity()?;
                let r = self.verified_report()?;
                Ok(ResponsePayload::Status(StatusPayload {
                    revocation_relay_status: self.relay.status().into(),
                    receipt_writer_key_id: self.writer.0.clone(),
                    receipt_writer_public_key_hex: hex::encode(self.writer.1),
                    lane_a_available: self.lane_a.as_ref().is_some_and(|l| l.available()),
                    lane_b_available: self
                        .lane_b
                        .as_ref()
                        .is_some_and(|l| l.registry.has_live_backend()),
                    infer_threads: self
                        .inference_router
                        .as_ref()
                        .and_then(|r| r.local.as_ref())
                        .map_or(1, |m| m.infer_threads()),
                    fips_label: self.fips.label().into(),
                    fips_active: self.fips.fips_active,
                    compiled_with_fips_feature: self.fips.compiled_with_fips_feature,
                    platform_posture: match r.posture() {
                        PlatformPosture::LinuxHardenedHost => "linux_hardened_host",
                        PlatformPosture::MacOsUncredentialedPreview => {
                            "macos_uncredentialed_preview"
                        }
                        PlatformPosture::UnsupportedPlatform => "unsupported_platform",
                    }
                    .into(),
                    live_credentials_permitted: r.live_credentials_permitted(),
                    landlock_active: r.landlock_active(),
                    seccomp_active: r.seccomp_active(),
                    daemon_uid: r.uid(),
                    caller_uid: p.uid,
                    ledger_id,
                    database_epoch,
                    latest_checkpoint_seq: self
                        .sink
                        .latest_confirmed()
                        .await?
                        .map(|c| c.confirmed_seq),
                    checkpoint_key_id: self.checkpoint.0.clone(),
                    untrusted_tool_launch_disabled: true,
                }))
            }
            GrantInspect {
                org_id,
                grant_id,
                grant_version,
            } => {
                let org = Id::parse(&org_id).map_err(|_| Denied)?;
                if !peer.org_ids.contains(&org)
                    || !peer.roles.iter().any(|r| {
                        matches!(
                            r,
                            Role::AuditConsumer | Role::Issuer | Role::RuntimeAdministrator
                        )
                    })
                {
                    return Err(Denied);
                }
                let id = Id::parse(&grant_id).map_err(|_| Denied)?;
                let (grant, usage) = self.reader.read(|tx| {
                    Ok((
                        tx.get_grant(&id, grant_version)?,
                        tx.get_ledger_versioned(&org, &id)?,
                    ))
                })?;
                let g = grant.filter(|g| g.org_id == org).ok_or(Denied)?;
                let budget_usage = usage.filter(|u| u.grant_version == grant_version).map(|u| {
                    serde_json::json!({
                        "reserved":u.ledger.reserved,
                        "settled":u.ledger.settled,
                        "limits":u.ledger.limits
                    })
                });
                Ok(ResponsePayload::Grant(GrantInspectPayload {
                    org_id,
                    grant_id,
                    grant_version,
                    task_id: g.task_id.to_string(),
                    issuer_subject: g.issuer_subject,
                    subject: g.subject,
                    audience: g.audience,
                    actions: g.actions,
                    targets: g.targets,
                    required_approval_class: g.required_approval_class,
                    policy_digest: g.policy_digest.to_string(),
                    not_before: g.not_before.to_string(),
                    expires_at: g.expires_at.to_string(),
                    budget_limits: serde_json::to_value(g.budget_limits).map_err(|_| Denied)?,
                    budget_usage,
                }))
            }
            Approve {
                expected_inspection_digest,
                approval_id,
                nonce_echo,
                request_idempotency_key,
                expires_at,
                hardware_assertion,
            } => {
                let approval = id(&approval_id)?;
                // The runtime compares the rebuilt report with both stored bindings.
                let view = self.runtime.get_approval_request(&p, &approval).await?;
                if view.payload_truncated
                    || view.stale_inspection
                    || expected_inspection_digest
                        .is_some_and(|expected| Some(expected) != view.inspection_digest)
                {
                    return Err(DaemonError::Operator(OperatorErrorCode::StaleInspection));
                }
                if let Some(row) = self.reader.read(|tx| tx.get_approval_request(&approval))? {
                    if !self.observer.pending.permits(row.task_id.as_str()) {
                        return Err(Denied);
                    }
                }
                let a = self
                    .runtime
                    .submit_approval_with_hardware_key(
                        &p,
                        &approval,
                        &nonce_echo,
                        &request_idempotency_key,
                        Instant::parse(&expires_at).map_err(|_| Denied)?,
                        &hardware_assertion,
                    )
                    .await?;
                let ApprovalMember::Required(member) = a.binding.approval else {
                    return Err(Denied);
                };
                Ok(ResponsePayload::Approved(ApprovedPayload {
                    approval_id,
                    approver: member.approver_subject,
                    binding_digest: a.binding_digest.to_string(),
                    approved_at: member.approved_at.to_string(),
                }))
            }
            AnchorReceiptHead { tenant_id } => {
                let _permit = self
                    .manual_anchor_gate
                    .clone()
                    .try_acquire_owned()
                    .map_err(|_| DaemonError::AnchorBusy)?;
                let outcome = tokio::time::timeout(
                    self.manual_anchor_deadline,
                    self.runtime.anchor_receipt_head(&tenant_id),
                )
                .await
                .map_err(|_| DaemonError::AnchorTimeout)?
                .map_err(|e| match e.reason_code {
                    task_runtime_core::reason::ReasonCode::CoordinatorUnavailable => {
                        DaemonError::AnchorUnavailable
                    }
                    _ => e.into(),
                })?;
                Ok(ResponsePayload::ReceiptHeadAnchored(outcome.into()))
            }
            ExportReceipts {
                after_seq,
                limit,
                auditor_nonce_hex,
                snapshot_head_seq,
            } => Ok(ResponsePayload::ReceiptExport(
                self.export(
                    after_seq,
                    limit,
                    &peer.org_ids,
                    auditor_nonce_hex,
                    snapshot_head_seq,
                )
                .await?,
            )),
            CapabilityList {} => Ok(ResponsePayload::Capabilities {
                abi_major: CAPABILITY_ABI_MAJOR,
                abi_minor: CAPABILITY_ABI_MINOR,
                packs: self.host.list()?,
            }),
            CapabilityChallenge { pack_id } => {
                let (bytes, expires_at_ms) = self
                    .host
                    .challenge(&pack_id)
                    .map_err(|_| DaemonError::Operator(OperatorErrorCode::UnsupportedCapability))?;
                Ok(ResponsePayload::CapabilityChallenge {
                    challenge: task_runtime_core::base64::url_encode(&bytes),
                    expires_at_ms,
                })
            }
            CapabilityEnable {
                pack_id,
                hardware_assertion,
            } => Ok(ResponsePayload::CapabilityUpdated(self.host.enable_as(
                &pack_id,
                hardware_assertion.as_ref(),
                p.uid,
            )?)),
            CapabilityDisable { pack_id } => {
                self.disable_capability(&pack_id, p.uid, async {
                    if let Some(lane) = &self.lane_b {
                        lane.registry.disable_browser().await.map_err(|_| Denied)?;
                    }
                    Ok(())
                })
                .await
            }
            LaunchUntrustedTool { .. } => Err(DaemonError::ToolDisabled),
        }
    }

    pub(crate) async fn disable_capability(
        &self,
        id: &str,
        uid: u32,
        drain: impl std::future::Future<Output = Result<(), DaemonError>>,
    ) -> Result<ResponsePayload, DaemonError> {
        let summary = self.host.disable_as(id, uid);
        if id == "cap-defense-honeypot" {
            self.wait_disabled().await;
        }
        // The host clears enablement before auditing. Never short-circuit the drain.
        if matches!(id, "cap-browser" | "cap_browser") {
            drain.await?;
        }
        Ok(ResponsePayload::CapabilityUpdated(summary?))
    }
}

#[test]
fn harness_quota_preserves_administrator_tombstones() -> Result<(), DaemonError> {
    let tenant = TenantId::parse("org_00000000000000000000000000000001").map_err(|_| Denied)?;
    let key = |i| {
        SessionId::parse(&format!("sess_{i:032x}"))
            .map(|id| (tenant.clone(), id))
            .map_err(|_| Denied)
    };
    let mut sessions = Sessions::default();
    assert!(sessions.revoke(key(1)?, 11, true)?);
    for i in 2..=130 {
        sessions.owners.insert(
            key(i)?,
            Owner {
                lane_task: None,
                uid: 12,
                opened_at_ms: None,
                in_flight: 1,
            },
        );
        let result = sessions.revoke(key(i)?, 12, false);
        assert_eq!(result?, i <= 129);
    }
    assert!(sessions.revoked.contains_key(&key(1)?));
    assert!(sessions.owners.contains_key(&key(130)?));
    assert!(sessions.revoke(key(130)?, 11, true)?);
    assert!(sessions.revoked.contains_key(&key(130)?));
    Ok(())
}

fn daemon_storage(
    state: std::path::PathBuf,
    parent: std::path::PathBuf,
) -> Result<neuronedge_os_sensor_ingest::AuditStorageGuard, DaemonError> {
    neuronedge_os_sensor_ingest::AuditStorageGuard::new(state, Some(parent), 1024 * 1024)
        .map_err(|_| Denied)
}
#[test]
fn daemon_samples_external_checkpoint_parent() -> Result<(), Box<dyn std::error::Error>> {
    let state = tempfile::tempdir()?;
    let external = tempfile::tempdir()?;
    let guard = daemon_storage(state.path().into(), external.path().into())?;
    let until = std::time::Instant::now() + std::time::Duration::from_secs(2);
    loop {
        if let Ok(snapshot) = guard.check_headroom() {
            assert!(snapshot.external.is_some());
            break;
        }
        assert!(std::time::Instant::now() < until);
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    external.close()?;
    while guard.check_headroom().is_ok() {
        assert!(std::time::Instant::now() < until);
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    Ok(())
}
