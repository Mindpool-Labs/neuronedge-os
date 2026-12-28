//! One local authority with independent checkpoint custody.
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
use std::{fmt, sync::Arc};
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

/// Stable errors. No provider message or peer data crosses IPC.
#[derive(Debug, thiserror::Error)]
pub enum DaemonError {
    /// An input, authorization, or trust check failed.
    #[error("request denied")]
    Denied,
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
                DaemonError::ToolDisabled => "untrusted_tool_launch_disabled_in_phase0",
                DaemonError::OutcomeUnknownAfterSend => "outcome_unknown_after_send",
                _ => "request_denied",
            }
            .into(),
            message: e.to_string(),
        }
    }
}
impl From<task_runtime_core::error::RuntimeError> for DaemonError {
    fn from(_: task_runtime_core::error::RuntimeError) -> Self {
        Denied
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
/// Running authority. Each request uses the current role map.
pub struct NeuronEdgeOsDaemon {
    /// Trusted Wasm supervisor. Disabled by default.
    pub lane_a: Option<Arc<neuronedge_os_lane_wasm::WasmLaneSupervisor>>,
    /// Trusted POSIX supervisor with a process-lifetime registry.
    pub lane_b: Option<Arc<neuronedge_os_lane_posix::PosixLaneSupervisor<'static>>>,
    /// Optional trusted inference plane.
    pub inference_router: Option<Arc<crate::InferenceRouter>>,
    pub(crate) runtime: Runtime,
    #[cfg(not(test))]
    report: ConfinementReport,
    #[cfg(test)]
    report: Option<ConfinementReport>,
    fips: FipsStatus,

    broker: Arc<EgressBroker>,
    vault: Arc<SecretVault>,
    host: CapabilityHost,
    pub(crate) sink: Arc<FileExternalCheckpointSink>,
    pub(crate) writer: (String, [u8; 32]),
    pub(crate) checkpoint: (String, [u8; 32]),
    // Opened under the same state lock before Runtime takes ownership of the writer.
    // This handle only uses Store::read after startup.
    pub(crate) reader: Arc<Store>,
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
        let config = {
            let mut config = config;
            if let Some(lane) = &mut config.lane_a {
                let fd = Arc::make_mut(lane)
                    .prepare_launcher()
                    .map_err(|_| DaemonError::Confinement)?;
                config.confinement_policy.allowed_fds.insert(fd);
            }
            config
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
        let inference_router = match (config.inference_router, s.local_model.take()) {
            (Some(_), Some(_)) => return Err(Denied),
            (None, Some(model)) => Some(model.load()?),
            (router, None) => router,
        };
        s.state_dir = config::state_directory(&s.state_dir)?;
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
        if writer.0 == checkpoint.0 || writer.1 == checkpoint.1 || enrolled.is_empty() {
            return Err(Denied);
        }
        let sources = config::protected_directory(&s.sources_dir)?;
        let mut adapters = config::adapters(&sources)?;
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
        let pending = s.state_dir.join("restore-pending.json");
        let mut runtime_config = RuntimeConfig {
            pinned_sim_actuators: config.pinned_sim_actuators,
            audit_storage_guard: None,
            motion_activation_gate: Some(Arc::new(host.live_gate())),
            authority_hardening: AuthorityHardening::NeuronEdgeOsStrict(strict),
            state_dir: s.state_dir,
            harness_command,
            workflows: config.workflows,
            workflow_profiles: config.workflow_profiles,
            max_approval_lifetime_seconds: 300,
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
        let vault = SecretVault::default();
        #[cfg(test)]
        let vault = {
            let mut vault = vault;
            if let Some(test) = config.test_transport {
                (test.clock)(&mut vault);
            }
            vault
        };
        let vault = Arc::new(vault);
        let broker = EgressBroker::new(config.connectors, vault.clone(), policy, config.tls_roots);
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
            adapters.actions.insert(id, Arc::new(adapter));
        }
        if !runtime_config.pinned_sim_actuators.is_empty() {
            use task_runtime_adapters::reference::{EdgeObserveAdapter, MotionEnvelopeAdapter};
            use task_runtime_core::motion::{EDGE_MOTION_ADAPTER, EDGE_OBSERVE_ADAPTER};
            if adapters
                .actions
                .insert(EDGE_MOTION_ADAPTER.into(), Arc::new(MotionEnvelopeAdapter))
                .is_some()
                || adapters
                    .actions
                    .insert(EDGE_OBSERVE_ADAPTER.into(), Arc::new(EdgeObserveAdapter))
                    .is_some()
            {
                return Err(Denied);
            }
        }
        let runtime = Runtime::new(store, adapters, runtime_config, lock)?;
        host.bind_motion(runtime.clone(), reader.clone());
        if let Some(c) = s.coordinator {
            runtime.attach_coordinator(Arc::new(Client::new(&c)?))?
        }
        let mut daemon = Self {
            broker,
            lane_a: config.lane_a,
            lane_b: config.lane_b,
            inference_router,
            runtime,
            report,
            fips,
            vault,
            host,
            sink,
            writer,
            checkpoint,
            reader,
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
                        daemon.host.set_identity(identity);
                        daemon.runtime.recover().await?;
                        Ok::<(), DaemonError>(())
                    })
                })
                .join()
                .map_err(|_| Denied)
        })??;
        Ok(daemon)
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
    /// Handle a request for a kernel-identified peer.
    pub async fn handle_request(&self, caller_uid: u32, req: DaemonRequest) -> DaemonResponse {
        match self.dispatch(Principal { uid: caller_uid }, req).await {
            Ok(payload) => DaemonResponse::Ok { payload },
            Err(e) => e.into(),
        }
    }
    async fn dispatch(
        &self,
        p: Principal,
        req: DaemonRequest,
    ) -> Result<ResponsePayload, DaemonError> {
        use DaemonRequest::*;
        match &req {
            ModelStatus
            | Infer { .. }
            | WipeSession { .. }
            | RunWasmTool { .. }
            | RevokeLaneSession { .. } => {
                let peer = self.runtime.peer(&p).await?;
                if peer.roles.is_empty() {
                    return Err(Denied);
                }
                if let Infer { tenant_id, .. }
                | WipeSession { tenant_id, .. }
                | RunWasmTool { tenant_id, .. }
                | RevokeLaneSession { tenant_id, .. } = &req
                {
                    let org = Id::parse(tenant_id.as_str()).map_err(|_| Denied)?;
                    if !peer.org_ids.contains(&org)
                        || !peer
                            .roles
                            .iter()
                            .any(|r| matches!(r, Role::RuntimeAdministrator | Role::HarnessBridge))
                    {
                        return Err(Denied);
                    }
                }
            }
            _ => {}
        }
        match req {
            RunWasmTool { .. } => self.run_wasm(req).await,
            RevokeLaneSession {
                tenant_id,
                session_id,
            } => {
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
                tokio::join!(a, b).1?;
                Ok(ResponsePayload::LaneSessionRevoked {
                    tenant_id,
                    session_id,
                })
            }
            ModelStatus => Ok(ResponsePayload::ModelStatus(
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
                Ok(ResponsePayload::Infer(
                    router
                        .infer(
                            &tenant_id,
                            p.uid,
                            &session_id,
                            data_class,
                            prompt.as_ref(),
                            max_new_tokens,
                            close_session,
                        )
                        .await?,
                ))
            }
            WipeSession {
                tenant_id,
                session_id,
            } => Ok(ResponsePayload::SessionWiped {
                wiped: if let Some(local) =
                    self.inference_router.as_ref().and_then(|r| r.local.clone())
                {
                    tokio::task::spawn_blocking(move || {
                        local.wipe_session(&tenant_id, p.uid, &session_id)
                    })
                    .await
                    .map_err(|_| Denied)?
                } else {
                    false
                },
            }),
            Status => {
                let (ledger_id, database_epoch) = self.runtime.hardware_identity()?;
                let r = self.verified_report()?;
                Ok(ResponsePayload::Status(StatusPayload {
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
                let peer = self.runtime.peer(&p).await?;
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
                approval_id,
                nonce_echo,
                request_idempotency_key,
                expires_at,
                hardware_assertion,
            } => {
                let a = self
                    .runtime
                    .submit_approval_with_hardware_key(
                        &p,
                        &Id::parse(&approval_id).map_err(|_| Denied)?,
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
            ExportReceipts { after_seq, limit } => {
                let peer = self.runtime.peer(&p).await?;
                if !peer
                    .roles
                    .iter()
                    .any(|r| matches!(r, Role::RuntimeAdministrator | Role::AuditConsumer))
                {
                    return Err(Denied);
                }
                Ok(ResponsePayload::ReceiptExport(
                    self.export(after_seq, limit, &peer.org_ids).await?,
                ))
            }
            CapabilityList => Ok(ResponsePayload::Capabilities {
                abi_major: CAPABILITY_ABI_MAJOR,
                abi_minor: CAPABILITY_ABI_MINOR,
                packs: self.host.list()?,
            }),
            CapabilityChallenge { pack_id } => {
                self.admin(&p).await?;
                let (bytes, expires_at_ms) = self.host.challenge(&pack_id)?;
                Ok(ResponsePayload::CapabilityChallenge {
                    challenge: task_runtime_core::base64::url_encode(&bytes),
                    expires_at_ms,
                })
            }
            CapabilityEnable {
                pack_id,
                hardware_assertion,
            } => {
                let authorized = self.admin(&p).await.is_ok();
                Ok(ResponsePayload::CapabilityUpdated(self.host.enable_as(
                    &pack_id,
                    hardware_assertion.as_ref(),
                    p.uid,
                    authorized,
                )?))
            }
            CapabilityDisable { pack_id } => {
                let authorized = self.admin(&p).await.is_ok();
                let summary = self.host.disable_as(&pack_id, p.uid, authorized)?;
                if matches!(pack_id.as_str(), "cap-browser" | "cap_browser") {
                    if let Some(lane) = &self.lane_b {
                        lane.registry.disable_browser().await.map_err(|_| Denied)?;
                    }
                }
                Ok(ResponsePayload::CapabilityUpdated(summary))
            }
            LaunchUntrustedTool { .. } => Err(DaemonError::ToolDisabled),
        }
    }
    async fn admin(&self, p: &Principal) -> Result<(), DaemonError> {
        if self
            .runtime
            .peer(p)
            .await?
            .roles
            .contains(&Role::RuntimeAdministrator)
        {
            Ok(())
        } else {
            Err(Denied)
        }
    }
}
