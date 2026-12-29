//! Isolated execution and permit-bound egress.
use crate::{ipc::*, DaemonError, NeuronEdgeOsDaemon};
use base64::{engine::general_purpose::STANDARD, Engine};
use neuronedge_os_lane_wasm::*;
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc,
};
use DaemonError::Denied;

struct NoImports;
#[async_trait::async_trait]
impl HostImportHandler for NoImports {
    async fn call(&self, _: &str, _: &[u8]) -> Result<Vec<u8>, WasmLaneError> {
        Err(WasmLaneError::HostDenied)
    }
}
impl NeuronEdgeOsDaemon {
    pub(crate) async fn run_wasm(
        &self,
        req: DaemonRequest,
    ) -> Result<ResponsePayload, DaemonError> {
        let lane = self.lane_a.as_ref().ok_or(Denied)?;
        let DaemonRequest::RunWasmTool {
            tenant_id,
            session_id,
            manifest,
            cwasm_path,
            input_b64,
            allowed_host_imports,
            max_fuel,
            max_memory_bytes,
            max_output_bytes,
            max_wall_ms,
        } = req
        else {
            return Err(Denied);
        };
        let path = std::path::PathBuf::from(&cwasm_path);
        if !path.is_absolute()
            || cwasm_path.contains('\0')
            || input_b64.as_ref().len() > wire::MAX_PAYLOAD_BYTES.div_ceil(3) * 4
        {
            return Err(Denied);
        }
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let id = {
            let mut cur = NEXT.load(Ordering::Relaxed);
            loop {
                let next = cur.checked_add(1).ok_or(Denied)?;
                match NEXT.compare_exchange_weak(cur, next, Ordering::Relaxed, Ordering::Relaxed) {
                    Ok(prev) => break prev,
                    Err(actual) => cur = actual,
                }
            }
        };
        let request = WasmExecutionRequest {
            handle_id: ExecutionHandleId(id),
            tenant: tenant_id.clone(),
            session: session_id.clone(),
            path,
            manifest: serde_json::from_value(manifest).map_err(|_| Denied)?,
            input: STANDARD
                .decode(input_b64.as_ref())
                .map_err(|_| Denied)?
                .into(),
            allowed_host_imports,
            limits: ExecutionLimits {
                fuel: max_fuel,
                memory_bytes: max_memory_bytes,
                output_bytes: max_output_bytes,
                wall_ms: max_wall_ms,
            },
        };
        let r = lane
            .execute(request, Arc::new(NoImports))
            .await
            .map_err(|_| Denied)?;
        let task = self.active_task(&tenant_id, &session_id)?;
        let (stdout, _) = self
            .scrub_posix_lane_output(&tenant_id, &session_id, &task, &r.stdout)
            .await?;
        let (stderr, _) =
            self.scrub_output(&tenant_id, &session_id, &task, r.stderr_summary.as_bytes())?;
        Ok(ResponsePayload::WasmToolResult(WasmToolResultPayload {
            handle_id: r.handle_id.0,
            exit_code: r.exit_code,
            fuel_consumed: r.fuel_consumed,
            output_bytes: r.output_bytes,
            host_calls_used: r.host_calls_used,
            wall_ms: r.wall_ms,
            stdout_b64: STANDARD.encode(stdout).into(),
            stderr_summary: String::from_utf8(stderr).map_err(|_| Denied)?.into(),
        }))
    }
}

use neuronedge_os_crypto_traits::Hasher;
use neuronedge_os_egress::{TypedCallRequest, TypedCallResponse};
use neuronedge_os_lane_posix::{
    bridge::*, browser::LiveCapabilityGate, Execution, PosixLaneError as LaneError,
};
use neuronedge_os_policy::{CredentialScope, ImmutableActionRecord};
use neuronedge_os_receipts::DispatchPermit;
use neuronedge_os_types::{SecretRef, Sha256Digest, TenantId};
use std::cell::RefCell;
use task_runtime_adapters::traits::DispatchError;
use task_runtime_core::{ids::Id, reason::ReasonCode::AuthorityDenied};

/// A trusted binding for one runtime action. The guest cannot select another task or credential.
pub struct DaemonLaneBAuthority<'a> {
    daemon: &'a NeuronEdgeOsDaemon,
    tenant: TenantId,
    task: Id,
    action: Id,
    credential: Option<SecretRef>,
    uncertain: std::sync::atomic::AtomicBool,
    sent: std::sync::atomic::AtomicBool,
    browser: Option<BrowserDestination>,
}
impl NeuronEdgeOsDaemon {
    pub(crate) async fn dispatch_lane_action(
        &self,
        tenant: &TenantId,
        task: &Id,
        action: &Id,
    ) -> Result<
        task_runtime_core::records::action_receipt::ActionReceipt,
        task_runtime_core::error::RuntimeError,
    > {
        use neuronedge_os_types::FrictionSignalKind::*;
        use task_runtime_core::reason::ReasonCode::*;
        let result = self.runtime().dispatch(task, action).await;
        if let Err(error) = &result {
            use task_runtime_core::records::action_intent::ActionState;
            let signal = self.reader.read(|tx| {
                let Some(intent) = tx
                    .get_action(action)?
                    .filter(|a| a.task_id == *task && a.org_id.as_str() == tenant.as_str())
                else {
                    return Ok(None);
                };
                let tainted = !tx.task_taint_classes(task)?.0.is_empty();
                let signal = match error.reason_code {
                    ApprovalDigestMismatch => Some(PostApprovalMutation),
                    StaleInspection => {
                        let changed = if let Some(reference) = &intent.approval_ref {
                            if let Some(v) = tx.get_approval(&reference.id)? {
                                v.binding_digest != intent.approval_binding_digest
                                    || task_runtime_core::canonical::bytes(
                                        v.binding.action.parameters.as_value(),
                                    )? != task_runtime_core::canonical::bytes(
                                        intent.canonical_parameters.as_value(),
                                    )?
                                    || v.binding.action.method != intent.method
                                    || v.binding.action.normalized_target
                                        != intent.normalized_target
                            } else {
                                false
                            }
                        } else {
                            false
                        };
                        changed.then_some(PostApprovalMutation)
                    }
                    _ if tainted
                        && tx
                            .get_task(task)?
                            .is_some_and(|row| row.active_action_id.as_ref() == Some(action))
                        && (intent.state == ActionState::ApprovalPending
                            || (intent.approval_ref.is_none()
                                && matches!(
                                    error.reason_code,
                                    ApprovalRequired | AuthorityDenied
                                ))) =>
                    {
                        Some(TaintToSideEffectEscalation)
                    }
                    _ => None,
                };
                Ok(signal.map(|s| (s, intent)))
            });
            if let Ok(Some((signal, intent))) = signal {
                let host = self.capability_host();
                if signal == TaintToSideEffectEscalation {
                    host.pending.escalation(&intent);
                } else {
                    host.pending.signal(tenant.as_str(), task.as_str(), signal);
                }
            }
        }
        result
    }
    /// Bind a trusted task and action to a single-use, version-one placeholder, if required.
    pub fn lane_b_bridge(
        &self,
        tenant: TenantId,
        task: Id,
        action: Id,
        credential: Option<SecretRef>,
    ) -> Result<DaemonLaneBAuthority<'_>, DaemonError> {
        self.lane_b.as_ref().ok_or(Denied)?;
        Ok(DaemonLaneBAuthority {
            daemon: self,
            tenant,
            task,
            action,
            credential,
            uncertain: false.into(),
            sent: false.into(),
            browser: None,
        })
    }
}
impl DaemonLaneBAuthority<'_> {
    /// Allow an exact browser origin from the trusted connector catalog.
    /// The approved target must independently resolve to the same origin.
    pub fn with_browser_destination(mut self, destination: BrowserDestination) -> Self {
        self.browser = Some(destination);
        self
    }
    fn owns(&self, tenant: &TenantId, session: &neuronedge_os_types::SessionId) -> bool {
        tenant == &self.tenant
            && self
                .task
                .as_str()
                .strip_prefix("task_")
                .is_some_and(|id| session.as_str().strip_prefix("sess_") == Some(id))
    }
    /// Run this action on the daemon supervisor. Keep an uncertain send visible
    /// even if cancellation or cleanup also fails.
    pub fn run(
        &self,
        request: neuronedge_os_lane_posix::PosixRunRequest<'_>,
        driver: &dyn neuronedge_os_lane_posix::PosixVmDriver,
        secrets: &dyn neuronedge_os_lane_posix::KnownSecrets,
        mut browser: Option<&mut neuronedge_os_lane_posix::browser::BrowserGuardFederation<'_>>,
    ) -> neuronedge_os_lane_posix::Result<neuronedge_os_lane_posix::GuestEvent> {
        if self.uncertain.load(Ordering::Acquire) {
            return Err(LaneError::OutcomeUnknownAfterSend);
        }
        if !self.owns(request.tenant, request.session) || self.sent.load(Ordering::Acquire) {
            return Err(LaneError::Denied);
        }
        if browser.is_some()
            && !self.daemon.capability_host().live_gate().is_enabled(
                request.tenant,
                request.session,
                "cap_browser",
            )
        {
            return Err(LaneError::CapabilityPackDisabled("cap_browser"));
        }
        if let Some(b) = &mut browser {
            b.bind_gate(Arc::new(self.daemon.capability_host().live_gate()));
        }
        let _admission = self
            .daemon
            .admit_lane_b(request.tenant, request.session)
            .map_err(|_| LaneError::Denied)?;
        let session = request.session;
        let task = neuronedge_os_types::TaskId::parse(self.task.as_str())
            .map_err(|_| LaneError::Denied)?;
        self.daemon
            .check_lane_task(&self.tenant, session, &task)
            .map_err(|_| LaneError::Denied)?;
        let result = self.daemon.lane_b.as_ref().ok_or(LaneError::Denied)?.run(
            request,
            driver,
            secrets,
            &BrokerEgressBridge {
                broker: self.daemon.egress_broker(),
                gate: &DispatchGate(self),
            },
            browser,
        );
        if self.uncertain.load(Ordering::Acquire)
            || (result.is_err() && self.sent.load(Ordering::Acquire))
        {
            return Err(LaneError::OutcomeUnknownAfterSend);
        }
        let mut event = result?;
        if let neuronedge_os_lane_posix::GuestEvent::ExecResult { stdout, stderr, .. } = &mut event
        {
            let clean = std::thread::scope(|scope| {
                std::thread::Builder::new()
                    .spawn_scoped(scope, || {
                        let rt = tokio::runtime::Builder::new_current_thread()
                            .enable_all()
                            .build()?;
                        rt.block_on(async {
                            let (out, _) = self
                                .daemon
                                .scrub_posix_lane_output(&self.tenant, session, &task, stdout)
                                .await?;
                            let (err, _) =
                                self.daemon
                                    .scrub_output(&self.tenant, session, &task, stderr)?;
                            Ok::<_, DaemonError>((out, err))
                        })
                    })
                    .map_err(|_| Denied)?
                    .join()
                    .map_err(|_| Denied)?
            });
            (*stdout, *stderr) = clean.map_err(|_| {
                if self.sent.load(Ordering::Acquire) {
                    LaneError::OutcomeUnknownAfterSend
                } else {
                    LaneError::Denied
                }
            })?;
        }
        Ok(event)
    }
}

// The runtime owns the adapter and lends it a non-cloneable permit. Keep the
// borrowed fence on a dedicated thread for exactly one synchronous dispatch.
struct Invocation<'a> {
    fence: &'a FencedEgressBroker<'a>,
    call: &'a TypedCallRequest,
    tenant: &'a TenantId,
    browser: Option<&'a BrowserDestination>,
    response: RefCell<Option<Result<TypedCallResponse, LaneError>>>,
}
scoped_tls_hkt::scoped_thread_local!(static INVOCATION: for<'a> &'a Invocation<'a>);

// Keep the raw gate private so no caller can bypass outcome handling in run().
struct DispatchGate<'a>(&'a DaemonLaneBAuthority<'a>);
impl LaneBAuthorityGate for DispatchGate<'_> {
    fn authorize_browser_egress(
        &self,
        e: &Execution,
        event: &neuronedge_os_lane_posix::GuestEvent,
    ) -> Option<BrowserDestination> {
        let dest = self.0.browser.as_ref()?;
        let neuronedge_os_lane_posix::GuestEvent::EgressRequest { action_id, .. } = event else {
            return None;
        };
        (self.0.owns(e.tenant(), e.session())
            && action_id == self.0.action.as_str()
            && self.0.daemon.capability_host().live_gate().is_enabled(
                e.tenant(),
                e.session(),
                "cap_browser",
            ))
        .then(|| BrowserDestination {
            origin: dest.origin.clone(),
            authorization: dest.authorization,
        })
    }
    fn authorize_and_dispatch(
        &self,
        e: &Execution,
        fence: &FencedEgressBroker<'_>,
        action: &str,
        call: &TypedCallRequest,
    ) -> Result<TypedCallResponse, LaneError> {
        e.check()?;
        if !self.0.owns(e.tenant(), e.session())
            || self.0.sent.load(Ordering::Acquire)
            || self.0.uncertain.load(Ordering::Acquire)
            || action != self.0.action.as_str()
            || call.secret_ref != self.0.credential
        {
            return Err(LaneError::Denied);
        }
        let result = std::thread::scope(|scope| {
            std::thread::Builder::new()
                .spawn_scoped(scope, || {
                    let ctx = Invocation {
                        fence,
                        call,
                        tenant: &self.0.tenant,
                        browser: self.0.browser.as_ref(),
                        response: RefCell::new(None),
                    };
                    let rt = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()?;
                    let result = INVOCATION.set(&ctx, || {
                        rt.block_on(self.0.daemon.dispatch_lane_action(
                            &self.0.tenant,
                            &self.0.task,
                            &self.0.action,
                        ))
                    });
                    match ctx.response.into_inner() {
                        Some(Ok(response)) if result.is_ok() => Ok(response),
                        Some(Ok(_)) | Some(Err(LaneError::OutcomeUnknownAfterSend)) => {
                            Err(LaneError::OutcomeUnknownAfterSend)
                        }
                        _ => Err(LaneError::Denied),
                    }
                })?
                .join()
                .map_err(|_| LaneError::OutcomeUnknownAfterSend)?
        });
        if result.is_ok() {
            self.0.sent.store(true, Ordering::Release)
        }
        if matches!(result, Err(LaneError::OutcomeUnknownAfterSend)) {
            self.0.uncertain.store(true, Ordering::Release)
        }
        result
    }
}

pub(crate) fn bind_call(
    record: &mut ImmutableActionRecord,
    call: &mut TypedCallRequest,
) -> Result<(), task_runtime_core::reason::ReasonCode> {
    if !INVOCATION.is_set() {
        return Ok(());
    }
    INVOCATION.with(|ctx| {
        let c = ctx.call;
        if ctx.tenant != &record.tenant_id
            || c.method != call.method
            || c.route != call.route
            || c.payload_digest() != record.payload_digest
        {
            return Err(AuthorityDenied);
        }
        if let Some(dest) = ctx.browser {
            let (host, port) = record
                .destination
                .as_str()
                .split_once('/')
                .ok_or(AuthorityDenied)?;
            let origin = if port == "443" {
                format!("https://{host}")
            } else {
                format!("https://{host}:{port}")
            };
            if dest.origin != origin || dest.authorization != c.secret_ref.is_some() {
                return Err(AuthorityDenied);
            }
        }
        if let Some(key) = &c.secret_ref {
            record.credential_ref_digest = Some(Sha256Digest::from_bytes(
                neuronedge_os_crypto_fips::FipsHasher.sha256(key.as_str().as_bytes()),
            ));
            record.credential_scope = CredentialScope::SingleUseOperationScoped;
            call.secret_ref = Some(key.clone());
        }
        Ok(())
    })
}

pub(crate) fn dispatch_fenced(
    permit: &DispatchPermit,
    record: &ImmutableActionRecord,
    task: &neuronedge_os_types::TaskId,
    check: impl FnOnce() -> Result<(), neuronedge_os_egress::EgressError> + Send,
) -> Option<Result<TypedCallResponse, DispatchError>> {
    INVOCATION.is_set().then(|| {
        INVOCATION.with(|ctx| {
            let fence = ctx.fence;
            // Drive transport independently of the runtime's current-thread reactor.
            let result = std::thread::scope(|scope| {
                std::thread::Builder::new()
                    .spawn_scoped(scope, move || {
                        tokio::runtime::Builder::new_current_thread()
                            .enable_all()
                            .build()?
                            .block_on(fence.execute_typed_call_checked(
                                permit,
                                record,
                                None,
                                Some(task),
                                check,
                            ))
                    })?
                    .join()
                    .map_err(|_| LaneError::OutcomeUnknownAfterSend)?
            });
            let outcome = match &result {
                Ok(v) => Ok(TypedCallResponse {
                    fields: v.fields.clone(),
                }),
                Err(LaneError::OutcomeUnknownAfterSend) => Err(DispatchError::Transport),
                Err(_) => Err(DispatchError::NotSent(AuthorityDenied)),
            };
            ctx.response.replace(Some(result));
            outcome
        })
    })
}
impl std::fmt::Debug for DaemonLaneBAuthority<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DaemonLaneBAuthority")
    }
}
