//! Permit-bearing bridge for resolved JSON operations.
use neuronedge_os_egress::{EgressBroker, EgressError, HttpMethod, TypedCallRequest};
use neuronedge_os_policy::ImmutableActionRecord;
use neuronedge_os_receipts::DispatchPermit;
use neuronedge_os_types::{AttestationBinding, SecretRef};
use std::sync::Arc;
use task_runtime_adapters::traits::{DispatchError, ResolvedAction};
use task_runtime_core::reason::ReasonCode;

use neuronedge_os_crypto_fips::FipsHasher;
use neuronedge_os_types::{
    ActionId, BudgetUnit, BudgetValues, DataClass, EndpointId, GrantId, SessionId, Sha256Digest,
    TaskId, TenantId, TimestampMs,
};
use task_runtime_adapters::{
    capabilities::{Capabilities, Capability},
    traits::{ActionAdapter, DispatchResult, Secret},
};
use task_runtime_core::{
    digest::Digest,
    ids::Id,
    records::{
        action_intent::ActionIntent,
        action_receipt::{AckState, OutcomeState},
        grant::BudgetValues as Cost,
        BoundedValue,
    },
};
use ReasonCode::AuthorityDenied;

pub(crate) fn dispatch_error(e: EgressError) -> DispatchError {
    match e {
        EgressError::PlaceholderTripwireTriggered | EgressError::ForeignPlaceholderDetected => {
            DispatchError::NotSent(ReasonCode::AuthorityDenied)
        }
        EgressError::OutcomeUnknownAfterSend
        | EgressError::InvalidResponse
        | EgressError::RedirectNotPermitted
        | EgressError::ResponseTooLarge
        | EgressError::SecretEchoDetected => DispatchError::Transport,
        _ => DispatchError::NotSent(ReasonCode::AuthorityDenied),
    }
}
/// Require a runtime permit and two matching signed commitments. Only a
/// digest of the allowed response projection is returned to the runtime.
pub struct EgressActionAdapter {
    pub(crate) reader: Option<Arc<task_runtime_store::Store>>,
    pub(crate) pending: Option<Arc<crate::daemon::PendingTaint>>,
    broker: Arc<EgressBroker>,
    connector: String,
    headers: Vec<(String, String)>,
    pub(crate) resolver: Option<Arc<dyn task_runtime_adapters::traits::ActionAdapter>>,
}
impl EgressActionAdapter {
    /// Bind a connector and its fixed non-secret headers at configuration time.
    /// Sending requires a daemon binding. Use `for_daemon` for direct calls.
    pub fn new(
        broker: Arc<EgressBroker>,
        connector: String,
        headers: Vec<(String, String)>,
    ) -> Self {
        Self {
            broker,
            connector,
            headers,
            resolver: None,
            pending: None,
            reader: None,
        }
    }
    /// Bind direct calls to the daemon's live policy and taint checks.
    pub fn for_daemon(
        daemon: &crate::NeuronEdgeOsDaemon,
        connector: String,
        headers: Vec<(String, String)>,
    ) -> Self {
        let mut adapter = Self::new(daemon.egress_broker().clone(), connector, headers);
        adapter.reader = Some(daemon.reader.clone());
        adapter.pending = Some(daemon.capability_host().pending.clone());
        adapter
    }
    /// The action method names the operation. Its exact target is
    /// https://host:port/path and its parameters are the canonical JSON body.
    pub async fn dispatch(
        &self,
        action: &ResolvedAction,
        permit: &DispatchPermit,
        record: &ImmutableActionRecord,
        secret_ref: Option<SecretRef>,
        attestation: Option<&AttestationBinding>,
    ) -> Result<(), DispatchError> {
        let denied = || DispatchError::NotSent(ReasonCode::AuthorityDenied);
        let (host, port) = record
            .destination
            .as_str()
            .split_once('/')
            .ok_or_else(denied)?;
        if action.normalized_target != format!("https://{host}:{port}{}", record.route)
            && !(port == "443"
                && action.normalized_target == format!("https://{host}{}", record.route))
        {
            return Err(denied());
        }
        let method = match record.method.as_str() {
            "GET" => HttpMethod::Get,
            "POST" => HttpMethod::Post,
            "PATCH" => HttpMethod::Patch,
            "DELETE" => HttpMethod::Delete,
            "PUT" => HttpMethod::Put,
            _ => return Err(denied()),
        };
        let body = if matches!(method, HttpMethod::Get | HttpMethod::Delete)
            && action.parameters.is_empty()
        {
            vec![]
        } else {
            task_runtime_core::canonical::bytes(&action.parameters).map_err(|_| denied())?
        };
        let call = TypedCallRequest {
            connector_id: self.connector.clone(),
            operation_name: action.method.clone(),
            method,
            route: record.route.clone(),
            headers: self.headers.clone(),
            body,
            secret_ref,
        };
        let suffix = record
            .session_id
            .as_str()
            .strip_prefix("sess_")
            .ok_or_else(denied)?;
        let task_id = TaskId::parse(&format!("task_{suffix}")).map_err(|_| denied())?;
        self.broker
            .execute_typed_call_fenced(permit, record, Some(&task_id), call, attestation, || {
                let denied = EgressError::RequestDenied;
                let reader = self.reader.as_ref().ok_or(denied)?;
                let task = Id::parse(task_id.as_str()).map_err(|_| denied)?;
                let attempt = record
                    .action_id
                    .as_str()
                    .strip_prefix("act_")
                    .ok_or(denied)?;
                let intent = reader
                    .read(|tx| tx.list_task_attempts(&task))
                    .map_err(|_| denied)?
                    .into_iter()
                    .find(|a| {
                        a.org_id.as_str() == record.tenant_id.as_str()
                            && a.attempt_id.as_str().strip_prefix("att_") == Some(attempt)
                    })
                    .ok_or(denied)?;
                self.check_before_send(&intent, &record.tenant_id)
            })
            .await
            .map(|_| ())
            .map_err(dispatch_error)
    }
}
impl std::fmt::Debug for EgressActionAdapter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("EgressActionAdapter")
    }
}

impl EgressActionAdapter {
    pub(crate) fn check_before_send(
        &self,
        a: &ActionIntent,
        t: &TenantId,
    ) -> Result<(), EgressError> {
        let reader = self.reader.as_ref().ok_or(EgressError::RequestDenied)?;
        let pending = self.pending.as_ref().ok_or(EgressError::RequestDenied)?;
        let mut mutated = false;
        let allowed = pending.permits_snapshot(a.task_id.as_str(), || {
            reader
                .read(|tx| {
                    let Some(stored) = tx.get_action(&a.action_id)?.filter(|v| {
                        v.task_id == a.task_id
                            && v.attempt_id == a.attempt_id
                            && v.org_id.as_str() == t.as_str()
                    }) else {
                        return Ok(false);
                    };
                    mutated = task_runtime_core::canonical::bytes(
                        stored.canonical_parameters.as_value(),
                    )? != task_runtime_core::canonical::bytes(
                        a.canonical_parameters.as_value(),
                    )? || stored.normalized_target != a.normalized_target
                        || stored.method != a.method
                        || stored.approval_binding_digest != a.approval_binding_digest;
                    let binding = tx.action_defense_binding(&a.action_id, &a.attempt_id)?;
                    Ok(!mutated
                        && binding.taint_set_digest == tx.task_taint_classes(&a.task_id)?.1
                        && binding.defense_policy_digest
                            == tx.effective_defense_policy(t)?.effective_policy_digest)
                })
                .unwrap_or(false)
        });
        if mutated {
            pending.signal(
                t.as_str(),
                a.task_id.as_str(),
                neuronedge_os_types::FrictionSignalKind::PostApprovalMutation,
            );
        }
        allowed.then_some(()).ok_or(EgressError::RequestDenied)
    }
    // A POST operation is selected by the approved method. The connector independently
    // checks its verb, exact route, allowed headers and payload limit before DNS.
    fn prepare(
        &self,
        a: &ActionIntent,
        cost: &Cost,
    ) -> Result<(ImmutableActionRecord, TypedCallRequest), ReasonCode> {
        if self
            .pending
            .as_ref()
            .is_some_and(|p| !p.permits(a.task_id.as_str()))
            || a.approval_ref.is_none()
            || a.adapter_id != self.id()
            || a.adapter_version != self.version()
        {
            return Err(AuthorityDenied);
        }
        let (destination, route) = destination(&a.normalized_target)?;
        let mut call = TypedCallRequest {
            connector_id: self.connector.clone(),
            operation_name: a.method.clone(),
            method: HttpMethod::Post,
            route: route.clone(),
            headers: self.headers.clone(),
            body: task_runtime_core::canonical::bytes(a.canonical_parameters.as_value())?,
            secret_ref: None,
        };
        let units = cost
            .entries()
            .iter()
            .map(|v| BudgetUnit::parse(&v.unit).map(|unit| (unit, v.amount)))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| AuthorityDenied)?;
        let attempt = a
            .attempt_id
            .as_str()
            .strip_prefix("att_")
            .ok_or(AuthorityDenied)?;
        let session = a
            .task_id
            .as_str()
            .strip_prefix("task_")
            .ok_or(AuthorityDenied)?;
        let data_class = match a.canonical_parameters.as_value().get("data_class") {
            None => DataClass::Internal,
            Some(v) => match v.as_str() {
                Some("public") => DataClass::Public,
                Some("internal") => DataClass::Internal,
                Some("confidential") => DataClass::Confidential,
                Some("local_only") => DataClass::LocalOnly,
                _ => return Err(AuthorityDenied),
            },
        };
        let mut record = ImmutableActionRecord {
            tenant_id: TenantId::parse(a.org_id.as_str()).map_err(|_| AuthorityDenied)?,
            session_id: SessionId::parse(&format!("sess_{session}"))
                .map_err(|_| AuthorityDenied)?,
            grant_id: GrantId::parse(a.grant_ref.id.as_str()).map_err(|_| AuthorityDenied)?,
            operator_role: "approver".into(),
            caller_subject: a.subject.clone(),
            grant_version: a.grant_ref.version,
            grant_digest: Sha256Digest::parse_oags(&a.grant_ref.digest.to_string())
                .map_err(|_| AuthorityDenied)?,
            policy_version: a.policy_ref.version,
            policy_digest: Sha256Digest::parse_oags(&a.policy_ref.digest.to_string())
                .map_err(|_| AuthorityDenied)?,
            expires_at: TimestampMs::new(a.expires_at.unix_ms()).map_err(|_| AuthorityDenied)?,
            // Preserve the complete hardware-approved binding and durable send marker.
            single_use_nonce: Digest::sha256(&task_runtime_core::canonical::bytes(a)?).to_string(),
            cost_ceiling: BudgetValues::new(units).map_err(|_| AuthorityDenied)?,
            action_id: ActionId::parse(&format!("act_{attempt}")).map_err(|_| AuthorityDenied)?,
            destination,
            method: "POST".into(),
            route,
            payload_digest: call.payload_digest(),
            credential_ref_digest: None,
            credential_scope: neuronedge_os_policy::CredentialScope::None,
            data_class,
            credential_version: 1,
        };
        crate::lanes::bind_call(&mut record, &mut call)?;
        Ok((record, call))
    }
}
#[async_trait::async_trait]
impl ActionAdapter for EgressActionAdapter {
    fn id(&self) -> &str {
        self.resolver.as_ref().map_or(&self.connector, |r| r.id())
    }
    fn version(&self) -> &str {
        self.resolver.as_ref().map_or("1", |r| r.version())
    }
    fn capabilities(&self) -> Capabilities {
        Capabilities::of(&[Capability::ActionResolve, Capability::ActionDispatch])
    }
    fn resolve(&self, raw: &serde_json::Value) -> Result<ResolvedAction, ReasonCode> {
        self.resolver.as_ref().ok_or(AuthorityDenied)?.resolve(raw)
    }
    fn broker_managed_credentials(&self) -> bool {
        true
    }
    fn action_commitment(
        &self,
        a: &ActionIntent,
        cost: &Cost,
    ) -> Result<Option<[u8; 32]>, ReasonCode> {
        let (record, _) = self.prepare(a, cost)?;
        Ok(Some(
            *record
                .digest(&FipsHasher)
                .map_err(|_| AuthorityDenied)?
                .as_bytes(),
        ))
    }
    async fn dispatch(
        &self,
        _: &ResolvedAction,
        _: &Id,
        _: &Id,
        _: &Secret,
    ) -> Result<DispatchResult, DispatchError> {
        Err(DispatchError::NotSent(AuthorityDenied))
    }
    async fn dispatch_with_permit(
        &self,
        resolved: &ResolvedAction,
        a: &ActionIntent,
        cost: &Cost,
        _: &Secret,
        permit: Option<&(dyn std::any::Any + Send + Sync)>,
    ) -> Result<DispatchResult, DispatchError> {
        let denied = DispatchError::NotSent(AuthorityDenied);
        let permit = permit
            .and_then(|p| p.downcast_ref::<DispatchPermit>())
            .ok_or_else(|| denied.clone())?;
        if self
            .resolve(a.canonical_parameters.as_value())
            .map_err(DispatchError::NotSent)?
            != *resolved
            || resolved.method != a.method
            || resolved.normalized_target != a.normalized_target
        {
            if let Some(p) = &self.pending {
                p.signal(
                    a.org_id.as_str(),
                    a.task_id.as_str(),
                    neuronedge_os_types::FrictionSignalKind::PostApprovalMutation,
                );
            }
            return Err(denied);
        }
        let (record, call) = self.prepare(a, cost).map_err(DispatchError::NotSent)?;
        let task_id = TaskId::parse(a.task_id.as_str()).map_err(|_| denied)?;
        let check = || self.check_before_send(a, &record.tenant_id);
        let response =
            if let Some(result) = crate::lanes::dispatch_fenced(permit, &record, &task_id, check) {
                result?
            } else {
                self.broker
                    .execute_typed_call_fenced(permit, &record, Some(&task_id), call, None, check)
                    .await
                    .map_err(dispatch_error)?
            };
        let projected = task_runtime_core::canonical::bytes(&response.fields)
            .map_err(|_| DispatchError::Transport)?;
        Ok(DispatchResult {
            acknowledgement: AckState::Accepted,
            outcome: OutcomeState::Succeeded,
            reason: None,
            provider_action_id: None,
            response_digest: Digest::sha256(&projected),
            bounded_result: BoundedValue::new(serde_json::json!({"accepted":true}))
                .map_err(|_| DispatchError::Transport)?,
            usage: None,
        })
    }
}

pub(crate) fn destination(target: &str) -> Result<(EndpointId, String), ReasonCode> {
    let (authority, path) = target
        .strip_prefix("https://")
        .and_then(|v| v.split_once('/'))
        .ok_or(AuthorityDenied)?;
    let (host, port) = authority.split_once(':').unwrap_or((authority, "443"));
    let parsed = port.parse::<u16>().map_err(|_| AuthorityDenied)?;
    if parsed == 0 || parsed.to_string() != port {
        return Err(AuthorityDenied);
    }
    task_runtime_adapters::transport::Origin::parse(&format!("https://{host}"))?;
    let endpoint = EndpointId::parse(&format!("{host}/{port}")).map_err(|_| AuthorityDenied)?;
    Ok((endpoint, format!("/{path}")))
}

// The reference resolver has no task argument. Use the same installation
// hold as the runtime's motion activation check.
#[derive(Debug)]
pub(crate) struct MotionEnvelopeAdapter(pub Arc<crate::daemon::PendingTaint>);
#[async_trait::async_trait]
impl ActionAdapter for MotionEnvelopeAdapter {
    fn id(&self) -> &str {
        task_runtime_core::motion::EDGE_MOTION_ADAPTER
    }
    fn version(&self) -> &str {
        "1"
    }
    fn capabilities(&self) -> Capabilities {
        task_runtime_adapters::reference::MotionEnvelopeAdapter.capabilities()
    }
    fn broker_managed_credentials(&self) -> bool {
        true
    }
    fn resolve(&self, raw: &serde_json::Value) -> Result<ResolvedAction, ReasonCode> {
        if !self.0.motion_permitted() {
            return Err(AuthorityDenied);
        }
        task_runtime_adapters::reference::MotionEnvelopeAdapter.resolve(raw)
    }
    async fn dispatch(
        &self,
        r: &ResolvedAction,
        t: &Id,
        a: &Id,
        s: &Secret,
    ) -> Result<DispatchResult, DispatchError> {
        task_runtime_adapters::reference::MotionEnvelopeAdapter
            .dispatch(r, t, a, s)
            .await
    }
}
