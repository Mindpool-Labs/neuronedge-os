//! Typed broker boundary. The daemon supplies the authority gate.
use crate::*;
use neuronedge_os_egress::{EgressBroker, HttpMethod, TypedCallRequest, TypedCallResponse};
use neuronedge_os_types::SecretRef;
use serde_json::Value;
use task_runtime_core::browser_authority::normalize_canonical_path;

use std::{
    sync::atomic::{AtomicBool, Ordering},
    time::{Instant, SystemTime, UNIX_EPOCH},
};
/// Both clocks must remain valid through admission to the broker.
#[derive(Debug, Clone, Copy)]
pub struct DispatchDeadline {
    pub(crate) monotonic: Instant,
    pub(crate) unix: u64,
}
impl DispatchDeadline {
    pub(crate) fn expired(self) -> bool {
        Instant::now() >= self.monotonic
            || SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(true, |v| v.as_secs() >= self.unix)
    }
}
/// Destination resolved from the trusted connector catalog.
#[derive(Debug)]
pub struct BrowserDestination {
    /// Exact HTTPS origin, including any non-default port.
    pub origin: String,
    /// Whether the connector injects Authorization.
    pub authorization: bool,
}
/// The only broker interface provided to the authority gate.
pub struct FencedEgressBroker<'a> {
    execution: &'a Execution,
    broker: &'a EgressBroker,
    request: &'a TypedCallRequest,
    deadline: Option<DispatchDeadline>,
    used: AtomicBool,
}
impl std::fmt::Debug for FencedEgressBroker<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FencedEgressBroker")
    }
}
impl FencedEgressBroker<'_> {
    /// Hold admission until the transport finishes or the future is dropped.
    pub async fn execute_typed_call(
        &self,
        permit: &neuronedge_os_receipts::DispatchPermit,
        record: &neuronedge_os_policy::ImmutableActionRecord,
        attestation: Option<&neuronedge_os_types::AttestationBinding>,
    ) -> Result<TypedCallResponse> {
        self.execute_typed_call_checked(permit, record, attestation, None, || Ok(()))
            .await
    }
    /// Revalidate host authority at the last point before sending.
    pub async fn execute_typed_call_checked(
        &self,
        permit: &neuronedge_os_receipts::DispatchPermit,
        record: &neuronedge_os_policy::ImmutableActionRecord,
        attestation: Option<&neuronedge_os_types::AttestationBinding>,
        task: Option<&neuronedge_os_types::TaskId>,
        check: impl FnOnce() -> std::result::Result<(), neuronedge_os_egress::EgressError>,
    ) -> Result<TypedCallResponse> {
        let _guard = self.execution.admit_call().await?;
        if self.used.swap(true, Ordering::SeqCst)
            || self.deadline.is_some_and(DispatchDeadline::expired)
            || &record.tenant_id != self.execution.tenant()
            || &record.session_id != self.execution.session()
        {
            return Err(Denied);
        }
        let r = self.request;
        let request = TypedCallRequest {
            connector_id: r.connector_id.clone(),
            operation_name: r.operation_name.clone(),
            method: r.method,
            route: r.route.clone(),
            headers: r.headers.clone(),
            body: r.body.clone(),
            secret_ref: r.secret_ref.clone(),
        };
        self.execution.check()?;
        if self.deadline.is_some_and(DispatchDeadline::expired) {
            return Err(Denied);
        }
        let sending = AtomicBool::new(false);
        let call = self.broker.execute_typed_call_fenced(
            permit,
            record,
            task,
            request,
            attestation,
            || {
                if self.execution.check().is_err()
                    || self.deadline.is_some_and(DispatchDeadline::expired)
                {
                    return Err(neuronedge_os_egress::EgressError::RequestDenied);
                }
                check()?;
                sending.store(true, Ordering::Release);
                Ok(())
            },
        );
        // Dropping the transport releases its send guard and the runtime handoff.
        // After the pre-send check a partial write is possible, so never retry it.
        tokio::select! {
            biased;
            result = call => result.map_err(|err| match err {
                neuronedge_os_egress::EgressError::OutcomeUnknownAfterSend | neuronedge_os_egress::EgressError::SecretEchoDetected => {
                    PosixLaneError::OutcomeUnknownAfterSend
                }
                _ => Denied,
            }),
            _ = self.execution.cancelled() => Err(if sending.load(Ordering::Acquire) {
                PosixLaneError::OutcomeUnknownAfterSend
            } else { Denied }),
        }
    }
}
/// Trusted daemon integration. Reserve budget, authenticate the hardware key,
/// checkpoint externally, then dispatch with the resulting permit.
/// Return only the broker projection. Never follow redirects.
pub trait LaneBAuthorityGate {
    /// Explicit additional authorization for browser traffic. Default deny.
    fn authorize_browser_egress(
        &self,
        _execution: &Execution,
        _event: &GuestEvent,
    ) -> Option<BrowserDestination> {
        None
    }
    /// Authorize this exact action and perform one typed call.
    fn authorize_and_dispatch(
        &self,
        execution: &Execution,
        broker: &FencedEgressBroker<'_>,
        action_id: &str,
        call: &TypedCallRequest,
    ) -> Result<TypedCallResponse>;
}
/// Host dispatch interface.
pub trait LaneBEgressBridge {
    /// Handle a single connector request.
    fn forward(
        &self,
        execution: &Execution,
        event: GuestEvent,
        refs: &[SecretRef],
        secrets: &dyn KnownSecrets,
        deadline: Option<DispatchDeadline>,
    ) -> Result<Value>;
}
/// Adapter for the daemon's fixed broker and Task Runtime gate.
pub struct BrokerEgressBridge<'a> {
    /// Configured broker.
    pub broker: &'a EgressBroker,
    /// Task Runtime authority.
    pub gate: &'a dyn LaneBAuthorityGate,
}
impl std::fmt::Debug for BrokerEgressBridge<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("BrokerEgressBridge")
    }
}
fn identifier(s: &str) -> bool {
    (1..=128).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
}
pub(crate) fn scrub(v: &Value, s: &dyn KnownSecrets) -> Result<()> {
    match v {
        Value::Object(m) => {
            for (k, v) in m {
                if sensitive(k) {
                    return Err(Denied);
                }
                s.check(k.as_bytes())?;
                scrub(v, s)?;
            }
        }
        Value::Array(a) => {
            for item in a {
                scrub(item, s)?;
            }
        }
        Value::String(t) => s.check(t.as_bytes())?,
        _ => {}
    }
    Ok(())
}
impl LaneBEgressBridge for BrokerEgressBridge<'_> {
    fn forward(
        &self,
        execution: &Execution,
        event: GuestEvent,
        refs: &[SecretRef],
        secrets: &dyn KnownSecrets,
        deadline: Option<DispatchDeadline>,
    ) -> Result<Value> {
        execution.check()?;
        let GuestEvent::EgressRequest {
            connector_id,
            operation_name,
            method,
            route,
            headers,
            body,
            secret_ref,
            action_id,
        } = event
        else {
            return Err(Denied);
        };
        if ![&connector_id, &operation_name, &action_id]
            .into_iter()
            .all(|v| identifier(v))
            || route.contains([':', '%'])
            || normalize_canonical_path(&route).map_err(|_| Denied)? != route
            || body.len() > 256 * 1024
            || headers.len() > 16
            || headers.iter().any(|(k, v)| {
                !matches!(k.as_str(), "accept" | "content-type" | "if-none-match")
                    || v.chars().any(char::is_control)
            })
            || secret_ref.as_ref().is_some_and(|r| {
                !refs.contains(r) || !secrets.permits(execution.tenant(), execution.session(), r)
            })
        {
            return Err(Denied);
        }
        let method = match method.as_str() {
            "GET" => HttpMethod::Get,
            "POST" => HttpMethod::Post,
            "PATCH" => HttpMethod::Patch,
            "PUT" => HttpMethod::Put,
            "DELETE" => HttpMethod::Delete,
            _ => return Err(Denied),
        };
        let call = TypedCallRequest {
            connector_id,
            operation_name,
            method,
            route,
            headers,
            body,
            secret_ref,
        };
        execution.check()?;
        let response = self.gate.authorize_and_dispatch(
            execution,
            &FencedEgressBroker {
                execution,
                broker: self.broker,
                request: &call,
                deadline,
                used: AtomicBool::new(false),
            },
            &action_id,
            &call,
        )?;
        execution.check()?;
        let data = Value::Object(response.fields);
        if encode(&data)?.len() > 256 * 1024 {
            return Err(Denied);
        }
        scrub(&data, secrets)?;
        secrets.check(&encode(&data)?)?;
        Ok(data)
    }
}
