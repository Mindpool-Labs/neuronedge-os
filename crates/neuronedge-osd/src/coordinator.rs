//! Limit outbound coordination to typed identifiers and metadata.
use crate::{
    config::{seed, Coordinator},
    DaemonError,
};
use neuronedge_os_sensor_ingest::SensorObservationEventV1;
use std::sync::{
    atomic::{AtomicBool, AtomicU64, Ordering},
    Arc,
};
use task_runtime_adapters::{
    capabilities::Capabilities,
    reference::{
        coordinator::{CoordinatorConfig, HttpCoordinatorClient},
        http_transport::RustlsHttpTransport,
    },
    traits::CoordinatorClient,
    transport::{HttpRequest, HttpResponse, HttpTransport, Origin, TransportError},
};
use task_runtime_core::{
    canonical,
    coordinator::*,
    digest::Digest,
    motion::{MotionPayload, SafeStopAckV1, SignedEnvelope, SignedMotionCommandV1},
    reason::ReasonCode,
    workspace_coord::{PublishTakeoverDescriptorBody, WorkspaceFeedPage},
};
use ReasonCode::AuthorityDenied;
// Latch the advertisement before concurrent responses can overwrite the
// HTTP client's last-response flag. Omitted headers cannot undo refusal.
struct CapabilityWatch {
    inner: Arc<dyn HttpTransport>,
    refused: Arc<AtomicBool>,
}
#[async_trait::async_trait]
impl HttpTransport for CapabilityWatch {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, TransportError> {
        let response = self.inner.send(request).await?;
        if response.reconnect_sync {
            self.refused.store(true, Ordering::Release);
        }
        Ok(response)
    }
}
pub(crate) struct Client {
    inner: HttpCoordinatorClient,
    refused: Arc<AtomicBool>,
    pub(crate) poll_delay: AtomicU64,
}
impl Client {
    pub fn new(
        c: &Coordinator,
        pins: &crate::config::Pins,
        #[cfg(test)] test_transport: Option<
            Arc<dyn task_runtime_adapters::transport::HttpTransport>,
        >,
    ) -> Result<Self, DaemonError> {
        let deny = |_| DaemonError::Denied;
        let key = seed(&c.seed)?;
        use neuronedge_os_crypto_traits::Ed25519Signer;
        let pk = task_runtime_core::ed25519::import_seed("coordinator", key.as_slice())
            .map_err(|_| DaemonError::Denied)?
            .public_key();
        if pins.values().any(|k| k == &pk) {
            return Err(DaemonError::Denied);
        }
        let config = CoordinatorConfig {
            coordinator_id: c.coordinator_id.clone(),
            origin: Origin::parse(&c.origin).map_err(deny)?,
            keyid: c.key_id.clone(),
            timeout_ms: c.timeout_ms,
        };
        let transport: Arc<dyn task_runtime_adapters::transport::HttpTransport> =
            Arc::new(RustlsHttpTransport::new().map_err(deny)?);
        #[cfg(test)]
        let transport = test_transport.unwrap_or(transport);
        let refused = Arc::new(AtomicBool::new(false));
        let transport: Arc<dyn HttpTransport> =
            if c.reconnect_sync.is_none() && !c.allow_legacy_unsigned_reconnect {
                Arc::new(CapabilityWatch {
                    inner: transport,
                    refused: refused.clone(),
                })
            } else {
                transport
            };
        Ok(Self {
            inner: HttpCoordinatorClient::new(
                config,
                key.as_slice().try_into().map_err(|_| DaemonError::Denied)?,
                Some(transport),
            )
            .map_err(deny)?,
            refused,
            poll_delay: AtomicU64::new(1),
        })
    }
    pub(crate) fn delay(&self, fenced: bool) -> u64 {
        let advertised = self.poll_delay.load(Ordering::Acquire);
        if fenced || self.refused.load(Ordering::Acquire) {
            advertised.clamp(2, 60)
        } else {
            // Cap open-fence polling at half the 4s motion health deadline (2s).
            advertised.clamp(1, 2)
        }
    }
    fn require_sync_config(&self) -> Result<(), ReasonCode> {
        if self.refused.load(Ordering::Acquire) {
            Err(ReasonCode::CoordinatorRefused)
        } else {
            Ok(())
        }
    }
}
fn identifier(s: &str, prefix: &str) -> bool {
    task_runtime_core::ids::Id::parse(s).is_ok_and(|id| id.prefix() == prefix)
}
fn numbered(s: &str, prefix: &str) -> bool {
    s.strip_prefix(prefix)
        .is_some_and(|v| !v.is_empty() && v.len() <= 20 && v.bytes().all(|b| b.is_ascii_digit()))
}
/// Construct a new projection, so a future free-text field cannot pass through.
pub(crate) fn projection(batch: &ProjectionBatch) -> Result<ProjectionBatch, ReasonCode> {
    let mut events = Vec::new();
    for e in &batch.events {
        let receipt = e
            .event_id
            .strip_suffix("-reconciled")
            .unwrap_or(&e.event_id);
        if !(identifier(&e.event_id, "evt")
            || numbered(&e.event_id, "event-")
            || identifier(receipt, "rcpt"))
            || !matches!(
                (e.event_type.as_str(), e.reconciliation_state.as_deref()),
                ("action_uncertain", Some("ReconcileNeeded"))
                    | (
                        "action_reconciled",
                        Some("KnownNoEffect" | "SettledPositive" | "ManualNotLanded")
                    )
                    | ("action_dispatched" | "runtime_event", None)
            )
            || !identifier(&e.unit_id, "task")
            || !e
                .action_id
                .as_deref()
                .is_none_or(|id| identifier(id, "act"))
        {
            return Err(AuthorityDenied);
        }
        events.push(ProjectionEvent {
            event_id: e.event_id.clone(),
            unit_id: e.unit_id.clone(),
            action_id: e.action_id.clone(),
            recorded_at: e.recorded_at,
            summary: "Local runtime event".into(),
            event_type: e.event_type.clone(),
            metadata: None,
            content_digest: None,
            reconciliation_state: e.reconciliation_state.clone(),
        });
    }
    ProjectionBatch::new(events)
}
#[async_trait::async_trait]
impl CoordinatorClient for Client {
    fn request_key(&self) -> Option<(&str, [u8; 32])> {
        self.inner.request_key()
    }
    fn supports_reconnect_sync(&self) -> bool {
        self.inner.supports_reconnect_sync()
    }
    async fn reconnect_sync(
        &self,
        request: &ReconnectSyncRequest,
    ) -> Result<ReconnectSyncReply, ReasonCode> {
        if !valid_reconnect_id(&request.installation_id) {
            return Err(AuthorityDenied);
        }
        let reply = self.inner.reconnect_sync(request).await?;
        if let ReconnectSyncReply::SyncRequired {
            schema_version: 1,
            installation_id,
            reconnect_nonce,
            poll_after_seconds,
            ..
        } = &reply
        {
            if installation_id == &request.installation_id
                && reconnect_nonce == &request.reconnect_nonce
            {
                self.poll_delay
                    .store((*poll_after_seconds).clamp(2, 60), Ordering::Release);
            }
        }
        Ok(reply)
    }
    async fn submit_safe_state_acks(&self, acks: &SafeStateAcks) -> Result<(), ReasonCode> {
        acks.body()?;
        self.inner.submit_safe_state_acks(acks).await
    }
    async fn submit_edge_projections(
        &self,
        events: &[EdgeProjection],
    ) -> Result<ProjectionReply, ReasonCode> {
        self.inner.submit_edge_projections(events).await
    }
    async fn poll_revocation_directives(
        &self,
        after_epoch: u64,
        limit: u32,
    ) -> Result<RevocationDirectiveFeedPage, RevocationPollError> {
        self.inner
            .poll_revocation_directives(after_epoch, limit)
            .await
    }
    fn authenticated_exchanges(&self) -> bool {
        self.inner.authenticated_exchanges()
    }
    async fn request_export_head_challenge(
        &self,
    ) -> Result<ExportHeadChallengeReply, ExportHeadAnchorError> {
        self.inner.request_export_head_challenge().await
    }
    async fn submit_export_head_anchor(
        &self,
        body_json: Vec<u8>,
    ) -> Result<SubmitExportHeadAnchorReply, ExportHeadAnchorError> {
        self.inner.submit_export_head_anchor(body_json).await
    }
    async fn submit_defense_telemetry(
        &self,
        batch: &DefenseTelemetryBatch,
    ) -> Result<DefenseTelemetryReply, ReasonCode> {
        self.inner.submit_defense_telemetry(batch).await
    }
    fn coordinator_id(&self) -> &str {
        self.inner.coordinator_id()
    }
    fn capabilities(&self) -> Capabilities {
        self.inner.capabilities()
    }
    async fn poll(&self, after: u64, limit: u32) -> Result<FeedPage, ReasonCode> {
        let page = self.inner.poll(after, limit).await?;
        self.poll_delay
            .store(page.poll_after_seconds, Ordering::Release);
        self.require_sync_config()?;
        Ok(page)
    }
    async fn submit_approval_request(&self, _: &ApprovalRequestBody) -> Result<(), ReasonCode> {
        Err(AuthorityDenied)
    }
    async fn submit_grant_request(&self, _: &GrantRequestBody) -> Result<(), ReasonCode> {
        Err(AuthorityDenied)
    }
    async fn submit_projections(
        &self,
        batch: &ProjectionBatch,
    ) -> Result<ProjectionReply, ReasonCode> {
        self.inner.submit_projections(&projection(batch)?).await
    }
    async fn current_authority(&self, q: &AuthorityQuery) -> Result<AuthorityDecision, ReasonCode> {
        // Only typed references and commitments may leave the node. Propagate
        // every failure to the runtime's online-authority gate without caching.
        if !identifier(&q.unit_id, "task")
            || !q
                .approval_id
                .as_deref()
                .is_none_or(|id| identifier(id, "apr"))
            || !q
                .grant_request_id
                .as_deref()
                .is_none_or(|id| identifier(id, "grq") || numbered(id, "grant-"))
            || !q
                .core_digest
                .as_deref()
                .is_none_or(|d| task_runtime_core::digest::Digest::parse(d).is_ok())
        {
            return Err(AuthorityDenied);
        }
        let decision = self.inner.current_authority(q).await?;
        self.require_sync_config()?;
        Ok(decision)
    }
    async fn poll_workspace_items(
        &self,
        after: u64,
        limit: u32,
    ) -> Result<WorkspaceFeedPage, ReasonCode> {
        let page = self.inner.poll_workspace_items(after, limit).await?;
        self.require_sync_config()?;
        Ok(page)
    }
    async fn publish_takeover_descriptor(
        &self,
        _: &PublishTakeoverDescriptorBody,
    ) -> Result<(), ReasonCode> {
        Err(AuthorityDenied)
    }
}

#[cfg(test)]
impl From<HttpCoordinatorClient> for Client {
    fn from(client: HttpCoordinatorClient) -> Self {
        Self {
            inner: client,
            refused: Default::default(),
            poll_delay: AtomicU64::new(1),
        }
    }
}

pub(crate) struct Reporting {
    pub client: Arc<Client>,
    pub installation: Option<String>,
    pub receivers: std::collections::BTreeMap<String, [u8; 32]>,
}

impl Reporting {
    fn verified_stop(
        &self,
        expected: &SignedMotionCommandV1,
        signed: &SignedEnvelope<SafeStopAckV1>,
        grant_accepted: bool,
        outcome: SensorOutcome,
        recorded_at_ms: u64,
    ) -> Result<SafeStateAcks, ReasonCode> {
        expected.validate()?;
        let (actuator_id, key) = self
            .receivers
            .get_key_value(&expected.actuator_id)
            .ok_or(AuthorityDenied)?;
        neuronedge_os_crypto_fips::validate_ed25519_public_key(key).map_err(|_| AuthorityDenied)?;
        let ack = signed.verify(key).map_err(|_| AuthorityDenied)?;
        if !expected.safe_stop
            || [
                &expected.task_id,
                &expected.attempt_id,
                &expected.envelope_id,
            ]
            .iter()
            .any(|id| id.contains('.'))
            || &ack.actuator_id != actuator_id
            || ack.receiver_session_id != expected.receiver_session_id
            || ack.receiver_nonce_hex != expected.receiver_nonce_hex
            || ack.envelope_id != expected.envelope_id
            || ack.attempt_id != expected.attempt_id
            || ack.task_id != expected.task_id
            || ack.run_epoch != expected.run_epoch
            || ack.stop_seq != expected.seq
            || Some(ack.stop_reason) != expected.stop_reason
        {
            return Err(AuthorityDenied);
        }
        // The endpoint has mandatory integer fields. Missing observations use
        // zero placeholders only and never become evidence of a stationary stop.
        let observed = matches!(
            outcome,
            SensorOutcome::ConfirmedStationary | SensorOutcome::Decelerating
        );
        if !observed && (ack.observed_linear_mm_s != 0 || ack.observed_angular_mrad_s != 0) {
            return Err(AuthorityDenied);
        }
        let digest = Digest::sha256(&canonical::bytes(ack)?);
        // Retries of the same signed payload keep the same acknowledgement ID.
        let encoded = digest.to_string();
        let prefix = encoded
            .strip_prefix("sha-256:")
            .and_then(|hex| hex.get(..32))
            .ok_or(AuthorityDenied)?;
        let ack_id = format!("sack_{prefix}");
        let batch = SafeStateAcks {
            schema_version: 1,
            acks: vec![SafeStateAck {
                ack_id,
                installation_id: self.installation.clone().ok_or(AuthorityDenied)?,
                task_id: expected.task_id.clone(),
                attempt_id: expected.attempt_id.clone(),
                envelope_id: expected.envelope_id.clone(),
                actuator_id: actuator_id.clone(),
                ack_payload_digest: digest,
                run_epoch: ack.run_epoch,
                stop_seq: ack.stop_seq,
                stop_reason: ack.stop_reason,
                grant_accepted,
                stop_accepted: ack.stop_accepted,
                sensor_observed_outcome: outcome,
                observed_stationary: ack.observed_stationary,
                observed_linear_mm_s: observed.then_some(ack.observed_linear_mm_s),
                observed_angular_mrad_s: observed.then_some(ack.observed_angular_mrad_s),
                observed_offset_ms: ack.observed_offset_ms,
                recorded_at_ms,
            }],
        };
        batch.body()?;
        Ok(batch)
    }

    fn motion(
        &self,
        mut event: MotionEnvelopeEvent,
        id: u128,
        at: u64,
    ) -> Result<EdgeProjection, ReasonCode> {
        let (registered, _) = self
            .receivers
            .get_key_value(&event.actuator_id)
            .ok_or(AuthorityDenied)?;
        event.actuator_id = registered.clone();
        if event.envelope_id.contains('.') {
            return Err(AuthorityDenied);
        }
        project(EdgeEvent::MotionEnvelope(event), id, at)
    }
}

fn project(event: EdgeEvent, id: u128, at: u64) -> Result<EdgeProjection, ReasonCode> {
    event.projection(&format!("evt_{id:032x}"), at)
}
fn sensor(event: &SensorObservationEventV1, id: u128) -> Result<EdgeProjection, ReasonCode> {
    if event.frame_seq >= 1u64 << 53 {
        return Err(ReasonCode::InputAmbiguous);
    }
    // Both closed records share the same enum spellings and integer fields.
    let payload: SensorIngestEvent = serde_json::from_slice(
        &event
            .canonical_bytes()
            .map_err(|_| ReasonCode::InputAmbiguous)?,
    )
    .map_err(|_| ReasonCode::InputAmbiguous)?;
    project(EdgeEvent::SensorIngest(payload), id, event.recorded_at_ms)
}

fn storage(
    reason: HaltReason,
    scope: StoreScope,
    available: u64,
    denied: u64,
    id: u128,
    at: u64,
) -> Result<EdgeProjection, ReasonCode> {
    let bucket = match available {
        0 => AvailableBytesBucket::Zero,
        1..1_048_576 => AvailableBytesBucket::Lt1m,
        1_048_576..16_777_216 => AvailableBytesBucket::OneTo16m,
        16_777_216..268_435_456 => AvailableBytesBucket::SixteenTo256m,
        _ => AvailableBytesBucket::Gte256m,
    };
    project(
        EdgeEvent::AuditStorageHalt(AuditStorageHaltEvent {
            halt_reason: reason,
            store_scope: scope,
            available_bytes_bucket: bucket,
            affected_dispatches_denied: denied,
        }),
        id,
        at,
    )
}

impl crate::NeuronEdgeOsDaemon {
    fn reporter(&self) -> Result<&Reporting, ReasonCode> {
        self.reporting
            .as_ref()
            .ok_or(ReasonCode::CoordinatorUnavailable)
    }

    // The runtime records a digest of the entire signed ACK only after its
    // monotonic ack_timely check and verification against the closing attempt.
    fn stop_receipt(
        &self,
        record: &crate::capability::MotionRecord,
    ) -> Result<task_runtime_core::records::action_receipt::ActionReceipt, ReasonCode> {
        let (stop, _) = record.stop.get().ok_or(AuthorityDenied)?;
        use task_runtime_core::{ids::Id, motion::EDGE_MOTION_ADAPTER};
        let task = Id::parse(&stop.task_id).map_err(|_| AuthorityDenied)?;
        self.reader
            .read(|tx| {
                let Some(action) = tx.get_action(&record.action)?.filter(|a| {
                    a.task_id == task
                        && a.attempt_id.as_str() == stop.attempt_id
                        && a.run_epoch == stop.run_epoch
                        && a.adapter_id == EDGE_MOTION_ADAPTER
                        && a.dispatch_started_at.is_some()
                }) else {
                    return Ok(None);
                };
                Ok(tx
                    .get_receipt_for(&action.action_id, &action.attempt_id)?
                    .map(|r| r.0))
            })
            .map_err(|_| AuthorityDenied)?
            .ok_or(AuthorityDenied)
    }

    /// Report a settled stop. Caller metadata must agree with the local receipt.
    /// Use the receipt observation time for retries.
    pub async fn report_safe_stop(
        &self,
        expected: &SignedMotionCommandV1,
        signed: &SignedEnvelope<SafeStopAckV1>,
        grant_accepted: bool,
        outcome: SensorOutcome,
        recorded_at_ms: u64,
    ) -> Result<(), ReasonCode> {
        let host = self.reporter()?;
        let record = self
            .capability_host()
            .motion_record(&expected.actuator_id, &expected.envelope_id)?;
        let (stop, elapsed) = record.stop.get().ok_or(AuthorityDenied)?;
        let open = &record.open;
        let latest = elapsed.saturating_add(open.t_stop_max_ms + 2 * open.link_margin_ms);
        if stop != expected
            || signed.payload.observed_offset_ms > open.envelope_deadline_offset_ms.min(latest)
        {
            return Err(AuthorityDenied);
        }
        let receipt = self.stop_receipt(&record)?;
        let result = receipt
            .bounded_result
            .as_ref()
            .ok_or(AuthorityDenied)?
            .as_value();
        let digest = Digest::sha256(&canonical::bytes(signed)?);
        let accepted = receipt.usage_settlement.get("operations") == 1;
        let at = receipt.observed_at.unix_ms();
        if result["stop_ack_digest"].as_str() != Some(digest.to_string().as_str())
            || !accepted
            || grant_accepted != accepted
            || recorded_at_ms != at
            || outcome != SensorOutcome::ConfirmedStationary
        {
            return Err(AuthorityDenied);
        }
        let batch = host.verified_stop(stop, signed, accepted, outcome, at)?;
        record
            .confirmed_offset
            .get_or_init(|| signed.payload.observed_offset_ms);
        host.client.submit_safe_state_acks(&batch).await
    }

    /// Send one host observation without the source frame or its digest.
    pub async fn report_sensor(
        &self,
        id: u128,
        event: &SensorObservationEventV1,
    ) -> Result<ProjectionReply, ReasonCode> {
        self.reporter()?
            .client
            .submit_edge_projections(&[sensor(event, id)?])
            .await
    }

    /// Send a motion transition for a registered simulator.
    pub async fn report_motion(
        &self,
        id: u128,
        at: u64,
        event: MotionEnvelopeEvent,
    ) -> Result<ProjectionReply, ReasonCode> {
        let host = self.reporter()?;
        let record = self
            .capability_host()
            .motion_record(&event.actuator_id, &event.envelope_id)?;
        if event.event_phase == EventPhase::EnvelopeOpened {
            if event.setpoint_count != 0
                || event.stop_reason.is_some()
                || event.observed_stationary.is_some()
                || event.observed_offset_ms.is_some()
            {
                return Err(AuthorityDenied);
            }
        } else {
            let (stop, _) = record.stop.get().ok_or(AuthorityDenied)?;
            if event.stop_reason != stop.stop_reason
                || event.setpoint_count.checked_add(1) != Some(stop.seq)
                || event
                    .observed_offset_ms
                    .is_some_and(|offset| offset > record.open.envelope_deadline_offset_ms)
            {
                return Err(AuthorityDenied);
            }
            if event.event_phase == EventPhase::EnvelopeClosed {
                self.stop_receipt(&record)?;
            }
            if event
                .observed_stationary
                .is_some_and(|v| !v || record.confirmed_offset.get().is_none())
                || event
                    .observed_offset_ms
                    .is_some_and(|v| record.confirmed_offset.get() != Some(&v))
                || (event.event_phase == EventPhase::BoundsViolation
                    && stop.stop_reason
                        != Some(task_runtime_core::motion::StopReason::BoundsViolation))
                || (event.event_phase == EventPhase::AckTimeout
                    && record.confirmed_offset.get().is_some())
            {
                return Err(AuthorityDenied);
            }
        }
        host.client
            .submit_edge_projections(&[host.motion(event, id, at)?])
            .await
    }

    /// Send a storage transition with only the capacity bucket in MiB.
    pub async fn report_audit_storage(
        &self,
        id: u128,
        at: u64,
        reason: HaltReason,
        scope: StoreScope,
        available: u64,
        denied: u64,
    ) -> Result<ProjectionReply, ReasonCode> {
        self.reporter()?
            .client
            .submit_edge_projections(&[storage(reason, scope, available, denied, id, at)?])
            .await
    }
}

#[cfg(test)]
mod tests;
