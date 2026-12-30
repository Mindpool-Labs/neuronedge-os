//! Limit outbound coordination to typed identifiers and metadata.
use crate::{
    config::{seed, Coordinator},
    DaemonError,
};
use std::sync::Arc;
use task_runtime_adapters::{
    capabilities::Capabilities,
    reference::{
        coordinator::{CoordinatorConfig, HttpCoordinatorClient},
        http_transport::RustlsHttpTransport,
    },
    traits::CoordinatorClient,
    transport::Origin,
};
use task_runtime_core::{
    coordinator::*,
    reason::ReasonCode,
    workspace_coord::{PublishTakeoverDescriptorBody, WorkspaceFeedPage},
};
use ReasonCode::AuthorityDenied;
pub(crate) struct Client(HttpCoordinatorClient);
impl Client {
    pub fn new(c: &Coordinator, pins: &crate::config::Pins) -> Result<Self, DaemonError> {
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
        let transport = RustlsHttpTransport::new().map_err(deny)?;
        Ok(Self(
            HttpCoordinatorClient::new(
                config,
                key.as_slice().try_into().map_err(|_| DaemonError::Denied)?,
                Some(Arc::new(transport)),
            )
            .map_err(deny)?,
        ))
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
    async fn poll_revocation_directives(
        &self,
        after_epoch: u64,
        limit: u32,
    ) -> Result<RevocationDirectiveFeedPage, RevocationPollError> {
        self.0.poll_revocation_directives(after_epoch, limit).await
    }
    fn authenticated_exchanges(&self) -> bool {
        self.0.authenticated_exchanges()
    }
    async fn request_export_head_challenge(
        &self,
    ) -> Result<ExportHeadChallengeReply, ExportHeadAnchorError> {
        self.0.request_export_head_challenge().await
    }
    async fn submit_export_head_anchor(
        &self,
        body_json: Vec<u8>,
    ) -> Result<SubmitExportHeadAnchorReply, ExportHeadAnchorError> {
        self.0.submit_export_head_anchor(body_json).await
    }
    async fn submit_defense_telemetry(
        &self,
        batch: &DefenseTelemetryBatch,
    ) -> Result<DefenseTelemetryReply, ReasonCode> {
        self.0.submit_defense_telemetry(batch).await
    }
    fn coordinator_id(&self) -> &str {
        self.0.coordinator_id()
    }
    fn capabilities(&self) -> Capabilities {
        self.0.capabilities()
    }
    async fn poll(&self, after: u64, limit: u32) -> Result<FeedPage, ReasonCode> {
        self.0.poll(after, limit).await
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
        self.0.submit_projections(&projection(batch)?).await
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
        self.0.current_authority(q).await
    }
    async fn poll_workspace_items(
        &self,
        after: u64,
        limit: u32,
    ) -> Result<WorkspaceFeedPage, ReasonCode> {
        self.0.poll_workspace_items(after, limit).await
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
        Self(client)
    }
}
