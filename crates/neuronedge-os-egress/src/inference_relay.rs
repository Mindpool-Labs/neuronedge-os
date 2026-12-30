//! OIPS placement and live channel verification for encrypted inference.
//!
//! Phase 1 requires explicit embedder opt-in through `NeuronEdgeOsDaemonConfig`.
//! The shipped daemon config sets `remote_relay` to `None`. This relay enforces
//! custody, data class, OIPS placement, single-use fresh nonces and attestation
//! binding to the live TLS and HPKE channel keys. Callers should wrap billable
//! or side-effecting remote prompts in Task Runtime permit and budget accounting.
use crate::{
    connector::{valid_host, valid_route},
    http, validate_resolved_ip, BrokerClock, ContainmentFence,
    EgressError::{self, *},
};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use neuronedge_os_crypto_fips::{
    open_once, seal_once,
    tls::{client_config, spki_der},
    FipsHasher, FipsPolicy, RecipientKeypair, SpkiPinSet,
};
use neuronedge_os_crypto_traits::{
    channel_key_binding_digest, Hasher, HpkePublicKey, TlsSpkiSha256, HPKE_INFO_V1,
};
use neuronedge_os_oips::{
    AttestationVerifier, CustodyPolicy, PlacementEngine, PlacementInput, Protocol, SupplyEndpoint,
    SupplyLocation,
};
use neuronedge_os_types::{
    AttestationBinding, DataClass, EndpointId, SessionId, Sha256Digest, TaskId, TenantId,
    TimestampMs,
};
use rustls::{pki_types::ServerName, RootCertStore};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fmt,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};
use subtle::ConstantTimeEq;
use tokio::{
    io::AsyncWriteExt,
    net::{lookup_host, TcpStream},
};
use tokio_rustls::TlsConnector;
use zeroize::Zeroizing;

/// Maximum UTF-8 prompt size.
pub const MAX_INFER_PROMPT_BYTES: usize = 64 * 1024;
/// Maximum number of generated tokens per request.
pub const MAX_NEW_TOKENS: u32 = 512;
/// Maximum encoded response body size.
pub const MAX_RELAY_RESPONSE_BYTES: usize = 1024 * 1024;

/// Registered deployment and current capacity estimate.
#[derive(Clone, Debug)]
pub struct RemoteInferenceEndpoint {
    /// OIPS supply identifier.
    pub id: EndpointId,
    /// Lowercase DNS name used for SNI and HTTP.
    pub canonical_host: String,
    /// TLS port.
    pub port: u16,
    /// Deployment owner.
    pub owner: String,
    /// Signed deployment identifier.
    pub deployment_id: String,
    /// Exact origin-form path.
    pub route: String,
    /// Allowed leaf keys.
    pub tls_pins: SpkiPinSet,
    /// Supported inference protocol.
    pub protocol: Protocol,
    /// Current capacity signal.
    pub available: bool,
    /// Quality in basis points.
    pub quality_bps: u16,
    /// Estimated cost in millionths of a dollar.
    pub cost_micro_usd: Option<u64>,
    /// Required measurement.
    pub expected_workload_digest: Sha256Digest,
    /// Explicit loopback address for transport tests only.
    #[cfg(any(test, feature = "test-loopback"))]
    pub loopback_addr: Option<SocketAddr>,
}
/// Provider evidence and advertised encryption key.
#[derive(Clone, Debug)]
pub struct RemoteAttestationEvidence {
    /// Signed claims.
    pub binding: AttestationBinding,
    /// Provider signature or report.
    pub evidence: Vec<u8>,
    /// Recipient key bound to the TLS leaf.
    pub hpke_public_key: HpkePublicKey,
}
/// Inference input from a trusted router.
pub struct RemoteInferenceRequest {
    /// Tenant namespace.
    pub tenant_id: TenantId,
    /// Session namespace.
    pub session_id: SessionId,
    /// Effective custody class.
    pub data_class: DataClass,
    /// Content-free placement context.
    pub placement_input: PlacementInput,
    /// Sensitive UTF-8 input.
    pub prompt: Zeroizing<String>,
    /// Generation limit.
    pub max_new_tokens: u32,
    /// Optional restriction on the selected endpoint.
    pub target_endpoint_id: Option<EndpointId>,
}
impl fmt::Debug for RemoteInferenceRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RemoteInferenceRequest([redacted])")
    }
}
/// Authenticated inference result.
pub struct RemoteInferenceResponse {
    /// Selected supply.
    pub endpoint_id: EndpointId,
    /// Sensitive generated text.
    pub output_text: String,
    /// Reported token count.
    pub tokens_generated: u32,
    /// Verified live channel digest.
    pub bound_channel_key_digest: Sha256Digest,
    /// Verified workload measurement.
    pub workload_digest: Sha256Digest,
}
impl fmt::Debug for RemoteInferenceResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RemoteInferenceResponse([redacted])")
    }
}

fn aad(
    domain: &[u8],
    e: &RemoteInferenceEndpoint,
    n: &Sha256Digest,
    t: &TenantId,
    s: &SessionId,
    key: &[u8],
) -> Vec<u8> {
    let mut out = Vec::new();
    for item in [
        domain,
        e.id.as_str().as_bytes(),
        e.owner.as_bytes(),
        e.deployment_id.as_bytes(),
        e.expected_workload_digest.as_bytes(),
        n.as_bytes(),
        t.as_str().as_bytes(),
        s.as_str().as_bytes(),
        key,
    ] {
        out.extend_from_slice(&(item.len() as u64).to_be_bytes());
        out.extend_from_slice(item);
    }
    out
}
/// Encode request fields with big-endian u64 byte lengths, including the reply key.
pub fn build_request_aad(
    e: &RemoteInferenceEndpoint,
    n: &Sha256Digest,
    t: &TenantId,
    s: &SessionId,
    reply_pk: &[u8],
) -> Vec<u8> {
    aad(b"neuronedge-os:infer:req:v1\0", e, n, t, s, reply_pk)
}
/// Bind the response to the original request encapsulation.
pub fn build_response_aad(
    e: &RemoteInferenceEndpoint,
    n: &Sha256Digest,
    t: &TenantId,
    s: &SessionId,
    req_enc: &[u8],
) -> Vec<u8> {
    aad(b"neuronedge-os:infer:resp:v1\0", e, n, t, s, req_enc)
}
#[derive(Serialize)]
struct PlainRequest<'a> {
    prompt: &'a str,
    max_new_tokens: u32,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    enc: String,
    ciphertext: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Output {
    output_text: String,
    tokens_generated: u32,
}

/// Immutable remote registry and trust configuration.
pub struct AttestedInferenceRelay {
    /// Counts attempts before any policy or network checks in the test harness.
    #[cfg(test)]
    pub attempts: std::sync::atomic::AtomicUsize,
    checks: crate::tripwire::Checks,
    fence: Arc<ContainmentFence>,
    claims: Mutex<BTreeMap<[u8; 32], (TenantId, TimestampMs)>>,
    endpoints: BTreeMap<EndpointId, RemoteInferenceEndpoint>,
    custody_policy: CustodyPolicy,
    verifier: Arc<dyn AttestationVerifier + Send + Sync>,
    clock: Arc<dyn BrokerClock>,
    fips_policy: FipsPolicy,
    tls_roots: RootCertStore,
}
impl fmt::Debug for AttestedInferenceRelay {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AttestedInferenceRelay")
            .field("count", &self.endpoints.len())
            .finish_non_exhaustive()
    }
}
impl AttestedInferenceRelay {
    /// Share a session detector with credential issuance.
    pub fn with_tripwire(mut self, tripwire: Arc<crate::PlaceholderTripwire>) -> Self {
        self.checks.detector = Some(tripwire);
        self
    }
    /// Use tenant-specific dispatch controls.
    pub fn with_defense_policy(mut self, policy: Arc<dyn crate::DefensePolicyLookup>) -> Self {
        self.checks.policy = policy;
        self
    }
    /// Receive metadata about blocked requests.
    pub fn with_tripwire_observer(mut self, observer: Arc<dyn crate::TripwireObserver>) -> Self {
        self.checks.observer = observer;
        self
    }

    /// Validate all registered routes and reject duplicate supply identifiers.
    pub fn new(
        endpoints: impl IntoIterator<Item = RemoteInferenceEndpoint>,
        custody_policy: CustodyPolicy,
        verifier: Arc<dyn AttestationVerifier + Send + Sync>,
        clock: Arc<dyn BrokerClock>,
        fips_policy: FipsPolicy,
        tls_roots: RootCertStore,
    ) -> Result<Self, EgressError> {
        let mut registry = BTreeMap::new();
        for e in endpoints {
            if !valid_host(&e.canonical_host)
                || e.port == 0
                || !valid_route(&e.route)
                || registry.len() >= 4096
                || registry.insert(e.id.clone(), e).is_some()
            {
                return Err(InvalidConnector);
            }
        }
        Ok(Self {
            #[cfg(test)]
            attempts: Default::default(),
            checks: crate::tripwire::Checks::new(Some(Arc::default())),
            fence: Arc::new(ContainmentFence::new()),
            claims: Mutex::default(),
            endpoints: registry,
            custody_policy,
            verifier,
            clock,
            fips_policy,
            tls_roots,
        })
    }
    /// Select supply before connecting. Never send application data before live verification.
    pub async fn execute_remote_inference(
        &self,
        req: &RemoteInferenceRequest,
        evidence_by_endpoint: &BTreeMap<EndpointId, RemoteAttestationEvidence>,
    ) -> Result<RemoteInferenceResponse, EgressError> {
        self.send_fenced(req, evidence_by_endpoint, None).await
    }

    /// Share dispatch restrictions with a broker before starting the relay.
    pub fn with_containment_fence(mut self, fence: Arc<ContainmentFence>) -> Self {
        self.fence = fence;
        self
    }

    /// Return the fence used for every inference request.
    pub fn containment_fence(&self) -> Arc<ContainmentFence> {
        Arc::clone(&self.fence)
    }

    /// Apply session containment and, when available, task containment.
    pub async fn send_fenced(
        &self,
        req: &RemoteInferenceRequest,
        evidence_by_endpoint: &BTreeMap<EndpointId, RemoteAttestationEvidence>,
        task_id: Option<&TaskId>,
    ) -> Result<RemoteInferenceResponse, EgressError> {
        #[cfg(test)]
        self.attempts
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        if self
            .fence
            .is_fenced(&req.tenant_id, task_id, Some(&req.session_id))
        {
            return Err(RequestDenied);
        }
        let input = &req.placement_input;
        if !req.data_class.allows_remote_egress()
            || input.data_class != req.data_class
            || req.prompt.is_empty()
            || req.prompt.len() > MAX_INFER_PROMPT_BYTES
            || !(1..=MAX_NEW_TOKENS).contains(&req.max_new_tokens)
        {
            return Err(RequestDenied);
        }
        let policy = self.checks.policy.policy_for_tenant(&req.tenant_id);
        if policy.placeholder_tripwire_enabled && policy.placeholder_tripwire_inference_relay {
            if let Some(detector) = &self.checks.detector {
                detector.retire_expired(&req.tenant_id, &req.session_id, self.clock.now_ms()?)?;
            }
            self.checks.inspect(
                &self.fence,
                &req.tenant_id,
                &req.session_id,
                task_id,
                req.target_endpoint_id
                    .as_ref()
                    .map_or("inference_relay", EndpointId::as_str),
                (&[req.prompt.as_bytes()], &[]),
            )?;
        }
        self.checks.entropy(
            &req.tenant_id,
            task_id,
            &req.session_id,
            req.prompt.as_bytes(),
        )?;
        let supply: Vec<_> = self
            .endpoints
            .values()
            .filter_map(|e| {
                let a = evidence_by_endpoint.get(&e.id)?;
                if !(1..=65536).contains(&a.evidence.len()) {
                    return None;
                }
                Some(SupplyEndpoint {
                    id: e.id.clone(),
                    location: SupplyLocation::Remote {
                        owner: e.owner.clone(),
                        deployment_id: e.deployment_id.clone(),
                    },
                    protocol: e.protocol,
                    available: e.available,
                    quality_bps: e.quality_bps,
                    cost_micro_usd: e.cost_micro_usd,
                    // Provisional only. The live channel is checked separately below.
                    active_channel_key_digest: Some(a.binding.bound_channel_key_digest),
                    attestation: Some(a.binding.clone()),
                    evidence: a.evidence.clone(),
                })
            })
            .collect();
        let id = PlacementEngine::evaluate(
            input,
            &supply,
            &self.custody_policy,
            &FipsHasher,
            self.verifier.as_ref(),
        )
        .recommended_supply_id
        .ok_or(AttestationRequired)?;
        if req.target_endpoint_id.as_ref().is_some_and(|t| t != &id) {
            return Err(AttestationRequired);
        }
        let e = self.endpoints.get(&id).ok_or(AttestationRequired)?;
        let a = evidence_by_endpoint.get(&id).ok_or(AttestationRequired)?;
        let mut sending = false;
        tokio::time::timeout(
            Duration::from_secs(60),
            self.exchange(e, a, req, task_id, &mut sending),
        )
        .await
        .map_err(|_| {
            if sending {
                OutcomeUnknownAfterSend
            } else {
                Transport
            }
        })?
    }

    async fn exchange(
        &self,
        e: &RemoteInferenceEndpoint,
        a: &RemoteAttestationEvidence,
        r: &RemoteInferenceRequest,
        task_id: Option<&TaskId>,
        sending: &mut bool,
    ) -> Result<RemoteInferenceResponse, EgressError> {
        let addr = resolve(e).await?;
        let config = client_config(self.fips_policy, self.tls_roots.clone(), e.tls_pins.clone())
            .map_err(|_| AttestationRequired)?;
        let name = ServerName::try_from(e.canonical_host.clone()).map_err(|_| InvalidConnector)?;
        let tcp = TcpStream::connect(addr).await.map_err(|_| Transport)?;
        let mut tls = TlsConnector::from(Arc::new(config))
            .connect(name, tcp)
            .await
            .map_err(|_| AttestationRequired)?;
        let leaf = tls
            .get_ref()
            .1
            .peer_certificates()
            .and_then(|c| c.first())
            .ok_or(AttestationRequired)?;
        let spki = TlsSpkiSha256::from_bytes(
            FipsHasher.sha256(&spki_der(leaf).map_err(|_| AttestationRequired)?),
        );
        let now = self.clock.now_ms().map_err(|_| AttestationRequired)?;
        let b = &a.binding;
        let nonce = &r.placement_input.fresh_nonce;
        let live = Sha256Digest::from_bytes(channel_key_binding_digest(
            &FipsHasher,
            &spki,
            &a.hpke_public_key,
        ));
        if b.endpoint_id != e.id
            || b.deployment_owner != e.owner
            || b.workload_digest != e.expected_workload_digest
            || b.fresh_nonce != *nonce
            || b.attested_at_ms > now
            || now >= b.expires_at_ms
            || b.expires_at_ms.get().saturating_sub(b.attested_at_ms.get()) > 86_400_000
            || !bool::from(b.bound_channel_key_digest.as_bytes().ct_eq(live.as_bytes()))
            || !self.verifier.verify(
                &FipsHasher.sha256(
                    &b.canonical_bytes(&e.deployment_id)
                        .map_err(|_| AttestationRequired)?,
                ),
                &a.evidence,
            )
        {
            return Err(AttestationRequired);
        }

        if self
            .fence
            .is_fenced(&r.tenant_id, task_id, Some(&r.session_id))
        {
            return Err(RequestDenied);
        }
        {
            const MAX_NONCE_CLAIMS: usize = 4096;
            const MAX_NONCE_CLAIMS_PER_TENANT: usize = 512;
            let mut claims = self.claims.lock().map_err(|_| AttestationRequired)?;
            claims.retain(|_, (_, expiry)| *expiry > now);
            let tenant_claims = claims
                .values()
                .filter(|(tenant, _)| tenant == &r.tenant_id)
                .count();
            if claims.len() >= MAX_NONCE_CLAIMS
                || tenant_claims >= MAX_NONCE_CLAIMS_PER_TENANT
                || claims.contains_key(nonce.as_bytes())
            {
                return Err(AttestationRequired);
            }
            claims.insert(*nonce.as_bytes(), (r.tenant_id.clone(), b.expires_at_ms));
        }
        let reply = RecipientKeypair::generate().map_err(|_| RequestDenied)?;
        let pk = reply.public_key();
        let aad = build_request_aad(e, nonce, &r.tenant_id, &r.session_id, pk.as_bytes());
        // A JSON escape can expand a single control byte to six bytes.
        let mut plain = Zeroizing::new(Vec::with_capacity(r.prompt.len() * 6 + 64));
        serde_json::to_writer(
            &mut *plain,
            &PlainRequest {
                prompt: &r.prompt,
                max_new_tokens: r.max_new_tokens,
            },
        )
        .map_err(|_| RequestDenied)?;
        let (enc, ct) = seal_once(a.hpke_public_key.as_bytes(), HPKE_INFO_V1, &aad, &plain)
            .map_err(|_| AttestationRequired)?;
        drop(plain);
        let body = serde_json::to_vec(&serde_json::json!({
            "enc": B64.encode(enc),
            "ciphertext": B64.encode(ct),
            "reply_pk": B64.encode(pk.as_bytes()),
            "fresh_nonce": B64.encode(nonce.as_bytes()),
            "tenant_id": B64.encode(r.tenant_id.as_str()),
            "session_id": B64.encode(r.session_id.as_str()),
        }))
        .map_err(|_| RequestDenied)?;
        let head = format!(
            "POST {} HTTP/1.1\r\nHost: {}:{}\r\nContent-Type: application/json\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n",
            e.route,
            e.canonical_host,
            e.port,
            body.len()
        );
        let _send_guard =
            self.fence
                .try_acquire_send_guard(&r.tenant_id, task_id, Some(&r.session_id))?;
        *sending = true;
        tls.write_all(head.as_bytes())
            .await
            .map_err(|_| OutcomeUnknownAfterSend)?;
        tls.write_all(&body)
            .await
            .map_err(|_| OutcomeUnknownAfterSend)?;
        tls.flush().await.map_err(|_| OutcomeUnknownAfterSend)?;
        let response = http::read_framed(&mut tls, MAX_RELAY_RESPONSE_BYTES, false)
            .await
            .map_err(|_| OutcomeUnknownAfterSend)?;
        let envelope: Envelope =
            serde_json::from_slice(&response.body).map_err(|_| OutcomeUnknownAfterSend)?;
        let aad = build_response_aad(e, nonce, &r.tenant_id, &r.session_id, &enc);
        let decode = |s| B64.decode(s).map_err(|_| OutcomeUnknownAfterSend);
        let plaintext = open_once(
            &reply,
            &decode(envelope.enc)?,
            HPKE_INFO_V1,
            &aad,
            &decode(envelope.ciphertext)?,
        )
        .map_err(|_| OutcomeUnknownAfterSend)?;
        let output: Output =
            serde_json::from_slice(plaintext.as_slice()).map_err(|_| OutcomeUnknownAfterSend)?;
        if output.tokens_generated > r.max_new_tokens {
            return Err(OutcomeUnknownAfterSend);
        }
        Ok(RemoteInferenceResponse {
            endpoint_id: e.id.clone(),
            output_text: output.output_text,
            tokens_generated: output.tokens_generated,
            bound_channel_key_digest: live,
            workload_digest: b.workload_digest,
        })
    }
}
async fn resolve(e: &RemoteInferenceEndpoint) -> Result<SocketAddr, EgressError> {
    #[cfg(any(test, feature = "test-loopback"))]
    if let Some(addr) = e.loopback_addr {
        return if addr.ip().is_loopback() && addr.port() == e.port {
            Ok(addr)
        } else {
            Err(AddressDenied)
        };
    }
    let mut first = None;
    for addr in lookup_host((e.canonical_host.as_str(), e.port))
        .await
        .map_err(|_| Transport)?
    {
        validate_resolved_ip(addr.ip(), false)?;
        first.get_or_insert(addr);
    }
    first.ok_or(Transport)
}
