//! Permit-bound outbound requests.
use crate::{EgressError::*, *};
use neuronedge_os_crypto_fips::tls::spki_der;
use neuronedge_os_crypto_fips::{tls::client_config, FipsHasher, FipsPolicy};
use neuronedge_os_crypto_traits::Hasher;
use neuronedge_os_policy::{CredentialScope, ImmutableActionRecord, RecipientTrust};
use neuronedge_os_receipts::DispatchPermit;
use neuronedge_os_types::{
    ActionId, AttestationBinding, DatabaseEpoch, LedgerId, SecretRef, Sha256Digest, TaskId,
    TenantId, TimestampMs,
};
use std::{
    collections::BTreeMap,
    sync::{LazyLock, Mutex},
};

use rustls::{pki_types::ServerName, RootCertStore};
use std::{fmt, net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    io::AsyncWriteExt,
    net::{lookup_host, TcpStream},
};
use tokio_rustls::TlsConnector;

/// Trusted time source shared by broker and vault.
pub trait BrokerClock: fmt::Debug + Send + Sync {
    /// Milliseconds since the Unix epoch.
    fn now_ms(&self) -> Result<TimestampMs, EgressError>;
}
/// Production wall clock.
#[derive(Debug, Default)]
pub struct SystemClock;
impl BrokerClock for SystemClock {
    fn now_ms(&self) -> Result<TimestampMs, EgressError> {
        let ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| RequestDenied)?
            .as_millis();
        TimestampMs::new(ms.try_into().map_err(|_| RequestDenied)?).map_err(|_| RequestDenied)
    }
}

const MAX_WINDOW_MS: u64 = 86_400_000;
fn remaining(now: TimestampMs, expires: TimestampMs) -> Result<Duration, EgressError> {
    let ms = expires.get().saturating_sub(now.get());
    if !(1..=MAX_WINDOW_MS).contains(&ms) {
        return Err(RequestDenied);
    }
    Ok(Duration::from_millis(ms.min(30_000)))
}

/// Inputs covered by the action record.
pub struct TypedCallRequest {
    /// Registered connector.
    pub connector_id: String,
    /// Registered operation.
    pub operation_name: String,
    /// Wire method.
    pub method: HttpMethod,
    /// Exact path.
    pub route: String,
    /// Ordered caller headers.
    pub headers: Vec<(String, String)>,
    /// Outbound payload.
    pub body: Vec<u8>,
    /// Opaque handle, if required.
    pub secret_ref: Option<SecretRef>,
}
impl fmt::Debug for TypedCallRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TypedCallRequest([REDACTED])")
    }
}
impl TypedCallRequest {
    /// Commit to connector, operation, ordered headers and body for the record's payload digest.
    /// Method, route and credential digest are separate record fields.
    pub fn payload_digest(&self) -> Sha256Digest {
        let mut data = b"neuronedge-os.egress.payload.v1".to_vec();
        for v in [self.connector_id.as_bytes(), self.operation_name.as_bytes()]
            .into_iter()
            .chain(
                self.headers
                    .iter()
                    .flat_map(|(k, v)| [k.as_bytes(), v.as_bytes()]),
            )
        {
            data.extend_from_slice(&(v.len() as u64).to_be_bytes());
            data.extend_from_slice(v);
        }
        data.extend_from_slice(&FipsHasher.sha256(&self.body));
        Sha256Digest::from_bytes(FipsHasher.sha256(&data))
    }
}
/// The only data returned to the caller.
#[derive(PartialEq)]
pub struct TypedCallResponse {
    /// Allowed top-level JSON fields.
    pub fields: serde_json::Map<String, serde_json::Value>,
}
impl fmt::Debug for TypedCallResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TypedCallResponse([REDACTED])")
    }
}
#[derive(Debug)]
struct Tls13ConnectorClient {
    policy: FipsPolicy,
    roots: RootCertStore,
}
/// Policy and trust anchors are fixed at construction.
#[derive(Debug)]
pub struct EgressBroker {
    checks: crate::tripwire::Checks,
    registry: ConnectorRegistry,
    vault: Arc<SecretVault>,
    client: Tls13ConnectorClient,
    fence: Arc<ContainmentFence>,
    #[cfg(test)]
    pub(crate) test_addr: Option<SocketAddr>,
    #[cfg(test)]
    pub(crate) close_write_half: bool,
}
impl EgressBroker {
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

    /// Configure a broker at process startup.
    pub fn new(
        registry: ConnectorRegistry,
        vault: Arc<SecretVault>,
        policy: FipsPolicy,
        roots: RootCertStore,
    ) -> Self {
        Self::new_with_fence(
            registry,
            vault,
            policy,
            roots,
            Arc::new(ContainmentFence::new()),
        )
    }

    /// Return the fence used by this broker.
    pub fn containment_fence(&self) -> Arc<ContainmentFence> {
        Arc::clone(&self.fence)
    }

    /// Configure a broker with a fence shared with other dispatchers.
    pub fn new_with_fence(
        registry: ConnectorRegistry,
        vault: Arc<SecretVault>,
        policy: FipsPolicy,
        roots: RootCertStore,
        fence: Arc<ContainmentFence>,
    ) -> Self {
        SecretRegistry::install_panic_wipe_hook();
        Self {
            checks: crate::tripwire::Checks::new(vault.tripwire().cloned()),
            registry,
            vault,
            fence,
            client: Tls13ConnectorClient { policy, roots },
            #[cfg(test)]
            test_addr: None,
            #[cfg(test)]
            close_write_half: false,
        }
    }
    async fn resolve(&self, c: &ConnectorSpec) -> Result<SocketAddr, EgressError> {
        #[cfg(test)]
        if let Some(addr) = self.test_addr {
            validate_resolved_ip(addr.ip(), true)?;
            if addr.port() != c.port {
                return Err(AddressDenied);
            }
            return Ok(addr);
        }
        let mut first = None;
        for addr in lookup_host((c.canonical_host.as_str(), c.port))
            .await
            .map_err(|_| Transport)?
        {
            validate_resolved_ip(addr.ip(), false)?;
            first.get_or_insert(addr);
        }
        first.ok_or(AddressDenied)
    }
    /// Use host/decimal-port as EndpointId. Both hardware approval and policy
    /// authorization must store the canonical record digest as the ApprovalConsumed
    /// and DispatchStarted payloads. Supply only evidence authenticated by the
    /// trusted evidence provider. Reconcile any unknown outcome before retrying.
    /// Recheck live authority after TLS authentication, immediately before sending HTTP.
    pub async fn execute_typed_call_fenced<F: FnOnce() -> Result<(), EgressError>>(
        &self,
        permit: &DispatchPermit,
        r: &ImmutableActionRecord,
        task_id: Option<&TaskId>,
        req: TypedCallRequest,
        attestation: Option<&AttestationBinding>,
        pre_send_fence: F,
    ) -> Result<TypedCallResponse, EgressError> {
        if self
            .fence
            .is_fenced(&r.tenant_id, task_id, Some(&r.session_id))
        {
            return Err(RequestDenied);
        }
        use neuronedge_os_types::FrictionSignalKind::*;
        let signal = |kind| {
            self.checks
                .observer
                .on_friction(&r.tenant_id, task_id, &r.session_id, kind)
        };
        let denied_target = || {
            let _ = signal(DeniedTargetProbe);
            RequestDenied
        };
        let c = self
            .registry
            .0
            .get(&req.connector_id)
            .ok_or_else(denied_target)?;
        let op = c
            .allowed_operations
            .get(&req.operation_name)
            .ok_or_else(denied_target)?;
        if req.route != op.route_pattern || req.method != op.method {
            return Err(denied_target());
        }
        http::validate(&req, op)?;
        let clock = &self.vault.clock;
        let now = clock.now_ms()?;
        let mut fields = vec![req.route.as_bytes(), req.body.as_slice()];
        for (name, value) in &req.headers {
            fields.extend([name.as_bytes(), value.as_bytes()]);
        }
        self.vault.sweep(now);
        {
            let secrets = self
                .vault
                .outbound_secrets(&r.tenant_id, &r.session_id, now)?;
            let targets = secrets.iter().map(|v| v.as_slice()).collect::<Vec<_>>();
            let outbound_error = |error| match error {
                SecretEchoDetected => PlaceholderTripwireTriggered,
                other => other,
            };
            if self
                .checks
                .policy
                .policy_for_tenant(&r.tenant_id)
                .placeholder_tripwire_enabled
            {
                self.checks
                    .inspect(
                        &self.fence,
                        &r.tenant_id,
                        &r.session_id,
                        task_id,
                        &req.connector_id,
                        (&fields, &targets),
                    )
                    .map_err(outbound_error)?;
            } else {
                for field in fields {
                    SecretScrubber::check(field, &targets).map_err(outbound_error)?;
                }
            }
        }
        let record_digest = r.digest(&FipsHasher).map_err(|_| RequestDenied)?;
        if r.destination.as_str() != format!("{}/{}", c.canonical_host, c.port) {
            return Err(denied_target());
        }
        if permit.action_id() != &r.action_id
            || r.method != req.method.wire()
            || r.route != req.route
            || now >= r.expires_at
            || !r.data_class.allows_remote_egress()
            || r.payload_digest != req.payload_digest()
            || permit.dispatch_digest() != &record_digest
            || permit.approval_digest() != &record_digest
        {
            if r.payload_digest != req.payload_digest()
                || permit.dispatch_digest() != &record_digest
                || permit.approval_digest() != &record_digest
            {
                let _ = signal(PostApprovalMutation);
            }
            return Err(RequestDenied);
        }
        self.checks
            .entropy(&r.tenant_id, task_id, &r.session_id, &req.body)?;
        if r.credential_scope == CredentialScope::Reusable
            && c.recipient_trust != RecipientTrust::Trusted
        {
            return Err(UntrustedRecipientForReusableCredential);
        }
        if op.credential_slot.is_some() != req.secret_ref.is_some()
            || req
                .secret_ref
                .as_ref()
                .map(|k| Sha256Digest::from_bytes(FipsHasher.sha256(k.as_str().as_bytes())))
                != r.credential_ref_digest
        {
            return Err(CredentialDenied);
        }
        let binding = if r.data_class.requires_attested_channel() {
            let id = c.attested_identity.as_ref().ok_or(AttestationRequired)?;
            Some(
                attestation
                    .filter(|a| {
                        a.endpoint_id == r.destination
                            && a.deployment_owner == id.expected_owner
                            && a.workload_digest == id.workload_digest
                            && a.attested_at_ms <= now
                            && now < a.expires_at_ms
                    })
                    .ok_or(AttestationRequired)?,
            )
        } else {
            None
        };
        let check_time = || {
            let now = clock.now_ms()?;
            if binding.is_some_and(|a| now < a.attested_at_ms || now >= a.expires_at_ms) {
                return Err(AttestationRequired);
            }
            remaining(now, r.expires_at)?;
            Ok(now)
        };
        let expires = binding.map_or(r.expires_at, |a| a.expires_at_ms.min(r.expires_at));
        let deadline = tokio::time::Instant::now() + remaining(now, expires)?;
        let timeout = || -> Result<_, EgressError> {
            let end =
                deadline.min(tokio::time::Instant::now() + remaining(check_time()?, expires)?);
            if end <= tokio::time::Instant::now() {
                return Err(Transport);
            }
            Ok(end)
        };
        let mut tls = tokio::time::timeout_at(timeout()?, async {
            let addr = self.resolve(c).await?;
            let name = ServerName::try_from(c.canonical_host.clone()).map_err(|_| RequestDenied)?;
            let config = client_config(
                self.client.policy,
                self.client.roots.clone(),
                op.tls_pins.clone(),
            )
            .map_err(|_| Transport)?;
            let tcp = TcpStream::connect(addr).await.map_err(|_| Transport)?;
            TlsConnector::from(Arc::new(config))
                .connect(name, tcp)
                .await
                .map_err(|_| Transport)
        })
        .await
        .map_err(|_| Transport)??;
        if let Some(a) = binding {
            let leaf = tls
                .get_ref()
                .1
                .peer_certificates()
                .and_then(|certs| certs.first())
                .ok_or(AttestationRequired)?;
            let live = Sha256Digest::from_bytes(
                FipsHasher.sha256(&spki_der(leaf).map_err(|_| AttestationRequired)?),
            );
            if live != a.bound_channel_key_digest {
                return Err(AttestationRequired);
            }
        }
        static CLAIMS: LazyLock<Mutex<Claims>> = LazyLock::new(Default::default);
        let claim_time = check_time()?;
        if self
            .fence
            .is_fenced(&r.tenant_id, task_id, Some(&r.session_id))
        {
            return Err(RequestDenied);
        }
        CLAIMS.lock().map_err(|_| CredentialDenied)?.claim(
            permit,
            &r.tenant_id,
            r.expires_at,
            claim_time,
        )?;
        let now = check_time()?;
        let lease = match (&req.secret_ref, &op.credential_slot) {
            (Some(key), Some(slot)) => Some(self.vault.resolve_for_call(
                key,
                &CallScope {
                    tenant_id: r.tenant_id.clone(),
                    session_id: r.session_id.clone(),
                    grant_id: r.grant_id.clone(),
                    connector_id: req.connector_id.clone(),
                    operation_name: req.operation_name.clone(),
                    credential_slot: slot.clone(),
                    credential_scope: r.credential_scope,
                    credential_version: r.credential_version,
                },
                now,
            )?),
            (None, None) => None,
            _ => return Err(CredentialDenied),
        };
        let mut secrets = self.vault.session_secrets(&r.tenant_id, &r.session_id)?;
        let wire = {
            let guard = lease
                .as_ref()
                .map(|l| l.0.lock().map_err(|_| CredentialDenied))
                .transpose()?;
            http::build(&req, c, op, guard.as_ref().map(|g| g.as_slice()))?
        };
        let send_deadline = timeout()?;
        let mut attempted = false;
        let sent = async {
            let _send_guard = tokio::time::timeout_at(send_deadline, async {
                let guard = self.fence.try_acquire_send_guard(
                    &r.tenant_id,
                    task_id,
                    Some(&r.session_id),
                )?;
                pre_send_fence().map_err(|_| RequestDenied)?;
                #[cfg(test)]
                if self.close_write_half {
                    tls.get_mut().0.shutdown().await.map_err(|_| Transport)?;
                }
                attempted = true;
                tls.write_all(&wire).await.map_err(|_| Transport)?;
                drop(wire);
                tls.flush().await.map_err(|_| Transport)?;
                Ok::<_, EgressError>(guard)
            })
            .await
            .map_err(|_| Transport)??;
            let response = tokio::time::timeout_at(
                timeout()?,
                http::read_with_redirect(&mut tls, op.max_response_bytes, true, |location| {
                    if escapes_pin(c, &req.route, location) {
                        let _ = signal(RedirectPinEscape);
                    }
                }),
            )
            .await
            .map_err(|_| Transport)??;
            for s in self.vault.session_secrets(&r.tenant_id, &r.session_id)? {
                if !secrets.iter().any(|old| Arc::ptr_eq(old, &s)) {
                    secrets.push(s)
                }
            }
            let snapshot = SecretVault::snapshot(&secrets)?;
            let slices = snapshot.iter().map(|s| s.as_slice()).collect::<Vec<_>>();
            SecretScrubber::check(&response.head, &slices)?;
            let fields = if response.no_content {
                Default::default()
            } else {
                project_json_response(&response.body, &op.allowed_response_fields, &slices)?
            };
            Ok::<_, EgressError>(TypedCallResponse { fields })
        };
        sent.await.map_err(|_| {
            if attempted {
                OutcomeUnknownAfterSend
            } else {
                RequestDenied
            }
        })
    }
}

// The public API borrows the permit. Serialize consumption across all brokers
// and reject clock rollback so an expired claim can never be revived.
type ClaimKey = (LedgerId, DatabaseEpoch, ActionId);
#[derive(Default)]
struct Claims {
    retired_through: u64,
    used: BTreeMap<TenantId, std::collections::BTreeSet<ClaimKey>>,
    deadlines: std::collections::BTreeSet<(TimestampMs, TenantId, ClaimKey)>,
}
impl Claims {
    fn claim(
        &mut self,
        permit: &DispatchPermit,
        tenant: &TenantId,
        expires: TimestampMs,
        now: TimestampMs,
    ) -> Result<(), EgressError> {
        let key = (
            permit.ledger_id().clone(),
            permit.database_epoch().clone(),
            permit.action_id().clone(),
        );
        self.insert(tenant, key, expires, now)
    }
    fn insert(
        &mut self,
        tenant: &TenantId,
        key: ClaimKey,
        expires: TimestampMs,
        now: TimestampMs,
    ) -> Result<(), EgressError> {
        remaining(now, expires)?;
        if now.get() < self.retired_through {
            return Err(CredentialDenied);
        }
        while self
            .deadlines
            .first()
            .is_some_and(|(end, _, _)| *end <= now)
        {
            let (end, owner, expired) = self.deadlines.pop_first().ok_or(CredentialDenied)?;
            self.retired_through = end.get();
            if let Some(keys) = self.used.get_mut(&owner) {
                keys.remove(&expired);
                if keys.is_empty() {
                    self.used.remove(&owner);
                }
            }
        }
        let used = self.used.entry(tenant.clone()).or_default();
        if used.len() >= 4096 || !used.insert(key.clone()) {
            return Err(CredentialDenied);
        }
        self.deadlines.insert((expires, tenant.clone(), key));
        Ok(())
    }
}

#[cfg(test)]
#[test]
#[allow(clippy::unwrap_used)]
fn claim_limits_pruning_and_time_bounds() {
    let mut claims = Claims::default();
    let ts = |n| TimestampMs::new(n).unwrap();
    let tenant = |i| TenantId::parse(&format!("ten_{i:032x}")).unwrap();
    let key = |i| {
        (
            LedgerId::parse(&format!("ldg_{:032x}", 1)).unwrap(),
            DatabaseEpoch::parse(&format!("ep_{:032x}", 1)).unwrap(),
            ActionId::parse(&format!("act_{i:032x}")).unwrap(),
        )
    };
    for i in 1..=4096 {
        claims.insert(&tenant(1), key(i), ts(50), ts(1)).unwrap();
    }
    assert_eq!(
        claims.insert(&tenant(1), key(4097), ts(60), ts(2)),
        Err(CredentialDenied)
    );
    claims.insert(&tenant(2), key(4097), ts(60), ts(2)).unwrap();
    claims
        .insert(&tenant(1), key(4097), ts(70), ts(50))
        .unwrap();
    assert_eq!(claims.deadlines.len(), 2);
    assert_eq!(
        claims.insert(&tenant(1), key(1), ts(50), ts(49)),
        Err(CredentialDenied)
    );
    assert_eq!(remaining(ts(1), ts(2)), Ok(Duration::from_millis(1)));
    assert_eq!(remaining(ts(1), ts(50000)), Ok(Duration::from_secs(30)));
    assert_eq!(remaining(ts(2), ts(2)), Err(RequestDenied));
    assert_eq!(remaining(ts(1), ts(MAX_WINDOW_MS + 2)), Err(RequestDenied));
}

// Redirects are never followed. Classify only changes to the pinned origin or route.
fn escapes_pin(c: &ConnectorSpec, current: &str, location: &str) -> bool {
    let target = location.split(['?', '#']).next().unwrap_or_default();
    if target.is_empty() {
        return false;
    }
    let path = if let Some(authority) = target.strip_prefix("//").or_else(|| {
        target
            .get(..8)
            .filter(|v| v.eq_ignore_ascii_case("https://"))
            .map(|_| &target[8..])
    }) {
        let end = authority.find('/').unwrap_or(authority.len());
        let host = &authority[..end];
        if !(host.eq_ignore_ascii_case(&format!("{}:{}", c.canonical_host, c.port))
            || c.port == 443 && host.eq_ignore_ascii_case(&c.canonical_host))
        {
            return true;
        }
        if end == authority.len() {
            "/"
        } else {
            &authority[end..]
        }
    } else {
        target
    };
    let mut segments = Vec::new();
    let base = if path.starts_with('/') {
        ""
    } else {
        current.rsplit_once('/').map_or("", |(dir, _)| dir)
    };
    for part in base.split('/').chain(path.split('/')) {
        match part {
            "" | "." => {}
            ".." => {
                segments.pop();
            }
            _ => segments.push(part),
        }
    }
    let route = format!("/{}", segments.join("/"));
    !c.allowed_operations
        .values()
        .any(|op| op.route_pattern == route)
}
