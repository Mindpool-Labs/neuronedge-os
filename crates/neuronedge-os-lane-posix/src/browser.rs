//! Out-of-process guard authority. Only signed, chained intents receive an ack.
use crate::*;
use neuronedge_os_crypto_fips::FipsCsprng;
use neuronedge_os_crypto_traits::Csprng;
use serde_json::{json, Value};
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use task_runtime_core::{
    base64::{standard_decode, standard_encode},
    browser_authority::{normalize_canonical_path, HardwareAssertionEnvelope},
    browser_guard_v1::*,
    canonical,
    digest::Digest,
    ed25519::{Signature, SigningKey, VerifyingKey},
    reason::ReasonCode,
};

use neuronedge_os_crypto_fips::FipsHasher;
use neuronedge_os_crypto_traits::Hasher;
use neuronedge_os_types::{SessionId, TenantId};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, LazyLock, Mutex,
    },
};

/// Daemon-owned live activation state.
pub trait LiveCapabilityGate: Send + Sync {
    /// Verify the pack for this exact scope.
    fn is_enabled(&self, tenant: &TenantId, session: &SessionId, pack_id: &str) -> bool;
}
/// Single-pack activation switch for simple integrations.
#[derive(Debug, Clone)]
pub struct BrowserCapabilityGate(pub Arc<AtomicBool>);
impl LiveCapabilityGate for BrowserCapabilityGate {
    fn is_enabled(&self, _: &TenantId, _: &SessionId, pack: &str) -> bool {
        pack == "cap_browser" && self.0.load(Ordering::SeqCst)
    }
}
type ReplayMap = HashMap<(Digest, String), u64>;
static USED: LazyLock<Mutex<ReplayMap>> = LazyLock::new(Mutex::default);
fn remember(hello: &BrowserHello, expiry: u64, time: u64) -> Result<()> {
    let mut used = USED.lock().map_err(|_| Denied)?;
    used.retain(|_, until| *until > time);
    let pair = (hello.audience_sha256.clone(), hello.session_nonce.clone());
    if used.contains_key(&pair) || used.len() >= 65536 {
        return Err(Denied);
    }
    used.insert(pair, expiry);
    Ok(())
}
fn hash(bytes: &[u8]) -> Result<Digest> {
    Digest::parse(&format!(
        "sha-256:{}",
        hex::encode(FipsHasher.sha256(bytes))
    ))
    .map_err(|_| Denied)
}
fn digest(v: &impl Serialize) -> Result<Digest> {
    hash(&canonical::bytes(v).map_err(|_| Denied)?)
}
fn id(v: &str) -> bool {
    (1..=128).contains(&v.len())
        && v.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_.-".contains(&c))
}
fn form_field(raw: &str) -> Result<String> {
    let mut bytes = raw.bytes();
    let mut out = Vec::new();
    while let Some(b) = bytes.next() {
        out.push(match b {
            b'+' => b' ',
            b'%' => {
                let pair = [bytes.next().ok_or(Denied)?, bytes.next().ok_or(Denied)?];
                let mut decoded = [0];
                hex::decode_to_slice(pair, &mut decoded).map_err(|_| Denied)?;
                decoded[0]
            }
            _ => b,
        });
    }
    String::from_utf8(out).map_err(|_| Denied)
}
// Compare normalized decimal digits and scale, including the exact expansion
// of the binary64 value. Every finite binary64 denominator divides 2^1074.
fn decimal(raw: &str) -> Result<(String, i32)> {
    let (mantissa, exp) = match raw.split_once(['e', 'E']) {
        Some((m, e)) => (m, e.parse::<i32>().map_err(|_| Denied)?),
        None => (raw, 0),
    };
    let scale = mantissa.split_once('.').map_or(0, |(_, f)| f.len() as i32);
    let digits = mantissa.trim_start_matches('-').replace('.', "");
    let short = digits.trim_end_matches('0');
    if short.is_empty() {
        return Ok((String::new(), 0));
    }
    let power = exp
        .checked_sub(scale)
        .and_then(|v| v.checked_add((digits.len() - short.len()) as i32))
        .ok_or(Denied)?;
    Ok((short.trim_start_matches('0').into(), power))
}
fn check_decimals(raw: &str) -> Result<()> {
    let mut input = raw.char_indices().peekable();
    while let Some((start, c)) = input.next() {
        match c {
            '"' => {
                while let Some((_, c)) = input.next() {
                    match c {
                        '\\' => {
                            input.next();
                        }
                        '"' => break,
                        _ => {}
                    }
                }
            }
            '-' | '0'..='9' => {
                while input
                    .next_if(|(_, c)| matches!(c, '0'..='9' | '.' | 'e' | 'E' | '+' | '-'))
                    .is_some()
                {}
                let token = &raw[start..input.peek().map_or(raw.len(), |(i, _)| *i)];
                if token.contains(['.', 'e', 'E']) {
                    let n: serde_json::Number = serde_json::from_str(token).map_err(|_| Denied)?;
                    let v = n.as_f64().ok_or(Denied)?;
                    let original = decimal(token)?;
                    if v.abs() > 9007199254740991.0
                        || original != decimal(&format!("{v:.1074}"))?
                        || original != decimal(&n.to_string())?
                    {
                        return Err(Denied);
                    }
                }
            }
            _ => {}
        }
    }
    Ok(())
}
fn preview(headers: &SemanticHeaders, body: &[u8]) -> Result<Value> {
    if body.len() > 8192 {
        return Err(Denied);
    }
    if body.is_empty() {
        return Ok(json!({"empty":true}));
    }
    let media = headers
        .content_type
        .as_deref()
        .ok_or(Denied)?
        .to_ascii_lowercase();
    let mut parts = media.split(';').map(str::trim);
    let mime = parts.next().ok_or(Denied)?;
    if let Some(param) = parts.next() {
        let (k, v) = param.split_once('=').ok_or(Denied)?;
        if k.trim() != "charset"
            || !matches!(v.trim(), "utf-8" | "\"utf-8\"")
            || parts.next().is_some()
        {
            return Err(Denied);
        }
    }
    let result = match mime {
        "application/json" => {
            let value: Value = task_runtime_core::strict_json::from_slice(
                body,
                task_runtime_core::strict_json::StrictMode::FloatsAllowed,
            )
            .map_err(|_| Denied)?;
            check_decimals(std::str::from_utf8(body).map_err(|_| Denied)?)?;
            json!({"json":value})
        }
        "application/x-www-form-urlencoded" => {
            let mut form = vec![];
            for field in std::str::from_utf8(body)
                .map_err(|_| Denied)?
                .split('&')
                .filter(|s| !s.is_empty())
            {
                let (k, v) = field.split_once('=').unwrap_or((field, ""));
                form.push([form_field(k)?, form_field(v)?]);
            }
            json!({"form":form})
        }
        _ => return Err(Denied),
    };
    if encode(&result)?.len() > 8192 {
        return Err(Denied);
    }
    Ok(result)
}
fn verify_action(event: &mut GuestEvent, grant: &BrowserGrantV1) -> Result<()> {
    let GuestEvent::BrowserMutationHeld {
        pause_handle,
        action_digest,
        origin,
        url,
        method,
        tool_name,
        tool_call_id,
        headers,
        body,
        body_sha256,
        body_preview,
    } = event
    else {
        return Err(Denied);
    };
    let path = url
        .strip_prefix(origin.as_str())
        .ok_or(Denied)?
        .split('?')
        .next()
        .ok_or(Denied)?;
    if !grant.allowed_origins.contains(origin)
        || !grant.allowed_actions.contains(tool_name)
        || !matches!(
            tool_name.as_str(),
            "browser.click" | "browser.fill" | "browser.submit"
        )
        || !matches!(method.as_str(), "POST" | "PUT" | "PATCH" | "DELETE")
        || !id(tool_call_id)
        || !id(pause_handle)
        || url.contains(['#', '\\', '*'])
        || url.chars().any(|c| c.is_control() || c.is_whitespace())
        || normalize_canonical_path(path).map_err(|_| Denied)? != path
        || [
            &headers.content_type,
            &headers.x_method_override,
            &headers.x_http_method_override,
        ]
        .into_iter()
        .flatten()
        .any(|v| v.chars().any(char::is_control))
    {
        return Err(Denied);
    }
    let actual = hash(body)?;
    let shown = preview(headers, body)?;
    let computed = digest(
        &json!({"method":method,"url":url,"semantic_headers":headers,"body_sha256":actual,"initiating_origin":origin,"tool_call_id":tool_call_id}),
    )?;
    if actual != *body_sha256 || shown != *body_preview || computed != *action_digest {
        return Err(Denied);
    }
    *action_digest = computed;
    *body_sha256 = actual;
    *body_preview = shown;
    Ok(())
}

/// Minimal verified audit entry.
#[derive(Debug)]
pub struct ReceiptSummary {
    /// Contiguous sequence starting with genesis at zero.
    pub seq: u64,
    /// Digest of the signed JCS object.
    pub head: Digest,
    /// Signed outcome, or genesis.
    pub outcome: String,
}
/// Trusted operator and durable checkpoint service.
pub trait BrowserOperator: CheckpointStore {
    /// Display the held event and sign the exact unsigned approval challenge.
    fn assert_user(
        &mut self,
        held: &GuestEvent,
        approval: &BrowserApprovalV1,
    ) -> Result<HardwareAssertionEnvelope>;
}
struct Store<'a>(&'a mut dyn BrowserOperator);
impl CheckpointStore for Store<'_> {
    fn append_and_sync(
        &mut self,
        r: &IntentCheckpointRecord,
    ) -> std::result::Result<(), ReasonCode> {
        self.0.append_and_sync(r)
    }
}
struct Release {
    url: String,
    method: String,
    headers: SemanticHeaders,
    body_sha256: Digest,
    deadline: Instant,
    expires_at_unix: u64,
}
struct Session {
    release: Option<Release>,
    hello: BrowserHello,
    key: VerifyingKey,
    grant: BrowserGrantV1,
    log: IntentCheckpointLog,
    ledger: Option<String>,
    pending: Option<(BrowserApprovalV1, String, String)>,
    terminated: bool,
    committed: Option<(Digest, String, String)>,
}
/// Single-use federation. Keep the issuer key and hardware service outside the VM.
pub struct BrowserGuardFederation<'a> {
    tenant: TenantId,
    session_id: SessionId,
    pub(crate) gate: Arc<dyn LiveCapabilityGate>,
    issuer: &'a SigningKey,
    approver: &'a Approver,
    operator: &'a mut dyn BrowserOperator,
    policy: Option<GrantPolicy>,
    start: Instant,
    session: Option<Session>,
    audit: Vec<ReceiptSummary>,
}
impl std::fmt::Debug for BrowserGuardFederation<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("BrowserGuardFederation")
    }
}
fn now(start: Instant) -> std::result::Result<BrowserTime, ReasonCode> {
    Ok(BrowserTime {
        unix: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| ReasonCode::DependencyUnavailable)?
            .as_secs(),
        monotonic_ms: start.elapsed().as_millis() as u64,
    })
}
impl<'a> BrowserGuardFederation<'a> {
    /// Require an enabled pack and an explicit bounded policy.
    pub fn new(
        tenant: TenantId,
        session_id: SessionId,
        gate: Arc<dyn LiveCapabilityGate>,
        policy: GrantPolicy,
        issuer: &'a SigningKey,
        approver: &'a Approver,
        operator: &'a mut dyn BrowserOperator,
    ) -> Result<Self> {
        if !gate.is_enabled(&tenant, &session_id, "cap_browser") {
            return Err(PosixLaneError::CapabilityPackDisabled("cap_browser"));
        }
        if policy.allowed_actions.is_empty()
            || !policy.allowed_ip_cidrs.is_empty()
            || !(1..=1024).contains(&policy.max_tool_calls)
            || policy.max_navigations > policy.max_tool_calls
            || policy.max_mutations > policy.max_tool_calls
            || policy.max_snapshot_bytes > 65536
            || !(1..=3600).contains(&policy.max_session_duration_secs)
        {
            return Err(Denied);
        }
        Ok(Self {
            tenant,
            session_id,
            gate,
            issuer,
            approver,
            operator,
            policy: Some(policy),
            start: Instant::now(),
            session: None,
            audit: Vec::new(),
        })
    }
    /// Bind the host's live authority before registering this execution.
    pub fn bind_gate(&mut self, gate: Arc<dyn LiveCapabilityGate>) {
        self.gate = gate;
    }
    /// Authenticated ledger entries in order.
    pub fn summaries(&self) -> &[ReceiptSummary] {
        &self.audit
    }
    pub(crate) fn ready(&self, tenant: &TenantId, session: &SessionId) -> Result<()> {
        if tenant != &self.tenant || session != &self.session_id {
            return Err(Denied);
        }
        if !self.gate.is_enabled(tenant, session, "cap_browser") {
            return Err(PosixLaneError::CapabilityPackDisabled("cap_browser"));
        }
        self.policy.as_ref().map(|_| ()).ok_or(Denied)
    }
    pub(crate) fn finished(&self) -> Result<()> {
        let s = self.session.as_ref().ok_or(Denied)?;
        s.log
            .remaining_ms(now(self.start).map_err(|_| Denied)?)
            .map_err(|_| Denied)?;
        if s.ledger.is_none() || s.pending.is_some() || s.committed.is_some() {
            return Err(Denied);
        }
        Ok(())
    }
    pub(crate) fn egress(
        &mut self,
        event: &GuestEvent,
        dest: &bridge::BrowserDestination,
    ) -> Result<bridge::DispatchDeadline> {
        let s = self.session.as_mut().ok_or(Denied)?;
        let remaining = s
            .log
            .remaining_ms(now(self.start).map_err(|_| Denied)?)
            .map_err(|_| Denied)?;
        let deadline = Instant::now() + std::time::Duration::from_millis(remaining);
        let GuestEvent::EgressRequest {
            method,
            action_id,
            body,
            headers,
            route,
            ..
        } = event
        else {
            return Err(Denied);
        };
        if s.terminated
            || s.ledger.is_none()
            || s.pending.is_some()
            || !s.grant.allowed_origins.contains(&dest.origin)
        {
            return Err(Denied);
        }
        match &s.committed {
            None if method == "GET"
                && body.is_empty()
                && s.grant.allowed_read_path_prefixes.iter().any(|p| {
                    route == p
                        || route
                            .strip_prefix(p)
                            .is_some_and(|tail| p.ends_with('/') || tail.starts_with('/'))
                }) =>
            {
                Ok(bridge::DispatchDeadline {
                    monotonic: deadline,
                    unix: s.grant.expires_at_unix,
                })
            }
            Some((_, _, call)) if call == action_id => {
                let release = s.release.take().ok_or(Denied)?;
                let h = release.headers;
                let mut media = headers
                    .iter()
                    .filter(|(k, _)| k == "content-type")
                    .map(|(_, v)| v);
                let limit = bridge::DispatchDeadline {
                    monotonic: deadline.min(release.deadline),
                    unix: release.expires_at_unix.min(s.grant.expires_at_unix),
                };
                if limit.expired()
                    || method != &release.method
                    || release.url != format!("{}{route}", dest.origin)
                    || hash(body)? != release.body_sha256
                    || h.content_type.as_ref() != media.next()
                    || media.next().is_some()
                    || h.x_http_method_override.is_some()
                    || h.x_method_override.is_some()
                    || h.has_authorization_header != dest.authorization
                {
                    return Err(Denied);
                }
                Ok(limit)
            }
            _ => Err(Denied),
        }
    }
    /// Consume one guard event. The supervisor checks revocation before forwarding.
    pub(crate) fn receive(
        &mut self,
        e: &Execution,
        mut event: GuestEvent,
    ) -> Result<Option<GuestCommand>> {
        e.check()?;
        if self.session.as_ref().is_some_and(|s| s.terminated) {
            return Err(Denied);
        }
        let time = now(self.start).map_err(|_| Denied)?;
        match event {
            GuestEvent::BrowserHello(hello) => {
                let policy = self.policy.take().ok_or(Denied)?;
                if policy.issued_at_unix > time.unix {
                    return Err(Denied);
                }
                let grant = e.dispatch(|| {
                    mint_browser_grant(&hello, policy, self.issuer).map_err(|_| Denied)
                })?;
                let log = IntentCheckpointLog::accept(
                    grant.clone(),
                    &hello,
                    &grant.issuer_kid,
                    self.issuer.verifying_key(),
                    time,
                )
                .map_err(|_| Denied)?;
                let raw = standard_decode(&hello.session_pubkey_b64).map_err(|_| Denied)?;
                if hash(&raw)? != hello.audience_sha256 {
                    return Err(Denied);
                }
                let key = VerifyingKey::from_bytes(&raw.try_into().map_err(|_| Denied)?)
                    .map_err(|_| Denied)?;
                remember(&hello, grant.expires_at_unix, time.unix)?;
                self.session = Some(Session {
                    release: None,
                    terminated: false,
                    hello,
                    key,
                    grant: grant.clone(),
                    log,
                    ledger: None,
                    pending: None,
                    committed: None,
                });
                Ok(Some(GuestCommand::BrowserGrant(Box::new(grant))))
            }
            GuestEvent::BrowserMutationHeld { .. } => {
                self.finished()?;
                let s = self.session.as_mut().ok_or(Denied)?;
                verify_action(&mut event, &s.grant)?;
                let GuestEvent::BrowserMutationHeld {
                    pause_handle,
                    action_digest,
                    origin,
                    tool_call_id,
                    url,
                    method,
                    headers,
                    body_sha256,
                    ..
                } = &event
                else {
                    return Err(Denied);
                };
                let held_at = Instant::now();
                let mut bytes = [0; 32];
                FipsCsprng.fill_bytes(&mut bytes).map_err(|_| Denied)?;
                let request = ApprovalRequest {
                    approval_id: standard_encode(&bytes[..16]),
                    nonce: standard_encode(&bytes[16..]),
                    pause_handle: pause_handle.clone(),
                    action_digest: action_digest.clone(),
                    approved_at_unix: time.unix,
                    expires_at_unix: (time.unix + 60).min(s.grant.expires_at_unix),
                };
                e.check()?;
                let unsigned = s.log.prepare(request, time).map_err(|_| Denied)?;
                if unsigned.grant_sha256 != digest(&s.grant)? {
                    return Err(Denied);
                }
                e.check()?;
                let proof = self.operator.assert_user(&event, &unsigned)?;
                e.check()?;
                if proof.challenge != hash(&unsigned.preimage().map_err(|_| Denied)?)?.to_string() {
                    return Err(Denied);
                }
                let signed = e.dispatch(|| {
                    mint_browser_approval(
                        &mut s.log,
                        unsigned,
                        self.approver,
                        &proof,
                        self.issuer,
                        now(self.start).map_err(|_| Denied)?,
                    )
                    .map_err(|_| Denied)
                })?;
                s.release = Some(Release {
                    url: url.clone(),
                    method: method.clone(),
                    headers: headers.clone(),
                    body_sha256: body_sha256.clone(),
                    expires_at_unix: signed.expires_at_unix,
                    deadline: held_at
                        + std::time::Duration::from_secs(
                            signed.expires_at_unix.saturating_sub(time.unix),
                        ),
                });
                s.pending = Some((signed.clone(), origin.clone(), tool_call_id.clone()));
                Ok(Some(GuestCommand::BrowserApproval(Box::new(signed))))
            }
            GuestEvent::BrowserReceipt(record) => self.receipt(e, record, time),
            _ => Err(Denied),
        }
    }
    fn receipt(
        &mut self,
        e: &Execution,
        mut obj: Value,
        time: BrowserTime,
    ) -> Result<Option<GuestCommand>> {
        let s = self.session.as_mut().ok_or(Denied)?;
        s.log.remaining_ms(time).map_err(|_| Denied)?;
        let seq = self.audit.len() as u64;
        let domain = if seq == 0 {
            "oags.browser.genesis.v1"
        } else {
            "oags.browser.receipt.v1"
        };
        if seq > 4 * s.grant.max_tool_calls + 1
            || obj["schema"] != domain
            || obj["seq"] != seq
            || obj.get("prev_receipt_sha256") != Some(&json!(self.audit.last().map(|r| &r.head)))
        {
            return Err(Denied);
        }
        let head = digest(&obj)?;
        let sig = obj
            .as_object_mut()
            .and_then(|m| m.remove("signature_b64"))
            .ok_or(Denied)?;
        let sig = Signature::from_slice(
            &standard_decode(sig.as_str().ok_or(Denied)?).map_err(|_| Denied)?,
        )
        .map_err(|_| Denied)?;
        let mut msg = format!("{domain}\0").into_bytes();
        msg.extend(canonical::bytes(&obj).map_err(|_| Denied)?);
        s.key.verify_strict(&msg, &sig).map_err(|_| Denied)?;
        let mut ack = None;
        let outcome = if seq == 0 {
            let g: Genesis = exact(obj)?;
            if !id(&g.ledger_id)
                || g.grant != s.grant
                || g.grant_sha256 != digest(&s.grant)?
                || g.session_nonce != s.hello.session_nonce
                || g.session_pubkey_b64 != s.hello.session_pubkey_b64
                || g.audience_sha256 != s.hello.audience_sha256
                || g.readonly_policy_sha256.is_some()
            {
                return Err(Denied);
            }
            s.ledger = Some(g.ledger_id);
            "genesis".into()
        } else {
            let r: Receipt = exact(obj)?;
            if s.ledger.as_ref() != Some(&r.ledger_id)
                || r.tool_call_id.as_deref().is_some_and(|v| !id(v))
                || r.origin.as_ref().is_some_and(|o| {
                    !s.grant.allowed_origins.contains(o)
                        && !s.grant.allowed_subresource_origins.contains(o)
                })
                || (r.outcome == "intent") != r.approval.is_some()
            {
                return Err(Denied);
            }
            match r.outcome.as_str() {
                "intent" => {
                    let (approval, origin, call) = s.pending.as_ref().ok_or(Denied)?;
                    if r.origin.as_ref().is_some_and(|v| v != origin)
                        || r.approval.as_ref() != Some(approval)
                        || r.action_digest.as_ref() != Some(&approval.action_digest)
                        || r.tool_call_id.as_ref() != Some(call)
                    {
                        return Err(Denied);
                    }
                    let record = e.dispatch(|| {
                        s.log
                            .checkpoint(seq, head.clone(), &mut Store(self.operator), || {
                                now(self.start)
                            })
                            .map_err(|_| Denied)
                    })?;
                    e.check()?;
                    s.committed =
                        Some((approval.action_digest.clone(), origin.clone(), call.clone()));
                    s.pending = None;
                    ack = Some(GuestCommand::Checkpoint(record));
                }
                "executed" | "aborted" => {
                    if let Some(d) = r.action_digest {
                        let (expected, origin, call) = s.committed.as_ref().ok_or(Denied)?;
                        if expected != &d
                            || r.tool_call_id.as_ref() != Some(call)
                            || r.origin.as_ref().is_some_and(|v| v != origin)
                        {
                            return Err(Denied);
                        }
                        s.release = None;
                        s.committed = None;
                    } else if s
                        .committed
                        .as_ref()
                        .is_some_and(|(_, _, c)| Some(c) == r.tool_call_id.as_ref())
                    {
                        return Err(Denied);
                    }
                }
                "session_terminated" => s.terminated = true,
                "denied" | "approval_required" | "uncertain" => {}
                _ => return Err(Denied),
            }
            r.outcome
        };
        self.audit.push(ReceiptSummary { seq, head, outcome });
        Ok(ack)
    }
}

// Round-trip comparison requires every nullable field, including nested ones.
fn exact<T: serde::de::DeserializeOwned + Serialize>(obj: Value) -> Result<T> {
    let parsed: T = serde_json::from_value(obj.clone()).map_err(|_| Denied)?;
    if json!(parsed) != obj {
        return Err(Denied);
    }
    Ok(parsed)
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Genesis {
    schema: String,
    ledger_id: String,
    seq: u64,
    prev_receipt_sha256: Option<Digest>,
    audience_sha256: Digest,
    session_pubkey_b64: String,
    session_nonce: String,
    grant: BrowserGrantV1,
    grant_sha256: Digest,
    readonly_policy_sha256: Option<Digest>,
    attestation_ref: Option<String>,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
    schema: String,
    ledger_id: String,
    seq: u64,
    prev_receipt_sha256: Digest,
    tool_call_id: Option<String>,
    origin: Option<String>,
    action_digest: Option<Digest>,
    tool_call_digest: Option<Digest>,
    outcome: String,
    reason_code: Option<Reason>,
    approval: Option<BrowserApprovalV1>,
}
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
enum Reason {
    BackgroundRequestDenied,
    UnsupportedHttpMethod,
    UninspectableRequestBody,
    ReadOnly,
    PendingLimit,
    InvalidApproval,
    Expired,
    BudgetExceeded,
    ActionDenied,
    StaleElement,
    SecretField,
    UrlDenied,
    InvalidRequest,
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn expired_release_is_denied_on_either_clock() {
        let later = Instant::now() + std::time::Duration::from_secs(60);
        assert!(bridge::DispatchDeadline {
            monotonic: later,
            unix: 1
        }
        .expired());
        assert!(bridge::DispatchDeadline {
            monotonic: Instant::now(),
            unix: u64::MAX
        }
        .expired());
    }
    #[test]
    fn preview_requires_exact_numbers_and_preserves_form_order() -> Result<()> {
        let mut headers = SemanticHeaders {
            content_type: Some("application/json".into()),
            x_http_method_override: None,
            x_method_override: None,
            has_authorization_header: false,
        };
        assert_eq!(preview(&headers, b"1.25")?, json!({"json":1.25}));
        for bad in ["0.1", "1.250000000000000000001", r#"{"x":1,"x":2}"#] {
            assert!(preview(&headers, bad.as_bytes()).is_err());
        }
        headers.content_type = Some("application/x-www-form-urlencoded".into());
        assert_eq!(
            preview(&headers, b"x=a+b&x=%2B")?,
            json!({"form":[["x","a b"],["x","+"]]})
        );
        Ok(())
    }
}
