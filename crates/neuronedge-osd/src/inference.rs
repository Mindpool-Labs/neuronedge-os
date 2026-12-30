//! Bounded CPU sessions and custody-aware inference routing.
use crate::{
    ipc::{InferPayload, ModelStatusPayload},
    DaemonError,
    DaemonError::Denied,
};
use neuronedge_os_egress::{
    AttestedInferenceRelay, RemoteAttestationEvidence, RemoteInferenceRequest,
};
pub use neuronedge_os_egress::{MAX_INFER_PROMPT_BYTES, MAX_NEW_TOKENS};
use neuronedge_os_infer::{LlamaModel, SealedWeights, SessionKvCache};
use neuronedge_os_oips::PlacementInput;
use neuronedge_os_types::{DataClass, EndpointId, SessionId, Sha256Digest, TenantId};
use std::{
    collections::BTreeMap,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

/// Resource limits for a single model.
#[derive(Debug, Clone, Copy)]
pub struct LocalInferenceConfig {
    /// Requested CPU parallelism, limited by the inference kernel.
    pub infer_threads: usize,
    /// Maximum live sessions across all tenants.
    pub max_sessions: usize,
    /// Maximum sessions shared by all principals of one tenant.
    pub max_sessions_per_tenant: usize,
    /// Inactive contexts expire after this interval.
    pub session_idle_ttl: Duration,
    /// Cooperative deadline for local inference.
    pub max_infer_duration: Duration,
    /// Per-session allocation including logits.
    pub max_kv_bytes_per_session: usize,
    /// Maximum committed token positions.
    pub max_seq_len: usize,
}
impl Default for LocalInferenceConfig {
    fn default() -> Self {
        Self {
            infer_threads: 1,
            max_sessions: 16,
            max_sessions_per_tenant: 4,
            session_idle_ttl: Duration::from_secs(300),
            max_infer_duration: Duration::from_secs(30),
            max_kv_bytes_per_session: 64 << 20,
            max_seq_len: 2048,
        }
    }
}
type SessionKey = (TenantId, u32, SessionId);
struct SessionEntry {
    kv: Option<SessionKvCache>,
    last_used: Instant,
    retired: bool,
    zeroized: bool,
}
#[cfg(test)]
type TokenHook = Box<dyn Fn(&AtomicBool) + Send + Sync>;
type SharedSession = Arc<Mutex<SessionEntry>>;

struct CancelOnDrop(Arc<AtomicBool>);
impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

/// Local output with measured first-token latency and decode rate.
pub type LocalInferResult = InferPayload;

/// Each model has its own session namespace.
pub struct LocalInferenceEngine {
    advisory_slot: Mutex<()>,
    pub(crate) advisory_circuit_broken: AtomicBool,
    #[cfg(test)]
    pub(crate) fail_advisory_wipe: AtomicBool,
    #[cfg(test)]
    pub(crate) advisory_wipes: AtomicUsize,
    model: Arc<LlamaModel>,
    model_sha256: Sha256Digest,
    pinned: bool,
    config: LocalInferenceConfig,
    sessions: Mutex<BTreeMap<SessionKey, SharedSession>>,
    active_sessions: AtomicUsize,
    #[cfg(test)]
    pub(crate) on_token: Option<TokenHook>,
}
impl std::fmt::Debug for LocalInferenceEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalInferenceEngine")
            .field("model_sha256", &self.model_sha256)
            .finish_non_exhaustive()
    }
}
fn valid(prompt: &str, count: u32) -> bool {
    (1..=MAX_INFER_PROMPT_BYTES).contains(&prompt.len()) && (1..=MAX_NEW_TOKENS).contains(&count)
}
struct AdvisoryArena<'a>(SessionKvCache, &'a LocalInferenceEngine);
impl Drop for AdvisoryArena<'_> {
    fn drop(&mut self) {
        self.0.wipe();
        let clean = self.0.assert_zeroed_backing();
        #[cfg(test)]
        let clean = clean && !self.1.fail_advisory_wipe.load(Ordering::Acquire);
        if !clean {
            self.1
                .advisory_circuit_broken
                .store(true, Ordering::Release);
            assert!(clean, "advisory arena wipe failed");
        }
        #[cfg(test)]
        self.1.advisory_wipes.fetch_add(1, Ordering::Release);
    }
}
impl LocalInferenceEngine {
    /// Count the complete prompt including the initial token.
    pub fn tokenize_len(&self, prompt: &str) -> Result<usize, DaemonError> {
        Ok(Zeroizing::new(
            self.model
                .tokenizer()
                .encode(prompt, true)
                .map_err(|_| Denied)?,
        )
        .len())
    }
    pub(crate) fn sequence_limit(&self) -> usize {
        self.config.max_seq_len
    }
    /// Evaluate a complete prompt in a fresh arena outside the agent session index.
    pub fn infer_advisory_isolated(
        &self,
        prompt: &str,
        max_new_tokens: u32,
        cancel: Arc<AtomicBool>,
        max_duration: Duration,
    ) -> Result<(Zeroizing<String>, Sha256Digest), DaemonError> {
        use neuronedge_os_crypto_traits::Csprng;
        let _slot = self.advisory_slot.try_lock().map_err(|_| Denied)?;
        if self.advisory_circuit_broken.load(Ordering::Acquire) {
            return Err(Denied);
        }
        let start = Instant::now();
        if prompt.len() > neuronedge_os_types::MAX_ADVISORY_PROMPT_BYTES
            || !(1..=128).contains(&max_new_tokens)
        {
            return Err(Denied);
        }
        let mut random = [0; 16];
        neuronedge_os_crypto_fips::FipsCsprng
            .fill_bytes(&mut random)
            .map_err(|_| Denied)?;
        let t = TenantId::parse(&format!("ten_{}", hex::encode(random))).map_err(|_| Denied)?;
        let s = SessionId::parse(&format!("sess_{}", hex::encode(random))).map_err(|_| Denied)?;
        let mut arena = AdvisoryArena(
            self.model
                .new_session(t.clone(), s.clone(), self.config.max_kv_bytes_per_session)
                .map_err(|_| Denied)?,
            self,
        );
        let kv = &mut arena.0;
        let tokens = Zeroizing::new(
            self.model
                .tokenizer()
                .encode(prompt, true)
                .map_err(|_| Denied)?,
        );
        if tokens.len() + max_new_tokens as usize > self.config.max_seq_len.min(kv.max_seq_len()) {
            return Err(Denied);
        }
        let mut eval = |id| {
            if cancel.load(Ordering::Acquire) || start.elapsed() >= max_duration {
                return Err(Denied);
            }
            #[cfg(test)]
            if let Some(hook) = &self.on_token {
                hook(&cancel);
            }
            let logits = self
                .model
                .eval_token(&t, &s, id, kv.seq_len(), kv)
                .map_err(|_| Denied)?;
            neuronedge_os_infer::model::argmax(logits).map_err(|_| Denied)
        };
        let mut next = None;
        for &id in tokens.iter() {
            next = Some(eval(id)?);
        }
        let mut id = next.ok_or(Denied)?;
        let mut ids = Zeroizing::new(Vec::with_capacity(max_new_tokens as usize));
        for _ in 0..max_new_tokens {
            if cancel.load(Ordering::Acquire) || start.elapsed() >= max_duration {
                return Err(Denied);
            }
            if id == self.model.tokenizer().eos() {
                return Ok((
                    Zeroizing::new(
                        self.model
                            .tokenizer()
                            .decode(&ids, false)
                            .map_err(|_| Denied)?,
                    ),
                    self.model_sha256,
                ));
            }
            ids.push(id);
            id = eval(id)?;
        }
        // A prefix at the generation limit is not a complete advisory.
        Err(Denied)
    }
    /// Wipe all live agent arenas for this tenant, including idle entries.
    pub fn drain_tenant(&self, t: &TenantId) -> bool {
        let sessions = self
            .sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .keys()
            .filter(|(tenant, _, _)| tenant == t)
            .map(|(_, _, s)| s.clone())
            .collect::<Vec<_>>();
        let mut ok = true;
        for s in sessions {
            ok &= self.drain_for_admin(t, &s);
        }
        ok
    }
    /// Effective CPU thread count after clamping.
    pub fn infer_threads(&self) -> usize {
        self.model.threads()
    }
    /// Derive both the digest and the pin status from the sealed allocation.
    pub fn new(
        weights: Arc<SealedWeights>,
        config: LocalInferenceConfig,
    ) -> Result<Self, DaemonError> {
        let model_sha256 = weights.sha256();
        let pinned = weights.is_pinned();
        let model = Arc::new(
            LlamaModel::load(weights).map_err(|_| Denied)?.with_threads(
                config.infer_threads.min(
                    std::thread::available_parallelism()
                        .map(usize::from)
                        .unwrap_or(1)
                        .min(neuronedge_os_infer::quant::MAX_SMP_THREADS),
                ),
            ),
        );
        Ok(Self {
            advisory_slot: Mutex::new(()),
            advisory_circuit_broken: Default::default(),
            #[cfg(test)]
            fail_advisory_wipe: Default::default(),
            #[cfg(test)]
            advisory_wipes: Default::default(),
            model,
            model_sha256,
            pinned,
            config: LocalInferenceConfig {
                max_sessions_per_tenant: config.max_sessions_per_tenant.min(config.max_sessions),
                ..config
            },
            active_sessions: AtomicUsize::new(0),
            #[cfg(test)]
            on_token: None,
            sessions: Mutex::default(),
        })
    }
    // Never wait for a session or erase an arena while holding the index lock.
    fn retire(&self, key: &SessionKey, entry: &mut SessionEntry) -> bool {
        if entry.retired {
            return false;
        }
        entry.retired = true;
        let wiped = entry.kv.take().is_some_and(|mut kv| {
            kv.wipe();
            kv.assert_zeroed_backing()
        });
        entry.zeroized = wiped;
        let mut map = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        map.remove(key);
        self.active_sessions.store(map.len(), Ordering::Release);
        wiped
    }

    #[cfg(test)]
    pub(crate) fn expire_test_sessions(&self) {
        let snapshot = self
            .sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        for slot in snapshot.values() {
            slot.lock().unwrap_or_else(|e| e.into_inner()).last_used -=
                self.config.session_idle_ttl;
        }
    }

    pub(crate) fn retire_idle(&self) -> Result<(), DaemonError> {
        let snapshot = self.sessions.lock().map_err(|_| Denied)?.clone();
        for (id, slot) in snapshot {
            match slot.try_lock() {
                Ok(mut entry)
                    if entry.kv.is_some()
                        && entry.last_used.elapsed() >= self.config.session_idle_ttl =>
                {
                    self.retire(&id, &mut entry);
                }
                Err(std::sync::TryLockError::Poisoned(e)) => {
                    self.retire(&id, &mut e.into_inner());
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn session(&self, key: &SessionKey) -> Result<SharedSession, DaemonError> {
        if let Some(entry) = self.sessions.lock().map_err(|_| Denied)?.get(key) {
            return Ok(entry.clone());
        }
        self.retire_idle()?;
        let mut map = self.sessions.lock().map_err(|_| Denied)?;
        if let Some(entry) = map.get(key) {
            return Ok(entry.clone());
        }
        if map.len() >= self.config.max_sessions
            || map.keys().filter(|k| k.0 == key.0).count() >= self.config.max_sessions_per_tenant
        {
            return Err(Denied);
        }
        let slot = Arc::new(Mutex::new(SessionEntry {
            kv: None,
            last_used: Instant::now(),
            retired: false,
            zeroized: false,
        }));
        map.insert(key.clone(), slot.clone());
        self.active_sessions.store(map.len(), Ordering::Release);
        Ok(slot)
    }

    /// Run on a blocking worker. Check the deadline before every model step.
    #[allow(clippy::too_many_arguments)]
    pub fn infer(
        &self,
        tenant: &TenantId,
        caller_uid: u32,
        session: &SessionId,
        prompt: &str,
        max_new_tokens: u32,
        close_session: bool,
        cancelled: &AtomicBool,
    ) -> Result<LocalInferResult, DaemonError> {
        self.infer_checked(
            tenant,
            caller_uid,
            session,
            prompt,
            max_new_tokens,
            close_session,
            cancelled,
            || false,
        )
    }
    #[allow(clippy::too_many_arguments)]
    fn infer_checked(
        &self,
        tenant: &TenantId,
        caller_uid: u32,
        session: &SessionId,
        prompt: &str,
        max_new_tokens: u32,
        close_session: bool,
        cancelled: &AtomicBool,
        blocked: impl Fn() -> bool,
    ) -> Result<LocalInferResult, DaemonError> {
        let start = Instant::now();
        let check = || {
            if blocked()
                || cancelled.load(Ordering::Acquire)
                || start.elapsed() >= self.config.max_infer_duration
            {
                Err(Denied)
            } else {
                Ok(())
            }
        };
        check()?;
        let key = (tenant.clone(), caller_uid, session.clone());
        let slot = self.session(&key)?;
        let mut entry = loop {
            match slot.try_lock() {
                Ok(entry) => break entry,
                Err(std::sync::TryLockError::Poisoned(e)) => {
                    self.retire(&key, &mut e.into_inner());
                    return Err(Denied);
                }
                Err(std::sync::TryLockError::WouldBlock) => {
                    check()?;
                    std::thread::sleep(Duration::from_millis(1));
                }
            }
        };
        if entry.retired {
            return Err(Denied);
        }
        let result = (|| {
            check()?;
            if !valid(prompt, max_new_tokens) {
                return Err(Denied);
            }
            if entry.last_used.elapsed() >= self.config.session_idle_ttl {
                entry.kv = None;
            }
            if entry.kv.is_none() {
                entry.kv = Some(
                    self.model
                        .new_session(
                            tenant.clone(),
                            session.clone(),
                            self.config.max_kv_bytes_per_session,
                        )
                        .map_err(|_| Denied)?,
                );
            }
            let kv = entry.kv.as_mut().ok_or(Denied)?;
            kv.verify_owner(tenant, session, &self.model_sha256)
                .map_err(|_| Denied)?;
            check()?;
            let tokens = Zeroizing::new(
                self.model
                    .tokenizer()
                    .encode(prompt, kv.seq_len() == 0)
                    .map_err(|_| Denied)?,
            );
            let end = kv
                .seq_len()
                .checked_add(tokens.len())
                .and_then(|n| n.checked_add(max_new_tokens as usize - usize::from(close_session)))
                .ok_or(Denied)?;
            if end > self.config.max_seq_len.min(kv.max_seq_len()) {
                return Err(Denied);
            }
            let mut eval = |id| {
                check()?;
                #[cfg(test)]
                if let Some(hook) = &self.on_token {
                    hook(cancelled);
                }
                let logits = self
                    .model
                    .eval_token(tenant, session, id, kv.seq_len(), kv)
                    .map_err(|_| Denied)?;
                check()?;
                neuronedge_os_infer::model::argmax(logits).map_err(|_| Denied)
            };
            let mut next = None;
            for &id in tokens.iter() {
                next = Some(eval(id)?);
            }
            let mut ids = Zeroizing::new(Vec::with_capacity(max_new_tokens as usize));
            ids.push(next.ok_or(Denied)?);
            let ttft_ms = start.elapsed().as_secs_f64() * 1000.;
            let decode = Instant::now();
            while ids.len() < max_new_tokens as usize {
                let last = *ids.last().ok_or(Denied)?;
                if last == self.model.tokenizer().eos() {
                    break;
                }
                ids.push(eval(last)?);
            }
            let rate = (ids.len() - 1) as f64 / decode.elapsed().as_secs_f64().max(f64::EPSILON);
            if !close_session {
                eval(*ids.last().ok_or(Denied)?)?;
            }
            check()?;
            Ok(InferPayload {
                output_text: self
                    .model
                    .tokenizer()
                    .decode(&ids, false)
                    .map_err(|_| Denied)?,
                tokens_generated: ids.len() as u32,
                ttft_ms: Some(ttft_ms),
                decode_tok_per_sec: Some(rate),
                endpoint_id: None,
            })
        })();
        if close_session || result.is_err() {
            self.retire(&key, &mut entry);
        } else {
            entry.last_used = Instant::now();
        }
        result
    }
    pub(crate) fn has_session(&self, t: &TenantId, uid: u32, s: &SessionId) -> bool {
        self.sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains_key(&(t.clone(), uid, s.clone()))
    }

    // A cancelled request may never have received its worker's completion.
    // Use the engine index itself as the authority for administrative erasure.
    pub(crate) fn wipe_for_admin(&self, t: &TenantId, s: &SessionId) -> bool {
        self.wipe_matching(t, s, false)
    }
    pub(crate) fn drain_for_admin(&self, t: &TenantId, s: &SessionId) -> bool {
        self.wipe_matching(t, s, true)
    }
    fn wipe_matching(&self, t: &TenantId, s: &SessionId, absent_ok: bool) -> bool {
        let slots: Vec<_> = self
            .sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .filter(|((tenant, _, session), _)| tenant == t && session == s)
            .map(|(key, slot)| (key.clone(), slot.clone()))
            .collect();
        let mut wiped = absent_ok || !slots.is_empty();
        for (key, slot) in slots {
            let mut entry = slot.lock().unwrap_or_else(|e| e.into_inner());
            wiped &=
                (absent_ok && entry.retired && entry.zeroized) || self.retire(&key, &mut entry);
        }
        wiped
    }

    /// Return true only after checking all K, V and logit bits.
    pub fn wipe_session(&self, t: &TenantId, caller_uid: u32, s: &SessionId) -> bool {
        let key = (t.clone(), caller_uid, s.clone());
        let slot = self
            .sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&key)
            .cloned();
        slot.is_some_and(|slot| {
            self.retire(&key, &mut slot.lock().unwrap_or_else(|e| e.into_inner()))
        })
    }
    /// Wipe all arenas present at the start of the call.
    pub fn wipe_all(&self) {
        let snapshot = self
            .sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        for (key, slot) in snapshot {
            self.retire(&key, &mut slot.lock().unwrap_or_else(|e| e.into_inner()));
        }
    }
    /// Report model identity and the limits of process-level erasure.
    pub fn status(&self) -> ModelStatusPayload {
        ModelStatusPayload {
            loaded: true,
            pinned: self.pinned,
            model_sha256: Some(hex::encode(self.model_sha256.as_bytes())),
            active_sessions: self.active_sessions.load(Ordering::Acquire),
            max_sessions: self.config.max_sessions,
            memory_scrub_scope: "NeuronEdge OS-allocated KV-cache and logits buffers zeroized on wipe/close/drop; Path 2 host OS swap/memory-compression is outside process control.".into(),
        }
    }
}
impl Drop for LocalInferenceEngine {
    fn drop(&mut self) {
        self.wipe_all()
    }
}

/// A trusted source supplies a fresh challenge and evidence for each remote call.
#[async_trait::async_trait]
pub trait PlacementSource: Send + Sync + std::fmt::Debug {
    /// Obtain content-free placement data outside the IPC trust boundary.
    async fn placement(
        &self,
        tenant: &TenantId,
        session: &SessionId,
        class: DataClass,
    ) -> Result<
        (
            PlacementInput,
            BTreeMap<EndpointId, RemoteAttestationEvidence>,
        ),
        DaemonError,
    >;
}
/// Local-first routing. A local error never triggers a remote retry.
#[derive(Debug)]
pub struct InferenceRouter {
    /// Configured local model.
    pub local: Option<Arc<LocalInferenceEngine>>,
    /// Capacity monitor signal.
    pub local_available: AtomicBool,
    /// Optional attested relay.
    pub remote_relay: Option<Arc<AttestedInferenceRelay>>,
    /// Trusted challenge provider.
    pub placement_source: Option<Arc<dyn PlacementSource>>,
}
impl InferenceRouter {
    /// Return the relay fence for shared dispatch control.
    pub fn containment_fence(&self) -> Option<Arc<neuronedge_os_egress::ContainmentFence>> {
        self.remote_relay.as_ref().map(|r| r.containment_fence())
    }
    /// Start with local capacity enabled when a model is present.
    pub fn new(
        local: Option<Arc<LocalInferenceEngine>>,
        remote_relay: Option<Arc<AttestedInferenceRelay>>,
        placement_source: Option<Arc<dyn PlacementSource>>,
    ) -> Self {
        Self {
            local_available: AtomicBool::new(local.is_some()),
            local,
            remote_relay,
            placement_source,
        }
    }
    /// Route one authenticated request without exposing its prompt to placement.
    #[allow(clippy::too_many_arguments)]
    pub async fn infer(
        &self,
        t: &TenantId,
        caller_uid: u32,
        s: &SessionId,
        class: DataClass,
        prompt: &str,
        count: u32,
        close: bool,
    ) -> Result<InferPayload, DaemonError> {
        self.infer_for_task(None, None, t, caller_uid, s, class, prompt, count, close)
            .await
    }
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn infer_for_task(
        &self,
        task: Option<&neuronedge_os_types::TaskId>,
        fence: Option<Arc<neuronedge_os_egress::ContainmentFence>>,
        t: &TenantId,
        caller_uid: u32,
        s: &SessionId,
        class: DataClass,
        prompt: &str,
        count: u32,
        close: bool,
    ) -> Result<InferPayload, DaemonError> {
        if let Some(local) = self
            .local
            .as_ref()
            .filter(|_| self.local_available.load(Ordering::Acquire))
        {
            let (l, t, s, p) = (
                local.clone(),
                t.clone(),
                s.clone(),
                Zeroizing::new(prompt.to_owned()),
            );
            let cancel = CancelOnDrop(Arc::new(AtomicBool::new(false)));
            let flag = cancel.0.clone();
            let task = task.cloned();
            return tokio::task::spawn_blocking(move || {
                l.infer_checked(&t, caller_uid, &s, &p, count, close, &flag, || {
                    fence
                        .as_ref()
                        .is_some_and(|f| f.is_fenced(&t, task.as_ref(), Some(&s)))
                })
            })
            .await
            .map_err(|_| Denied)?;
        }
        // A route change ends the local context. Never retain stale history
        // after a denial or resume it after a remote turn.
        if let Some(l) = &self.local {
            let (l, t, s) = (l.clone(), t.clone(), s.clone());
            tokio::task::spawn_blocking(move || l.wipe_session(&t, caller_uid, &s))
                .await
                .map_err(|_| Denied)?;
        }
        if !class.allows_remote_egress() || !valid(prompt, count) {
            return Err(Denied);
        }
        let relay = self.remote_relay.as_ref().ok_or(Denied)?;
        let (placement_input, evidence) = self
            .placement_source
            .as_ref()
            .ok_or(Denied)?
            .placement(t, s, class)
            .await?;
        let response = relay
            .send_fenced(
                &RemoteInferenceRequest {
                    tenant_id: t.clone(),
                    session_id: s.clone(),
                    data_class: class,
                    placement_input,
                    prompt: Zeroizing::new(prompt.to_owned()),
                    max_new_tokens: count,
                    target_endpoint_id: None,
                },
                &evidence,
                task,
            )
            .await
            .map_err(|error| match error {
                neuronedge_os_egress::EgressError::OutcomeUnknownAfterSend => {
                    DaemonError::OutcomeUnknownAfterSend
                }
                _ => Denied,
            })?;
        Ok(InferPayload {
            output_text: response.output_text,
            tokens_generated: response.tokens_generated,
            endpoint_id: Some(response.endpoint_id),
            ttft_ms: None,
            decode_tok_per_sec: None,
        })
    }
}

#[test]
#[allow(clippy::unwrap_used)]
fn poisoned_idle_entry_releases_its_quota() {
    let engine = crate::tests::test_engine(LocalInferenceConfig {
        max_sessions: 1,
        ..Default::default()
    });
    let tenant = TenantId::parse(&format!("ten_{:032x}", 1)).unwrap();
    let key = |n| {
        (
            tenant.clone(),
            1,
            SessionId::parse(&format!("sess_{n:032x}")).unwrap(),
        )
    };
    let slot = engine.session(&key(1)).unwrap();
    // resume_unwind poisons the lock without firing the global panic hook.
    let _ = std::panic::catch_unwind(move || {
        let _guard = slot.lock().unwrap();
        std::panic::resume_unwind(Box::new(()))
    });
    assert!(engine.session(&key(2)).is_ok());
    assert_eq!(engine.active_sessions.load(Ordering::Acquire), 1);
}

#[test]
#[allow(clippy::unwrap_used)]
fn admin_drain_accepts_worker_zeroization() {
    let engine = crate::tests::test_engine(Default::default());
    let t = TenantId::parse(&format!("ten_{:032x}", 1)).unwrap();
    let s = SessionId::parse(&format!("sess_{:032x}", 1)).unwrap();
    engine
        .infer(&t, 1, &s, "Hello", 1, false, &false.into())
        .unwrap();
    let key = (t.clone(), 1, s.clone());
    let slot = engine.session(&key).unwrap();
    let mut worker = slot.lock().unwrap();
    std::thread::scope(|scope| {
        let drain = scope.spawn(|| engine.drain_for_admin(&t, &s));
        let deadline = Instant::now() + Duration::from_secs(2);
        while Arc::strong_count(&slot) < 3 {
            assert!(Instant::now() < deadline);
            std::thread::yield_now();
        }
        assert!(engine.retire(&key, &mut worker));
        drop(worker);
        assert!(drain.join().unwrap());
    });
}
