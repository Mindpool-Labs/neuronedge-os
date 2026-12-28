//! Session-scoped credential storage.
use crate::{
    BrokerClock, CredentialSlot,
    EgressError::{self, CredentialDenied},
    SystemClock,
};
use neuronedge_os_crypto_traits::{Csprng, SecretBytes};
use neuronedge_os_policy::CredentialScope;
use neuronedge_os_types::{GrantId, SecretRef, SessionId, TenantId, TimestampMs};
use std::{
    collections::BTreeMap,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Mutex, Once, OnceLock, Weak,
    },
};
use subtle::{ConditionallySelectable, ConstantTimeEq};
use zeroize::{Zeroize, Zeroizing};
type Shared = Arc<RegisteredSecret>;

/// Secret storage with deferred erasure for locks held during a panic.
#[derive(Debug)]
pub struct RegisteredSecret {
    bytes: Mutex<SecretBytes>,
    wiped: AtomicBool,
}
pub(crate) struct Guard<'a> {
    // Fields drop in order. The second check closes the race with a wipe
    // request arriving while the first field is still locked.
    bytes: std::sync::MutexGuard<'a, SecretBytes>,
    _after: AfterUnlock<'a>,
}
struct AfterUnlock<'a>(&'a RegisteredSecret);
impl Drop for AfterUnlock<'_> {
    fn drop(&mut self) {
        if self.0.wiped.load(Ordering::SeqCst) {
            self.0.erase_if_available()
        }
    }
}
impl std::ops::Deref for Guard<'_> {
    type Target = SecretBytes;
    fn deref(&self) -> &Self::Target {
        &self.bytes
    }
}
impl RegisteredSecret {
    pub(crate) fn lock(&self) -> Result<Guard<'_>, EgressError> {
        let mut bytes = self.bytes.lock().unwrap_or_else(|e| e.into_inner());
        if self.wiped.load(Ordering::SeqCst) {
            bytes.zeroize()
        }
        Ok(Guard {
            bytes,
            _after: AfterUnlock(self),
        })
    }
    #[cfg(test)]
    pub(crate) fn storage_empty(&self) -> bool {
        self.bytes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_empty()
    }
    fn erase_if_available(&self) {
        use std::sync::TryLockError;
        match self.bytes.try_lock() {
            Ok(mut b) => b.zeroize(),
            Err(TryLockError::Poisoned(e)) => e.into_inner().zeroize(),
            Err(TryLockError::WouldBlock) => {}
        }
    }
    fn wipe(&self) {
        self.wiped.store(true, Ordering::SeqCst);
        self.erase_if_available();
    }
    fn revoke(&self) {
        self.wiped.store(true, Ordering::SeqCst);
        self.bytes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .zeroize();
    }
}

type Session = (TenantId, SessionId);

/// Process-wide weak references. Dropping the last owner also erases the bytes.
#[derive(Debug, Default)]
pub struct SecretRegistry(Mutex<Vec<Weak<RegisteredSecret>>>);
impl SecretRegistry {
    /// Registry shared by all vaults.
    pub fn global() -> &'static Self {
        static REG: OnceLock<SecretRegistry> = OnceLock::new();
        REG.get_or_init(Self::default)
    }
    /// Track a live credential without extending its lifetime.
    pub fn register(&self, secret: SecretBytes) -> Arc<RegisteredSecret> {
        let s = Arc::new(RegisteredSecret {
            bytes: Mutex::new(secret),
            wiped: AtomicBool::new(false),
        });
        let mut list = self.0.lock().unwrap_or_else(|e| e.into_inner());
        list.retain(|w| w.strong_count() != 0);
        list.push(Arc::downgrade(&s));
        s
    }
    /// Erase all live credentials.
    pub fn wipe_all(&self) {
        let list = self.0.lock().unwrap_or_else(|e| e.into_inner()).clone();
        for s in list.iter().filter_map(Weak::upgrade) {
            s.wipe();
        }
    }
    /// Install once during startup. Avoid waiting on locks held by the panicking thread.
    pub fn install_panic_wipe_hook() {
        static ONCE: Once = Once::new();
        ONCE.call_once(|| {
            let previous = std::panic::take_hook();
            std::panic::set_hook(Box::new(move |info| {
                Self::global().wipe_all();
                previous(info)
            }));
        });
    }
}
impl Drop for SecretRegistry {
    fn drop(&mut self) {
        self.wipe_all()
    }
}
/// Complete binding established at issuance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretBindingMeta {
    /// Authorized tenant.
    pub tenant_id: TenantId,
    /// Authorized session.
    pub session_id: SessionId,
    /// Authorizing grant.
    pub grant_id: GrantId,
    /// Connector identifier.
    pub connector_id: String,
    /// Named operation.
    pub operation_name: String,
    /// Reserved header.
    pub credential_slot: CredentialSlot,
    /// Consumption rule.
    pub credential_scope: CredentialScope,
    /// Rotation version.
    pub credential_version: u64,
    /// Exclusive deadline.
    pub expires_at_ms: TimestampMs,
}
/// Required call attributes. Expiration comes from the issued binding.
#[derive(Debug, Clone)]
pub struct CallScope {
    /// Authorized tenant.
    pub tenant_id: TenantId,
    /// Authorized session.
    pub session_id: SessionId,
    /// Authorizing grant.
    pub grant_id: GrantId,
    /// Connector identifier.
    pub connector_id: String,
    /// Named operation.
    pub operation_name: String,
    /// Reserved header.
    pub credential_slot: CredentialSlot,
    /// Consumption rule.
    pub credential_scope: CredentialScope,
    /// Rotation version.
    pub credential_version: u64,
}
#[derive(Debug)]
struct Binding {
    key: SecretRef,
    meta: SecretBindingMeta,
    bytes: Shared,
    consumed: bool,
}
/// Opaque reference to registered bytes, invalidated by revocation.
#[derive(Debug)]
pub struct ZeroizedLease(pub(crate) Shared);
#[derive(Debug, Default)]
struct State {
    entries: Vec<Binding>,
    failures: BTreeMap<Session, u8>,
}
impl State {
    fn sweep(&mut self, now: TimestampMs) {
        self.entries.retain(|b| {
            if b.meta.expires_at_ms <= now || (b.consumed && Arc::strong_count(&b.bytes) == 1) {
                b.bytes.wipe();
                false
            } else {
                true
            }
        });
        self.failures.retain(|(t, s), _| {
            self.entries
                .iter()
                .any(|b| &b.meta.tenant_id == t && &b.meta.session_id == s)
        });
    }
}
/// Serialized lookup and consumption. Revoke sessions at teardown.
#[derive(Debug)]
pub struct SecretVault {
    pub(crate) clock: Arc<dyn BrokerClock>,
    state: Mutex<State>,
    lookups: AtomicUsize,
}
impl Default for SecretVault {
    fn default() -> Self {
        Self {
            clock: Arc::new(SystemClock),
            state: Mutex::default(),
            lookups: AtomicUsize::default(),
        }
    }
}
impl SecretVault {
    /// Number of resolution attempts.
    pub fn lookup_count(&self) -> usize {
        self.lookups.load(Ordering::Relaxed)
    }
    /// Issue a live credential only after verified host confinement.
    pub fn issue_live_placeholder(
        &self,
        confinement: &neuronedge_os_sandbox::ConfinementReport,
        meta: SecretBindingMeta,
        secret: SecretBytes,
        csprng: &dyn Csprng,
    ) -> Result<SecretRef, EgressError> {
        if !confinement.live_credentials_permitted() {
            return Err(EgressError::LiveCredentialsNotPermitted);
        }
        self.issue(meta, secret, csprng)
    }
    /// Issue a fixed, public test value for uncredentialed preview.
    /// This entry point cannot import caller-supplied credential bytes.
    pub fn issue_synthetic_placeholder(
        &self,
        meta: SecretBindingMeta,
        csprng: &dyn Csprng,
    ) -> Result<SecretRef, EgressError> {
        self.issue(
            meta,
            SecretBytes::new(b"NE_SYNTHETIC_PREVIEW".to_vec()),
            csprng,
        )
    }
    #[cfg(test)]
    pub(crate) fn issue_fixture(
        &self,
        meta: SecretBindingMeta,
        secret: SecretBytes,
        csprng: &dyn Csprng,
    ) -> Result<SecretRef, EgressError> {
        self.issue(meta, secret, csprng)
    }
    #[cfg(test)]
    pub(crate) fn counts(&self) -> Result<(usize, usize), EgressError> {
        let state = self.state.lock().map_err(|_| CredentialDenied)?;
        Ok((state.entries.len(), state.failures.len()))
    }
    fn issue(
        &self,
        meta: SecretBindingMeta,
        secret: SecretBytes,
        csprng: &dyn Csprng,
    ) -> Result<SecretRef, EgressError> {
        if !meta.credential_slot.valid()
            || meta.credential_scope == CredentialScope::None
            || meta.credential_version == 0
            || secret.is_empty()
            || secret.len() > 4096
            || !secret.as_slice().iter().all(u8::is_ascii_graphic)
        {
            return Err(CredentialDenied);
        }
        let mut random = Zeroizing::new([0u8; 32]);
        csprng
            .fill_bytes(&mut *random)
            .map_err(|_| CredentialDenied)?;
        let mut text = Zeroizing::new(String::with_capacity(78));
        text.push_str("NE_SECRET_REF_");
        for b in random.iter() {
            use std::fmt::Write;
            write!(&mut *text, "{b:02x}").map_err(|_| CredentialDenied)?;
        }
        let key = SecretRef::parse(&text).map_err(|_| CredentialDenied)?;
        let mut state = self.state.lock().map_err(|_| CredentialDenied)?;
        let now = self.clock.now_ms()?;
        state.sweep(now);
        if now >= meta.expires_at_ms
            || state
                .entries
                .iter()
                .filter(|b| {
                    b.meta.tenant_id == meta.tenant_id && b.meta.session_id == meta.session_id
                })
                .count()
                >= 256
            || state.entries.iter().any(|b| b.key == key)
        {
            return Err(CredentialDenied);
        }
        SecretRegistry::install_panic_wipe_hook();
        let bytes = SecretRegistry::global().register(secret);
        state.entries.push(Binding {
            key: key.clone(),
            meta,
            bytes,
            consumed: false,
        });
        Ok(key)
    }
    /// Revoke even outstanding leases.
    pub fn revoke_session(&self, t: &TenantId, s: &SessionId) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Ok(now) = self.clock.now_ms() {
            state.sweep(now);
        }
        state.entries.retain(|b| {
            if &b.meta.tenant_id == t && &b.meta.session_id == s {
                b.bytes.revoke();
                false
            } else {
                true
            }
        });
        state.failures.remove(&(t.clone(), s.clone()));
    }
    /// Check every padded handle before examining the selected binding.
    pub(crate) fn resolve_for_call(
        &self,
        key: &SecretRef,
        c: &CallScope,
        now: TimestampMs,
    ) -> Result<ZeroizedLease, EgressError> {
        self.lookups.fetch_add(1, Ordering::Relaxed);
        let mut state = self.state.lock().map_err(|_| CredentialDenied)?;
        state.sweep(now);
        let session = (c.tenant_id.clone(), c.session_id.clone());
        if state.failures.get(&session).copied().unwrap_or_default() >= 5 {
            return Err(CredentialDenied);
        }
        let mut index = u64::MAX;
        for (i, b) in state.entries.iter().enumerate() {
            index = u64::conditional_select(&index, &(i as u64), b.key.ct_eq(key));
        }
        if let Some(b) = state.entries.get_mut(index as usize) {
            let m = &b.meta;
            if !b.consumed
                && m.tenant_id == c.tenant_id
                && m.session_id == c.session_id
                && m.grant_id == c.grant_id
                && m.connector_id == c.connector_id
                && m.operation_name == c.operation_name
                && m.credential_slot == c.credential_slot
                && m.credential_scope == c.credential_scope
                && m.credential_version == c.credential_version
                && now < m.expires_at_ms
                && !b.bytes.lock().map_err(|_| CredentialDenied)?.is_empty()
            {
                // Retain the scrub target while leases are alive, but never reissue a consumed lease.
                b.consumed = m.credential_scope == CredentialScope::SingleUseOperationScoped;
                return Ok(ZeroizedLease(b.bytes.clone()));
            }
        }
        if state
            .entries
            .iter()
            .any(|b| b.meta.tenant_id == c.tenant_id && b.meta.session_id == c.session_id)
        {
            *state.failures.entry(session).or_default() += 1;
        }
        Err(CredentialDenied)
    }
    pub(crate) fn session_secrets(
        &self,
        t: &TenantId,
        s: &SessionId,
    ) -> Result<Vec<Shared>, EgressError> {
        let mut state = self.state.lock().map_err(|_| CredentialDenied)?;
        state.sweep(self.clock.now_ms()?);
        Ok(state
            .entries
            .iter()
            .filter(|b| &b.meta.tenant_id == t && &b.meta.session_id == s)
            .map(|b| b.bytes.clone())
            .collect())
    }
}
impl Drop for SecretVault {
    fn drop(&mut self) {
        for b in &self
            .state
            .get_mut()
            .unwrap_or_else(|e| e.into_inner())
            .entries
        {
            b.bytes.revoke();
        }
    }
}
