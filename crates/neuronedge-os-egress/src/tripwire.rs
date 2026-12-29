//! Session placeholder detection and workspace retention.
use crate::{
    scrubber::{finders, DecodeBudget},
    ContainmentFence,
    EgressError::{self, *},
    RegisteredSecret, SecretScrubber, TransformClass,
};
use neuronedge_os_crypto_fips::{FipsCsprng, FipsHasher};
use neuronedge_os_crypto_traits::{Csprng, Hasher};
use neuronedge_os_types::{
    DefensePolicyV1, SessionId, TaskId, TenantId, TimestampMs, WorkspaceStorageId,
};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, VecDeque},
    fmt::{self, Write},
    sync::{Arc, RwLock, Weak},
};
use zeroize::Zeroizing;

/// Maximum number of live and retired references in one workspace.
pub const MAX_WORKSPACE_FINGERPRINTS: usize = 1_024;
/// Minimum consecutive hexadecimal body digits needed for a match.
pub const HEX_FRAGMENT_MIN_LEN: usize = 16;
/// Aggregate input limit for a single dispatch.
pub const MAX_SCAN_BYTES: usize = 16 * 1024 * 1024;
const MAX_UNBOUND: usize = 1_024;
const MAX_FRAGMENT_HASH_BUDGET: usize = 262_144;

type Fingerprint = [u8; 16];

/// Content-free evidence for a blocked dispatch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TripwireMatch {
    /// Keyed reference label.
    pub placeholder_id: String,
    /// True for a live decoy. Retired records omit this flag.
    pub is_decoy: bool,
    /// Observed representation.
    pub transform: TransformClass,
    /// Destination label.
    pub connector_id: String,
    /// Session that received the reference.
    pub origin_session_id: SessionId,
    /// Original storage scope, if any.
    pub workspace_storage_id: Option<WorkspaceStorageId>,
}
/// Classification before applying containment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TripwireOutcome {
    /// No reference was found.
    Clean,
    /// The sender exposed its own active reference.
    OwnLiveMatch(TripwireMatch),
    /// The sender encountered another session's reference or a retired one.
    ForeignOrRetiredMatch(TripwireMatch),
}
/// Source of trusted tenant controls.
pub trait DefensePolicyLookup: Send + Sync + fmt::Debug {
    /// Read current tenant controls.
    fn policy_for_tenant(&self, tenant_id: &TenantId) -> DefensePolicyV1;
}
/// Enable checks on both dispatch paths.
#[derive(Debug, Default)]
pub struct StrictDefaultDefensePolicy;
impl DefensePolicyLookup for StrictDefaultDefensePolicy {
    fn policy_for_tenant(&self, _: &TenantId) -> DefensePolicyV1 {
        DefensePolicyV1::strict_default()
    }
}
/// Receives metadata only, after the containment decision.
pub trait TripwireObserver: Send + Sync + fmt::Debug {
    /// Record a host-observed signal before returning or admitting a send.
    fn on_friction(
        &self,
        _tenant: &TenantId,
        _task: Option<&TaskId>,
        _session: &SessionId,
        _signal: neuronedge_os_types::FrictionSignalKind,
    ) -> Result<(), EgressError> {
        Ok(())
    }
    /// The sender is fenced.
    fn on_own_live_match(
        &self,
        tenant_id: &TenantId,
        task_id: Option<&TaskId>,
        session_id: &SessionId,
        hit: &TripwireMatch,
    );
    /// The request was blocked without fencing the sender.
    fn on_foreign_or_retired_match(
        &self,
        tenant_id: &TenantId,
        task_id: Option<&TaskId>,
        session_id: &SessionId,
        hit: &TripwireMatch,
    );
}
/// Discard notifications.
#[derive(Debug, Default)]
pub struct NoopTripwireObserver;
impl TripwireObserver for NoopTripwireObserver {
    fn on_own_live_match(
        &self,
        _: &TenantId,
        _: Option<&TaskId>,
        _: &SessionId,
        _: &TripwireMatch,
    ) {
    }
    fn on_foreign_or_retired_match(
        &self,
        _: &TenantId,
        _: Option<&TaskId>,
        _: &SessionId,
        _: &TripwireMatch,
    ) {
    }
}

struct Live {
    full_value: Zeroizing<Vec<u8>>,
    body_hex: Zeroizing<Vec<u8>>,
    is_decoy: bool,
    secret: Option<(Weak<RegisteredSecret>, TimestampMs)>,
}
#[derive(Clone)]
struct Entry {
    placeholder_id: String,
    owner: SessionId,
    workspace: Option<WorkspaceStorageId>,
    fragment_hashes: Arc<[Fingerprint]>,
    active: bool,
    is_decoy: bool,
}
pub(crate) struct Prepared {
    entry: Entry,
    live: Live,
}
#[derive(Default, Clone)]
struct Index {
    entries: HashMap<usize, Entry>,
    fragments: HashMap<Fingerprint, Vec<usize>>,
}
#[derive(Default)]
struct Table {
    aliases: HashMap<SessionId, SessionId>,
    index: Arc<Index>,
    live: HashMap<SessionId, BTreeMap<usize, Live>>,
    counts: HashMap<WorkspaceStorageId, usize>,
    bindings: HashMap<SessionId, BTreeSet<WorkspaceStorageId>>,
    next: usize,
    unbound: usize,
    retired: VecDeque<usize>,
}
impl Table {
    fn retire(&mut self, s: &SessionId, mut matches: impl FnMut(&Live) -> bool) {
        let Some(entries) = self.live.get_mut(s) else {
            return;
        };
        entries.retain(|id, live| {
            if !matches(live) {
                return true;
            }
            let index = Arc::make_mut(&mut self.index);
            let Some(e) = index.entries.get_mut(id) else {
                return false;
            };
            e.active = false;
            e.is_decoy = false;
            if e.workspace.is_none() {
                self.unbound -= 1;
                self.retired.push_back(*id);
                if self.retired.len() > MAX_UNBOUND {
                    if let Some(old) = self
                        .retired
                        .pop_front()
                        .and_then(|id| index.entries.remove(&id).map(|e| (id, e)))
                    {
                        for h in old.1.fragment_hashes.iter() {
                            if let Some(ids) = index.fragments.get_mut(h) {
                                ids.retain(|i| *i != old.0);
                                if ids.is_empty() {
                                    index.fragments.remove(h);
                                }
                            }
                        }
                    }
                }
            }
            false
        });
        if entries.is_empty() {
            self.live.remove(s);
        }
    }
}
/// Shared detector. Retirement drops the entire live record under the write lock.
pub struct PlaceholderTripwire {
    key: Option<Zeroizing<[u8; 32]>>,
    table: RwLock<HashMap<TenantId, Table>>,
}
impl fmt::Debug for PlaceholderTripwire {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PlaceholderTripwire")
            .finish_non_exhaustive()
    }
}
impl Default for PlaceholderTripwire {
    fn default() -> Self {
        // A failed entropy source must never install a predictable key.
        Self::new(&FipsCsprng).unwrap_or_else(|_| Self {
            key: None,
            table: RwLock::default(),
        })
    }
}
impl PlaceholderTripwire {
    /// Create an independent fingerprint namespace.
    pub fn new(csprng: &dyn Csprng) -> Result<Self, EgressError> {
        let mut key = Zeroizing::new([0; 32]);
        csprng.fill_bytes(&mut *key).map_err(|_| CredentialDenied)?;
        Ok(Self {
            key: Some(key),
            table: RwLock::default(),
        })
    }
    /// Associate both session names within one tenant until clean close.
    pub fn link_session_alias(
        &self,
        t: &TenantId,
        real: &SessionId,
        task: &TaskId,
    ) -> Result<(), EgressError> {
        let suffix = task.as_str().strip_prefix("task_").ok_or(RequestDenied)?;
        let alias = SessionId::parse(&format!("sess_{suffix}")).map_err(|_| RequestDenied)?;
        let mut tables = self.table.write().map_err(|_| CredentialDenied)?;
        let links = &mut tables.entry(t.clone()).or_default().aliases;
        if links.get(real).is_some_and(|id| id != &alias)
            || links.get(&alias).is_some_and(|id| id != real)
        {
            return Err(RequestDenied);
        }
        links.insert(real.clone(), alias.clone());
        links.insert(alias, real.clone());
        Ok(())
    }
    /// Remove both directions of a session link.
    pub fn unlink_session_alias(&self, t: &TenantId, s: &SessionId) {
        if let Some(table) = self
            .table
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .get_mut(t)
        {
            if let Some(other) = table.aliases.remove(s) {
                table.aliases.remove(&other);
            }
        }
    }
    pub(crate) fn linked_session(&self, t: &TenantId, s: &SessionId) -> Option<SessionId> {
        self.table
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(t)?
            .aliases
            .get(s)
            .cloned()
    }
    /// Attach storage before issuing references or dispatching requests.
    pub fn bind_session_workspace(&self, t: &TenantId, s: &SessionId, w: WorkspaceStorageId) {
        self.table
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .entry(t.clone())
            .or_default()
            .bindings
            .entry(s.clone())
            .or_default()
            .insert(w);
    }
    /// Detach storage without deleting retained fingerprints.
    pub fn unbind_session_workspace(&self, t: &TenantId, s: &SessionId) {
        if let Some(table) = self
            .table
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .get_mut(t)
        {
            table.bindings.remove(s);
        }
    }
    fn fingerprint(key: &[u8; 32], window: &[u8]) -> Fingerprint {
        let mut input = Zeroizing::new([0; 32 + 1 + HEX_FRAGMENT_MIN_LEN]);
        input[..32].copy_from_slice(key);
        input[32] = b'f';
        input[33..].copy_from_slice(window);
        input[33..].make_ascii_lowercase();
        let mut hash = [0; 16];
        hash.copy_from_slice(&FipsHasher.sha256(&input[..])[..16]);
        hash
    }
    pub(crate) fn prepare(
        &self,
        s: &SessionId,
        w: Option<WorkspaceStorageId>,
        value: &str,
        secret: Option<(Weak<RegisteredSecret>, TimestampMs)>,
    ) -> Result<Prepared, EgressError> {
        let key = self.key.as_ref().ok_or(CredentialDenied)?;
        let is_decoy = value.starts_with("NE_DECOY_REF_");
        let body = value
            .strip_prefix("NE_SECRET_REF_")
            .or_else(|| value.strip_prefix("NE_DECOY_REF_"))
            .filter(|v| v.len() == 64 && v.bytes().all(|b| b.is_ascii_hexdigit()))
            .ok_or(CredentialDenied)?;
        let mut input = Zeroizing::new(Vec::with_capacity(33 + value.len()));
        input.extend_from_slice(&key[..]);
        input.push(b'i');
        input.extend_from_slice(value.as_bytes());
        let mut placeholder_id = String::from("ph_");
        for b in &FipsHasher.sha256(&input)[..8] {
            write!(placeholder_id, "{b:02x}").map_err(|_| CredentialDenied)?;
        }
        let body_hex = Zeroizing::new(body.as_bytes().to_ascii_lowercase());
        let entry = Entry {
            placeholder_id,
            owner: s.clone(),
            workspace: w,
            active: true,
            is_decoy,
            fragment_hashes: body_hex
                .windows(HEX_FRAGMENT_MIN_LEN)
                .map(|w| Self::fingerprint(key, w))
                .collect(),
        };
        Ok(Prepared {
            entry,
            live: Live {
                full_value: Zeroizing::new(value.as_bytes().to_vec()),
                body_hex,
                is_decoy,
                secret,
            },
        })
    }
    pub(crate) fn register(&self, t: &TenantId, prepared: Prepared) -> Result<(), EgressError> {
        let Prepared { entry, live } = prepared;
        let mut tables = self.table.write().map_err(|_| CredentialDenied)?;
        let table = tables.entry(t.clone()).or_default();
        let id = table.next;
        let next = id.checked_add(1).ok_or(CredentialDenied)?;
        if let Some(w) = &entry.workspace {
            let count = table.counts.entry(w.clone()).or_default();
            if *count >= MAX_WORKSPACE_FINGERPRINTS {
                return Err(CredentialDenied);
            }
            *count += 1;
            table
                .bindings
                .entry(entry.owner.clone())
                .or_default()
                .insert(w.clone());
        } else {
            if table.unbound >= MAX_UNBOUND {
                return Err(CredentialDenied);
            }
            table.unbound += 1;
        }
        table.next = next;
        let index = Arc::make_mut(&mut table.index);
        for h in entry.fragment_hashes.iter() {
            let ids = index.fragments.entry(*h).or_default();
            if ids.last() != Some(&id) {
                ids.push(id)
            }
        }
        table
            .live
            .entry(entry.owner.clone())
            .or_default()
            .insert(id, live);
        index.entries.insert(id, entry);
        Ok(())
    }
    /// Issue a random decoy with no associated credential.
    pub fn issue_decoy_placeholder(
        &self,
        t: &TenantId,
        s: &SessionId,
        w: Option<WorkspaceStorageId>,
        csprng: &dyn Csprng,
    ) -> Result<Zeroizing<String>, EgressError> {
        let mut bytes = Zeroizing::new([0; 32]);
        csprng
            .fill_bytes(&mut *bytes)
            .map_err(|_| CredentialDenied)?;
        let mut value = Zeroizing::new(String::with_capacity(77));
        value.push_str("NE_DECOY_REF_");
        for b in bytes.iter() {
            write!(value, "{b:02x}").map_err(|_| CredentialDenied)?;
        }
        self.register(t, self.prepare(s, w, &value, None)?)?;
        Ok(value)
    }
    // The relay has no vault. Apply its trusted clock before deciding whether
    // an expired reference warrants containment.
    pub(crate) fn retire_expired(
        &self,
        t: &TenantId,
        s: &SessionId,
        now: TimestampMs,
    ) -> Result<(), EgressError> {
        if let Some(table) = self.table.write().map_err(|_| CredentialDenied)?.get_mut(t) {
            let expired = |l: &Live| {
                l.secret
                    .as_ref()
                    .is_some_and(|(_, expires)| *expires <= now)
            };
            table.retire(s, expired);
            if let Some(other) = table.aliases.get(s).cloned() {
                table.retire(&other, expired);
            }
        }
        Ok(())
    }
    /// Erase one active reference and preserve its fingerprints.
    pub fn retire_placeholder(&self, t: &TenantId, s: &SessionId, value: &str) {
        if let Some(table) = self
            .table
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .get_mut(t)
        {
            table.retire(s, |l| l.full_value.as_slice() == value.as_bytes());
        }
    }
    pub(crate) fn has_decoy(&self, t: &TenantId, s: &SessionId) -> bool {
        self.table
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(t)
            .and_then(|table| table.live.get(s))
            .is_some_and(|entries| entries.values().any(|l| l.is_decoy))
    }
    pub(crate) fn retire_decoys(&self, t: &TenantId, s: &SessionId) {
        if let Some(table) = self
            .table
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .get_mut(t)
        {
            table.retire(s, |l| l.is_decoy);
        }
    }
    /// Erase all active references and detach storage.
    pub fn retire_session(&self, t: &TenantId, s: &SessionId) {
        if let Some(table) = self
            .table
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .get_mut(t)
        {
            table.retire(s, |_| true);
            table.bindings.remove(s);
        }
    }
    #[cfg(test)]
    pub(crate) fn plaintext_sizes(&self, t: &TenantId, s: &SessionId) -> Vec<(usize, usize)> {
        self.table
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(t)
            .and_then(|table| table.live.get(s))
            .into_iter()
            .flat_map(|entries| entries.values())
            .map(|l| (l.full_value.len(), l.body_hex.len()))
            .collect()
    }
    /// Inspect all fields. A foreign hit is provisional until every field has
    /// been checked for active references of this sender.
    pub fn scan_outbound(
        &self,
        t: &TenantId,
        s: &SessionId,
        w: Option<&WorkspaceStorageId>,
        connector: &str,
        slices: &[&[u8]],
    ) -> Result<TripwireOutcome, EgressError> {
        self.scan(t, s, w, connector, slices, &[])
    }
    fn scan(
        &self,
        t: &TenantId,
        s: &SessionId,
        w: Option<&WorkspaceStorageId>,
        connector: &str,
        slices: &[&[u8]],
        secrets: &[&[u8]],
    ) -> Result<TripwireOutcome, EgressError> {
        slices.iter().try_fold(MAX_SCAN_BYTES, |left, v| {
            left.checked_sub(v.len()).ok_or(RequestDenied)
        })?;
        let key = self.key.as_ref().ok_or(CredentialDenied)?;
        // Only immutable fingerprints and metadata survive the read guard.
        let (index, bound, linked) = {
            let tables = self.table.read().map_err(|_| CredentialDenied)?;
            tables
                .get(t)
                .map(|table| {
                    (
                        table.index.clone(),
                        table.bindings.get(s).cloned().unwrap_or_default(),
                        table.aliases.get(s).cloned(),
                    )
                })
                .unwrap_or_default()
        };
        if index.entries.is_empty() && secrets.is_empty() {
            return Ok(TripwireOutcome::Clean);
        }
        let finders = finders(secrets);
        let min = finders
            .iter()
            .map(|f| f.needle().len())
            .fold(HEX_FRAGMENT_MIN_LEN, usize::min);
        let mut echo = false;
        let mut foreign = None;
        let mut budget = DecodeBudget::default();
        let mut remaining = MAX_FRAGMENT_HASH_BUDGET;
        let mut hash = |window: &[u8]| {
            remaining = remaining.checked_sub(1).ok_or(RequestDenied)?;
            Ok::<_, EgressError>(Self::fingerprint(key, window))
        };
        for data in slices {
            let mut own = None;
            budget.views(data, false, min, finders.len() + 1, |view| {
                echo |= finders.iter().any(|f| f.find(view.bytes).is_some());
                if index.entries.is_empty() {
                    return Ok(false);
                }
                for run in view.bytes.split(|b| !b.is_ascii_hexdigit()) {
                    for (i, window) in run.windows(HEX_FRAGMENT_MIN_LEN).enumerate() {
                        let fingerprint = hash(window)?;
                        let Some(ids) = index.fragments.get(&fingerprint) else {
                            continue;
                        };
                        for id in ids {
                            let e = &index.entries[id];
                            let owned = &e.owner == s || linked.as_ref() == Some(&e.owner);
                            let active = owned && e.active;
                            if !active
                                && (foreign.is_some()
                                    || (!owned
                                        && e.workspace.as_ref().is_some_and(|ws| {
                                            Some(ws) != w && !bound.contains(ws)
                                        })))
                            {
                                continue;
                            }
                            let mut full =
                                run.len() - i >= 64 && fingerprint == e.fragment_hashes[0];
                            if full {
                                for j in (HEX_FRAGMENT_MIN_LEN..64).step_by(HEX_FRAGMENT_MIN_LEN) {
                                    if hash(&run[i + j..i + j + HEX_FRAGMENT_MIN_LEN])?
                                        != e.fragment_hashes[j]
                                    {
                                        full = false;
                                        break;
                                    }
                                }
                            }
                            let hit = TripwireMatch {
                                placeholder_id: e.placeholder_id.clone(),
                                is_decoy: e.is_decoy,
                                transform: if full {
                                    view.class
                                } else {
                                    TransformClass::HexFragment16
                                },
                                connector_id: connector.to_owned(),
                                origin_session_id: e.owner.clone(),
                                workspace_storage_id: e.workspace.clone(),
                            };
                            if active {
                                own = Some(hit);
                                return Ok(true);
                            }
                            foreign = Some(hit);
                        }
                    }
                }
                Ok(false)
            })?;
            if let Some(hit) = own {
                return Ok(TripwireOutcome::OwnLiveMatch(hit));
            }
        }
        if let Some(hit) = foreign {
            Ok(TripwireOutcome::ForeignOrRetiredMatch(hit))
        } else if echo {
            Err(SecretEchoDetected)
        } else {
            Ok(TripwireOutcome::Clean)
        }
    }
    /// Redact live handles and vault bytes without changing containment.
    /// Supply the complete output, including any partial reads from the lane.
    pub fn scrub_lane_output(&self, t: &TenantId, s: &SessionId, data: &[u8]) -> (Vec<u8>, usize) {
        let mut targets = Vec::new();
        let mut secrets = Vec::new();
        {
            let tables = self.table.read().unwrap_or_else(|e| e.into_inner());
            if let Some(table) = tables.get(t) {
                for l in std::iter::once(s)
                    .chain(table.aliases.get(s))
                    .filter_map(|id| table.live.get(id))
                    .flat_map(|entries| entries.values())
                {
                    debug_assert_eq!(l.body_hex.len(), 64);
                    targets.push(l.full_value.clone());
                    if let Some(secret) = l.secret.as_ref().and_then(|(weak, _)| weak.upgrade()) {
                        secrets.push(secret)
                    }
                }
            }
        }
        for secret in secrets {
            if let Ok(guard) = secret.lock() {
                targets.push(Zeroizing::new(guard.as_slice().to_vec()));
            }
        }
        SecretScrubber::scrub_stream_output(
            data,
            &targets.iter().map(|v| v.as_slice()).collect::<Vec<_>>(),
        )
    }
}

#[derive(Debug)]
pub(crate) struct Checks {
    pub detector: Option<Arc<PlaceholderTripwire>>,
    pub policy: Arc<dyn DefensePolicyLookup>,
    pub observer: Arc<dyn TripwireObserver>,
}
impl Checks {
    pub(crate) fn entropy(
        &self,
        t: &TenantId,
        task: Option<&TaskId>,
        s: &SessionId,
        data: &[u8],
    ) -> Result<(), EgressError> {
        use neuronedge_os_types::{
            shannon_entropy_milli_bits, FrictionSignalKind, ENTROPY_HIGH_MILLI_BITS,
        };
        if (data.len() >= 128 && shannon_entropy_milli_bits(data) >= ENTROPY_HIGH_MILLI_BITS)
            || encoded_entropy(data)
        {
            self.observer
                .on_friction(t, task, s, FrictionSignalKind::EgressEntropySpike)?;
        }
        Ok(())
    }
    pub fn new(detector: Option<Arc<PlaceholderTripwire>>) -> Self {
        Self {
            detector,
            policy: Arc::new(StrictDefaultDefensePolicy),
            observer: Arc::new(NoopTripwireObserver),
        }
    }
    pub fn inspect(
        &self,
        fence: &ContainmentFence,
        t: &TenantId,
        s: &SessionId,
        task: Option<&TaskId>,
        connector: &str,
        fields: (&[&[u8]], &[&[u8]]),
    ) -> Result<(), EgressError> {
        let detector = self.detector.as_ref().ok_or(RequestDenied)?;
        match detector.scan(t, s, None, connector, fields.0, fields.1)? {
            TripwireOutcome::Clean => Ok(()),
            TripwireOutcome::OwnLiveMatch(hit) => {
                fence.fence_pair(t.clone(), task.cloned(), Some(s.clone()))?;
                self.observer.on_own_live_match(t, task, s, &hit);
                Err(PlaceholderTripwireTriggered)
            }
            TripwireOutcome::ForeignOrRetiredMatch(hit) => {
                self.observer.on_foreign_or_retired_match(t, task, s, &hit);
                Err(ForeignPlaceholderDetected)
            }
        }
    }
}

// Limit both token scanning and total decoder input. A 64-digit digest never qualifies.
fn encoded_entropy(data: &[u8]) -> bool {
    use base64::{
        engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE_NO_PAD},
        Engine,
    };
    use neuronedge_os_types::{shannon_entropy_milli_bits, ENTROPY_HIGH_MILLI_BITS};
    const SCAN: usize = 1024 * 1024;
    const DECODE: usize = 64 * 1024;
    let mut budget = DECODE;
    for token in data[..data.len().min(SCAN)]
        .split(|b| !b.is_ascii_alphanumeric() && !matches!(b, b'+' | b'/' | b'-' | b'_'))
    {
        if token.len() < 96 {
            continue;
        }
        if budget < 96 {
            break;
        }
        let token = &token[..token.len().min(budget)];
        budget -= token.len();
        let decoded = if token.len() % 2 == 0 && token.iter().all(u8::is_ascii_hexdigit) {
            let digit = |b: u8| {
                if b.is_ascii_digit() {
                    b - b'0'
                } else {
                    b.to_ascii_lowercase() - b'a' + 10
                }
            };
            token
                .as_chunks::<2>()
                .0
                .iter()
                .map(|p| digit(p[0]) << 4 | digit(p[1]))
                .collect()
        } else {
            let engine = if token.contains(&b'-') || token.contains(&b'_') {
                URL_SAFE_NO_PAD
            } else {
                STANDARD_NO_PAD
            };
            let Ok(bytes) = engine.decode(token) else {
                continue;
            };
            bytes
        };
        let decoded = Zeroizing::new(decoded);
        if decoded.len() >= 48 && shannon_entropy_milli_bits(&decoded) >= ENTROPY_HIGH_MILLI_BITS {
            return true;
        }
    }
    false
}
