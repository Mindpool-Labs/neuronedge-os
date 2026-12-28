//! The snapshot boundary owns no identity until both generation checks pass.
use crate::{
    policy_gate::Ledger,
    vault::{Handle, Keys},
    PvhError, VaultKeyBackend, VaultKeySlot,
};
use alloc::{
    format,
    string::String,
    sync::{Arc, Weak},
    vec,
};
use core::{fmt, time::Duration};
use neuronedge_os_crypto_nostd::{startup_self_test, tls::*, NoStdHasher};
use neuronedge_os_crypto_traits::{CryptoError, Csprng, Ed25519Signer, Hasher};
use neuronedge_os_hal::{
    clock::{RawClockSource, VerifiedClock},
    entropy::{RawEntropySource, SnapshotEntropyGate},
};
use rustls::{time_provider::TimeProvider, ServerConfig};
use rustls_pki_types::UnixTime;
use serde_json::{json, Value};

struct Wall<S>(Arc<VerifiedClock<S>>);
impl<S> fmt::Debug for Wall<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HAL clock")
    }
}
impl<S: RawClockSource + Send + Sync> TimeProvider for Wall<S> {
    fn current_time(&self) -> Option<UnixTime> {
        Some(UnixTime::since_unix_epoch(Duration::from_secs(
            self.0.unix_time_secs().ok()?,
        )))
    }
}
// The provider's static rustls adapters must never retain the secret DRBG state.
// Keep the permanent weak reference on a separate allocation so callers
// regain exclusive access to the HAL gate after a restore.
pub(crate) struct BootEntropy(Arc<SnapshotEntropyGate>);
impl Csprng for BootEntropy {
    fn fill_bytes(&self, out: &mut [u8]) -> Result<(), CryptoError> {
        self.0.fill_bytes(out)
    }
}
struct Random(Weak<BootEntropy>);
impl Csprng for Random {
    fn fill_bytes(&self, out: &mut [u8]) -> Result<(), CryptoError> {
        self.0
            .upgrade()
            .ok_or(CryptoError::RandomFailed)?
            .fill_bytes(out)
    }
}
/// Public boot evidence for the serial console.
pub type ProvisionedSummary = Value;
/// The only state eligible for a pre-provisioning snapshot is the default state.
#[derive(Default)]
pub struct ApplianceLifecycle {
    pub(crate) live: Option<Live>,
    generation: u64,
    stale: bool,
}
/// Path 1 appliance.
pub type PvhAppliance = ApplianceLifecycle;
impl fmt::Debug for ApplianceLifecycle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(if self.live.is_some() {
            "Provisioned"
        } else {
            "Unprovisioned"
        })
    }
}
/// Public verification keys fixed for this boot.
#[derive(Debug, Clone, Copy)]
pub struct Pins {
    /// RPC client.
    pub client: [u8; 32],
    /// Grant issuer.
    pub issuer: [u8; 32],
}
const LEAF_LIFETIME: u64 = 24 * 60 * 60;
const ROTATE_BEFORE: u64 = 300;

struct Leaf {
    signer: Arc<Handle>,
    dns: String,
}
impl Leaf {
    fn issue(
        &self,
        now: u64,
        rng: &dyn Csprng,
    ) -> Result<(rustls::sign::CertifiedKey, u64), PvhError> {
        let expires = now.checked_add(LEAF_LIFETIME).ok_or(PvhError::Binding)?;
        let mut serial = [0; 16];
        rng.fill_bytes(&mut serial)?;
        let cert = build_ephemeral_ed25519_cert(
            self.signer.as_ref(),
            &self.dns,
            now.checked_sub(60).ok_or(PvhError::Binding)?,
            expires,
            serial,
        )?;
        Ok((
            rustls::sign::CertifiedKey::new(vec![cert], self.signer.clone()),
            expires,
        ))
    }
}
pub(crate) struct Live {
    leaf: Leaf,
    cert_expires_at_unix: u64,
    pub(crate) reseeded: bool,
    pub(crate) pins: Pins,
    pub(crate) nonce: [u8; 16],
    pub(crate) last_seq: u64,
    pub(crate) config: Arc<ServerConfig>,
    pub(crate) gate: Arc<BootEntropy>,
    pub(crate) summary: Value,
    pub(crate) ledger: Ledger,
}
impl Live {
    pub(crate) fn maybe_rotate_tls_cert(&mut self) -> Result<(), PvhError> {
        let now = self.now()?;
        if self.cert_expires_at_unix.saturating_sub(now) >= ROTATE_BEFORE {
            return Ok(());
        }
        let (key, expires) = self.leaf.issue(now, self.gate.as_ref())?;
        let der = hex::encode(&key.cert[0]);
        // Reuse the provider and clock. Existing connections retain their config.
        let config = tls13_server_config(
            self.config.crypto_provider().clone(),
            self.config.time_provider.clone(),
            key,
        )
        .map_err(|_| PvhError::Crypto)?;
        self.config = Arc::new(config);
        self.cert_expires_at_unix = expires;
        self.summary["cert_expires_at_unix"] = expires.into();
        self.summary["tls_cert_der_hex"] = der.into();
        Ok(())
    }
    pub(crate) fn now(&self) -> Result<u64, PvhError> {
        self.config
            .time_provider
            .current_time()
            .map(|t| t.as_secs())
            .ok_or(PvhError::Binding)
    }
}
impl ApplianceLifecycle {
    /// True only before any generation or identity is bound.
    pub fn unprovisioned(&self) -> bool {
        self.live.is_none() && self.generation == 0 && !self.stale
    }
    /// Drop the TLS configuration and erase the signing keys. An equal or lower
    /// generation blocks provisioning until a strictly higher generation arrives.
    /// Call before rebinding either HAL source.
    pub fn on_restore_generation(&mut self, new_gen: u64) {
        self.live = None;
        self.stale = new_gen <= self.generation;
        self.generation = self.generation.max(new_gen);
    }
    /// Test the provider and bind a fresh identity to the verified HAL sources.
    pub fn provision<S: RawClockSource + Send + Sync + 'static>(
        &mut self,
        gate: &Arc<SnapshotEntropyGate>,
        clock: &Arc<VerifiedClock<S>>,
        generation: u64,
        dns_name: &str,
        pins: Pins,
        backend: Arc<dyn VaultKeyBackend>,
    ) -> Result<ProvisionedSummary, PvhError> {
        use PvhError::*;
        if self.live.is_some() || self.stale || generation != self.generation {
            return Err(Binding);
        }
        for pk in [pins.client, pins.issuer] {
            if ed25519_dalek::VerifyingKey::from_bytes(&pk)
                .map_err(|_| Crypto)?
                .is_weak()
            {
                return Err(Crypto);
            }
        }
        startup_self_test().map_err(|_| Crypto)?;
        let (g, entropy) = gate.binding().ok_or(Binding)?;
        let (c, source) = clock.binding();
        if c != generation || g != generation {
            return Err(Binding);
        }
        let now = clock.unix_time_secs().map_err(|_| Binding)?;
        let mut nonce = [0; 16];
        gate.fill_bytes(&mut nonce)?;
        let short = hex::encode(&nonce[..8]);
        let keys = Arc::new(Keys(backend));
        let node = Handle::new(
            &keys,
            VaultKeySlot::NodeReceipt,
            format!("pvh-node-{short}"),
            gate.as_ref(),
        )?;
        let checkpoint = Handle::new(
            &keys,
            VaultKeySlot::LocalCheckpoint,
            format!("pvh-ckpt-{short}"),
            gate.as_ref(),
        )?;
        let tls = Handle::new(
            &keys,
            VaultKeySlot::TlsLeaf,
            "pvh-tls".into(),
            gate.as_ref(),
        )?;
        if node.public_key() == checkpoint.public_key()
            || [node.public_key(), checkpoint.public_key()].contains(&tls.public_key())
        {
            return Err(Crypto);
        }
        let leaf = Leaf {
            signer: Arc::new(tls),
            dns: dns_name.into(),
        };
        let (key, cert_expires_at_unix) = leaf.issue(now, gate.as_ref())?;
        let cert = key.cert[0].clone();
        let gate = Arc::new(BootEntropy(gate.clone()));
        let config = tls13_server_config(
            nostd_tls13_provider(Arc::new(Random(Arc::downgrade(&gate)))),
            Arc::new(Wall(clock.clone())),
            key,
        )
        .map_err(|_| Crypto)?;
        let boot_nonce = nonce;
        let nonce = hex::encode(nonce);
        let summary = json!({
            "path": "pvh-v0.3",
            "node_pubkey_hex": hex::encode(node.public_key()),
            "checkpoint_pubkey_hex": hex::encode(checkpoint.public_key()),
            "tls_spki_sha256_hex": hex::encode(NoStdHasher.sha256(&spki_der(&cert).map_err(|_|Crypto)?)),
            "tls_cert_der_hex": hex::encode(&cert),
            "cert_expires_at_unix":cert_expires_at_unix,
            "boot_nonce_hex": nonce,
            "entropy_source": format!("{entropy:?}"),
            "clock_source": format!("{source:?}"),
            "side_effect_dispatch_enabled": false,
            "generation":generation,
            "vault_signing_keys_isolated":keys.0.isolated(),
            "checkpoint_scope": crate::policy_gate::SCOPE
        });
        self.live = Some(Live {
            leaf,
            cert_expires_at_unix,
            reseeded: false,
            pins,
            nonce: boot_nonce,
            last_seq: 0,
            config: Arc::new(config),
            gate,
            summary: summary.clone(),
            ledger: Ledger::new(node, checkpoint, &nonce)?,
        });
        Ok(summary)
    }
    /// Require a fresh screened sample between key provisioning and network use.
    pub fn reseed_after_provision(
        &mut self,
        source: &mut dyn RawEntropySource,
    ) -> Result<(), PvhError> {
        let live = self.live.as_mut().ok_or(PvhError::Binding)?;
        live.reseeded = false;
        live.gate.0.reseed(source).map_err(|_| PvhError::Crypto)?;
        live.reseeded = true;
        Ok(())
    }
    /// Record the hardware checks performed by the boot CPU before opening the listener.
    pub fn hardware_verified(&mut self) -> Result<Value, PvhError> {
        let s = &mut self.live.as_mut().ok_or(PvhError::Binding)?.summary;
        s["wx_enforced"] = true.into();
        s["vault_stack_isolated"] = true.into();
        Ok(s.clone())
    }
}
