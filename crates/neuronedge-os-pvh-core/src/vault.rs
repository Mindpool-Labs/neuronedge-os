//! Signing handles contain only public metadata and a backend reference.
//! Ephemeral TLS traffic keys remain in the rustls connection state.
use alloc::{boxed::Box, string::String, sync::Arc, vec::Vec};
use neuronedge_os_crypto_traits::{CryptoError, Csprng, Ed25519Signer};
use rustls::{
    sign::{public_key_to_spki, Signer, SigningKey},
    Error, SignatureAlgorithm, SignatureScheme,
};

/// Fixed private page layout.
#[repr(usize)]
#[derive(Debug, Clone, Copy)]
pub enum VaultKeySlot {
    /// Receipt writer.
    NodeReceipt,
    /// Local checkpoint key.
    LocalCheckpoint,
    /// Certificate and TLS CertificateVerify.
    TlsLeaf,
}
/// Exclusive boot identity store. No seed export operation exists.
pub trait VaultKeyBackend: Send + Sync {
    /// Fill a fresh slot and return its public key.
    fn generate_slot(&self, slot: VaultKeySlot, rng: &dyn Csprng) -> Result<[u8; 32], CryptoError>;
    /// Sign in the private context.
    fn sign_slot(&self, slot: VaultKeySlot, msg: &[u8]) -> Result<[u8; 64], CryptoError>;
    /// Erase every slot, including partially generated identities.
    fn wipe_all(&self);
    /// Only the checked hardware backend claims isolation.
    fn isolated(&self) -> bool {
        false
    }
}
pub(crate) struct Keys(pub Arc<dyn VaultKeyBackend>);
impl Drop for Keys {
    fn drop(&mut self) {
        self.0.wipe_all()
    }
}
#[derive(Clone)]
pub(crate) struct Handle {
    keys: Arc<Keys>,
    slot: VaultKeySlot,
    id: String,
    pk: [u8; 32],
}
impl Handle {
    pub fn new(
        keys: &Arc<Keys>,
        slot: VaultKeySlot,
        id: String,
        rng: &dyn Csprng,
    ) -> Result<Self, CryptoError> {
        Ok(Self {
            keys: keys.clone(),
            slot,
            id,
            pk: keys.0.generate_slot(slot, rng)?,
        })
    }
}
impl core::fmt::Debug for Handle {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.slot.fmt(f)
    }
}
impl Ed25519Signer for Handle {
    fn key_id(&self) -> &str {
        &self.id
    }
    fn public_key(&self) -> [u8; 32] {
        self.pk
    }
    fn sign(&self, msg: &[u8]) -> Result<[u8; 64], CryptoError> {
        self.keys.0.sign_slot(self.slot, msg)
    }
}
impl SigningKey for Handle {
    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::ED25519
    }
    fn public_key(&self) -> Option<rustls_pki_types::SubjectPublicKeyInfoDer<'_>> {
        Some(public_key_to_spki(
            &rustls_pki_types::alg_id::ED25519,
            self.pk,
        ))
    }
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        offered
            .contains(&self.scheme())
            .then(|| Box::new(self.clone()) as Box<dyn Signer>)
    }
}
impl Signer for Handle {
    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ED25519
    }
    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, Error> {
        Ed25519Signer::sign(self, msg)
            .map(|s| s.to_vec())
            .map_err(|_| Error::General("vault signing failed".into()))
    }
}
#[cfg(test)]
#[derive(Default)]
pub(crate) struct Host(
    std::sync::Mutex<[Option<neuronedge_os_crypto_nostd::NoStdEd25519Signer>; 3]>,
);
#[cfg(test)]
impl VaultKeyBackend for Host {
    fn generate_slot(&self, slot: VaultKeySlot, rng: &dyn Csprng) -> Result<[u8; 32], CryptoError> {
        let signer = neuronedge_os_crypto_nostd::NoStdEd25519Signer::generate("", rng)?;
        let pk = signer.public_key();
        self.0.lock().map_err(|_| CryptoError::InvalidKey)?[slot as usize] = Some(signer);
        Ok(pk)
    }
    fn sign_slot(&self, slot: VaultKeySlot, msg: &[u8]) -> Result<[u8; 64], CryptoError> {
        self.0.lock().map_err(|_| CryptoError::InvalidKey)?[slot as usize]
            .as_ref()
            .ok_or(CryptoError::InvalidKey)?
            .sign(msg)
    }
    fn wipe_all(&self) {
        *self.0.lock().unwrap_or_else(|e| e.into_inner()) = Default::default()
    }
}
