use crate::{NoStdEd25519Signer, NoStdEd25519Verifier};
use alloc::{boxed::Box, sync::Arc, vec::Vec};
use core::fmt;
use neuronedge_os_crypto_traits::Ed25519Verifier;
use p256::{
    ecdsa::{
        self,
        signature::{Signer as _, Verifier},
    },
    pkcs8::DecodePrivateKey,
};
use rustls::{
    crypto::{KeyProvider, WebPkiSupportedAlgorithms},
    sign::{public_key_to_spki, CertifiedKey, Signer, SigningKey},
    Error, SignatureAlgorithm, SignatureScheme,
};
use rustls_pki_types::{
    alg_id::{self, AlgorithmIdentifier},
    CertificateDer, InvalidSignature, PrivateKeyDer, SignatureVerificationAlgorithm,
    SubjectPublicKeyInfoDer,
};
use zeroize::Zeroizing;

#[derive(Debug)]
enum Algorithm {
    Ed,
    P256,
}
impl SignatureVerificationAlgorithm for Algorithm {
    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        match self {
            Self::Ed => alg_id::ED25519,
            Self::P256 => alg_id::ECDSA_P256,
        }
    }
    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        match self {
            Self::Ed => alg_id::ED25519,
            Self::P256 => alg_id::ECDSA_SHA256,
        }
    }
    fn verify_signature(&self, pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), InvalidSignature> {
        match self {
            Self::Ed => NoStdEd25519Verifier
                .verify(
                    pk.try_into().map_err(|_| InvalidSignature)?,
                    msg,
                    sig.try_into().map_err(|_| InvalidSignature)?,
                )
                .map_err(|_| InvalidSignature),
            Self::P256 => {
                if pk.len() != 65 || pk[0] != 4 {
                    return Err(InvalidSignature);
                }
                let key = ecdsa::VerifyingKey::from_sec1_bytes(pk).map_err(|_| InvalidSignature)?;
                let signature = ecdsa::Signature::from_der(sig).map_err(|_| InvalidSignature)?;
                key.verify(msg, &signature).map_err(|_| InvalidSignature)
            }
        }
    }
}
pub(super) const ALGORITHMS: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
    all: &[&Algorithm::Ed, &Algorithm::P256],
    mapping: &[
        (SignatureScheme::ED25519, &[&Algorithm::Ed]),
        (SignatureScheme::ECDSA_NISTP256_SHA256, &[&Algorithm::P256]),
    ],
};
#[derive(Debug)]
pub(super) struct Keys;
impl KeyProvider for Keys {
    fn load_private_key(&self, der: PrivateKeyDer<'static>) -> Result<Arc<dyn SigningKey>, Error> {
        let guarded = Zeroizing::new(der);
        let invalid = || Error::General("invalid PKCS#8 signing key".into());
        let PrivateKeyDer::Pkcs8(key) = &*guarded else {
            return Err(invalid());
        };
        let bytes = key.secret_pkcs8_der();
        let key = if let Ok(ed) = ed25519_dalek::SigningKey::from_pkcs8_der(bytes) {
            Key::Ed(ed)
        } else {
            Key::P256(ecdsa::SigningKey::from_pkcs8_der(bytes).map_err(|_| invalid())?)
        };
        Ok(Arc::new(Identity(Arc::new(key))))
    }
}
enum Key {
    Ed(ed25519_dalek::SigningKey),
    P256(ecdsa::SigningKey),
}
#[derive(Clone)]
struct Identity(Arc<Key>);
impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Identity([REDACTED])")
    }
}
impl SigningKey for Identity {
    fn algorithm(&self) -> SignatureAlgorithm {
        match &*self.0 {
            Key::Ed(_) => SignatureAlgorithm::ED25519,
            Key::P256(_) => SignatureAlgorithm::ECDSA,
        }
    }
    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        Some(match &*self.0 {
            Key::Ed(k) => public_key_to_spki(&alg_id::ED25519, k.verifying_key().as_bytes()),
            Key::P256(k) => public_key_to_spki(
                &alg_id::ECDSA_P256,
                k.verifying_key().to_encoded_point(false).as_bytes(),
            ),
        })
    }
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        offered
            .contains(&self.scheme())
            .then(|| Box::new(self.clone()) as Box<dyn Signer>)
    }
}
impl Signer for Identity {
    fn scheme(&self) -> SignatureScheme {
        match &*self.0 {
            Key::Ed(_) => SignatureScheme::ED25519,
            Key::P256(_) => SignatureScheme::ECDSA_NISTP256_SHA256,
        }
    }
    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, Error> {
        match &*self.0 {
            Key::Ed(k) => Ok(k.sign(msg).to_bytes().to_vec()),
            Key::P256(k) => {
                let sig: ecdsa::Signature = k
                    .try_sign(msg)
                    .map_err(|_| Error::General("signing failed".into()))?;
                Ok(sig.to_der().as_bytes().to_vec())
            }
        }
    }
}
/// Bind an Ed25519 identity to its leaf-first certificate chain. Check the leaf key.
pub fn certified_ed25519_key(
    signer: &NoStdEd25519Signer,
    chain: Vec<CertificateDer<'static>>,
) -> Result<CertifiedKey, Error> {
    super::check_chain(&chain)?;
    let identity = Identity(Arc::new(Key::Ed(signer.key.clone())));
    let key = CertifiedKey::new(chain, Arc::new(identity));
    key.keys_match()?;
    Ok(key)
}
