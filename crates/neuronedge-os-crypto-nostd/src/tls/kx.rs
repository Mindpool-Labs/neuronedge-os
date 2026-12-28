use crate::NoStdEntropyRng;
use alloc::{boxed::Box, vec::Vec};
use neuronedge_os_crypto_traits::Csprng;
use p256::{elliptic_curve::sec1::ToEncodedPoint, PublicKey, SecretKey};
use rustls::{
    crypto::{ActiveKeyExchange, GetRandomFailed, SecureRandom, SharedSecret, SupportedKxGroup},
    Error, NamedGroup, PeerMisbehaved,
};
use x25519_dalek::{PublicKey as XPublic, StaticSecret};
use zeroize::Zeroizing;

#[derive(Debug)]
pub(super) struct Random(pub NoStdEntropyRng);
impl SecureRandom for Random {
    fn fill(&self, buf: &mut [u8]) -> Result<(), GetRandomFailed> {
        self.0.fill_bytes(buf).map_err(|_| GetRandomFailed)
    }
}
#[derive(Debug)]
pub(super) struct Group(pub NamedGroup, pub &'static Random);
enum Private {
    X(StaticSecret),
    P(SecretKey),
}
struct Exchange {
    key: Private,
    public: Vec<u8>,
}
impl SupportedKxGroup for Group {
    fn name(&self) -> NamedGroup {
        self.0
    }
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let mut bytes = Zeroizing::new([0; 32]);
        self.1.fill(bytes.as_mut())?;
        if self.0 == NamedGroup::X25519 {
            let secret = StaticSecret::from(*bytes);
            let public = XPublic::from(&secret).as_bytes().to_vec();
            return Ok(Box::new(Exchange {
                key: Private::X(secret),
                public,
            }));
        }
        // Bounded rejection sampling. Do not reduce random bytes modulo the order.
        for attempt in 0..8 {
            if attempt != 0 {
                self.1.fill(bytes.as_mut())?
            }
            if let Ok(secret) = SecretKey::from_slice(bytes.as_ref()) {
                let public = secret
                    .public_key()
                    .to_encoded_point(false)
                    .as_bytes()
                    .to_vec();
                return Ok(Box::new(Exchange {
                    key: Private::P(secret),
                    public,
                }));
            }
        }
        Err(GetRandomFailed.into())
    }
}
impl ActiveKeyExchange for Exchange {
    fn group(&self) -> NamedGroup {
        match self.key {
            Private::X(_) => NamedGroup::X25519,
            Private::P(_) => NamedGroup::secp256r1,
        }
    }
    fn pub_key(&self) -> &[u8] {
        &self.public
    }
    fn complete(self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, Error> {
        let bad = || Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare);
        match &self.key {
            Private::X(key) => {
                let bytes: [u8; 32] = peer.try_into().map_err(|_| bad())?;
                let secret = key.diffie_hellman(&XPublic::from(bytes));
                if !secret.was_contributory() {
                    return Err(bad());
                }
                Ok(SharedSecret::from(&secret.as_bytes()[..]))
            }
            Private::P(key) => {
                if peer.len() != 65 || peer[0] != 4 {
                    return Err(bad());
                }
                let point = PublicKey::from_sec1_bytes(peer).map_err(|_| bad())?;
                let secret = p256::ecdh::diffie_hellman(key.to_nonzero_scalar(), point.as_affine());
                Ok(SharedSecret::from(&secret.raw_secret_bytes()[..]))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::sync::Arc;
    use neuronedge_os_crypto_traits::CryptoError;
    struct Unused;
    impl Csprng for Unused {
        fn fill_bytes(&self, _: &mut [u8]) -> Result<(), CryptoError> {
            Err(CryptoError::InvalidInput)
        }
    }
    #[test]
    fn random_failure_propagates_fail_closed() {
        let source = Random(NoStdEntropyRng::new(Arc::new(Unused)));
        let mut out = [0xAA; 32];
        assert!(source.fill(&mut out).is_err());
        assert_eq!(out, [0u8; 32]);
    }
}
