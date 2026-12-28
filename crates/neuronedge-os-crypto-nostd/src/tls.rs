//! TLS 1.3 only.
mod cert;
use cert::check_chain;
pub use cert::{build_ephemeral_ed25519_cert, spki_der, MAX_EPHEMERAL_CERT_LIFETIME_SECS};
mod kx;
mod sign;
mod suites;
use crate::{NoStdEntropyRng, NoStdHasher};
use alloc::{boxed::Box, sync::Arc, vec, vec::Vec};
use neuronedge_os_crypto_traits::{Csprng, Hasher};
use rustls::{
    client::{
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
        Resumption, WebPkiServerVerifier,
    },
    crypto::CryptoProvider,
    server::NoServerSessionStorage,
    sign::{CertifiedKey, SingleCertAndKey},
    time_provider::TimeProvider,
    CertificateError, ClientConfig, DigitallySignedStruct, Error, NamedGroup, RootCertStore,
    ServerConfig, SignatureScheme,
};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
pub use sign::certified_ed25519_key;
use subtle::ConstantTimeEq;

/// Construct once per HAL entropy source and reuse across configurations.
/// Rustls requires static RNG and group references. These three small adapters
/// and their source remain live for the appliance lifetime. Never call per peer.
pub fn nostd_tls13_provider(rng: Arc<dyn Csprng + Send + Sync>) -> Arc<CryptoProvider> {
    let random = Box::leak(Box::new(kx::Random(NoStdEntropyRng::new(rng))));
    Arc::new(CryptoProvider {
        cipher_suites: vec![
            suites::TLS13_AES_256_GCM_SHA384,
            suites::TLS13_AES_128_GCM_SHA256,
        ],
        kx_groups: vec![
            Box::leak(Box::new(kx::Group(NamedGroup::X25519, random))),
            Box::leak(Box::new(kx::Group(NamedGroup::secp256r1, random))),
        ],
        signature_verification_algorithms: sign::ALGORITHMS,
        secure_random: random,
        key_provider: &sign::Keys,
    })
}

/// Nonempty set of acceptable SHA-256 leaf SPKI digests.
#[derive(Debug, Clone)]
pub struct SpkiPinSet(Vec<[u8; 32]>);
impl SpkiPinSet {
    /// Reject an empty pin policy.
    pub fn new(pins: Vec<[u8; 32]>) -> Result<Self, Error> {
        if pins.is_empty() {
            return Err(Error::General("missing SPKI pins".into()));
        }
        Ok(Self(pins))
    }
}
/// Verify certificate paths, DNS names, validity periods and leaf SPKI pins.
#[derive(Debug)]
pub struct PinnedServerCertVerifier {
    inner: Arc<WebPkiServerVerifier>,
    pins: SpkiPinSet,
}
impl PinnedServerCertVerifier {
    /// Use explicit trust anchors and the appliance provider.
    pub fn new(
        provider: Arc<CryptoProvider>,
        roots: RootCertStore,
        pins: SpkiPinSet,
    ) -> Result<Self, Error> {
        let inner = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider)
            .build()
            .map_err(|_| Error::General("invalid trust anchors".into()))?;
        Ok(Self { inner, pins })
    }
}
impl ServerCertVerifier for PinnedServerCertVerifier {
    fn verify_server_cert(
        &self,
        leaf: &CertificateDer<'_>,
        chain: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let verified = self
            .inner
            .verify_server_cert(leaf, chain, name, ocsp, now)?;
        let pin = NoStdHasher.sha256(&spki_der(leaf)?);
        let mut matched = subtle::Choice::from(0u8);
        for expected in &self.pins.0 {
            matched |= pin.ct_eq(expected);
        }
        if !bool::from(matched) {
            return Err(Error::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ));
        }
        Ok(verified)
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(Error::General("TLS 1.3 required".into()))
    }
    fn verify_tls13_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        sig: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.inner.verify_tls13_signature(msg, cert, sig)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}
/// Build a pinned TLS 1.3 client. Supply a verified HAL clock and reuse the provider.
pub fn tls13_client_config(
    provider: Arc<CryptoProvider>,
    clock: Arc<dyn TimeProvider>,
    roots: RootCertStore,
    pins: SpkiPinSet,
) -> Result<ClientConfig, Error> {
    let verifier = PinnedServerCertVerifier::new(provider.clone(), roots, pins)?;
    let mut config = ClientConfig::builder_with_details(provider, clock)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth();
    config.resumption = Resumption::disabled();
    Ok(config)
}
/// Build a TLS 1.3 server with no client authentication, session cache or tickets.
pub fn tls13_server_config(
    provider: Arc<CryptoProvider>,
    clock: Arc<dyn TimeProvider>,
    key: CertifiedKey,
) -> Result<ServerConfig, Error> {
    check_chain(&key.cert)?;
    key.keys_match()?;
    let mut config = ServerConfig::builder_with_details(provider, clock)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(SingleCertAndKey::from(key)));
    config.session_storage = Arc::new(NoServerSessionStorage {});
    config.send_tls13_tickets = 0;
    Ok(config)
}
