//! TLS 1.3 with trust-anchor, name, time and leaf SPKI checks.
use crate::{FipsError, FipsHasher, FipsPolicy};
use neuronedge_os_crypto_traits::{Hasher, SecretBytes};
use rustls::sign::{CertifiedKey, SingleCertAndKey};
use rustls::{
    client::{
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
        WebPkiServerVerifier,
    },
    pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime},
    CertificateError, ClientConfig, DigitallySignedStruct, Error, RootCertStore, ServerConfig,
    SignatureScheme,
};
use std::sync::Arc;
use x509_cert::{
    der::{Decode, Encode},
    Certificate, Version,
};

/// A nonempty collection of SHA-256 SPKI digests, including rotation keys.
#[derive(Debug, Clone)]
pub struct SpkiPinSet(Vec<[u8; 32]>);
impl SpkiPinSet {
    /// Reject an empty trust policy.
    pub fn new(pins: Vec<[u8; 32]>) -> Result<Self, FipsError> {
        if pins.is_empty() {
            return Err(FipsError::InvalidTlsConfig);
        }
        Ok(Self(pins))
    }
}

/// Extract the complete SPKI sequence from a canonical X.509 v3 certificate.
pub fn spki_der(der: &[u8]) -> Result<Vec<u8>, Error> {
    let invalid = Error::InvalidCertificate(CertificateError::BadEncoding);
    if der.len() > 65536 {
        return Err(invalid);
    }
    let cert = Certificate::from_der(der).map_err(|_| invalid.clone())?;
    // Canonical round-trip ensures that encoding the SPKI preserves its wire bytes.
    if cert.tbs_certificate.version != Version::V3
        || cert.to_der().map_err(|_| invalid.clone())? != der
    {
        return Err(invalid);
    }
    cert.tbs_certificate
        .subject_public_key_info
        .to_der()
        .map_err(|_| invalid)
}
/// WebPKI verification with an additional leaf public key constraint.
#[derive(Debug)]
pub struct PinnedServerCertVerifier {
    inner: Arc<WebPkiServerVerifier>,
    pins: SpkiPinSet,
}
impl PinnedServerCertVerifier {
    /// Bind the verifier to explicit roots and the policy-checked AWS-LC provider.
    pub fn new(
        policy: FipsPolicy,
        roots: RootCertStore,
        pins: SpkiPinSet,
    ) -> Result<Self, FipsError> {
        let (provider, _) = mindpool_fips::tls::build_rustls_provider(policy)?;
        let inner = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider)
            .build()
            .map_err(|_| FipsError::InvalidTlsConfig)?;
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
        let pin = FipsHasher.sha256(&spki_der(leaf)?);
        if !self.pins.0.contains(&pin) {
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
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.inner.verify_tls13_signature(message, cert, signature)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}
/// Build a pinned TLS 1.3 client without a client identity.
/// Session resumption is disabled so every connection runs full WebPKI and SPKI pin checks.
pub fn client_config(
    policy: FipsPolicy,
    roots: RootCertStore,
    pins: SpkiPinSet,
) -> Result<ClientConfig, FipsError> {
    let verifier = PinnedServerCertVerifier::new(policy, roots, pins)?;
    let mut config = mindpool_fips::tls::tls13_client_config_builder(policy)?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth();
    config.resumption = rustls::client::Resumption::disabled();
    Ok(config)
}
/// Build a TLS 1.3 server without client authentication.
pub fn server_config(
    policy: FipsPolicy,
    chain: Vec<CertificateDer<'static>>,
    key: &SecretBytes,
) -> Result<ServerConfig, FipsError> {
    let builder = mindpool_fips::tls::tls13_server_config_builder(policy)?.with_no_client_auth();
    // Borrow DER in place. Do not transfer an unguarded copy to rustls.
    let der = PrivateKeyDer::try_from(key.as_slice()).map_err(|_| FipsError::InvalidTlsConfig)?;
    let signing_key = rustls::crypto::aws_lc_rs::sign::any_supported_type(&der)
        .map_err(|_| FipsError::InvalidTlsConfig)?;
    let certified = CertifiedKey::new(chain, signing_key);
    certified
        .keys_match()
        .map_err(|_| FipsError::InvalidTlsConfig)?;
    Ok(builder.with_cert_resolver(Arc::new(SingleCertAndKey::from(certified))))
}
