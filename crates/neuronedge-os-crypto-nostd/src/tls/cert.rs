use super::*;
use core::time::Duration;
use neuronedge_os_crypto_traits::{CryptoError, Ed25519Signer};
use x509_cert::{
    der::{
        asn1::{BitString, GeneralizedTime, Ia5String, ObjectIdentifier, UtcTime},
        Decode, Encode,
    },
    ext::{
        pkix::{
            name::GeneralName, BasicConstraints, ExtendedKeyUsage, KeyUsage, KeyUsages,
            SubjectAltName,
        },
        AsExtension,
    },
    name::Name,
    serial_number::SerialNumber,
    spki::SubjectPublicKeyInfoOwned,
    time::{Time, Validity},
    Certificate, TbsCertificate, Version,
};

/// Maximum permitted validity window for ephemeral appliance certificates (7 days).
pub const MAX_EPHEMERAL_CERT_LIFETIME_SECS: u64 = 7 * 24 * 60 * 60;

/// RFC 5280 `id-kp-serverAuth` OID (`1.3.6.1.5.5.7.3.1`).
const OID_ID_KP_SERVER_AUTH: &str = "1.3.6.1.5.5.7.3.1";

fn bad_der() -> Error {
    Error::InvalidCertificate(CertificateError::BadEncoding)
}

/// Return the complete DER SubjectPublicKeyInfo from a canonical v3 certificate.
pub fn spki_der(der: &[u8]) -> Result<Vec<u8>, Error> {
    if der.len() > 65536 {
        return Err(bad_der());
    }
    let cert = Certificate::from_der(der).map_err(|_| bad_der())?;
    if cert.tbs_certificate.version != Version::V3 || cert.to_der().map_err(|_| bad_der())? != der {
        return Err(bad_der());
    }
    cert.tbs_certificate
        .subject_public_key_info
        .to_der()
        .map_err(|_| bad_der())
}

pub(super) fn check_chain(chain: &[CertificateDer<'_>]) -> Result<(), Error> {
    if chain.is_empty() || chain.len() > 16 {
        return Err(bad_der());
    }
    for cert in chain {
        spki_der(cert)?;
    }
    Ok(())
}

fn time(seconds: u64) -> x509_cert::der::Result<Time> {
    let duration = Duration::from_secs(seconds);
    let t = GeneralizedTime::from_unix_duration(duration)?;
    if t.to_date_time().year() <= 2049 {
        Ok(UtcTime::from_unix_duration(duration)?.into())
    } else {
        Ok(t.into())
    }
}

/// Build a self-signed Ed25519 server leaf for a single ASCII DNS name.
/// Supply a fresh 16-byte serial from verified post-restore entropy. All
/// inputs, including the Unix validity interval in seconds (capped at
/// [`MAX_EPHEMERAL_CERT_LIFETIME_SECS`]), are explicit.
pub fn build_ephemeral_ed25519_cert(
    signer: &dyn Ed25519Signer,
    dns: &str,
    not_before_unix: u64,
    not_after_unix: u64,
    serial: [u8; 16],
) -> Result<CertificateDer<'static>, CryptoError> {
    if dns.len() > 253
        || dns.split('.').any(|s| {
            s.is_empty()
                || s.len() > 63
                || s.starts_with('-')
                || s.ends_with('-')
                || !s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
        })
        || rustls_pki_types::DnsName::try_from(dns).is_err()
        || serial == [0; 16]
        || not_before_unix >= not_after_unix
        || not_after_unix.saturating_sub(not_before_unix) > MAX_EPHEMERAL_CERT_LIFETIME_SECS
    {
        return Err(CryptoError::InvalidInput);
    }
    let invalid = |_| CryptoError::InvalidInput;
    // RFC 5280 limits CN to 64 chars; keep CN short and fixed while putting full DNS in SAN.
    let name: Name = "CN=neuronedge-os-pvh".parse().map_err(invalid)?;
    let san = SubjectAltName(vec![GeneralName::DnsName(
        Ia5String::new(dns).map_err(invalid)?,
    )]);
    let basic_constraints = BasicConstraints {
        ca: false,
        path_len_constraint: None,
    };
    let key_usage = KeyUsage(KeyUsages::DigitalSignature.into());
    let server_auth_oid =
        ObjectIdentifier::new(OID_ID_KP_SERVER_AUTH).map_err(|_| CryptoError::InvalidInput)?;
    let eku = ExtendedKeyUsage(vec![server_auth_oid]);
    let spki =
        rustls::sign::public_key_to_spki(&rustls_pki_types::alg_id::ED25519, signer.public_key());
    let info = SubjectPublicKeyInfoOwned::from_der(&spki).map_err(invalid)?;
    let algorithm = info.algorithm.clone();
    let mut bc_ext = basic_constraints
        .to_extension(&name, &[])
        .map_err(invalid)?;
    bc_ext.critical = true;
    let mut ku_ext = key_usage.to_extension(&name, &[]).map_err(invalid)?;
    ku_ext.critical = true;
    let eku_ext = eku.to_extension(&name, &[]).map_err(invalid)?;
    let san_ext = san.to_extension(&name, &[]).map_err(invalid)?;
    let tbs = TbsCertificate {
        version: Version::V3,
        serial_number: SerialNumber::new(&serial).map_err(invalid)?,
        signature: algorithm.clone(),
        issuer: name.clone(),
        validity: Validity {
            not_before: time(not_before_unix).map_err(invalid)?,
            not_after: time(not_after_unix).map_err(invalid)?,
        },
        extensions: Some(vec![bc_ext, ku_ext, eku_ext, san_ext]),
        subject: name,
        subject_public_key_info: info,
        issuer_unique_id: None,
        subject_unique_id: None,
    };
    let signature = signer.sign(&tbs.to_der().map_err(invalid)?)?;
    let cert = Certificate {
        tbs_certificate: tbs,
        signature_algorithm: algorithm,
        signature: BitString::from_bytes(&signature).map_err(invalid)?,
    };
    Ok(cert.to_der().map_err(invalid)?.into())
}
