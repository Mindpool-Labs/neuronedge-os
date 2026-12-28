//! End-to-end TLS exchanges with an independent AWS-LC peer.
#![allow(clippy::unwrap_used)]
use neuronedge_os_crypto_fips::{tls as aws, FipsCsprng, FipsPolicy};
use neuronedge_os_crypto_nostd::{tls::*, *};
use neuronedge_os_crypto_traits::{Csprng, Hasher, SecretBytes};
use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P256_SHA256, PKCS_ED25519};
use rustls::{
    client::danger::ServerCertVerifier, crypto::CryptoProvider, sign::CertifiedKey,
    time_provider::DefaultTimeProvider, CertificateError, CipherSuite, ClientConfig,
    ClientConnection, Error, NamedGroup, ProtocolVersion, RootCertStore, ServerConfig,
    ServerConnection,
};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, UnixTime};
use std::{
    io::{Read, Write},
    sync::Arc,
    time::Duration,
};
const POLICY: FipsPolicy = FipsPolicy::BestEffort;
const DNS: &str = "neuronedge-os-pvh.local";
fn provider() -> Arc<CryptoProvider> {
    nostd_tls13_provider(Arc::new(FipsCsprng))
}
fn roots(cert: &CertificateDer<'static>) -> RootCertStore {
    let mut roots = RootCertStore::empty();
    roots.add(cert.clone()).unwrap();
    roots
}
fn pin(cert: &CertificateDer<'_>) -> [u8; 32] {
    NoStdHasher.sha256(&spki_der(cert).unwrap())
}
fn identity() -> (NoStdEd25519Signer, CertificateDer<'static>) {
    let signer = NoStdEd25519Signer::generate("server", &FipsCsprng).unwrap();
    let mut serial = [0; 16];
    FipsCsprng.fill_bytes(&mut serial).unwrap();
    let now = UnixTime::now().as_secs();
    let cert = build_ephemeral_ed25519_cert(&signer, DNS, now - 60, now + 3600, serial).unwrap();
    (signer, cert)
}
fn server() -> (ServerConfig, CertificateDer<'static>) {
    let (signer, cert) = identity();
    let key = certified_ed25519_key(&signer, vec![cert.clone()]).unwrap();
    let config = tls13_server_config(provider(), Arc::new(DefaultTimeProvider), key).unwrap();
    assert_eq!(config.send_tls13_tickets, 0);
    (config, cert)
}
fn client(
    p: Arc<CryptoProvider>,
    cert: &CertificateDer<'static>,
    digest: [u8; 32],
) -> ClientConfig {
    tls13_client_config(
        p,
        Arc::new(DefaultTimeProvider),
        roots(cert),
        SpkiPinSet::new(vec![digest]).unwrap(),
    )
    .unwrap()
}
fn connect(
    c: ClientConfig,
    s: ServerConfig,
) -> Result<(ClientConnection, ServerConnection), Error> {
    let mut c = ClientConnection::new(Arc::new(c), DNS.try_into().unwrap())?;
    let mut s = ServerConnection::new(Arc::new(s))?;
    for _ in 0..12 {
        let mut wire = Vec::new();
        c.write_tls(&mut wire).unwrap();
        s.read_tls(&mut wire.as_slice()).unwrap();
        s.process_new_packets()?;
        wire.clear();
        s.write_tls(&mut wire).unwrap();
        c.read_tls(&mut wire.as_slice()).unwrap();
        c.process_new_packets()?;
        if !s.is_handshaking() && !c.is_handshaking() {
            assert_eq!(s.protocol_version(), Some(ProtocolVersion::TLSv1_3));
            assert_eq!(c.protocol_version(), Some(ProtocolVersion::TLSv1_3));
            return Ok((c, s));
        }
    }
    Err(Error::General("handshake stalled".into()))
}
fn exchange(c: &mut ClientConnection, s: &mut ServerConnection) {
    let mut buf = [0; 4];
    let mut wire = vec![];
    c.writer().write_all(b"ping").unwrap();
    c.write_tls(&mut wire).unwrap();
    s.read_tls(&mut wire.as_slice()).unwrap();
    s.process_new_packets().unwrap();
    s.reader().read_exact(&mut buf).unwrap();
    assert_eq!(&buf, b"ping");
    wire.clear();
    s.writer().write_all(b"pong").unwrap();
    s.write_tls(&mut wire).unwrap();
    c.read_tls(&mut wire.as_slice()).unwrap();
    c.process_new_packets().unwrap();
    c.reader().read_exact(&mut buf).unwrap();
    assert_eq!(&buf, b"pong");
}
#[test]
fn ephemeral_server_aws_client_and_corrupt_record() {
    let (s, cert) = server();
    assert_eq!(spki_der(&cert).unwrap(), aws::spki_der(&cert).unwrap());
    let c = aws::client_config(
        POLICY,
        roots(&cert),
        aws::SpkiPinSet::new(vec![pin(&cert)]).unwrap(),
    )
    .unwrap();
    let (mut c, mut s) = connect(c, s).unwrap();
    exchange(&mut c, &mut s);
    let mut wire = vec![];
    c.writer().write_all(b"bad record").unwrap();
    c.write_tls(&mut wire).unwrap();
    *wire.last_mut().unwrap() ^= 1;
    s.read_tls(&mut wire.as_slice()).unwrap();
    assert!(matches!(s.process_new_packets(), Err(Error::DecryptError)));
}
#[test]
fn aws_servers_and_pkcs8_import() {
    for alg in [&PKCS_ED25519, &PKCS_ECDSA_P256_SHA256] {
        let key = KeyPair::generate_for(alg).unwrap();
        let cert = CertificateParams::new(vec![DNS.into()])
            .unwrap()
            .self_signed(&key)
            .unwrap()
            .der()
            .clone();
        let s = aws::server_config(
            POLICY,
            vec![cert.clone()],
            &SecretBytes::new(key.serialize_der()),
        )
        .unwrap();
        let mut p = provider();
        if alg == &PKCS_ECDSA_P256_SHA256 {
            let custom = Arc::make_mut(&mut p);
            custom.cipher_suites.remove(0);
            custom.kx_groups.remove(0);
        }
        let (mut c, mut s) = connect(client(p.clone(), &cert, pin(&cert)), s).unwrap();
        if alg == &PKCS_ECDSA_P256_SHA256 {
            assert_eq!(
                c.negotiated_cipher_suite().unwrap().suite(),
                CipherSuite::TLS13_AES_128_GCM_SHA256
            );
            assert_eq!(
                c.negotiated_key_exchange_group().unwrap().name(),
                NamedGroup::secp256r1
            );
        }
        exchange(&mut c, &mut s);
        let der = PrivateKeyDer::Pkcs8(key.serialize_der().into());
        let imported = p.key_provider.load_private_key(der).unwrap();
        let s = tls13_server_config(
            p.clone(),
            Arc::new(DefaultTimeProvider),
            CertifiedKey::new(vec![cert.clone()], imported),
        )
        .unwrap();
        let (mut c, mut s) = connect(client(p, &cert, pin(&cert)), s).unwrap();
        exchange(&mut c, &mut s);
    }
}
#[test]
fn wrong_pin_is_rejected_on_wire() {
    let (s, cert) = server();
    assert!(matches!(
        connect(client(provider(), &cert, [0; 32]), s),
        Err(Error::InvalidCertificate(
            CertificateError::ApplicationVerificationFailure
        ))
    ));
}
#[test]
fn time_name_and_trust_are_required() {
    let (signer, _) = identity();
    let cert = build_ephemeral_ed25519_cert(&signer, DNS, 1000, 2000, [255; 16]).unwrap();
    let verify = |root: &CertificateDer<'static>, name: &'static str, secs| {
        let v = PinnedServerCertVerifier::new(
            provider(),
            roots(root),
            SpkiPinSet::new(vec![pin(&cert)]).unwrap(),
        )
        .unwrap();
        v.verify_server_cert(
            &cert,
            &[],
            &name.try_into().unwrap(),
            &[],
            UnixTime::since_unix_epoch(Duration::from_secs(secs)),
        )
    };
    verify(&cert, DNS, 1500).unwrap();
    assert!(verify(&cert, DNS, 999).is_err());
    assert!(verify(&cert, DNS, 2001).is_err());
    assert!(verify(&cert, "other.local", 1500).is_err());
    assert!(verify(&identity().1, DNS, 1500).is_err());
    assert!(SpkiPinSet::new(vec![]).is_err());
}
#[test]
fn reject_tls12_only_client_hello() {
    let (config, _) = server();
    let mut s = ServerConnection::new(Arc::new(config)).unwrap();
    // TLS 1.2 ClientHello with ECDHE_ECDSA_AES128_GCM_SHA256 and no supported_versions.
    let mut hello = vec![22, 3, 3, 0, 45, 1, 0, 0, 41, 3, 3];
    hello.extend([7; 32]);
    hello.extend([0, 0, 2, 0xc0, 0x2b, 1, 0]);
    s.read_tls(&mut hello.as_slice()).unwrap();
    assert!(matches!(
        s.process_new_packets(),
        Err(Error::PeerIncompatible(_))
    ));
}
#[test]
fn certificate_boundaries() {
    use x509_cert::{
        der::{Decode, Encode},
        Certificate, Version,
    };
    let (signer, cert) = identity();
    for name in [
        "",
        "a..b",
        "-a.local",
        "a-.local",
        "a_b.local",
        "é.local",
        "*.local",
        &"a".repeat(64),
        &"a.".repeat(128),
    ] {
        assert!(build_ephemeral_ed25519_cert(&signer, name, 1, 2, [1; 16]).is_err())
    }
    assert!(build_ephemeral_ed25519_cert(&signer, DNS, 1, 2, [0; 16]).is_err());
    assert!(build_ephemeral_ed25519_cert(&signer, DNS, 2, 1, [1; 16]).is_err());
    assert!(spki_der(&vec![0; 65537]).is_err());
    assert!(spki_der(&[cert.as_ref(), &[0]].concat()).is_err());
    let mut parsed = Certificate::from_der(&cert).unwrap();
    parsed.tbs_certificate.version = Version::V1;
    assert!(spki_der(&parsed.to_der().unwrap()).is_err());
    assert!(certified_ed25519_key(&identity().0, vec![cert]).is_err());
}
#[test]
fn groups_and_suites_are_restricted() {
    let p = provider();
    assert_eq!(
        p.cipher_suites
            .iter()
            .map(|s| s.suite())
            .collect::<Vec<_>>(),
        [
            CipherSuite::TLS13_AES_256_GCM_SHA384,
            CipherSuite::TLS13_AES_128_GCM_SHA256
        ]
    );
    assert!(p.cipher_suites.iter().all(|s| s.tls13().is_some()));
    assert_eq!(
        p.kx_groups.iter().map(|g| g.name()).collect::<Vec<_>>(),
        [NamedGroup::X25519, NamedGroup::secp256r1]
    );
    for bytes in [[0; 32], {
        let mut b = [0; 32];
        b[0] = 1;
        b
    }] {
        assert!(p.kx_groups[0].start().unwrap().complete(&bytes).is_err());
    }
    let mut invalid = [0; 65];
    invalid[0] = 4;
    assert!(p.kx_groups[1].start().unwrap().complete(&invalid).is_err());
    assert!(p.kx_groups[1].start().unwrap().complete(&[2; 33]).is_err());
    assert!(p
        .key_provider
        .load_private_key(PrivateKeyDer::Pkcs8(vec![0; 48].into()))
        .is_err());
}
#[test]
fn aes_packet_and_header_protection_match_aws() {
    use rustls::{
        quic::{Suite, Version},
        Side,
    };
    let aws = rustls::crypto::aws_lc_rs::default_provider();
    for s in &provider().cipher_suites {
        let suite = s.tls13().unwrap();
        let peer = aws
            .cipher_suites
            .iter()
            .find(|a| a.suite() == s.suite())
            .unwrap()
            .tls13()
            .unwrap();
        let keys = Suite {
            suite,
            quic: suite.quic.unwrap(),
        }
        .keys(b"clientid", Side::Client, Version::V1);
        let other = Suite {
            suite: peer,
            quic: peer.quic.unwrap(),
        }
        .keys(b"clientid", Side::Server, Version::V1);
        let mut first = 0xc3;
        let mut pn = [0, 0, 0, 9];
        let sample = [13; 16];
        keys.local
            .header
            .encrypt_in_place(&sample, &mut first, &mut pn)
            .unwrap();
        other
            .remote
            .header
            .decrypt_in_place(&sample, &mut first, &mut pn)
            .unwrap();
        assert_eq!((first, pn), (0xc3, [0, 0, 0, 9]));
        let mut payload = b"protected".to_vec();
        let tag = other
            .remote
            .packet
            .encrypt_in_place(9, b"hdr", &mut payload)
            .unwrap();
        payload.extend_from_slice(tag.as_ref());
        assert_eq!(
            keys.local
                .packet
                .decrypt_in_place(9, b"hdr", &mut payload)
                .unwrap(),
            b"protected"
        );
        assert!(keys
            .local
            .header
            .encrypt_in_place(&sample[..15], &mut first, &mut pn)
            .is_err());
    }
}

#[test]
fn expired_leaf_fails_during_handshake() {
    let signer = NoStdEd25519Signer::generate("expired", &FipsCsprng).unwrap();
    let cert = build_ephemeral_ed25519_cert(&signer, DNS, 1000, 2000, [9; 16]).unwrap();
    let key = certified_ed25519_key(&signer, vec![cert.clone()]).unwrap();
    let s = tls13_server_config(provider(), Arc::new(DefaultTimeProvider), key).unwrap();
    assert!(matches!(
        connect(client(provider(), &cert, pin(&cert)), s),
        Err(Error::InvalidCertificate(
            CertificateError::ExpiredContext { .. } | CertificateError::Expired
        ))
    ));
}

#[test]
fn deterministic_certificate_handles_long_dns_and_positive_serial() {
    use neuronedge_os_crypto_traits::{Ed25519Signer, Ed25519Verifier};
    use x509_cert::{
        der::{asn1::ObjectIdentifier, Decode, Encode},
        ext::pkix::{BasicConstraints, ExtendedKeyUsage, KeyUsage, KeyUsages},
        time::Time,
        Certificate,
    };
    let signer = NoStdEd25519Signer::from_seed("test", &[5; 32]).unwrap();
    let dns = format!(
        "{}{}",
        format!("{}.", "a".repeat(63)).repeat(3),
        "b".repeat(61)
    );
    assert_eq!(dns.len(), 253);
    // Reject validity exceeding MAX_EPHEMERAL_CERT_LIFETIME_SECS.
    assert!(build_ephemeral_ed25519_cert(
        &signer,
        &dns,
        1_800_000_000,
        1_800_000_000 + MAX_EPHEMERAL_CERT_LIFETIME_SECS + 1,
        [0xff; 16],
    )
    .is_err());

    let issue_utc = |name: &str| {
        build_ephemeral_ed25519_cert(&signer, name, 1_800_000_000, 1_800_003_600, [0xff; 16])
    };
    let cert = issue_utc(&dns).unwrap();
    assert_eq!(cert, issue_utc(&dns).unwrap());
    assert!(issue_utc(&format!("{dns}a")).is_err());

    let parsed = Certificate::from_der(&cert).unwrap();
    let tbs = &parsed.tbs_certificate;
    assert!(matches!(tbs.validity.not_before, Time::UtcTime(_)));
    assert!(matches!(tbs.validity.not_after, Time::UtcTime(_)));
    assert_eq!(
        tbs.serial_number.to_der().unwrap(),
        [&[2, 17, 0][..], &[255; 16]].concat()
    );
    // Verify post-2049 GeneralizedTime encoding within the bounded lifetime window.
    let future_cert =
        build_ephemeral_ed25519_cert(&signer, &dns, 2_600_000_000, 2_600_003_600, [0x7f; 16])
            .unwrap();
    let future_parsed = Certificate::from_der(&future_cert).unwrap();
    assert!(matches!(
        future_parsed.tbs_certificate.validity.not_before,
        Time::GeneralTime(_)
    ));
    assert!(matches!(
        future_parsed.tbs_certificate.validity.not_after,
        Time::GeneralTime(_)
    ));

    // Verify critical BasicConstraints(ca=false), critical KeyUsage(digitalSignature), and EKU(serverAuth).
    let exts = tbs.extensions.as_ref().unwrap();
    let bc_oid = ObjectIdentifier::new_unwrap("2.5.29.19");
    let ku_oid = ObjectIdentifier::new_unwrap("2.5.29.15");
    let eku_oid = ObjectIdentifier::new_unwrap("2.5.29.37");
    let server_auth_oid = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.1");

    let bc_ext = exts.iter().find(|e| e.extn_id == bc_oid).unwrap();
    assert!(bc_ext.critical);
    let bc = BasicConstraints::from_der(bc_ext.extn_value.as_bytes()).unwrap();
    assert!(!bc.ca);

    let ku_ext = exts.iter().find(|e| e.extn_id == ku_oid).unwrap();
    assert!(ku_ext.critical);
    let ku = KeyUsage::from_der(ku_ext.extn_value.as_bytes()).unwrap();
    assert_eq!(ku, KeyUsage(KeyUsages::DigitalSignature.into()));

    let eku_ext = exts.iter().find(|e| e.extn_id == eku_oid).unwrap();
    let eku = ExtendedKeyUsage::from_der(eku_ext.extn_value.as_bytes()).unwrap();
    assert_eq!(eku.0, vec![server_auth_oid]);

    NoStdEd25519Verifier
        .verify(
            &signer.public_key(),
            &tbs.to_der().unwrap(),
            parsed.signature.as_bytes().unwrap().try_into().unwrap(),
        )
        .unwrap();
}
