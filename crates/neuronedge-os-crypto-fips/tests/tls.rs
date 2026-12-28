//! Certificate and wire protocol tests.
#![allow(clippy::unwrap_used)]
use neuronedge_os_crypto_fips::{tls::*, FipsHasher, FipsPolicy};
use neuronedge_os_crypto_traits::{Hasher, SecretBytes};
use rcgen::{generate_simple_self_signed, CertifiedKey};
use rustls::{
    client::danger::ServerCertVerifier, pki_types::UnixTime, ClientConnection, ProtocolVersion,
    RootCertStore, ServerConnection,
};
use std::{sync::Arc, time::Duration};
const POLICY: FipsPolicy = FipsPolicy::BestEffort;
fn identity() -> CertifiedKey {
    generate_simple_self_signed(vec!["example.org".into(), "127.0.0.1".into()]).unwrap()
}
fn roots(id: &CertifiedKey) -> RootCertStore {
    let mut roots = RootCertStore::empty();
    roots.add(id.cert.der().clone()).unwrap();
    roots
}
#[test]
fn strict_certificate_der() {
    let id = identity();
    let der = id.cert.der().as_ref();
    let public = id.key_pair.public_key_der();
    assert_eq!(spki_der(der).unwrap(), public);
    for end in 0..der.len() {
        assert!(spki_der(&der[..end]).is_err())
    }
    assert!(spki_der(&[der, &[0]].concat()).is_err());
    assert!(spki_der(&[0x30, 0x84, 0xff, 0xff, 0xff, 0xff]).is_err());
    assert!(spki_der(&vec![0; 65537]).is_err());
}
#[test]
fn pinning_requires_webpki() {
    let id = identity();
    let pin = FipsHasher.sha256(&id.key_pair.public_key_der());
    let wrong = [9; 32];
    let now = UnixTime::now();
    let check = |trust: &CertifiedKey, pins, name: &'static str, time| {
        let verifier =
            PinnedServerCertVerifier::new(POLICY, roots(trust), SpkiPinSet::new(pins).unwrap())
                .unwrap();
        verifier.verify_server_cert(id.cert.der(), &[], &name.try_into().unwrap(), &[], time)
    };
    assert!(SpkiPinSet::new(vec![]).is_err());
    check(&id, vec![pin], "example.org", now).unwrap();
    check(&id, vec![wrong, pin], "127.0.0.1", now).unwrap();
    assert!(check(&id, vec![wrong], "example.org", now).is_err());
    assert!(check(&id, vec![pin], "example.net", now).is_err());
    assert!(check(&id, vec![pin], "127.0.0.2", now).is_err());
    assert!(check(&identity(), vec![pin], "example.org", now).is_err());
    assert!(check(
        &id,
        vec![pin],
        "example.org",
        UnixTime::since_unix_epoch(Duration::ZERO)
    )
    .is_err());
}
fn peers() -> (ClientConnection, ServerConnection) {
    let id = identity();
    let pins = SpkiPinSet::new(vec![FipsHasher.sha256(&id.key_pair.public_key_der())]).unwrap();
    let client = client_config(POLICY, roots(&id), pins).unwrap();
    let server = server_config(
        POLICY,
        vec![id.cert.der().clone()],
        &SecretBytes::new(id.key_pair.serialize_der()),
    )
    .unwrap();
    (
        ClientConnection::new(Arc::new(client), "example.org".try_into().unwrap()).unwrap(),
        ServerConnection::new(Arc::new(server)).unwrap(),
    )
}
#[test]
fn tls13_handshake() {
    let (mut client, mut server) = peers();
    for _ in 0..8 {
        let mut bytes = Vec::new();
        client.write_tls(&mut bytes).unwrap();
        server.read_tls(&mut bytes.as_slice()).unwrap();
        server.process_new_packets().unwrap();
        bytes.clear();
        server.write_tls(&mut bytes).unwrap();
        client.read_tls(&mut bytes.as_slice()).unwrap();
        client.process_new_packets().unwrap();
        if !client.is_handshaking() && !server.is_handshaking() {
            break;
        }
    }
    assert!(!client.is_handshaking() && !server.is_handshaking());
    assert_eq!(client.protocol_version(), Some(ProtocolVersion::TLSv1_3));
    assert_eq!(server.protocol_version(), Some(ProtocolVersion::TLSv1_3));
}
#[test]
fn client_offers_only_tls13_and_server_rejects_tls12() {
    let (mut client, mut server) = peers();
    let mut bytes = Vec::new();
    client.write_tls(&mut bytes).unwrap();
    // supported_versions extension, three-byte payload, one two-byte version.
    let offset = bytes
        .windows(7)
        .position(|w| w == [0, 43, 0, 3, 2, 3, 4])
        .unwrap();
    bytes[offset + 6] = 3;
    server.read_tls(&mut bytes.as_slice()).unwrap();
    assert!(server.process_new_packets().is_err());
}

#[test]
fn known_leaf_pin() {
    // Public self-signed P-256 certificate. OpenSSL exported its SPKI separately.
    let der = hex_literal::hex!(
            "30820231308201d7a003020102020900c734918ec58afcf5300a06082a8648ce3d040302"
            "30163114301206035504030c0b6578616d706c652e6f7267301e170d3236313232363231"
            "353735335a170d3237303132353231353735335a30163114301206035504030c0b657861"
            "6d706c652e6f72673082014b3082010306072a8648ce3d02013081f7020101302c06072a"
            "8648ce3d0101022100ffffffff00000001000000000000000000000000ffffffffffffff"
            "ffffffffff305b0420ffffffff00000001000000000000000000000000ffffffffffffff"
            "fffffffffc04205ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27"
            "d2604b031500c49d360886e704936a6678e1139d26b7819f7e900441046b17d1f2e12c42"
            "47f8bce6e563a440f277037d812deb33a0f4a13945d898c2964fe342e2fe1a7f9b8ee7eb"
            "4a7c0f9e162bce33576b315ececbb6406837bf51f5022100ffffffff00000000ffffffff"
            "ffffffffbce6faada7179e84f3b9cac2fc632551020101034200045f289019baf63b4ae0"
            "6e54f5dfe1ea32b64ab6367cb7dfdef220e2db119455c1e53fbd7bdacdb39df3910e4278"
            "9e9038cc9d10b9ef22be15418d0044115eb625a31a301830160603551d11040f300d820b"
            "6578616d706c652e6f7267300a06082a8648ce3d040302034800304502200e8cf4995fe3"
            "8954822055b6334f6d6bf6cb8a3c3147200d15b4596bae0cb494022100ba5161fd3290e6"
            "738f0beb73bb7de6adae4fb9cc17accc94280e02ac8552764d"
    );
    assert_eq!(
        FipsHasher.sha256(&spki_der(&der).unwrap()),
        hex_literal::hex!("252d42f12592b173e9af84d7fb52a7ddcf5f4f24cc2f1d749fb98cc7feb7bf82")
    );
}

#[test]
fn server_rejects_mismatched_identity() {
    let cert = identity().cert;
    let other = SecretBytes::new(identity().key_pair.serialize_der());
    assert!(server_config(POLICY, vec![cert.der().clone()], &other).is_err());
}

#[test]
fn client_config_disables_tls_resumption() {
    let id = identity();
    let mut roots = RootCertStore::empty();
    roots.add(id.cert.der().clone()).unwrap();
    let pin = FipsHasher.sha256(&spki_der(id.cert.der()).unwrap());
    let cfg = client_config(POLICY, roots, SpkiPinSet::new(vec![pin]).unwrap()).unwrap();
    // Resumption store must not retain TLS 1.3 tickets across connections.
    let debug = format!("{:?}", cfg.resumption);
    assert!(
        debug.contains("NoClientSessionStorage"),
        "expected disabled resumption, got {debug}"
    );
}
