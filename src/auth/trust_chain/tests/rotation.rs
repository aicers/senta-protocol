//! Large address documents during private PKI root rotation.

use std::sync::Arc;

use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, PKCS_ML_DSA_87,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ClientConnection, ServerConnection};

use super::*;
use crate::auth::documents::verify_addresses;
use crate::auth::jws::test_util::MlDsa87TestKey;
use crate::auth::tls::{
    CONTROL_ALPN, endpoint_certificate, endpoint_client_config, endpoint_private_key,
    expected_server_name, ingress_server_config,
};

const SERVER_NAME: &str = "ingress.example";

struct RotationCa {
    pem: String,
    issuer: Issuer<'static, KeyPair>,
}

fn ca_params(subject: &str) -> CertificateParams {
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, subject);
    params.distinguished_name = dn;
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    params
}

fn root() -> RotationCa {
    let key = KeyPair::generate_for(&PKCS_ML_DSA_87).unwrap();
    let params = ca_params("rotation root");
    let cert = params.self_signed(&key).unwrap();
    RotationCa {
        pem: cert.pem(),
        issuer: Issuer::new(params, key),
    }
}

fn server_chain(root: &RotationCa) -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
    let intermediate_key = KeyPair::generate_for(&PKCS_ML_DSA_87).unwrap();
    let params = ca_params("rotation intermediate");
    let intermediate = params.signed_by(&intermediate_key, &root.issuer).unwrap();
    let issuer = Issuer::new(params, intermediate_key);
    let leaf_key = KeyPair::generate_for(&PKCS_ML_DSA_87).unwrap();
    let leaf = CertificateParams::new(vec![SERVER_NAME.to_owned()])
        .unwrap()
        .signed_by(&leaf_key, &issuer)
        .unwrap();
    (
        vec![leaf.der().clone(), intermediate.der().clone()],
        PrivatePkcs8KeyDer::from(leaf_key.serialize_der()).into(),
    )
}

fn handshake(client: &mut ClientConnection, server: &mut ServerConnection) {
    loop {
        let mut moved = false;
        while client.wants_write() {
            let mut bytes = Vec::new();
            client.write_tls(&mut bytes).unwrap();
            let mut rest = bytes.as_slice();
            while !rest.is_empty() {
                server.read_tls(&mut rest).unwrap();
                server.process_new_packets().unwrap();
            }
            moved = true;
        }
        while server.wants_write() {
            let mut bytes = Vec::new();
            server.write_tls(&mut bytes).unwrap();
            let mut rest = bytes.as_slice();
            while !rest.is_empty() {
                client.read_tls(&mut rest).unwrap();
                client.process_new_packets().unwrap();
            }
            moved = true;
        }
        if !moved {
            break;
        }
    }
    assert!(!client.is_handshaking());
    assert!(!server.is_handshaking());
    assert_eq!(
        client.protocol_version(),
        Some(rustls::ProtocolVersion::TLSv1_3)
    );
    assert_eq!(
        server.protocol_version(),
        Some(rustls::ProtocolVersion::TLSv1_3)
    );
}

#[cfg(feature = "control")]
fn round_trip(algorithm: &str, jws: &str, source: &impl KeySource) {
    use crate::connection::{ENDPOINT_RECEIVE_LIMIT, Envelope, Frame, FrameDecoder};
    use crate::control::Documents;

    let message = Documents {
        documents: vec![jws.to_owned()],
    };
    let frame = Frame::from_message(&message).unwrap();
    println!(
        "{algorithm} Documents frame payload: {} bytes; endpoint limit: {ENDPOINT_RECEIVE_LIMIT} bytes",
        frame.payload().len()
    );
    assert!(frame.payload().len() <= usize::try_from(ENDPOINT_RECEIVE_LIMIT).unwrap());
    let mut decoder = FrameDecoder::new(ENDPOINT_RECEIVE_LIMIT);
    for chunk in frame.as_bytes().chunks(1024) {
        decoder.push(chunk);
    }
    let payload = decoder.next_frame().unwrap().unwrap();
    let envelope = Envelope::parse(&payload).unwrap();
    assert_eq!(envelope.t(), "documents");
    let received: Documents = envelope.body().decode().unwrap();
    assert_eq!(received, message);
    verify_addresses(received.documents.first().unwrap(), source).unwrap();
    assert!(decoder.next_frame().unwrap().is_none());
}

fn rotation(algorithm: &str, customer_jwk: Jwk, sign: impl Fn(Typ, &str, &[u8]) -> String) {
    let roots = [root(), root()];
    let pems: Vec<&str> = roots.iter().map(|root| root.pem.as_str()).collect();
    let kid = ckid(NAME_A, 1);
    let mut payload: Value =
        serde_json::from_slice(&addresses_payload(EPOCH, ADDRESSES_VERSION)).unwrap();
    payload["trust_roots"] = json!(pems);
    let addresses = sign(Typ::Addresses, &kid, &serde_json::to_vec(&payload).unwrap());

    let ks = Ks::rotation(EPOCH, NAME_A, 1);
    let mut keyset: Value = serde_json::from_slice(&ks.payload()).unwrap();
    keyset["keys"] = json!([{"kid": kid, "key": customer_jwk}]);
    let keyset = sign(Typ::Keyset, &kid, &serde_json::to_vec(&keyset).unwrap());
    let enroll = sign(Typ::Enroll, &kid, &enroll_payload());
    let config = Config::new()
        .set("keyset", keyset)
        .set("addresses", addresses.clone())
        .set("enroll_token", enroll)
        .jws();
    println!(
        "{algorithm} address JWS: {} bytes; install configuration JWS: {} bytes",
        addresses.len(),
        config.len()
    );
    let install = check(&config).unwrap();
    let verified = verify_addresses(&addresses, install.trust_state()).unwrap();
    for content in [verified.content(), install.addresses().content()] {
        let actual: Vec<&str> = content
            .trust_roots()
            .iter()
            .map(|pem| pem.as_str())
            .collect();
        assert_eq!(actual, pems);
    }
    #[cfg(feature = "control")]
    round_trip(algorithm, &addresses, install.trust_state());

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let now: Timestamp = NOW.parse().unwrap();
    let client_config = Arc::new(
        endpoint_client_config(
            provider.clone(),
            verified.content().trust_roots(),
            endpoint_certificate(&[42; 32], now).unwrap(),
            endpoint_private_key(&[42; 32]).unwrap().into(),
            CONTROL_ALPN,
        )
        .unwrap(),
    );
    for root in &roots {
        let (chain, key) = server_chain(root);
        let server_config =
            Arc::new(ingress_server_config(provider.clone(), chain, key, CONTROL_ALPN).unwrap());
        let mut client = ClientConnection::new(
            client_config.clone(),
            expected_server_name(SERVER_NAME).unwrap(),
        )
        .unwrap();
        let mut server = ServerConnection::new(server_config).unwrap();
        handshake(&mut client, &mut server);
    }
}

#[test]
fn two_ml_dsa_87_roots_with_ed25519_customer() {
    let key = ck(NAME_A, 1);
    rotation("Ed25519", key.jwk(), |typ, kid, payload| {
        key.sign(typ, kid, payload)
    });
}

#[test]
fn two_ml_dsa_87_roots_with_ml_dsa_87_customer() {
    let key = MlDsa87TestKey::from_seed(&[37; 32]);
    rotation("ML-DSA-87", key.jwk(), |typ, kid, payload| {
        key.sign(typ, kid, payload)
    });
}
