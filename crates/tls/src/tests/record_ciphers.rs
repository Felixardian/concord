use std::sync::Arc;

use aws_lc_rs::aead;
use rustls::crypto::aws_lc_rs::cipher_suite;
use rustls::crypto::cipher::{
    MessageEncrypter, Nonce, OutboundChunks, OutboundPlainMessage, make_tls12_aad,
};
use rustls::{
    ClientConfig, ClientConnection, ConnectionTrafficSecrets, ContentType, ProtocolVersion,
    RootCertStore, ServerConfig, ServerConnection, SupportedCipherSuite,
};

use super::support::Ca;
use crate::ciphers::{Tls12GcmSeal, tls12_keys, tls13_sealer};
use crate::record::keys;

/// The client's write keys, from each side of a handshake that chose `suite`.
fn write_keys(
    ca: &Ca,
    suite: SupportedCipherSuite,
) -> (ConnectionTrafficSecrets, ConnectionTrafficSecrets) {
    let leaf = ca.leaf(&["node.test"]);
    let mut provider = (*crate::policy::provider()).clone();
    provider.cipher_suites = vec![suite];
    let provider = Arc::new(provider);
    let version = if suite.tls13().is_some() {
        &rustls::version::TLS13
    } else {
        &rustls::version::TLS12
    };
    let mut roots = RootCertStore::empty();
    roots.add(ca.der.clone()).unwrap();
    let mut client = ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[version])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    client.enable_secret_extraction = true;
    let mut server = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[version])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(leaf.chain.clone(), leaf.key())
        .unwrap();
    server.enable_secret_extraction = true;
    server.send_tls13_tickets = 0;
    let name = "node.test".try_into().unwrap();
    let mut client = ClientConnection::new(Arc::new(client), name).unwrap();
    let mut server = ServerConnection::new(Arc::new(server)).unwrap();
    while client.wants_write() || server.wants_write() {
        let mut wire = Vec::new();
        while client.wants_write() {
            client.write_tls(&mut wire).unwrap();
        }
        let mut wire = wire.as_slice();
        while !wire.is_empty() {
            server.read_tls(&mut wire).unwrap();
            server.process_new_packets().unwrap();
        }
        let mut wire = Vec::new();
        while server.wants_write() {
            server.write_tls(&mut wire).unwrap();
        }
        let mut wire = wire.as_slice();
        while !wire.is_empty() {
            client.read_tls(&mut wire).unwrap();
            client.process_new_packets().unwrap();
        }
    }
    (
        client.dangerous_extract_secrets().unwrap().tx.1,
        server.dangerous_extract_secrets().unwrap().rx.1,
    )
}

/// The record built by copying the payload and sealing the copy in place.
fn sealed_copy(
    algorithm: &'static aead::Algorithm,
    tls13: bool,
    key: &[u8],
    iv: [u8; 12],
    seq: u64,
    payload: &[u8],
) -> Vec<u8> {
    let key = aead::LessSafeKey::new(aead::UnboundKey::new(algorithm, key).unwrap());
    let nonce = Nonce::new(&iv.into(), seq).0;
    let mut sealed = payload.to_vec();
    let mut record = vec![23, 3, 3];
    let explicit: &[u8] = if tls13 || algorithm == &aead::CHACHA20_POLY1305 {
        &[]
    } else {
        &nonce[4..]
    };
    let aad = if tls13 {
        sealed.push(23);
        let [hi, lo] = u16::try_from(sealed.len() + 16).unwrap().to_be_bytes();
        vec![23, 3, 3, hi, lo]
    } else {
        make_tls12_aad(
            seq,
            ContentType::ApplicationData,
            ProtocolVersion::TLSv1_2,
            payload.len(),
        )
        .to_vec()
    };
    key.seal_in_place_append_tag(
        aead::Nonce::assume_unique_for_key(nonce),
        aead::Aad::from(aad),
        &mut sealed,
    )
    .unwrap();
    let len = u16::try_from(explicit.len() + sealed.len()).unwrap();
    record.extend(len.to_be_bytes());
    record.extend(explicit);
    record.extend(sealed);
    record
}

#[test]
fn records_are_the_ones_a_copy_sealed_in_place_gives() {
    let ca = Ca::new();
    let plain: Vec<u8> = (0..16 * 1024u32).map(|i| (i * 7 % 251) as u8).collect();
    for suite in [
        cipher_suite::TLS13_AES_128_GCM_SHA256,
        cipher_suite::TLS13_AES_256_GCM_SHA384,
        cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
        cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        cipher_suite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
    ] {
        let (secrets, peer) = write_keys(&ca, suite);
        let algorithm = match &secrets {
            ConnectionTrafficSecrets::Aes128Gcm { .. } => &aead::AES_128_GCM,
            ConnectionTrafficSecrets::Aes256Gcm { .. } => &aead::AES_256_GCM,
            _ => &aead::CHACHA20_POLY1305,
        };
        let (ConnectionTrafficSecrets::Aes128Gcm { key, iv }
        | ConnectionTrafficSecrets::Aes256Gcm { key, iv }
        | ConnectionTrafficSecrets::Chacha20Poly1305 { key, iv }) = secrets
        else {
            panic!("{suite:?}: no AEAD secrets");
        };
        let key_bytes = key.as_ref().to_vec();
        let iv_bytes: [u8; 12] = iv.as_ref().try_into().unwrap();
        let tls13 = suite.tls13().is_some();
        let (rustls, ours): (Box<dyn MessageEncrypter>, Box<dyn MessageEncrypter>) = match suite {
            SupportedCipherSuite::Tls13(suite) => (
                suite.aead_alg.encrypter(key, iv),
                tls13_sealer(algorithm, &key_bytes, iv_bytes.into()).unwrap(),
            ),
            SupportedCipherSuite::Tls12(suite) if algorithm == &aead::CHACHA20_POLY1305 => {
                let block = [&key_bytes[..], &key_bytes, &iv_bytes, &iv_bytes].concat();
                (
                    suite.aead_alg.encrypter(key, &iv_bytes, &[]),
                    tls12_keys(0xcca9, &block, 0, 0, false).unwrap().tx.1,
                )
            }
            SupportedCipherSuite::Tls12(suite) => (
                suite
                    .aead_alg
                    .encrypter(key, &iv_bytes[..4], &iv_bytes[4..]),
                Box::new(Tls12GcmSeal::new(algorithm, &key_bytes, &iv_bytes).unwrap()),
            ),
        };
        let opener = keys::opener(suite, peer).unwrap();
        for mut encrypter in [rustls, ours] {
            let mut seq = 0;
            for len in [0, 1, 5_000, plain.len()] {
                let payload = &plain[..len];
                let (head, tail) = payload.split_at(len / 3);
                let whole: [&[u8]; 3] = [b"before", payload, b"after"];
                for chunks in [
                    OutboundChunks::Single(payload),
                    OutboundChunks::Multiple {
                        chunks: &[head, &[], tail],
                        start: 0,
                        end: len,
                    },
                    OutboundChunks::Multiple {
                        chunks: &whole,
                        start: 6,
                        end: 6 + len,
                    },
                ] {
                    let message = OutboundPlainMessage {
                        typ: ContentType::ApplicationData,
                        version: ProtocolVersion::TLSv1_2,
                        payload: chunks,
                    };
                    let mut record = encrypter.encrypt(message, seq).unwrap().encode();
                    let expected =
                        sealed_copy(algorithm, tls13, &key_bytes, iv_bytes, seq, payload);
                    assert!(record == expected, "{suite:?} seq {seq} len {len}");

                    let body = &mut record[5..];
                    let mut out = vec![0; opener.opened_len(body.len()).unwrap()];
                    let typ = ContentType::ApplicationData;
                    let version = ProtocolVersion::TLSv1_2;
                    let opened = opener
                        .open(typ, version, body, seq, Some(&mut out))
                        .unwrap();
                    assert!(opened.payload == payload, "{suite:?} opened out of place");
                    let opened = opener.open(typ, version, body, seq, None).unwrap();
                    assert!(opened.payload == payload, "{suite:?} opened in place");
                    seq += 1;
                }
            }
        }
    }
}

#[test]
fn a_payload_in_one_chunk_is_lent_not_gathered() {
    let payload = [1u8; 64];
    let chunks: [&[u8]; 3] = [b"head", &payload, b"tail"];
    let lent = |start, end| {
        OutboundChunks::Multiple {
            chunks: &chunks,
            start,
            end,
        }
        .contiguous()
        .map(|slice| (slice.as_ptr(), slice.len()))
    };
    assert_eq!(lent(4, 68), Some((payload.as_ptr(), 64)));
    assert_eq!(lent(10, 20), Some((payload[6..].as_ptr(), 10)));
    assert_eq!(lent(3, 68), None);
    assert_eq!(lent(4, 69), None);
}
