use std::time::SystemTime;

use shadowsocks::crypto::v1::Cipher;
use shadowsocks::crypto::v2::tcp::TcpCipher;

use super::*;
use crate::testing::{pattern, read_with, refused, trickle};

const KEY16: &str = "AAECAwQFBgcICQoLDA0ODw==";
const KEY32: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
const NODES: [(&str, &str); 6] = [
    ("aes-128-gcm", "pw"),
    ("aes-256-gcm", "pw"),
    ("chacha20-ietf-poly1305", "pw"),
    ("2022-blake3-aes-128-gcm", KEY16),
    ("2022-blake3-aes-256-gcm", KEY32),
    ("2022-blake3-chacha20-poly1305", KEY32),
];

/// What a server sends, sealed by `shadowsocks-crypto` alone. The first chunk is `first` long.
fn sealed(key: &SsKey, chunks: &[&[u8]]) -> Vec<u8> {
    let salt = vec![0x5a; key.kind.salt_len()];
    let mut wire = salt.clone();
    if key.kind.is_aead_2022() {
        let mut cipher = TcpCipher::new(key.kind, key.key(), &salt);
        let now = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap();
        let mut head = vec![1];
        head.extend(now.as_secs().to_be_bytes());
        head.extend(&salt);
        for (index, chunk) in chunks.iter().enumerate() {
            let len = u16::try_from(chunk.len()).unwrap().to_be_bytes();
            let lead = if index == 0 { &head[..] } else { &[] };
            put(&mut wire, &[lead, &len].concat(), |packet| {
                cipher.encrypt_packet(packet);
            });
            put(&mut wire, chunk, |packet| cipher.encrypt_packet(packet));
        }
    } else {
        let mut cipher = Cipher::new(key.kind, key.key(), &salt);
        for chunk in chunks {
            let len = u16::try_from(chunk.len()).unwrap().to_be_bytes();
            put(&mut wire, &len, |packet| cipher.encrypt_packet(packet));
            put(&mut wire, chunk, |packet| cipher.encrypt_packet(packet));
        }
    }
    wire
}

fn put(wire: &mut Vec<u8>, plain: &[u8], seal: impl FnOnce(&mut [u8])) {
    let mut packet = plain.to_vec();
    packet.extend([0; 16]);
    seal(&mut packet);
    wire.extend(packet);
}

fn client(
    method: &str,
    password: &str,
) -> (
    SsKey,
    impl FnOnce(&SsKey, Vec<u8>) -> CryptoIo<tokio::io::DuplexStream>,
) {
    let kind = parse_method(method).unwrap();
    let key = SsKey::new(kind, password).unwrap();
    (key, move |key, wire| {
        let (near, far) = tokio::io::duplex(1301);
        trickle(far, wire);
        CryptoIo::new(near, key, client_context(kind))
    })
}

#[tokio::test]
async fn chunks_sealed_by_shadowsocks_crypto_open_into_large_and_small_buffers() {
    for (method, password) in NODES {
        let data = pattern(0x3FFF);
        let mut chunks: Vec<&[u8]> = [1, 700, 0x3FFF, 0x3FFE, 5000, 0x3FFF, 2]
            .iter()
            .map(|&len| &data[..len])
            .collect();
        // Two nonces a chunk: enough to carry out of the nonce's first byte.
        chunks.extend((0..200).map(|index| &data[index..index + 9]));
        let expected = chunks.concat();
        for sizes in [
            &[32 * 1024][..],
            &[7000],
            &[32 * 1024, 0x3FFF, 700, 0x3FFE, 9, 8],
        ] {
            let (key, open) = client(method, password);
            let mut stream = open(&key, sealed(&key, &chunks));
            let got = read_with(&mut stream, sizes).await.unwrap();
            assert!(got == expected, "{method} {sizes:?}");
        }
    }
}

#[tokio::test]
async fn an_altered_chunk_is_opened_in_the_callers_memory_and_never_reported() {
    for (method, password) in NODES {
        for (size, touched) in [(4096, 900), (100, 0)] {
            let (key, open) = client(method, password);
            let mut wire = sealed(&key, &[&pattern(900)]);
            *wire.last_mut().unwrap() ^= 1;
            let refused = refused(&mut open(&key, wire), size).await;
            assert_eq!(refused.filled, 0, "{method}: {}", refused.error);
            assert_eq!(refused.touched, touched, "{method} {size}");
        }
    }
}
