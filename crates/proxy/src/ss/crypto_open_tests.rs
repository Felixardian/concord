use std::task::Poll;
use std::time::SystemTime;

use shadowsocks::crypto::v1::Cipher;
use shadowsocks::crypto::v2::tcp::TcpCipher;
use shadowsocks::relay::tcprelay::ProxyServerStream;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::*;
use crate::testing::{
    Gate, assert_flush_frees, assert_shutdown_resumes, pattern, poll_flush, poll_write, read_with,
    refused, trickle, wait_for_read,
};

const KEY16: &str = "AAECAwQFBgcICQoLDA0ODw==";
const KEY32: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
const NODES: [(&str, &str); 8] = [
    ("aes-128-gcm", "pw"),
    ("aes-256-gcm", "pw"),
    ("aes-128-gcm-siv", "pw"),
    ("aes-256-gcm-siv", "pw"),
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

type OpenChunk = Box<dyn FnMut(&mut [u8]) -> bool>;

/// Opens a client's stream with `shadowsocks-crypto` alone.
fn opened(key: &SsKey, wire: &[u8]) -> Vec<u8> {
    let (salt, mut rest) = wire.split_at(key.kind.salt_len());
    let mut open: OpenChunk = if key.kind.is_aead_2022() {
        let mut cipher = TcpCipher::new(key.kind, key.key(), salt);
        Box::new(move |packet| cipher.decrypt_packet(packet))
    } else {
        let mut cipher = Cipher::new(key.kind, key.key(), salt);
        Box::new(move |packet| cipher.decrypt_packet(packet))
    };
    let mut take = |len: usize| {
        let (sealed, left) = rest.split_at(len + 16);
        rest = left;
        let mut packet = sealed.to_vec();
        assert!(open(&mut packet), "{} bytes left", left.len());
        packet.truncate(len);
        (packet, left.is_empty())
    };
    let mut head = if key.kind.is_aead_2022() { 1 + 8 } else { 0 };
    let mut plain = Vec::new();
    loop {
        let (field, _) = take(head + 2);
        let len = u16::from_be_bytes([field[head], field[head + 1]]);
        head = 0;
        let (chunk, last) = take(len.into());
        plain.extend(chunk);
        if last {
            return plain;
        }
    }
}

#[test]
fn chunks_from_borrowed_and_owned_writes_open_under_shadowsocks_crypto() {
    use shadowsocks::relay::tcprelay::crypto_io::EncryptedWriter;

    for (method, password) in NODES {
        let kind = parse_method(method).unwrap();
        let key = SsKey::new(kind, password).unwrap();
        let salt = vec![0x37; kind.salt_len()];
        let most = chunk_payload(kind);
        let mut writer = EncryptedWriter::new(StreamType::Client, kind, key.key(), &salt);
        let mut cx = Context::from_waker(std::task::Waker::noop());
        let mut wire = Vec::new();
        let mut sent = Vec::new();
        let mut borrowed = |writer: &mut EncryptedWriter, wire: &mut Vec<u8>, data: &[u8]| {
            let wrote = match writer {
                EncryptedWriter::Aead(writer) => writer.poll_write_encrypted(&mut cx, wire, data),
                EncryptedWriter::Aead2022(writer) => {
                    writer.poll_write_encrypted(&mut cx, wire, data)
                }
                _ => panic!("{method}"),
            };
            let Poll::Ready(Ok(wrote)) = wrote else {
                panic!("{method}");
            };
            wrote
        };
        let data = pattern(most + 1);
        // Two nonces a chunk: enough to carry out of the nonce's first byte.
        let sizes = [5, most + 1, 0, 1, most, 700];
        for size in sizes
            .into_iter()
            .chain((0..200).map(|index| index % 40 + 1))
        {
            let wrote = borrowed(&mut writer, &mut wire, &data[..size]);
            assert_eq!(wrote, size.min(most), "{method}");
            sent.extend_from_slice(&data[..wrote]);

            let mut packet = vec![0; 2 + 16];
            packet.extend_from_slice(&data[1..9]);
            packet.extend([0; 16]);
            let sealed = match &mut writer {
                EncryptedWriter::Aead(writer) => writer.encrypt_in_place(&mut packet),
                EncryptedWriter::Aead2022(writer) => writer.encrypt_in_place(&mut packet),
                _ => false,
            };
            assert!(sealed, "{method}");
            wire.extend(packet);
            sent.extend_from_slice(&data[1..9]);
        }
        assert!(opened(&key, &wire) == sent, "{method}");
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

#[tokio::test]
async fn an_idle_reader_frees_its_chunk_and_keeps_half_of_the_next() {
    for (method, password) in NODES {
        let kind = parse_method(method).unwrap();
        let key = SsKey::new(kind, password).unwrap();
        let data = pattern(0x3FFF);
        let first = sealed(&key, &[&data]).len();
        let wire = sealed(&key, &[&data, b"again"]);
        let (near, mut far) = tokio::io::duplex(1 << 16);
        let mut stream = CryptoIo::new(near, &key, client_context(kind));
        far.write_all(&wire[..first]).await.unwrap();
        let mut got = vec![0; data.len()];
        for part in got.chunks_mut(700) {
            stream.read_exact(part).await.unwrap();
        }
        assert!(got == data, "{method}");
        let freed = wait_for_read(&mut stream);
        assert!(freed > 16_000, "{method} freed {freed}");

        // Inside the length, then inside the payload.
        far.write_all(&wire[first..first + 10]).await.unwrap();
        wait_for_read(&mut stream);
        far.write_all(&wire[first + 10..first + 21]).await.unwrap();
        wait_for_read(&mut stream);
        far.write_all(&wire[first + 21..]).await.unwrap();
        let mut again = [0; 5];
        stream.read_exact(&mut again).await.unwrap();
        assert_eq!(&again, b"again", "{method}");
    }
}

/// Writes a chunk and more, so that the stream holds the rest back.
fn write_burst(gate: &Gate, client: &mut ClientStream<Gate>, data: &[u8], chunk: usize) {
    gate.set(usize::MAX, true);
    for part in [&data[..chunk], &data[chunk..]] {
        let written = poll_write(client, part);
        assert!(matches!(written, Poll::Ready(Ok(n)) if n == part.len()));
    }
}

#[tokio::test]
async fn an_idle_writer_frees_its_chunk_and_no_sealed_byte_is_lost() {
    for (method, password) in NODES {
        let kind = parse_method(method).unwrap();
        let key = SsKey::new(kind, password).unwrap();
        let gate = Gate::new();
        let mut client = ClientStream::new(
            gate.clone(),
            new_context(),
            &key,
            &Address::new("example.test", 443),
        );
        let chunk = chunk_payload(kind);
        let data = pattern(chunk + 3000);
        // What is sealed still waits for room when the stream below has nothing left to flush.
        let write_in_two = |client: &mut ClientStream<Gate>, data: &[u8]| {
            gate.set(3, true);
            assert!(poll_write(client, data).is_pending());
            assert!(poll_flush(client).is_ready());
            gate.set(usize::MAX, true);
            let written = poll_write(client, data);
            assert!(matches!(written, Poll::Ready(Ok(n)) if n == data.len()));
        };
        write_in_two(&mut client, b"first");
        write_burst(&gate, &mut client, &data, chunk);
        assert_flush_frees(&gate, &mut client, chunk);
        write_in_two(&mut client, b"again");

        write_burst(&gate, &mut client, &data, chunk);
        assert_shutdown_resumes(&gate, &mut client, chunk);

        let (mut near, far) = tokio::io::duplex(1 << 20);
        near.write_all(&gate.written()).await.unwrap();
        near.shutdown().await.unwrap();
        let context = SsContext::new_shared(ServerType::Server);
        let mut server = ProxyServerStream::from_stream(context, far, kind, key.key());
        server.handshake().await.unwrap();
        let mut got = Vec::new();
        server.read_to_end(&mut got).await.unwrap();
        assert!(
            got == [&b"first"[..], &data, b"again", &data].concat(),
            "{method}"
        );
    }
}
