use std::future::poll_fn;
use std::io::{self, IoSlice};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::Context;
use std::time::Duration;

use concord_common::stream_buffer::COPY_BUFFER_SIZE;
use concord_common::sync::lock;
use concord_test_support::tcp_pair;
use rustls::crypto::cipher::{MessageEncrypter, OutboundChunks, OutboundPlainMessage};
use rustls::{ContentType, KeyLog, ServerConfig, ServerConnection, SupportedCipherSuite};
use tokio::io::{
    AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf, duplex,
};
use tokio::net::TcpStream;

use crate::ciphers::tls13_keys;
use crate::tests::support::{Ca, Leaf, ServerSpec, connect_whole, server_config};
use crate::tls13::schedule::Suite;
use crate::{TlsConn, TlsConnector, TlsOptions};

const MAX_WRITE: usize = 7 * 16 * 1024;

#[derive(Debug, Default)]
struct ServerSecret(Mutex<Vec<u8>>);

impl KeyLog for ServerSecret {
    fn log(&self, label: &str, _client_random: &[u8], secret: &[u8]) {
        if label == "SERVER_TRAFFIC_SECRET_0" {
            *lock(&self.0) = secret.to_vec();
        }
    }
}

fn raw_server(leaf: &Leaf) -> (Arc<ServerConfig>, Arc<ServerSecret>) {
    let spec = ServerSpec {
        tls13_only: true,
        ..ServerSpec::default()
    };
    let secret = Arc::new(ServerSecret::default());
    let mut config = (*server_config(leaf, &spec)).clone();
    config.enable_secret_extraction = true;
    config.send_tls13_tickets = 0;
    config.key_log = secret.clone();
    (Arc::new(config), secret)
}

struct Sealer {
    encrypter: Box<dyn MessageEncrypter>,
    seq: u64,
    suite: SupportedCipherSuite,
    secret: Arc<ServerSecret>,
}

impl Sealer {
    fn new(conn: ServerConnection, secret: Arc<ServerSecret>) -> Self {
        let suite = conn.negotiated_cipher_suite().unwrap();
        let (seq, secrets) = conn.dangerous_extract_secrets().unwrap().tx;
        Sealer {
            encrypter: crate::record::keys::encrypter(suite, secrets, seq).unwrap(),
            seq,
            suite,
            secret,
        }
    }

    /// The keys after the first KeyUpdate.
    fn rekey(&mut self) {
        let suite = Suite::from_id(u16::from(self.suite.suite())).unwrap();
        let secret = lock(&self.secret.0).clone();
        let mut keys = tls13_keys(suite, secret.clone(), secret, 0, 0).unwrap();
        self.encrypter = keys.schedule.next_tx().unwrap();
        self.seq = 0;
    }

    fn seal(&mut self, payload: &[u8]) -> Vec<u8> {
        self.seal_as(ContentType::ApplicationData, payload)
    }

    fn seal_as(&mut self, typ: ContentType, payload: &[u8]) -> Vec<u8> {
        let message = OutboundPlainMessage {
            typ,
            version: rustls::ProtocolVersion::TLSv1_2,
            payload: OutboundChunks::Single(payload),
        };
        let sealed = self.encrypter.encrypt(message, self.seq).unwrap().encode();
        self.seq += 1;
        sealed
    }
}

async fn connect_record() -> (
    crate::record::RecordStream,
    tokio_rustls::server::TlsStream<TcpStream>,
) {
    let ca = Ca::new();
    let leaf = ca.leaf(&["node.test"]);
    let options = TlsOptions {
        server_name: Some("node.test".into()),
        ..TlsOptions::default()
    };
    let connector = TlsConnector::new(options, ca.trust()).unwrap();
    let (client, server) = tcp_pair().await;
    let mut cfg = (*server_config(&leaf, &ServerSpec::default())).clone();
    cfg.send_tls13_tickets = 0;
    let (client, server) = tokio::join!(
        connect_whole(&connector, Box::new(client), "node.test"),
        tokio_rustls::TlsAcceptor::from(Arc::new(cfg)).accept(server)
    );
    let TlsConn::Record(record) = client.unwrap() else {
        panic!("expected native RecordStream");
    };
    (*record, server.unwrap())
}

async fn connect_raw_server() -> (crate::record::TlsRead, TcpStream, Sealer) {
    let ca = Ca::new();
    let leaf = ca.leaf(&["node.test"]);
    let options = TlsOptions {
        server_name: Some("node.test".into()),
        ..TlsOptions::default()
    };
    let connector = TlsConnector::new(options, ca.trust()).unwrap();
    let (client, server) = tcp_pair().await;
    let (config, secret) = raw_server(&leaf);
    let (client, server) = tokio::join!(
        connect_whole(&connector, Box::new(client), "node.test"),
        tokio_rustls::TlsAcceptor::from(config).accept(server)
    );
    let (read, _write) = client.unwrap().into_halves().ok().expect("native halves");
    let server = server.unwrap();
    let (tcp, conn) = server.into_inner();
    (read, tcp, Sealer::new(conn, secret))
}

async fn connect_raw_duplex_server() -> (crate::record::TlsRead, DuplexStream, Sealer) {
    let ca = Ca::new();
    let leaf = ca.leaf(&["node.test"]);
    let options = TlsOptions {
        server_name: Some("node.test".into()),
        ..TlsOptions::default()
    };
    let connector = TlsConnector::new(options, ca.trust()).unwrap();
    let (client, server) = duplex(1 << 20);
    let (config, secret) = raw_server(&leaf);
    let (client, server) = tokio::join!(
        connect_whole(&connector, Box::new(client), "node.test"),
        tokio_rustls::TlsAcceptor::from(config).accept(server)
    );
    let (read, _write) = client.unwrap().into_halves().ok().expect("native halves");
    let server = server.unwrap();
    let (stream, conn) = server.into_inner();
    (read, stream, Sealer::new(conn, secret))
}

async fn write_vectored_once<W: AsyncWrite + Unpin>(
    writer: &mut W,
    bufs: &[IoSlice<'_>],
) -> io::Result<usize> {
    poll_fn(|cx| Pin::new(&mut *writer).poll_write_vectored(cx, bufs)).await
}

async fn exercise_vectored<W: AsyncWrite + Unpin>(
    writer: &mut W,
    server: &mut tokio_rustls::server::TlsStream<TcpStream>,
) {
    assert!(writer.is_write_vectored());
    assert_eq!(
        write_vectored_once(writer, &[IoSlice::new(&[]), IoSlice::new(&[])])
            .await
            .unwrap(),
        0
    );

    let short = [
        IoSlice::new(&[]),
        IoSlice::new(b"alpha-"),
        IoSlice::new(&[]),
        IoSlice::new(b"beta-"),
        IoSlice::new(b"gamma"),
    ];
    let n = write_vectored_once(writer, &short).await.unwrap();
    assert_eq!(n, 16);
    writer.flush().await.unwrap();
    let mut got = [0u8; 16];
    server.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"alpha-beta-gamma");

    // More than MAX_WRITE_SLICES (8) non-empty small slices under MAX_WRITE.
    let pieces: Vec<Vec<u8>> = (0..12u8).map(|i| vec![i.wrapping_add(1); 64]).collect();
    let mut many = Vec::with_capacity(15);
    for (idx, piece) in pieces.iter().enumerate() {
        if idx % 4 == 0 {
            many.push(IoSlice::new(&[]));
        }
        many.push(IoSlice::new(piece));
    }
    let expected_many: Vec<u8> = pieces.iter().flatten().copied().collect();
    let n = write_vectored_once(writer, &many).await.unwrap();
    assert_eq!(n, expected_many.len());
    writer.flush().await.unwrap();
    let mut got_many = vec![0u8; expected_many.len()];
    server.read_exact(&mut got_many).await.unwrap();
    assert_eq!(got_many, expected_many);

    // Slices totaling more than MAX_WRITE (10 * 16 KiB > 7 * 16 KiB).
    let blocks: Vec<Vec<u8>> = (0..10u8)
        .map(|i| vec![i.wrapping_add(0x20); 16 * 1024])
        .collect();
    let big: Vec<IoSlice<'_>> = blocks.iter().map(|b| IoSlice::new(b)).collect();
    let expected_big: Vec<u8> = blocks.iter().flatten().copied().collect();
    let reader = async {
        let mut received = vec![0u8; expected_big.len()];
        server.read_exact(&mut received).await.unwrap();
        received
    };
    let sender = async {
        let first = write_vectored_once(writer, &big).await.unwrap();
        assert_eq!(first, MAX_WRITE);
        let rest: Vec<IoSlice<'_>> = blocks[7..].iter().map(|b| IoSlice::new(b)).collect();
        let second = write_vectored_once(writer, &rest).await.unwrap();
        assert_eq!(second, expected_big.len() - MAX_WRITE);
        writer.flush().await.unwrap();
    };
    let (_, received) = tokio::join!(sender, reader);
    assert_eq!(received, expected_big);
}

#[tokio::test]
async fn poll_write_vectored_handles_empty_short_many_and_oversized_slices() {
    let (mut record, mut server) = connect_record().await;
    exercise_vectored(&mut record, &mut server).await;

    let (record, mut server) = connect_record().await;
    let (_read, mut write) = record.into_halves();
    exercise_vectored(&mut write, &mut server).await;
}

#[tokio::test]
async fn partial_record_fills_within_and_across_copy_buffer_preserve_order() {
    let (mut read, mut tcp, mut sealer) = connect_raw_server().await;

    let plain1: Vec<u8> = (0..16 * 1024).map(|i| ((i * 3) % 251) as u8).collect();
    let wire1 = sealer.seal(&plain1);
    assert!(wire1.len() < COPY_BUFFER_SIZE);
    let cuts = [100usize, 4_100, 10_100, wire1.len()];
    let mut prev = 0;
    for &cut in &cuts[..3] {
        tcp.write_all(&wire1[prev..cut]).await.unwrap();
        prev = cut;
        tokio::time::sleep(Duration::from_millis(15)).await;
        let mut scratch = [0u8; 64];
        let mut buf = ReadBuf::new(&mut scratch);
        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert!(
            Pin::new(&mut read)
                .poll_read(&mut cx, &mut buf)
                .is_pending()
        );
    }
    tcp.write_all(&wire1[prev..]).await.unwrap();
    let mut got1 = vec![0u8; plain1.len()];
    read.read_exact(&mut got1).await.unwrap();
    assert_eq!(got1, plain1);

    let plain2: Vec<u8> = (0..16 * 1024).map(|i| ((i * 5 + 1) % 251) as u8).collect();
    let plain3: Vec<u8> = (0..16 * 1024).map(|i| ((i * 7 + 2) % 251) as u8).collect();
    let plain4: Vec<u8> = (0..16 * 1024).map(|i| ((i * 11 + 3) % 251) as u8).collect();
    let mut wire_straddle = sealer.seal(&plain2);
    wire_straddle.extend(sealer.seal(&plain3));
    wire_straddle.extend(sealer.seal(&plain4));
    assert!(wire_straddle.len() > COPY_BUFFER_SIZE);

    tcp.write_all(&wire_straddle[..COPY_BUFFER_SIZE])
        .await
        .unwrap();
    let mut got2 = vec![0u8; plain2.len()];
    read.read_exact(&mut got2).await.unwrap();
    assert_eq!(got2, plain2);

    tokio::time::sleep(Duration::from_millis(15)).await;
    let mut scratch = [0u8; 64];
    let mut buf = ReadBuf::new(&mut scratch);
    let mut cx = Context::from_waker(std::task::Waker::noop());
    assert!(
        Pin::new(&mut read)
            .poll_read(&mut cx, &mut buf)
            .is_pending()
    );

    tcp.write_all(&wire_straddle[COPY_BUFFER_SIZE..])
        .await
        .unwrap();
    let mut got34 = vec![0u8; plain3.len() + plain4.len()];
    read.read_exact(&mut got34).await.unwrap();
    assert_eq!(&got34[..plain3.len()], plain3.as_slice());
    assert_eq!(&got34[plain3.len()..], plain4.as_slice());

    let plain5 = b"split-header-first";
    let plain6 = b"following-record";
    let mut wire_hdr = sealer.seal(plain5);
    wire_hdr.extend(sealer.seal(plain6));
    tcp.write_all(&wire_hdr[..3]).await.unwrap();
    tokio::time::sleep(Duration::from_millis(15)).await;
    let mut buf = ReadBuf::new(&mut scratch);
    let mut cx = Context::from_waker(std::task::Waker::noop());
    assert!(
        Pin::new(&mut read)
            .poll_read(&mut cx, &mut buf)
            .is_pending()
    );
    tcp.write_all(&wire_hdr[3..]).await.unwrap();
    let mut got56 = vec![0u8; plain5.len() + plain6.len()];
    read.read_exact(&mut got56).await.unwrap();
    assert_eq!(&got56[..plain5.len()], plain5.as_slice());
    assert_eq!(&got56[plain5.len()..], plain6.as_slice());
}

#[tokio::test]
async fn duplex_partial_record_and_split_header_fills_preserve_order() {
    let (mut read, mut stream, mut sealer) = connect_raw_duplex_server().await;

    let plain_hdr = b"duplex-split-header";
    let plain_next = b"duplex-following-record";
    let mut wire_hdr = sealer.seal(plain_hdr);
    wire_hdr.extend(sealer.seal(plain_next));
    stream.write_all(&wire_hdr[..3]).await.unwrap();
    let mut scratch = [0u8; 64];
    let mut cx = Context::from_waker(std::task::Waker::noop());
    let mut buf = ReadBuf::new(&mut scratch);
    assert!(
        Pin::new(&mut read)
            .poll_read(&mut cx, &mut buf)
            .is_pending()
    );
    stream.write_all(&wire_hdr[3..]).await.unwrap();
    let mut got_hdr = vec![0u8; plain_hdr.len() + plain_next.len()];
    read.read_exact(&mut got_hdr).await.unwrap();
    assert_eq!(&got_hdr[..plain_hdr.len()], plain_hdr.as_slice());
    assert_eq!(&got_hdr[plain_hdr.len()..], plain_next.as_slice());

    let plain1: Vec<u8> = (0..16 * 1024).map(|i| ((i * 5 + 3) % 251) as u8).collect();
    let wire1 = sealer.seal(&plain1);
    assert!(wire1.len() < COPY_BUFFER_SIZE);
    let cuts = [100usize, 4_100, 10_100, wire1.len()];
    let mut prev = 0;
    for &cut in &cuts[..3] {
        stream.write_all(&wire1[prev..cut]).await.unwrap();
        prev = cut;
        let mut buf = ReadBuf::new(&mut scratch);
        assert!(
            Pin::new(&mut read)
                .poll_read(&mut cx, &mut buf)
                .is_pending()
        );
    }
    stream.write_all(&wire1[prev..]).await.unwrap();
    let mut got1 = vec![0u8; plain1.len()];
    read.read_exact(&mut got1).await.unwrap();
    assert_eq!(got1, plain1);

    let plain2: Vec<u8> = (0..16 * 1024).map(|i| ((i * 7 + 1) % 251) as u8).collect();
    let plain3: Vec<u8> = (0..16 * 1024).map(|i| ((i * 11 + 2) % 251) as u8).collect();
    let plain4: Vec<u8> = (0..16 * 1024).map(|i| ((i * 13 + 3) % 251) as u8).collect();
    let mut wire_straddle = sealer.seal(&plain2);
    wire_straddle.extend(sealer.seal(&plain3));
    wire_straddle.extend(sealer.seal(&plain4));
    assert!(wire_straddle.len() > COPY_BUFFER_SIZE);
    stream
        .write_all(&wire_straddle[..COPY_BUFFER_SIZE])
        .await
        .unwrap();
    let mut got2 = vec![0u8; plain2.len()];
    read.read_exact(&mut got2).await.unwrap();
    assert_eq!(got2, plain2);
    let mut buf = ReadBuf::new(&mut scratch);
    assert!(
        Pin::new(&mut read)
            .poll_read(&mut cx, &mut buf)
            .is_pending()
    );
    stream
        .write_all(&wire_straddle[COPY_BUFFER_SIZE..])
        .await
        .unwrap();
    let mut got34 = vec![0u8; plain3.len() + plain4.len()];
    read.read_exact(&mut got34).await.unwrap();
    assert_eq!(&got34[..plain3.len()], plain3.as_slice());
    assert_eq!(&got34[plain3.len()..], plain4.as_slice());
}

#[tokio::test]
async fn unaligned_record_stream_rejects_short_tcp_close_and_keeps_clean_eof() {
    let (mut read, mut tcp, mut sealer) = connect_raw_server().await;
    let wire = sealer.seal(b"clean");
    tcp.write_all(&wire).await.unwrap();
    tcp.shutdown().await.unwrap();
    let mut out = Vec::new();
    read.read_to_end(&mut out).await.unwrap();
    assert_eq!(out, b"clean");

    let (mut read, mut tcp, mut sealer) = connect_raw_server().await;
    let wire = sealer.seal(b"truncated-payload");
    tcp.write_all(&wire[..wire.len() - 4]).await.unwrap();
    tcp.shutdown().await.unwrap();
    let mut out = Vec::new();
    let err = read.read_to_end(&mut out).await.unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
}

#[tokio::test]
async fn partial_record_within_copy_buffer_does_not_take_a_second_buffer() {
    let (mut read, mut tcp, mut sealer) = connect_raw_server().await;
    let plain: Vec<u8> = (0..16 * 1024).map(|i| ((i * 13) % 251) as u8).collect();
    let wire = sealer.seal(&plain);
    assert!(wire.len() < COPY_BUFFER_SIZE);

    let cuts = [64usize, 2_000, 9_000, wire.len()];
    let mut prev = 0;
    for &cut in &cuts[..3] {
        tcp.write_all(&wire[prev..cut]).await.unwrap();
        prev = cut;
        tokio::time::sleep(Duration::from_millis(15)).await;
        let mut scratch = [0u8; 64];
        let mut buf = ReadBuf::new(&mut scratch);
        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert!(
            Pin::new(&mut read)
                .poll_read(&mut cx, &mut buf)
                .is_pending()
        );
        assert!(read.recv.next.is_none());
    }
    tcp.write_all(&wire[prev..]).await.unwrap();
    let mut got = vec![0u8; plain.len()];
    read.read_exact(&mut got).await.unwrap();
    assert_eq!(got, plain);
}

#[tokio::test]
async fn a_record_the_reader_has_room_for_is_opened_into_its_memory() {
    let plain: Vec<u8> = (0..16 * 1024).map(|i| ((i * 3) % 251) as u8).collect();
    // TLS 1.3 opens the content and its type byte.
    for (room, direct) in [(plain.len() + 1, true), (plain.len(), false)] {
        let (mut read, mut stream, mut sealer) = connect_raw_duplex_server().await;
        let mut cx = Context::from_waker(std::task::Waker::noop());
        let first = sealer.seal(&plain);
        let second = sealer.seal(b"after");
        // The start of the next record keeps the receive buffer for the check.
        stream.write_all(&first).await.unwrap();
        stream.write_all(&second[..3]).await.unwrap();
        let mut memory = vec![0u8; room];
        let mut buf = ReadBuf::new(&mut memory);
        assert!(Pin::new(&mut read).poll_read(&mut cx, &mut buf).is_ready());
        assert!(buf.filled() == plain, "room for {room}");
        let untouched = read.recv.buf.get(..first.len()) == Some(&first[..]);
        assert_eq!(untouched, direct, "room for {room}");

        stream.write_all(&second[3..]).await.unwrap();
        let mut after = [0u8; 5];
        read.read_exact(&mut after).await.unwrap();
        assert_eq!(&after, b"after");
        assert!(read.recv.buf.is_empty(), "an idle reader keeps a buffer");
    }
}

#[tokio::test]
async fn a_forged_record_delivers_nothing() {
    let (mut read, mut stream, mut sealer) = connect_raw_duplex_server().await;
    let mut wire = sealer.seal(b"genuine");
    wire.extend(sealer.seal(&[7u8; 4096]));
    *wire.last_mut().unwrap() ^= 1;
    stream.write_all(&wire).await.unwrap();
    let mut memory = vec![0xaau8; 16 * 1024];
    assert_eq!(read.read(&mut memory).await.unwrap(), 7);
    assert_eq!(&memory[..7], b"genuine");
    assert!(
        memory[7..].iter().all(|&byte| byte == 0 || byte == 0xaa),
        "unauthenticated plaintext is left in the reader's memory"
    );
    let err = read.read(&mut memory).await.unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
}

/// Everything a reader with buffers of `size` bytes gets, and how its stream ends.
async fn read_with(size: usize, ending: (ContentType, &[u8])) -> (Vec<u8>, Option<io::ErrorKind>) {
    let (mut read, mut stream, mut sealer) = connect_raw_duplex_server().await;
    let mut wire = sealer.seal(b"plain,");
    // RFC 8446 5.2: content, its type, zero padding. The sealer adds the last zero.
    wire.extend(sealer.seal_as(ContentType::Unknown(0), b"padded,\x17\0\0\0"));
    wire.extend(sealer.seal(b""));
    wire.extend(sealer.seal_as(ContentType::Alert, &[1, 90]));
    wire.extend(sealer.seal_as(ContentType::Handshake, &[4, 0, 0, 1]));
    wire.extend(sealer.seal_as(ContentType::Handshake, &[9]));
    wire.extend(sealer.seal_as(ContentType::Handshake, &[24, 0, 0, 1, 0]));
    sealer.rekey();
    wire.extend(sealer.seal(b"rekeyed"));
    wire.extend(sealer.seal_as(ending.0, ending.1));
    stream.write_all(&wire).await.unwrap();
    let mut got = Vec::new();
    let mut memory = vec![0u8; size];
    loop {
        match read.read(&mut memory).await {
            Ok(0) => return (got, None),
            Ok(n) => got.extend_from_slice(&memory[..n]),
            Err(err) => return (got, Some(err.kind())),
        }
    }
}

#[tokio::test]
async fn control_records_and_padding_read_the_same_opened_out_of_place() {
    for (ending, kind) in [
        ((ContentType::Alert, &[1u8, 0][..]), None),
        (
            (ContentType::Alert, &[2, 40]),
            Some(io::ErrorKind::ConnectionAborted),
        ),
        (
            (ContentType::Unknown(0), &[0, 0]),
            Some(io::ErrorKind::InvalidData),
        ),
        (
            (ContentType::ChangeCipherSpec, &[1]),
            Some(io::ErrorKind::InvalidData),
        ),
    ] {
        // No record of these fits one byte, and every one fits 4096.
        for size in [1, 4096] {
            let (got, end) = read_with(size, ending).await;
            assert_eq!(got, b"plain,padded,rekeyed", "{size} {ending:?}");
            assert_eq!(end, kind, "{size} {ending:?}");
        }
    }
}
