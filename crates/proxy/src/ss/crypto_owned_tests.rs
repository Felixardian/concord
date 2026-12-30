use std::sync::{Arc, Mutex};
use std::task::Waker;

use concord_common::sync::lock;
use shadowsocks::relay::tcprelay::crypto_io::EncryptedWriter;

use concord_common::stream_buffer::ReadBufferOptions;

use super::*;

struct Transport(Arc<Mutex<State>>);
struct State {
    incoming: Vec<u8>,
    at: usize,
    read_allowance: usize,
    outgoing: Vec<u8>,
    write_allowance: usize,
    read_pointers: Vec<usize>,
    write_pointers: Vec<usize>,
    write_sizes: Vec<usize>,
    shut: bool,
    drops: usize,
}

fn transport(incoming: Vec<u8>) -> (Transport, Arc<Mutex<State>>) {
    let state = Arc::new(Mutex::new(State {
        incoming,
        at: 0,
        read_allowance: usize::MAX,
        outgoing: Vec::new(),
        write_allowance: usize::MAX,
        read_pointers: Vec::new(),
        write_pointers: Vec::new(),
        write_sizes: Vec::new(),
        shut: false,
        drops: 0,
    }));
    (Transport(state.clone()), state)
}

impl Drop for Transport {
    fn drop(&mut self) {
        lock(&self.0).drops += 1;
    }
}
impl AsyncRead for Transport {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let mut state = lock(&self.0);
        if buffer.remaining() == 0 || state.at == state.incoming.len() {
            return Poll::Ready(Ok(()));
        }
        if state.read_allowance == 0 {
            return Poll::Pending;
        }
        let take = buffer
            .remaining()
            .min(state.incoming.len() - state.at)
            .min(state.read_allowance);
        state
            .read_pointers
            .push(buffer.initialize_unfilled().as_ptr() as usize);
        buffer.put_slice(&state.incoming[state.at..state.at + take]);
        state.at += take;
        state.read_allowance -= take;
        Poll::Ready(Ok(()))
    }
}
impl AsyncWrite for Transport {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut state = lock(&self.0);
        if state.write_allowance == 0 {
            return Poll::Pending;
        }
        let take = data.len().min(state.write_allowance);
        state.outgoing.extend_from_slice(&data[..take]);
        if take > 0 {
            state.write_sizes.push(take);
        }
        state.write_allowance -= take;
        Poll::Ready(Ok(take))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        lock(&self.0).shut = true;
        Poll::Ready(Ok(()))
    }
}
impl Stream for Transport {
    fn write_closed(&self) -> bool {
        lock(&self.0).shut
    }
    fn write_requirements(&self) -> BufferRequirements {
        BufferRequirements {
            front: 3,
            rear: 5,
            ..BufferRequirements::default()
        }
    }
    fn poll_write_buffer(
        &mut self,
        cx: &mut Context<'_>,
        buffer: &mut StreamBuffer,
    ) -> Poll<io::Result<usize>> {
        assert!(buffer.headroom() >= 3 && buffer.tailroom() >= 5);
        lock(&self.0)
            .write_pointers
            .push(buffer.as_slice().as_ptr() as usize);
        concord_common::stream_buffer::poll_write_buffer(self, cx, buffer)
    }
}

fn options(front: usize, rear: usize) -> ReadBufferOptions {
    ReadBufferOptions::for_copy(
        Default::default(),
        BufferRequirements {
            front,
            rear,
            ..BufferRequirements::default()
        },
    )
    .unwrap()
}
fn input(data: &[u8], requirements: BufferRequirements) -> StreamBuffer {
    let mut buffer = ReadBufferOptions::for_copy(Default::default(), requirements)
        .unwrap()
        .take_for_read(data.len(), 0)
        .unwrap();
    buffer.spare_mut()[..data.len()].copy_from_slice(data);
    buffer.advance(data.len()).unwrap();
    buffer
}
#[test]
fn classic_aead_owned_sealing_matches_the_existing_writer() {
    for kind in [
        CipherKind::AES_128_GCM,
        CipherKind::AES_256_GCM,
        CipherKind::CHACHA20_POLY1305,
        CipherKind::XCHACHA20_POLY1305,
        CipherKind::AES_128_CCM,
        CipherKind::AES_256_CCM,
        CipherKind::AES_128_GCM_SIV,
        CipherKind::AES_256_GCM_SIV,
    ] {
        let key = SsKey::new(kind, "owned tests").unwrap();
        let salt = vec![0x37; kind.salt_len()];
        let EncryptedWriter::Aead(mut old) =
            EncryptedWriter::new(StreamType::Client, kind, key.key(), &salt)
        else {
            panic!("classic AEAD");
        };
        let EncryptedWriter::Aead(mut owned) =
            EncryptedWriter::new(StreamType::Client, kind, key.key(), &salt)
        else {
            panic!("classic AEAD");
        };
        let (mut sink, state) = transport(Vec::new());
        let mut cx = Context::from_waker(Waker::noop());
        assert!(!owned.can_encrypt_in_place());
        assert!(matches!(
            old.poll_write_encrypted(&mut cx, &mut sink, b"warm"),
            Poll::Ready(Ok(4))
        ));
        let warm = std::mem::take(&mut lock(&state).outgoing);
        assert!(matches!(
            owned.poll_write_encrypted(&mut cx, &mut sink, b"warm"),
            Poll::Ready(Ok(4))
        ));
        assert_eq!(std::mem::take(&mut lock(&state).outgoing), warm);
        assert!(owned.can_encrypt_in_place());
        for size in [1, 127, 0x3FFF] {
            let data = vec![0x53; size];
            assert!(
                matches!(old.poll_write_encrypted(&mut cx, &mut sink, &data), Poll::Ready(Ok(n)) if n == size)
            );
            let expected = std::mem::take(&mut lock(&state).outgoing);
            let mut packet = vec![0; 2 + 2 * kind.tag_len() + size];
            packet[2 + kind.tag_len()..2 + kind.tag_len() + size].copy_from_slice(&data);
            assert!(owned.encrypt_in_place(&mut packet));
            assert_eq!(packet, expected);
        }
        assert!(matches!(
            old.poll_write_encrypted(&mut cx, &mut sink, b"after"),
            Poll::Ready(Ok(5))
        ));
        let after = std::mem::take(&mut lock(&state).outgoing);
        assert!(matches!(
            owned.poll_write_encrypted(&mut cx, &mut sink, b"after"),
            Poll::Ready(Ok(5))
        ));
        assert_eq!(lock(&state).outgoing, after);
    }
}

#[test]
fn owned_writes_keep_the_input_storage_and_tail_holding_policy() {
    check_owned_write(CipherKind::AES_128_GCM, "owned tests");
}

fn check_owned_write(kind: CipherKind, password: &str) {
    let (stream, state) = transport(Vec::new());
    let key = SsKey::new(kind, password).unwrap();
    let mut client = ClientStream::new(
        stream,
        new_context(),
        &key,
        &Address::new("example.test", 443),
    );
    let chunk = chunk_payload(kind);
    let mut cx = Context::from_waker(Waker::noop());
    assert!(matches!(
        Pin::new(&mut client).poll_write(&mut cx, b"warm"),
        Poll::Ready(Ok(4))
    ));
    let mut buffer = input(&vec![0x53; chunk], client.write_requirements());
    let pointer = buffer.as_slice().as_ptr() as usize;
    lock(&state).write_allowance = 0;
    assert!(matches!(
        client.poll_write_buffer(&mut cx, &mut buffer),
        Poll::Ready(Ok(n)) if n == chunk
    ));
    assert!(buffer.is_empty());
    assert_eq!(
        client.owned_write.owed().as_ptr() as usize + client.requirements.front,
        pointer
    );
    let mut next = input(b"tail", client.write_requirements());
    assert!(client.poll_write_buffer(&mut cx, &mut next).is_pending());
    assert_eq!(next.as_slice(), b"tail");
    loop {
        lock(&state).write_allowance = 7;
        if Pin::new(&mut client).poll_flush(&mut cx).is_ready() {
            break;
        }
    }
    // A flush ends the burst; a following full chunk starts the same holding policy again.
    lock(&state).write_allowance = usize::MAX;
    let mut full = input(&vec![0x54; chunk], client.write_requirements());
    assert!(matches!(
        client.poll_write_buffer(&mut cx, &mut full),
        Poll::Ready(Ok(n)) if n == chunk
    ));
    let before = lock(&state).outgoing.len();
    assert!(matches!(
        client.poll_write_buffer(&mut cx, &mut next),
        Poll::Ready(Ok(4))
    ));
    assert_eq!(lock(&state).outgoing.len(), before);
    assert!(!client.owned_write.is_pending());
    assert!(Pin::new(&mut client).poll_flush(&mut cx).is_ready());
    assert_eq!(
        lock(&state).outgoing.len() - before,
        4 + client.requirements.front + client.requirements.rear
    );
    drop(client);
    assert_eq!(lock(&state).drops, 1);
}

#[tokio::test]
async fn startup_missing_headroom_and_oversized_inputs_keep_their_fallback() {
    use shadowsocks::relay::tcprelay::ProxyServerStream;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    for (method, password) in [
        ("aes-128-gcm", "secret"),
        ("none", "secret"),
        ("aes-128-ctr", "secret"),
        ("2022-blake3-aes-128-gcm", "AAAAAAAAAAAAAAAAAAAAAA=="),
    ] {
        let kind = parse_method(method).unwrap();
        let key = SsKey::new(kind, password).unwrap();
        let (near, far) = tokio::io::duplex(127);
        let mut client = ClientStream::new(
            near,
            new_context(),
            &key,
            &Address::new("example.test", 443),
        );
        let mut server = ProxyServerStream::from_stream(
            SsContext::new_shared(ServerType::Server),
            far,
            kind,
            key.key(),
        );
        let payload = vec![0x53; 2 * 0xFFFF + 7];
        let sending = async {
            let mut first = input(b"first", Default::default());
            while !first.is_empty() {
                std::future::poll_fn(|cx| client.poll_write_buffer(cx, &mut first))
                    .await
                    .unwrap();
            }
            let mut buffer = input(&payload, client.write_requirements());
            while !buffer.is_empty() {
                let n = std::future::poll_fn(|cx| client.poll_write_buffer(cx, &mut buffer))
                    .await
                    .unwrap();
                assert!(n > 0);
            }
            client.shutdown().await.unwrap();
            let mut response = Vec::new();
            loop {
                let buffer =
                    std::future::poll_fn(|cx| client.poll_read_buffer(cx, options(19, 17)))
                        .await
                        .unwrap();
                if buffer.is_empty() {
                    break;
                }
                assert!(buffer.headroom() >= 19 && buffer.tailroom() >= 17);
                response.extend_from_slice(buffer.as_slice());
            }
            response
        };
        let serving = async {
            assert_eq!(
                server.handshake().await.unwrap().to_string(),
                "example.test:443"
            );
            let mut request = Vec::new();
            server.read_to_end(&mut request).await.unwrap();
            assert_eq!(&request[..5], b"first");
            assert_eq!(&request[5..], payload);
            server.write_all(&request).await.unwrap();
            server.shutdown().await.unwrap();
            request
        };
        let (response, request) = tokio::join!(sending, serving);
        assert_eq!(response, request, "{method}");
    }
}

/// An owned write that leaves from the caller's memory although the transport is full, then a
/// split with it still owed. Returns the wire.
async fn owned_through_a_split<I: SealedStream>(
    mut stream: Framed<I>,
    state: &Mutex<State>,
    payload: &[u8],
) -> Vec<u8> {
    use tokio::io::AsyncWriteExt;

    let mut cx = Context::from_waker(Waker::noop());
    stream.write_all(b"warm").await.unwrap();
    let mut buffer = input(payload, stream.write_requirements());
    let pointer = buffer.as_slice().as_ptr() as usize;
    lock(state).write_allowance = 0;
    assert!(matches!(
        stream.poll_write_buffer(&mut cx, &mut buffer),
        Poll::Ready(Ok(n)) if n == payload.len()
    ));
    assert_eq!(
        lock(state).write_pointers.last().unwrap() + stream.requirements.front,
        pointer,
        "sent from another buffer"
    );
    let (read, mut write) = Box::new(stream).into_split();
    assert!(
        Pin::new(&mut write)
            .poll_write(&mut cx, b"tail")
            .is_pending()
    );
    lock(state).write_allowance = usize::MAX;
    write.write_all(b"tail").await.unwrap();
    write.shutdown().await.unwrap();
    drop((read, write));
    std::mem::take(&mut lock(state).outgoing)
}

#[tokio::test]
async fn a_headerless_stream_sends_owned_writes_from_their_own_memory() {
    use tokio::io::AsyncReadExt;

    for kind in [
        CipherKind::AES_128_GCM,
        CipherKind::CHACHA20_POLY1305,
        CipherKind::AES_256_CTR,
    ] {
        let key = SsKey::new(kind, "headerless").unwrap();
        let (io, state) = transport(Vec::new());
        let client = CryptoIo::new(io, &key, new_context());
        let size = if kind.is_aead() {
            chunk_payload(kind)
        } else {
            200_000
        };
        let payload: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
        let wire = owned_through_a_split(client, &state, &payload).await;

        let (io, _) = transport(wire);
        let context = SsContext::new_shared(ServerType::Server);
        let mut server = CryptoIo::with_type(io, StreamType::Server, &key, context);
        let mut got = Vec::new();
        server.read_to_end(&mut got).await.unwrap();
        assert!(got == [b"warm", &payload[..], b"tail"].concat(), "{kind}");
    }
}

#[tokio::test]
async fn a_stream_cipher_encrypts_an_owned_write_of_any_size_in_place() {
    use shadowsocks::relay::tcprelay::ProxyServerStream;
    use tokio::io::AsyncReadExt;

    let kind = CipherKind::AES_128_CFB128;
    let key = SsKey::new(kind, "stream cipher").unwrap();
    let (io, state) = transport(Vec::new());
    let target = Address::new("example.test", 443);
    let client = ClientStream::new(io, new_context(), &key, &target);
    let payload: Vec<u8> = (0..200_000).map(|i| (i % 251) as u8).collect();
    let wire = owned_through_a_split(client, &state, &payload).await;

    let (io, _) = transport(wire);
    let context = SsContext::new_shared(ServerType::Server);
    let mut server = ProxyServerStream::from_stream(context, io, kind, key.key());
    server.handshake().await.unwrap();
    let mut got = Vec::new();
    server.read_to_end(&mut got).await.unwrap();
    assert!(got == [b"warm", &payload[..], b"tail"].concat());
}

#[tokio::test]
async fn a_headerless_stream_reports_a_closed_transport() {
    use tokio::io::AsyncWriteExt;

    let key = SsKey::new(CipherKind::AES_128_GCM, "headerless").unwrap();
    let (io, _state) = transport(Vec::new());
    let mut client = CryptoIo::new(io, &key, new_context());
    assert!(!client.write_closed());
    client.shutdown().await.unwrap();
    assert!(client.write_closed());
}

fn methods_2022() -> [(CipherKind, &'static str); 4] {
    [
        (
            CipherKind::AEAD2022_BLAKE3_AES_128_GCM,
            "AAAAAAAAAAAAAAAAAAAAAA==",
        ),
        (
            CipherKind::AEAD2022_BLAKE3_AES_256_GCM,
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        ),
        (
            CipherKind::AEAD2022_BLAKE3_CHACHA20_POLY1305,
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        ),
        (
            CipherKind::AEAD2022_BLAKE3_CHACHA8_POLY1305,
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        ),
    ]
}

#[test]
fn established_2022_owned_frames_match_the_existing_writer() {
    let mut cx = Context::from_waker(Waker::noop());
    for (kind, password) in methods_2022() {
        let key = SsKey::new(kind, password).unwrap();
        let salt = vec![0x37; kind.salt_len()];
        let EncryptedWriter::Aead2022(mut old) =
            EncryptedWriter::new(StreamType::Client, kind, key.key(), &salt)
        else {
            panic!("2022 writer");
        };
        let EncryptedWriter::Aead2022(mut owned) =
            EncryptedWriter::new(StreamType::Client, kind, key.key(), &salt)
        else {
            panic!("2022 writer");
        };
        let (mut sink, state) = transport(Vec::new());
        assert!(!owned.can_encrypt_in_place());
        assert!(matches!(
            old.poll_write_encrypted(&mut cx, &mut sink, b"warm"),
            Poll::Ready(Ok(4))
        ));
        lock(&state).outgoing.clear();
        assert!(matches!(
            owned.poll_write_encrypted(&mut cx, &mut sink, b"warm"),
            Poll::Ready(Ok(4))
        ));
        // Startup samples the timestamp; compare the normal records and nonce sequence after it.
        lock(&state).outgoing.clear();
        assert!(owned.can_encrypt_in_place());
        for size in [1, 127, 32734, 65535] {
            let data = vec![0x53; size];
            assert!(
                matches!(old.poll_write_encrypted(&mut cx, &mut sink, &data), Poll::Ready(Ok(n)) if n == size)
            );
            let expected = std::mem::take(&mut lock(&state).outgoing);
            let mut packet = vec![0; size + 2 + 2 * kind.tag_len()];
            packet[2 + kind.tag_len()..2 + kind.tag_len() + size].copy_from_slice(&data);
            assert!(owned.encrypt_in_place(&mut packet));
            assert_eq!(packet, expected, "{kind:?} size {size}");
        }
        assert!(matches!(
            old.poll_write_encrypted(&mut cx, &mut sink, b"after"),
            Poll::Ready(Ok(5))
        ));
        let expected = std::mem::take(&mut lock(&state).outgoing);
        assert!(matches!(
            owned.poll_write_encrypted(&mut cx, &mut sink, b"after"),
            Poll::Ready(Ok(5))
        ));
        assert_eq!(lock(&state).outgoing, expected);
    }
}

#[test]
fn owned_2022_writes_keep_storage_across_partial_writes_and_tail_flush() {
    for (kind, password) in methods_2022() {
        check_owned_write(kind, password);
    }
}

#[tokio::test]
async fn a_split_keeps_accepted_ciphertext_before_later_writes() {
    use shadowsocks::relay::tcprelay::ProxyServerStream;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    for (kind, password) in
        std::iter::once((CipherKind::AES_128_GCM, "split tests")).chain(methods_2022())
    {
        let (stream, state) = transport(Vec::new());
        let key = SsKey::new(kind, password).unwrap();
        let mut client = ClientStream::new(
            stream,
            new_context(),
            &key,
            &Address::new("example.test", 443),
        );
        client.write_all(b"warm").await.unwrap();
        let payload = vec![0x53; chunk_payload(kind)];
        let mut buffer = input(&payload, client.write_requirements());
        lock(&state).write_allowance = 0;
        let mut cx = Context::from_waker(Waker::noop());
        assert!(
            matches!(client.poll_write_buffer(&mut cx, &mut buffer), Poll::Ready(Ok(n)) if n == payload.len())
        );
        assert!(client.owned_write.is_pending());
        let (read, mut write) = Box::new(client).into_split();
        assert!(Pin::new(&mut write).poll_flush(&mut cx).is_pending());
        loop {
            lock(&state).write_allowance = 7;
            if let Poll::Ready(result) = Pin::new(&mut write).poll_flush(&mut cx) {
                result.unwrap();
                break;
            }
        }
        lock(&state).write_allowance = usize::MAX;
        write.write_all(b"tail").await.unwrap();
        write.shutdown().await.unwrap();
        drop((read, write));
        let wire = std::mem::take(&mut lock(&state).outgoing);
        let (wire, _) = transport(wire);
        let mut server = ProxyServerStream::from_stream(
            SsContext::new_shared(ServerType::Server),
            wire,
            kind,
            key.key(),
        );
        assert_eq!(
            server.handshake().await.unwrap().to_string(),
            "example.test:443"
        );
        let mut request = Vec::new();
        server.read_to_end(&mut request).await.unwrap();
        assert_eq!(&request[..4], b"warm");
        assert_eq!(&request[4..4 + payload.len()], payload);
        assert_eq!(&request[4 + payload.len()..], b"tail");
        assert_eq!(lock(&state).drops, 1);
    }
}

#[tokio::test]
async fn owned_2022_writes_interoperate_with_the_unchanged_server_and_scalar_reader() {
    use shadowsocks::relay::tcprelay::ProxyServerStream;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    for (kind, password) in methods_2022() {
        let key = SsKey::new(kind, password).unwrap();
        let (near, far) = tokio::io::duplex(127);
        let mut client = ClientStream::new(
            near,
            new_context(),
            &key,
            &Address::new("example.test", 443),
        );
        let mut server = ProxyServerStream::from_stream(
            SsContext::new_shared(ServerType::Server),
            far,
            kind,
            key.key(),
        );
        let payload = vec![0x53; 32734];
        let sending = async {
            let mut first = input(b"first", client.write_requirements());
            while !first.is_empty() {
                std::future::poll_fn(|cx| client.poll_write_buffer(cx, &mut first))
                    .await
                    .unwrap();
            }
            let mut buffer = input(&payload, client.write_requirements());
            let accepted = std::future::poll_fn(|cx| client.poll_write_buffer(cx, &mut buffer))
                .await
                .unwrap();
            assert_eq!(accepted, payload.len());
            assert!(buffer.is_empty());
            client.shutdown().await.unwrap();
            let mut response = Vec::new();
            loop {
                let buffer =
                    std::future::poll_fn(|cx| client.poll_read_buffer(cx, options(19, 17)))
                        .await
                        .unwrap();
                if buffer.is_empty() {
                    break;
                }
                assert!(buffer.headroom() >= 19 && buffer.tailroom() >= 17);
                response.extend_from_slice(buffer.as_slice());
            }
            response
        };
        let serving = async {
            assert_eq!(
                server.handshake().await.unwrap().to_string(),
                "example.test:443"
            );
            let mut request = Vec::new();
            server.read_to_end(&mut request).await.unwrap();
            assert_eq!(&request[..5], b"first");
            assert_eq!(&request[5..], payload);
            server.write_all(&request).await.unwrap();
            server.shutdown().await.unwrap();
            request
        };
        let (response, request) = tokio::join!(sending, serving);
        assert_eq!(response, request, "{kind:?}");
    }
}

#[cfg(feature = "server")]
async fn handshaked_server_pair(
    kind: CipherKind,
    password: &str,
) -> (
    ClientStream<Transport>,
    Arc<Mutex<State>>,
    ServerStream<Transport>,
    Arc<Mutex<State>>,
) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let key = SsKey::new(kind, password).unwrap();
    let (client_io, client_state) = transport(Vec::new());
    let mut client = ClientStream::new(
        client_io,
        new_context(),
        &key,
        &Address::new("example.test", 443),
    );
    client.write_all(b"hello").await.unwrap();
    client.flush().await.unwrap();
    let req_wire = std::mem::take(&mut lock(&client_state).outgoing);

    let (server_io, server_state) = transport(req_wire);
    let mut server = ServerStream::from_inner(
        ProxyServerStream::from_stream(
            SsContext::new_shared(ServerType::Server),
            server_io,
            kind,
            key.key(),
        ),
        kind,
    );
    assert_eq!(
        server.inner.handshake().await.unwrap().to_string(),
        "example.test:443"
    );
    let mut req = [0u8; 5];
    server.read_exact(&mut req).await.unwrap();
    assert_eq!(&req, b"hello");
    (client, client_state, server, server_state)
}

#[cfg(feature = "server")]
#[tokio::test]
async fn server_first_response_keeps_salt_and_2022_header() {
    use tokio::io::AsyncReadExt;

    for (kind, password, expected_first_wire_len) in [
        // Legacy AEAD: salt (16) + encrypted length (2+16) + encrypted "warm" (4+16) = 54.
        (
            CipherKind::AES_128_GCM,
            "server header",
            16 + 2 + 16 + 4 + 16,
        ),
        // AEAD-2022: salt (16) + fixed header (1+8+16+2 + 16) + payload ("warm" + 16) = 79.
        (
            CipherKind::AEAD2022_BLAKE3_AES_128_GCM,
            "AAAAAAAAAAAAAAAAAAAAAA==",
            16 + (1 + 8 + 16 + 2 + 16) + (4 + 16),
        ),
    ] {
        let (mut client, client_state, mut server, server_state) =
            handshaked_server_pair(kind, password).await;

        assert!(!server.inner.can_encrypt_in_place(), "{kind:?}");
        let mut cx = Context::from_waker(Waker::noop());
        let mut first = input(b"warm", server.write_requirements());

        // Partial backpressure during the first response must not unlock in-place sealing early.
        lock(&server_state).write_allowance = 5;
        assert!(server.poll_write_buffer(&mut cx, &mut first).is_pending());
        assert!(!server.inner.can_encrypt_in_place(), "{kind:?}");

        loop {
            lock(&server_state).write_allowance = 7;
            match server.poll_write_buffer(&mut cx, &mut first) {
                Poll::Ready(Ok(n)) => {
                    assert_eq!(n, 4);
                    break;
                }
                Poll::Ready(Err(err)) => panic!("first write failed: {err}"),
                Poll::Pending => assert!(!server.inner.can_encrypt_in_place(), "{kind:?}"),
            }
        }
        assert!(server.inner.can_encrypt_in_place(), "{kind:?}");
        assert_eq!(
            lock(&server_state).outgoing.len(),
            expected_first_wire_len,
            "{kind:?}"
        );

        lock(&server_state).write_allowance = usize::MAX;
        let payload = vec![0x61; chunk_payload(kind)];
        let mut second = input(&payload, server.write_requirements());
        let pointer = second.as_slice().as_ptr() as usize;
        assert!(matches!(
            server.poll_write_buffer(&mut cx, &mut second),
            Poll::Ready(Ok(n)) if n == payload.len()
        ));
        assert!(second.is_empty());
        assert_eq!(
            *lock(&server_state).write_pointers.last().unwrap() + server.requirements.front,
            pointer,
            "{kind:?}"
        );

        let wire = std::mem::take(&mut lock(&server_state).outgoing);
        {
            let mut cs = lock(&client_state);
            cs.incoming = wire;
            cs.at = 0;
        }
        let mut got = Vec::new();
        client.read_to_end(&mut got).await.unwrap();
        assert_eq!(&got[..4], b"warm", "{kind:?}");
        assert_eq!(&got[4..], payload, "{kind:?}");
    }
}

#[cfg(feature = "server")]
#[tokio::test]
async fn server_owned_writes_keep_storage_across_backpressure_flush_and_shutdown() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    for (kind, password) in [
        (CipherKind::AES_128_GCM, "server owned"),
        (
            CipherKind::AEAD2022_BLAKE3_AES_128_GCM,
            "AAAAAAAAAAAAAAAAAAAAAA==",
        ),
    ] {
        let (mut client, client_state, mut server, server_state) =
            handshaked_server_pair(kind, password).await;
        let chunk = chunk_payload(kind);
        let mut cx = Context::from_waker(Waker::noop());

        assert!(matches!(
            Pin::new(&mut server).poll_write(&mut cx, b"warm"),
            Poll::Ready(Ok(4))
        ));
        assert!(server.inner.can_encrypt_in_place(), "{kind:?}");

        // Backpressure mid-write: in-place sealed chunk stays in caller's buffer storage.
        let c1: Vec<u8> = (0..chunk).map(|i| (i & 0xFF) as u8).collect();
        let mut buf1 = input(&c1, server.write_requirements());
        let ptr1 = buf1.as_slice().as_ptr() as usize;
        lock(&server_state).write_allowance = 0;
        assert!(matches!(
            server.poll_write_buffer(&mut cx, &mut buf1),
            Poll::Ready(Ok(n)) if n == chunk
        ));
        assert!(buf1.is_empty());
        assert_eq!(
            server.owned_write.owed().as_ptr() as usize + server.requirements.front,
            ptr1,
            "{kind:?}"
        );

        // Next write must wait while the sealed chunk is still draining.
        let mut tail_buf = input(b"tail", server.write_requirements());
        assert!(
            server
                .poll_write_buffer(&mut cx, &mut tail_buf)
                .is_pending()
        );
        assert_eq!(tail_buf.as_slice(), b"tail");

        loop {
            lock(&server_state).write_allowance = 7;
            if Pin::new(&mut server).poll_flush(&mut cx).is_ready() {
                break;
            }
        }
        assert!(!server.owned_write.is_pending());

        // Start a fresh bulk write, queue a held tail, then half-close under backpressure.
        lock(&server_state).write_allowance = usize::MAX;
        let c2: Vec<u8> = (0..chunk)
            .map(|i| ((i.wrapping_mul(3) + 1) & 0xFF) as u8)
            .collect();
        let mut buf2 = input(&c2, server.write_requirements());
        assert!(matches!(
            server.poll_write_buffer(&mut cx, &mut buf2),
            Poll::Ready(Ok(n)) if n == chunk
        ));

        let before_tail = lock(&server_state).outgoing.len();
        assert!(matches!(
            server.poll_write_buffer(&mut cx, &mut tail_buf),
            Poll::Ready(Ok(4))
        ));
        assert_eq!(lock(&server_state).outgoing.len(), before_tail);

        // Trickle drain on poll_shutdown must flush the held tail before shutting down transport.
        lock(&server_state).write_allowance = 0;
        assert!(Pin::new(&mut server).poll_shutdown(&mut cx).is_pending());
        assert!(!lock(&server_state).shut);
        loop {
            lock(&server_state).write_allowance = 11;
            match Pin::new(&mut server).poll_shutdown(&mut cx) {
                Poll::Ready(Ok(())) => break,
                Poll::Ready(Err(err)) => panic!("shutdown failed: {err}"),
                Poll::Pending => assert!(!lock(&server_state).shut),
            }
        }
        assert!(lock(&server_state).shut);

        // Half-close keeps the client -> server read direction working.
        client.write_all(b"after-half-close").await.unwrap();
        client.flush().await.unwrap();
        let more_req = std::mem::take(&mut lock(&client_state).outgoing);
        {
            let mut ss = lock(&server_state);
            ss.incoming.extend_from_slice(&more_req);
        }
        let mut more_got = [0u8; 16];
        server.read_exact(&mut more_got).await.unwrap();
        assert_eq!(&more_got, b"after-half-close", "{kind:?}");

        // Close drops the underlying transport cleanly and loses zero server bytes.
        drop(server);
        assert_eq!(lock(&server_state).drops, 1);

        let resp_wire = std::mem::take(&mut lock(&server_state).outgoing);
        {
            let mut cs = lock(&client_state);
            cs.incoming = resp_wire;
            cs.at = 0;
        }
        let mut got = Vec::new();
        client.read_to_end(&mut got).await.unwrap();

        let mut expected = Vec::with_capacity(4 + 2 * chunk + 4);
        expected.extend_from_slice(b"warm");
        expected.extend_from_slice(&c1);
        expected.extend_from_slice(&c2);
        expected.extend_from_slice(b"tail");
        assert_eq!(got, expected, "{kind:?}");

        // Half-close while an in-place owned chunk is still pending must drain it completely.
        let (mut client, client_state, mut server, server_state) =
            handshaked_server_pair(kind, password).await;
        assert!(matches!(
            Pin::new(&mut server).poll_write(&mut cx, b"warm"),
            Poll::Ready(Ok(4))
        ));
        let mut buf3 = input(&c1, server.write_requirements());
        lock(&server_state).write_allowance = 0;
        assert!(matches!(
            server.poll_write_buffer(&mut cx, &mut buf3),
            Poll::Ready(Ok(n)) if n == chunk
        ));
        assert!(server.owned_write.is_pending());
        assert!(Pin::new(&mut server).poll_shutdown(&mut cx).is_pending());
        assert!(!lock(&server_state).shut);
        loop {
            lock(&server_state).write_allowance = 13;
            match Pin::new(&mut server).poll_shutdown(&mut cx) {
                Poll::Ready(Ok(())) => break,
                Poll::Ready(Err(err)) => panic!("shutdown draining owned_write failed: {err}"),
                Poll::Pending => assert!(!lock(&server_state).shut),
            }
        }
        assert!(!server.owned_write.is_pending());
        assert!(lock(&server_state).shut);
        drop(server);
        assert_eq!(lock(&server_state).drops, 1);

        let resp_wire = std::mem::take(&mut lock(&server_state).outgoing);
        {
            let mut cs = lock(&client_state);
            cs.incoming = resp_wire;
            cs.at = 0;
        }
        let mut got = Vec::new();
        client.read_to_end(&mut got).await.unwrap();
        assert_eq!(&got[..4], b"warm", "{kind:?}");
        assert_eq!(&got[4..], c1, "{kind:?}");
    }
}

#[cfg(feature = "server")]
#[tokio::test]
async fn server_none_cipher_keeps_passthrough_and_empty_requirements() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let kind = CipherKind::NONE;
    let (mut client, client_state, mut server, server_state) =
        handshaked_server_pair(kind, "secret").await;
    assert_eq!(server.requirements, BufferRequirements::default());
    assert_eq!(
        server.write_requirements(),
        BufferRequirements {
            front: 3,
            rear: 5,
            ..Default::default()
        }
    );
    assert!(!server.inner.can_encrypt_in_place());

    let payload: Vec<u8> = (0..32_768).map(|i| (i & 0xFF) as u8).collect();
    let mut buf = input(&payload, server.write_requirements());
    while !buf.is_empty() {
        let n = std::future::poll_fn(|cx| server.poll_write_buffer(cx, &mut buf))
            .await
            .unwrap();
        assert!(n > 0);
    }
    server.shutdown().await.unwrap();
    assert!(!server.inner.can_encrypt_in_place());
    assert!(lock(&server_state).shut);

    let wire = std::mem::take(&mut lock(&server_state).outgoing);
    assert_eq!(wire, payload);
    {
        let mut cs = lock(&client_state);
        cs.incoming = wire;
        cs.at = 0;
    }
    let mut got = Vec::new();
    client.read_to_end(&mut got).await.unwrap();
    assert_eq!(got, payload);
}

#[cfg(feature = "server")]
#[tokio::test]
async fn server_full_32kib_writes_emit_no_runt_chunks() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // 1. Owned StreamBuffer path (what the relay loop uses via ReadBufferOptions::for_copy).
    for (kind, password, expected_write_size, expected_full, expected_total) in [
        // Legacy AEAD mtu=16383: 4 * 32768 = 131072 = 8 * 16383 + 8 -> 8 full 16417B chunks + 1 final 42B.
        (CipherKind::AES_128_GCM, "runt owned", 16_383 + 2 + 32, 8, 9),
        // AEAD-2022 mtu=65535: 4 * 32768 -> 4 full 32802B chunks, zero remainder.
        (
            CipherKind::AEAD2022_BLAKE3_AES_128_GCM,
            "AAAAAAAAAAAAAAAAAAAAAA==",
            32_768 + 2 + 32,
            4,
            4,
        ),
    ] {
        let (mut client, client_state, mut server, server_state) =
            handshaked_server_pair(kind, password).await;
        server.write_all(b"warm").await.unwrap();
        server.flush().await.unwrap();
        lock(&server_state).write_sizes.clear();

        let total = 4 * 32_768;
        let payload: Vec<u8> = (0..total).map(|i| (i & 0xFF) as u8).collect();
        let read_opts =
            ReadBufferOptions::for_copy(Default::default(), server.write_requirements()).unwrap();
        let mut rest = payload.as_slice();
        while !rest.is_empty() {
            let mut buf = read_opts.take_for_read(32_768, 0).unwrap();
            let take = rest.len().min(buf.spare_mut().len());
            buf.spare_mut()[..take].copy_from_slice(&rest[..take]);
            buf.advance(take).unwrap();
            rest = &rest[take..];
            while !buf.is_empty() {
                let n = std::future::poll_fn(|cx| server.poll_write_buffer(cx, &mut buf))
                    .await
                    .unwrap();
                assert!(n > 0);
            }
        }
        server.shutdown().await.unwrap();

        let sizes = lock(&server_state).write_sizes.clone();
        assert!(
            !sizes.contains(&36),
            "{kind:?} emitted 36-byte runt chunk: {sizes:?}"
        );
        assert_eq!(
            sizes.iter().filter(|&&s| s == expected_write_size).count(),
            expected_full,
            "{kind:?} sizes={sizes:?}"
        );
        assert_eq!(sizes.len(), expected_total, "{kind:?} sizes={sizes:?}");

        let wire = std::mem::take(&mut lock(&server_state).outgoing);
        {
            let mut cs = lock(&client_state);
            cs.incoming = wire;
            cs.at = 0;
        }
        let mut got = Vec::new();
        client.read_to_end(&mut got).await.unwrap();
        assert_eq!(&got[..4], b"warm", "{kind:?}");
        assert_eq!(&got[4..], payload, "{kind:?}");
    }

    // 2. Scalar 32 KiB writes on legacy AEAD: Tail joins the 2-byte remainders instead of emitting 36B runts.
    let kind = CipherKind::AES_128_GCM;
    let (mut client, client_state, mut server, server_state) =
        handshaked_server_pair(kind, "runt scalar").await;
    server.write_all(b"warm").await.unwrap();
    server.flush().await.unwrap();
    lock(&server_state).write_sizes.clear();

    let total: usize = 4 * 32_768;
    let payload: Vec<u8> = (0..total)
        .map(|i| ((i.wrapping_mul(7)) & 0xFF) as u8)
        .collect();
    for block in payload.chunks(32_768) {
        server.write_all(block).await.unwrap();
    }
    server.shutdown().await.unwrap();

    let sizes = lock(&server_state).write_sizes.clone();
    assert!(
        !sizes.contains(&36),
        "scalar 32 KiB writes emitted 36-byte runt: {sizes:?}"
    );
    assert_eq!(sizes.len(), 9, "expected 8 full + 1 tail chunk: {sizes:?}");
    assert!(sizes[..8].iter().all(|&s| s == 16_383 + 2 + 32));
    assert_eq!(sizes[8], 8 + 2 + 32);

    let wire = std::mem::take(&mut lock(&server_state).outgoing);
    {
        let mut cs = lock(&client_state);
        cs.incoming = wire;
        cs.at = 0;
    }
    let mut got = Vec::new();
    client.read_to_end(&mut got).await.unwrap();
    assert_eq!(&got[..4], b"warm");
    assert_eq!(&got[4..], payload);
}
