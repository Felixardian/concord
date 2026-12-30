use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use concord_common::{IoSide, Stream};
use concord_net::{LoopbackGuard, Meter, RelayEnd, TrackedTcp, relay};
use concord_test_support::tcp_pair;
use concord_transport::{DialScope, Layer, TransportStack, WsOptions};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio_util::sync::CancellationToken;

use super::*;
use crate::testing::{pattern, test_tasks};

#[derive(Default)]
struct Counts {
    room: AtomicUsize,
    read: AtomicUsize,
    written: AtomicUsize,
}

/// The node's socket, counting what is copied through it instead of moved by the kernel, and
/// taking no more than `room` bytes.
struct Wire {
    socket: TrackedTcp,
    counts: Arc<Counts>,
}

impl AsyncRead for Wire {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        std::task::ready!(Pin::new(&mut this.socket).poll_read(cx, buf))?;
        let read = buf.filled().len() - before;
        this.counts.read.fetch_add(read, Ordering::Relaxed);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Wire {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let room = this.counts.room.load(Ordering::Relaxed);
        if room == 0 {
            return Poll::Pending;
        }
        let data = &data[..data.len().min(room)];
        let sent = std::task::ready!(Pin::new(&mut this.socket).poll_write(cx, data))?;
        this.counts.room.fetch_sub(sent, Ordering::Relaxed);
        this.counts.written.fetch_add(sent, Ordering::Relaxed);
        Poll::Ready(Ok(sent))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().socket).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().socket).poll_shutdown(cx)
    }
}

impl Stream for Wire {
    concord_common::stream_policy!(socket;
        forward: tcp, into_tcp;
        default: read_requirements, write_requirements, poll_read_buffer, poll_write_buffer,
            peer_addr, needs_handshake, direct, into_split, write_closed);
}

fn wire(socket: TcpStream, guard: &Arc<LoopbackGuard>, room: usize) -> (BoxStream, Arc<Counts>) {
    let counts = Arc::new(Counts::default());
    counts.room.store(room, Ordering::Relaxed);
    let wire = Wire {
        socket: guard.track_tcp(socket),
        counts: counts.clone(),
    };
    (Box::new(wire), counts)
}

fn header() -> Vec<u8> {
    request_header(&[7; 16], None, CMD_TCP, &Address::new("node.test", 443)).unwrap()
}

/// The stack `Vless::connect` builds over its transport.
fn vless(io: BoxStream) -> BoxStream {
    Box::new(Kick::new(response_skip(HeadFirst::new(io, header()))))
}

fn open(stream: &BoxStream) -> [bool; 2] {
    [IoSide::Write, IoSide::Read].map(|side| stream.tcp(side).is_some())
}

async fn bounded<T>(future: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(30), future)
        .await
        .expect("the exchange stalled")
}

#[tokio::test]
async fn each_direction_gives_up_the_socket_once_its_own_header_is_through() {
    let guard = LoopbackGuard::new(true);
    let (near, mut far) = tcp_pair().await;
    let (local, peer) = (near.local_addr().unwrap(), near.peer_addr().unwrap());
    let (io, counts) = wire(near, &guard, 10);
    let mut stream = vless(io);
    assert_eq!(open(&stream), [false, false]);

    bounded(stream.write_all(b"first")).await.unwrap();
    assert_eq!(
        open(&stream),
        [false, false],
        "the rest of the header waits"
    );
    counts.room.store(usize::MAX, Ordering::Relaxed);
    bounded(stream.flush()).await.unwrap();
    assert_eq!(open(&stream), [true, false]);
    let expected = [header().as_slice(), b"first"].concat();
    let mut sent = vec![0; expected.len()];
    bounded(far.read_exact(&mut sent)).await.unwrap();
    assert_eq!(sent, expected);

    far.write_all(&[0]).await.unwrap();
    bounded(std::future::poll_fn(|cx| {
        let mut byte = [0];
        let read = Pin::new(&mut stream).poll_read(cx, &mut ReadBuf::new(&mut byte));
        assert!(read.is_pending(), "half a reply head is no payload");
        match counts.read.load(Ordering::Relaxed) {
            0 => Poll::Pending,
            _ => Poll::Ready(()),
        }
    }))
    .await;
    assert_eq!(open(&stream), [true, false]);
    far.write_all(&[2, 9, 9, b'h', b'i']).await.unwrap();
    let mut got = [0; 2];
    bounded(stream.read_exact(&mut got)).await.unwrap();
    assert_eq!(&got, b"hi");
    assert_eq!(open(&stream), [true, true]);

    let Ok(socket) = stream.into_tcp() else {
        panic!("both directions are bare");
    };
    assert!(guard.check_flow(local, Some(peer)).is_err());
    drop(socket);
    assert!(guard.check_flow(local, Some(peer)).is_ok());
}

#[derive(Default)]
struct Metered {
    up: AtomicUsize,
    down: AtomicUsize,
}

impl Meter for Metered {
    fn on_upload(&self, bytes: u64) {
        self.up.fetch_add(bytes as usize, Ordering::Relaxed);
    }

    fn on_download(&self, bytes: u64) {
        self.down.fetch_add(bytes as usize, Ordering::Relaxed);
    }
}

/// Reads up to the blank line that ends an HTTP head.
async fn skip_http_head(server: &mut TcpStream) {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(server.read_u8().await.unwrap());
    }
}

const SWITCH: &[u8] =
    b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n";

async fn upgraded(io: BoxStream) -> BoxStream {
    let options = WsOptions {
        path: "/".into(),
        v2ray_http_upgrade: true,
        v2ray_http_upgrade_fast_open: true,
        ..WsOptions::default()
    };
    TransportStack::new(vec![Layer::Ws(options)], test_tasks())
        .apply(io, "node.test", &DialScope::default())
        .await
        .unwrap()
}

/// Relays both ways through a node, whose target speaks first or only after the client has
/// closed its side.
async fn exchange(upgrade: bool, server_first: bool) {
    let guard = LoopbackGuard::new(true);
    let (mut client, inbound) = tcp_pair().await;
    let (near, mut server) = tcp_pair().await;
    let (mut io, counts) = wire(near, &guard, usize::MAX);
    if upgrade {
        io = upgraded(io).await;
    }
    let (upload, download) = (pattern(3_000_000), pattern(2_900_001));
    let serve = async {
        if upgrade {
            skip_http_head(&mut server).await;
        }
        let mut head = vec![0; header().len()];
        server.read_exact(&mut head).await.unwrap();
        assert_eq!(head, header());
        let mut reply = if upgrade { SWITCH.to_vec() } else { Vec::new() };
        reply.extend([0, 1, 9]);
        let mut got = Vec::new();
        if server_first {
            reply.extend(b"hello");
            server.write_all(&reply).await.unwrap();
            let (mut read, mut write) = server.split();
            let (read, wrote) = tokio::join!(read.read_to_end(&mut got), async {
                write.write_all(&download).await?;
                write.shutdown().await
            });
            read.unwrap();
            wrote.unwrap();
        } else {
            server.read_to_end(&mut got).await.unwrap();
            reply.extend(&download);
            server.write_all(&reply).await.unwrap();
            server.shutdown().await.unwrap();
        }
        got
    };
    let ask = async {
        if server_first {
            let mut hello = [0; 5];
            client.read_exact(&mut hello).await.unwrap();
            assert_eq!(&hello, b"hello");
        }
        let (mut read, mut write) = client.split();
        let mut got = Vec::new();
        let (read, wrote) = tokio::join!(read.read_to_end(&mut got), async {
            write.write_all(&upload).await?;
            write.shutdown().await
        });
        read.unwrap();
        wrote.unwrap();
        got
    };
    let (meter, cancel) = (Metered::default(), CancellationToken::new());
    let relaying = relay(Box::new(inbound), vless(io), &meter, &cancel);
    let (outcome, sent, got) = bounded(async { tokio::join!(relaying, serve, ask) }).await;

    assert!(matches!(outcome.end, RelayEnd::Eof), "{:?}", outcome.end);
    assert!(sent == upload, "the upload arrived changed");
    assert!(got == download, "the download arrived changed");
    let greeting = if server_first { 5 } else { 0 };
    let moved = [upload.len(), download.len() + greeting];
    assert_eq!(
        [outcome.upload, outcome.download].map(|n| n as usize),
        moved
    );
    let metered = [&meter.up, &meter.down].map(|n| n.load(Ordering::Relaxed));
    assert_eq!(metered, moved);
    if cfg!(any(target_os = "linux", target_os = "android")) {
        let copied = [&counts.written, &counts.read].map(|n| n.load(Ordering::Relaxed));
        assert!(copied[0] < 128 * 1024, "{copied:?}: the upload was copied");
        assert!(
            upgrade || copied[1] < 128 * 1024,
            "{copied:?}: the download was copied"
        );
    }
}

#[tokio::test]
async fn a_client_that_speaks_first_and_closes_keeps_every_byte_past_the_headers() {
    exchange(false, false).await;
}

#[tokio::test]
async fn a_target_that_speaks_first_keeps_every_byte_past_the_headers() {
    exchange(false, true).await;
}

#[tokio::test]
async fn an_http_upgrade_opened_early_keeps_every_byte_past_the_headers() {
    exchange(true, false).await;
}
