//! What quinn does when a UDP socket stops working.
#![cfg(unix)]
#![allow(
    unsafe_code,
    clippy::disallowed_methods,
    reason = "the tests break loopback sockets they bind directly, and count the heap"
)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::fmt;
use std::future::poll_fn;
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
#[cfg(target_vendor = "apple")]
use std::os::fd::OwnedFd;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicIsize, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use concord_test_support::localhost_tls;
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::udp::{RecvMeta, Transmit};
use quinn::{
    AsyncUdpSocket, ClientConfig, Endpoint, EndpointConfig, Runtime, ServerConfig, TokioRuntime,
    UdpPoller,
};

static LIVE: AtomicIsize = AtomicIsize::new(0);

struct Counting;

// SAFETY: every block comes from and goes back to System with the caller's layout.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        LIVE.fetch_add(layout.size() as isize, Ordering::Relaxed);
        // SAFETY: the caller satisfies GlobalAlloc's contract for this layout.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        LIVE.fetch_sub(layout.size() as isize, Ordering::Relaxed);
        // SAFETY: the block was allocated through System with this layout.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

const LOOPBACK: (Ipv4Addr, u16) = (Ipv4Addr::LOCALHOST, 0);

/// A socket the kernel has shut for reading, and the peer that keeps its port open.
#[cfg(target_vendor = "apple")]
fn shut_socket(connected: bool) -> (UdpSocket, UdpSocket) {
    let peer = UdpSocket::bind(LOOPBACK).unwrap();
    let socket = UdpSocket::bind(LOOPBACK).unwrap();
    socket.connect(peer.local_addr().unwrap()).unwrap();
    let handle = std::net::TcpStream::from(OwnedFd::from(socket.try_clone().unwrap()));
    handle.shutdown(std::net::Shutdown::Read).unwrap();
    if !connected {
        // A connect that fails takes the old peer away first.
        socket.connect((Ipv4Addr::UNSPECIFIED, 0)).unwrap_err();
    }
    assert_eq!(socket.peer_addr().is_ok(), connected);
    (socket, peer)
}

/// What a task that reads `socket` gets within `span`.
async fn read_for(socket: UdpSocket, span: Duration) -> Option<io::Result<usize>> {
    let socket = TokioRuntime.wrap_udp_socket(socket).unwrap();
    let mut buf = [0; 2048];
    let read = poll_fn(|cx| {
        let mut meta = [RecvMeta::default()];
        socket.poll_recv(cx, &mut [IoSliceMut::new(&mut buf)], &mut meta)
    });
    tokio::time::timeout(span, read).await.ok()
}

#[cfg(target_vendor = "apple")]
#[tokio::test]
async fn a_shut_socket_reports_its_end_with_and_without_a_peer() {
    for connected in [true, false] {
        let (socket, _peer) = shut_socket(connected);
        let read = read_for(socket, Duration::from_secs(5)).await;
        let end = read.expect("nothing was reported").unwrap_err();
        assert_eq!(end.kind(), io::ErrorKind::UnexpectedEof, "{connected}");
    }
}

/// Sends `b"ping"` to `to` through `socket` once it is writable.
async fn ping(socket: &Arc<dyn AsyncUdpSocket>, to: SocketAddr) -> io::Result<()> {
    let mut poller = socket.clone().create_io_poller();
    poll_fn(|cx| poller.as_mut().poll_writable(cx)).await?;
    socket.try_send(&Transmit {
        destination: to,
        ecn: Some(quinn::udp::EcnCodepoint::Ect0),
        contents: b"ping",
        segment_size: None,
        src_ip: None,
    })
}

#[tokio::test]
async fn a_connected_socket_sends_and_receives() {
    for ip in [
        IpAddr::from(Ipv4Addr::LOCALHOST),
        Ipv6Addr::LOCALHOST.into(),
    ] {
        let peer = tokio::net::UdpSocket::bind((ip, 0)).await.unwrap();
        let to = peer.local_addr().unwrap();
        let socket = UdpSocket::bind((ip, 0)).unwrap();
        socket.connect(to).unwrap();
        let from = socket.local_addr().unwrap();
        let sender = TokioRuntime
            .wrap_udp_socket(socket.try_clone().unwrap())
            .unwrap();
        ping(&sender, to).await.unwrap();
        let mut buf = [0; 16];
        let received = tokio::time::timeout(Duration::from_secs(5), peer.recv_from(&mut buf));
        assert_eq!(received.await.unwrap().unwrap(), (4, from));
        peer.send_to(b"pong", from).await.unwrap();
        drop(sender);
        let read = read_for(socket, Duration::from_secs(5)).await;
        assert_eq!(read.unwrap().unwrap(), 1);
    }
}

#[tokio::test]
async fn a_refusal_ends_neither_sending_nor_receiving() {
    let gone = UdpSocket::bind(LOOPBACK).unwrap();
    let to = gone.local_addr().unwrap();
    let socket = UdpSocket::bind(LOOPBACK).unwrap();
    socket.connect(to).unwrap();
    drop(gone);
    let sender = TokioRuntime
        .wrap_udp_socket(socket.try_clone().unwrap())
        .unwrap();
    for _ in 0..5 {
        ping(&sender, to).await.unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let read = read_for(socket, Duration::from_millis(200)).await;
    assert!(read.is_none(), "{read:?}");
}

/// Once `broken`, refuses to send, and hands out the last datagram it received `replays` times.
struct Breaking {
    inner: Arc<dyn AsyncUdpSocket>,
    broken: AtomicBool,
    replays: AtomicUsize,
    last: Mutex<(Vec<u8>, RecvMeta)>,
}

impl fmt::Debug for Breaking {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Breaking")
    }
}

impl AsyncUdpSocket for Breaking {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.inner.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        if self.broken.load(Ordering::SeqCst) {
            return Err(io::ErrorKind::AddrNotAvailable.into());
        }
        self.inner.try_send(transmit)
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let mut last = self.last.lock().unwrap();
        let left = self.replays.load(Ordering::SeqCst);
        if left > 0 {
            self.replays.store(left - 1, Ordering::SeqCst);
            bufs[0][..last.0.len()].copy_from_slice(&last.0);
            meta[0] = last.1;
            return Poll::Ready(Ok(1));
        }
        let polled = self.inner.poll_recv(cx, bufs, meta);
        if let Poll::Ready(Ok(_)) = polled {
            *last = (bufs[0][..meta[0].len].to_vec(), meta[0]);
        }
        polled
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }
}

#[tokio::test]
async fn a_connection_that_cannot_send_ends_and_keeps_no_more_packets() {
    const REPLAYS: usize = 10_000;
    let (mut server_tls, mut client_tls) = localhost_tls(rustls::DEFAULT_VERSIONS);
    server_tls.alpn_protocols = vec![b"errors".to_vec()];
    client_tls.alpn_protocols = vec![b"errors".to_vec()];
    let server = Endpoint::server(
        ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(server_tls).unwrap())),
        LOOPBACK.into(),
    )
    .unwrap();
    let socket = Arc::new(Breaking {
        inner: TokioRuntime
            .wrap_udp_socket(UdpSocket::bind(LOOPBACK).unwrap())
            .unwrap(),
        broken: AtomicBool::new(false),
        replays: AtomicUsize::new(0),
        last: Mutex::default(),
    });
    let mut client = Endpoint::new_with_abstract_socket(
        EndpointConfig::default(),
        None,
        socket.clone(),
        Arc::new(TokioRuntime),
    )
    .unwrap();
    client.set_default_client_config(ClientConfig::new(Arc::new(
        QuicClientConfig::try_from(client_tls).unwrap(),
    )));
    let connecting = client
        .connect(server.local_addr().unwrap(), "localhost")
        .unwrap();
    let (conn, peer) = tokio::join!(connecting, async { server.accept().await.unwrap().await });
    let (conn, peer) = (conn.unwrap(), peer.unwrap());
    // With one handle left, quinn closes the connection as the driver goes.
    let _other = conn.clone();
    let packet = bytes::Bytes::from(vec![7; 1000]);
    peer.send_datagram(packet.clone()).unwrap();
    conn.read_datagram().await.unwrap();

    socket.broken.store(true, Ordering::SeqCst);
    conn.send_datagram(packet.clone()).unwrap();
    tokio::time::timeout(Duration::from_secs(5), conn.closed())
        .await
        .expect("the handle was not told");

    let before = LIVE.load(Ordering::Relaxed);
    socket.replays.store(REPLAYS, Ordering::SeqCst);
    peer.send_datagram(packet).unwrap();
    tokio::time::timeout(Duration::from_secs(10), async {
        while socket.replays.load(Ordering::SeqCst) > 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the endpoint stopped reading");
    let kept = LIVE.load(Ordering::Relaxed) - before;
    assert!(
        kept < 1 << 20,
        "{kept} bytes are kept for a dead connection"
    );
}
