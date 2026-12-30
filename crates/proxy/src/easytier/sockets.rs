//! easytier-core's socket traits over Concord's sockets. Each socket belongs to one run of the
//! node and fails once that run has ended, whoever still holds it; a listener waits instead.

use std::collections::HashMap;
use std::io::{self, IoSlice};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use async_trait::async_trait;
use concord_common::sync::lock;
use concord_common::task::until_cancelled;
use concord_common::{
    Address, BoxRead, BoxStream, BoxWrite, IoSide, PacketBuf, PacketSession, PacketSessionExt as _,
    Tasks, recv_packet,
};
use concord_platform::is_unconnected_icmp_report;
use easytier_core::socket::tcp::{VirtualTcpListener, VirtualTcpSocket, VirtualTcpSplit};
use easytier_core::socket::udp::VirtualUdpSocket;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{mpsc, watch};
use tokio_util::sync::{CancellationToken, WaitForCancellationFutureOwned};
use tokio_util::task::AbortOnDropHandle;

use super::underlay::Reach;

/// Destinations one socket behind a `dialer-proxy` keeps a session for at once.
pub(super) const VIA_PATHS: usize = 256;
/// Datagrams received for one socket behind a `dialer-proxy` and not yet read by the node; more
/// are dropped, as a full socket buffer drops them.
const VIA_INBOX: usize = 256;

fn closed() -> io::Error {
    io::ErrorKind::ConnectionAborted.into()
}

/// `op`, given up when the run is over.
pub(super) async fn hold<T>(
    over: &CancellationToken,
    op: impl Future<Output = io::Result<T>>,
) -> io::Result<T> {
    until_cancelled(over, op)
        .await
        .unwrap_or_else(|| Err(closed()))
}

/// One direction of a connection, let go of when the run is over.
struct Half<T> {
    io: Option<T>,
    over: Pin<Box<WaitForCancellationFutureOwned>>,
}

impl<T: Unpin> Half<T> {
    fn new(io: T, over: &CancellationToken) -> Half<T> {
        Half {
            io: Some(io),
            // Its own token: every poll locks it, and the run's is shared by all the sockets.
            over: Box::pin(over.child_token().cancelled_owned()),
        }
    }

    fn poll<R>(
        &mut self,
        cx: &mut Context<'_>,
        op: impl FnOnce(Pin<&mut T>, &mut Context<'_>) -> Poll<io::Result<R>>,
    ) -> Poll<io::Result<R>> {
        if self.over.as_mut().poll(cx).is_ready() {
            self.io = None;
        }
        match &mut self.io {
            Some(io) => op(Pin::new(io), cx),
            None => Poll::Ready(Err(closed())),
        }
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for Half<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.get_mut().poll(cx, |io, cx| io.poll_read(cx, buf))
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for Half<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.get_mut().poll(cx, |io, cx| io.poll_write(cx, data))
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        self.get_mut()
            .poll(cx, |io, cx| io.poll_write_vectored(cx, data))
    }

    fn is_write_vectored(&self) -> bool {
        self.io.as_ref().is_some_and(T::is_write_vectored)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().poll(cx, |io, cx| io.poll_flush(cx))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().poll(cx, |io, cx| io.poll_shutdown(cx))
    }
}

pub(super) struct Tcp {
    read: Half<BoxRead>,
    write: Half<BoxWrite>,
    local: SocketAddr,
    peer: SocketAddr,
}

impl Tcp {
    fn new(io: BoxStream, local: SocketAddr, peer: SocketAddr, over: &CancellationToken) -> Tcp {
        let (read, write) = io.into_split();
        Tcp {
            read: Half::new(read, over),
            write: Half::new(write, over),
            local,
            peer,
        }
    }

    pub(super) async fn connect(
        reach: &Reach,
        over: &CancellationToken,
        peer: SocketAddr,
    ) -> io::Result<Tcp> {
        let io = hold(over, reach.connect(peer)).await?;
        let local = io
            .tcp(IoSide::Write)
            .and_then(|tcp| tcp.local_addr().ok())
            .unwrap_or_else(|| super::unspecified(peer.is_ipv6()));
        Ok(Tcp::new(io, local, peer, over))
    }
}

impl AsyncRead for Tcp {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().read).poll_read(cx, buf)
    }
}

impl AsyncWrite for Tcp {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().write).poll_write(cx, data)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().write).poll_write_vectored(cx, data)
    }

    fn is_write_vectored(&self) -> bool {
        self.write.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().write).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().write).poll_shutdown(cx)
    }
}

impl VirtualTcpSocket for Tcp {
    fn into_split(self) -> VirtualTcpSplit {
        (Box::new(self.read), Box::new(self.write))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local)
    }

    fn peer_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.peer)
    }
}

pub(super) struct Listener {
    pub(super) socket: TcpListener,
    pub(super) over: CancellationToken,
}

#[async_trait]
impl VirtualTcpListener for Listener {
    type Socket = Tcp;

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    /// easytier-core's hole-punching accept loop retries an error at once, without a point where it
    /// yields or can be aborted, so the end of the run is not reported.
    async fn accept(&self) -> io::Result<(Tcp, SocketAddr)> {
        let Some(accepted) = until_cancelled(&self.over, self.socket.accept()).await else {
            return std::future::pending().await;
        };
        let (stream, peer) = accepted?;
        let local = stream.local_addr()?;
        let _ = stream.set_nodelay(true);
        let tcp = Tcp::new(Box::new(stream), local, peer, &self.over);
        Ok((tcp, peer))
    }
}

pub(super) struct Udp {
    /// Behind a `dialer-proxy` it only holds the port the node was told it has.
    socket: UdpSocket,
    via: Option<Via>,
    reach: Arc<Reach>,
    over: CancellationToken,
}

impl Udp {
    pub(super) fn bind(
        reach: Arc<Reach>,
        over: CancellationToken,
        tasks: &Tasks,
        local: SocketAddr,
    ) -> io::Result<Udp> {
        let socket = reach.bind_udp(local)?;
        let over = over.child_token();
        let via = reach
            .via()
            .then(|| Via::new(reach.clone(), over.clone(), tasks.clone()));
        Ok(Udp {
            socket,
            via,
            reach,
            over,
        })
    }

    async fn receive(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        if let Some(via) = &self.via {
            return via.receive(buf).await;
        }
        loop {
            match self.socket.recv_from(buf).await {
                Err(err) if is_unconnected_icmp_report(&err) => {}
                received => return received,
            }
        }
    }
}

#[async_trait]
impl VirtualUdpSocket for Udp {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    async fn send_to(&self, data: &[u8], to: SocketAddr) -> io::Result<usize> {
        if let Some(via) = &self.via {
            return hold(&self.over, via.send(data, to)).await;
        }
        self.reach.admits(to)?;
        hold(&self.over, self.socket.send_to(data, to)).await
    }

    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        hold(&self.over, self.receive(buf)).await
    }
}

/// The datagrams of a socket behind a `dialer-proxy`: one session of the proxy's per destination.
struct Via {
    reach: Arc<Reach>,
    over: CancellationToken,
    tasks: Tasks,
    paths: Mutex<Paths>,
    arrived: mpsc::Sender<(SocketAddr, Vec<u8>)>,
    inbox: tokio::sync::Mutex<mpsc::Receiver<(SocketAddr, Vec<u8>)>>,
}

#[derive(Default)]
struct Paths {
    open: HashMap<SocketAddr, Destination>,
    used: u64,
}

/// The session of one destination, absent until it is open. The channel closes when the task that
/// holds it ends, which fails every send waiting here.
type Opened = watch::Receiver<Option<Arc<dyn PacketSession>>>;

struct Destination {
    opened: Opened,
    _task: AbortOnDropHandle<()>,
    used: u64,
}

async fn send_on(opened: &mut Opened, data: &[u8], to: SocketAddr) -> io::Result<()> {
    let session = opened
        .wait_for(Option::is_some)
        .await
        .ok()
        .and_then(|session| session.clone())
        .ok_or_else(closed)?;
    let mut packet = PacketBuf::with_headroom(session.headroom());
    packet.extend_from_slice(data);
    let to = Address::Socket(to);
    tokio::select! {
        biased;
        sent = session.send(&mut packet, &to) => sent,
        () = async { while opened.changed().await.is_ok() {} } => Err(closed()),
    }
}

impl Via {
    fn new(reach: Arc<Reach>, over: CancellationToken, tasks: Tasks) -> Via {
        let (arrived, inbox) = mpsc::channel(VIA_INBOX);
        Via {
            reach,
            over,
            tasks,
            paths: Mutex::default(),
            arrived,
            inbox: tokio::sync::Mutex::new(inbox),
        }
    }

    async fn receive(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let (from, data) = self.inbox.lock().await.recv().await.ok_or_else(closed)?;
        let len = data.len().min(buf.len());
        if let (Some(into), Some(data)) = (buf.get_mut(..len), data.get(..len)) {
            into.copy_from_slice(data);
        }
        Ok((len, from))
    }

    async fn send(&self, data: &[u8], to: SocketAddr) -> io::Result<usize> {
        let mut opened = self.open(to);
        let sent = send_on(&mut opened, data, to).await;
        if sent.is_err() {
            self.forget(to, &opened);
        }
        sent.map(|()| data.len())
    }

    fn open(&self, to: SocketAddr) -> Opened {
        let mut paths = lock(&self.paths);
        paths.used += 1;
        let used = paths.used;
        if let Some(open) = paths.open.get_mut(&to) {
            open.used = used;
            return open.opened.clone();
        }
        if paths.open.len() >= VIA_PATHS
            && let Some(oldest) = paths.open.iter().min_by_key(|(_, open)| open.used)
        {
            let oldest = *oldest.0;
            paths.open.remove(&oldest);
        }
        let (open, opened) = watch::channel(None);
        let task = self.tasks.spawn(carry(
            self.reach.clone(),
            self.over.clone(),
            to,
            open,
            self.arrived.clone(),
        ));
        let destination = Destination {
            opened: opened.clone(),
            _task: AbortOnDropHandle::new(task),
            used,
        };
        paths.open.insert(to, destination);
        opened
    }

    /// The next send to `to` opens a session anew.
    fn forget(&self, to: SocketAddr, opened: &Opened) {
        let mut paths = lock(&self.paths);
        let current = paths.open.get(&to);
        if current.is_some_and(|open| open.opened.same_channel(opened)) {
            paths.open.remove(&to);
        }
    }
}

/// Opens the session for one destination, then reads its replies until either is gone.
async fn carry(
    reach: Arc<Reach>,
    over: CancellationToken,
    to: SocketAddr,
    opened: watch::Sender<Option<Arc<dyn PacketSession>>>,
    arrived: mpsc::Sender<(SocketAddr, Vec<u8>)>,
) {
    let ended: io::Result<()> = hold(&over, async {
        let session = reach.carrier(to).await?;
        opened.send_replace(Some(session.clone()));
        loop {
            let (data, from) = recv_packet(&*session).await?;
            let from = match from {
                Address::Socket(from) => from,
                Address::Domain(..) => to,
            };
            let _ = arrived.try_send((from, data.as_slice().to_vec()));
        }
    })
    .await;
    if let Err(err) = ended {
        tracing::debug!("[EasyTier]({}) UDP to {to}: {err}", reach.name());
    }
    opened.send_replace(None);
}
