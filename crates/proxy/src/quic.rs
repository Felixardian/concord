use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use concord_common::addr::unmap_socket;
use concord_common::packet::Take;
use concord_common::session_slot::SessionSlot;
use concord_common::waiters::Ticket;
use concord_common::{
    Address, ConnStep, DialCx, Initiator, SockOpts, SocketFactory, Tasks, UdpPayload,
};
use quinn::congestion::ControllerFactory;
use quinn::crypto::rustls::QuicClientConfig;
use quinn::{AsyncUdpSocket, Endpoint, EndpointConfig, Runtime, TokioRuntime};
use rand::seq::IndexedRandom;
use tokio::sync::mpsc;
use tokio::sync::mpsc::error::TrySendError;
use tokio_util::sync::PollSender;

use concord_config::congestion::{self, Congestion};
use concord_config::proxy::TlsOpts;
use concord_quic::{
    BbrProfile, Hop, INITIAL_PACKET_SIZE, Inbox, ObfsSpec, QuicConn, SessionSocket, SocketOpener,
    SwitchFactory, TrackedRuntime, Transport, bbr_factory, bbr_window_of, close_on_stop, io_error,
    wrap_socket,
};
use concord_tls::{EchFailure, QuicOffer, QuicTls, TlsOptions, TrustStore, redial_once};
use concord_transport::DialScope;

use crate::ctx::{BuildCtx, BuildError};
use crate::tlsmap::{TlsSpec, tls_options};
use concord_net::dial_each;

use crate::node::{Egress, resolve_server};
use crate::util::lock;

pub(crate) fn datagram_error(err: quinn::SendDatagramError) -> io::Error {
    match err {
        quinn::SendDatagramError::TooLarge => {
            io::Error::new(io::ErrorKind::InvalidInput, "datagram too large")
        }
        other => io::Error::other(other),
    }
}

pub(crate) fn poll_enqueue<T: Send + 'static>(
    queue: &mpsc::Sender<T>,
    cx: &mut Context<'_>,
    ticket: Option<&mut Ticket>,
    job: impl FnOnce() -> io::Result<T>,
) -> Poll<io::Result<()>> {
    let closed = || io::Error::from(io::ErrorKind::BrokenPipe);
    if let Some(ticket) = ticket {
        return ticket.with_held(
            || PollSender::new(queue.clone()),
            |place| {
                ready!(place.poll_reserve(cx)).map_err(|_| closed())?;
                Poll::Ready(place.send_item(job()?).map_err(|_| closed()))
            },
        );
    }
    match queue.try_reserve() {
        Ok(place) => {
            place.send(job()?);
            Poll::Ready(Ok(()))
        }
        Err(TrySendError::Full(())) => {
            // By its null data: `will_wake` misses a no-op waker another crate made.
            debug_assert!(
                cx.waker().data().is_null(),
                "a send that waits for a place holds a ticket"
            );
            Poll::Pending
        }
        Err(TrySendError::Closed(())) => Poll::Ready(Err(closed())),
    }
}

/// Single-owner open/closed state around a QUIC session [`Inbox`].
pub(crate) struct InboxSlot<Q = Inbox, D = bytes::Bytes>(Mutex<Option<Slot<Q, D>>>);

struct Slot<Q, D> {
    inbox: Q,
    refused: Option<(Address, D)>,
}

impl<Q, D: AsRef<[u8]>> InboxSlot<Q, D> {
    pub(crate) fn new(inbox: Q) -> Self {
        let refused = None;
        InboxSlot(Mutex::new(Some(Slot { inbox, refused })))
    }

    pub(crate) fn is_closed(&self) -> bool {
        lock(&self.0).is_none()
    }

    /// `take` runs outside the lock, so it may close the slot.
    pub(crate) fn poll_lend(
        &self,
        cx: &mut Context<'_>,
        next: impl FnOnce(&mut Q, &mut Context<'_>) -> Poll<Option<(Address, D)>>,
        take: &mut Take<'_>,
    ) -> Poll<io::Result<()>> {
        let received = match lock(&self.0).as_mut() {
            Some(slot) => match slot.refused.take() {
                Some(refused) => Some(refused),
                None => ready!(next(&mut slot.inbox, cx)),
            },
            None => None,
        };
        let (from, data) = received.ok_or(io::ErrorKind::BrokenPipe)?;
        let Err(from) = take(cx, UdpPayload::Borrowed(data.as_ref()), from) else {
            return Poll::Ready(Ok(()));
        };
        if let Some(slot) = lock(&self.0).as_mut() {
            slot.refused = Some((from, data));
        }
        Poll::Pending
    }

    /// Drops the [`Inbox`] outside the lock, which releases its session; `true` on the first call.
    pub(crate) fn close(&self) -> bool {
        let inbox = lock(&self.0).take();
        inbox.is_some()
    }
}

/// quic-go's `HandshakeIdleTimeout`; quinn has no separate handshake timer, so a dial
/// without its own deadline gets this as a whole-handshake bound.
pub(crate) const HANDSHAKE_IDLE: Duration = Duration::from_secs(5);
const CLIENT_CID_LENGTH: usize = 0;

fn client_endpoint_config() -> EndpointConfig {
    let mut config = EndpointConfig::default();
    config.cid_generator(|| {
        Box::new(quinn_proto::RandomConnectionIdGenerator::new(
            CLIENT_CID_LENGTH,
        ))
    });
    config
}

pub(crate) enum Crypto {
    Rustls(Arc<rustls::ClientConfig>),
    /// A looked-up list is asked for through the active per-dial [`DialScope`].
    Ech(Arc<QuicTls>),
    Custom(Arc<dyn quinn::crypto::ClientConfig>),
}

/// What one handshake runs its TLS with.
enum Offer {
    Plain(Arc<dyn quinn::crypto::ClientConfig>),
    Ech(QuicOffer, Arc<rustls::ClientConfig>),
}

fn handshake_deadline(cx: &DialCx<'_>) -> tokio::time::Instant {
    tokio::time::Instant::now() + cx.remaining().unwrap_or(HANDSHAKE_IDLE)
}

async fn within<F: Future>(until: tokio::time::Instant, work: F) -> io::Result<F::Output> {
    tokio::time::timeout_at(until, work)
        .await
        .map_err(|_| io::ErrorKind::TimedOut.into())
}

pub(crate) enum LinkTransport {
    Fixed(Arc<quinn::TransportConfig>),
    /// Builds a fresh per-attempt [`SwitchFactory`] seeded with `initial` so concurrent dials
    /// never share a controller slot. `transport.congestion` must be `None` (it is replaced
    /// with the per-attempt `SwitchFactory`).
    Switchable {
        transport: Transport,
        initial: Arc<dyn quinn::congestion::ControllerFactory + Send + Sync>,
    },
}

impl LinkTransport {
    fn build(&self) -> (Arc<quinn::TransportConfig>, Option<Arc<SwitchFactory>>) {
        match self {
            LinkTransport::Fixed(config) => (config.clone(), None),
            LinkTransport::Switchable { transport, initial } => {
                debug_assert!(
                    transport.congestion.is_none(),
                    "LinkTransport::Switchable overrides transport.congestion from initial"
                );
                let controllers = SwitchFactory::new(initial.clone());
                let mut config = transport.clone();
                config.congestion = Some(controllers.clone());
                (config.build(), Some(controllers))
            }
        }
    }
}

pub(crate) struct QuicLink {
    pub(crate) egress: Egress,
    pub(crate) server: Address,
    /// `None` sends no SNI and names the server by its address.
    pub(crate) server_name: Option<String>,
    pub(crate) crypto: Crypto,
    pub(crate) transport: LinkTransport,
    pub(crate) obfs: ObfsSpec,
    pub(crate) hop: Option<Hop>,
    pub(crate) tasks: Tasks,
}

pub(crate) fn quic_crypto(
    options: &TlsOptions,
    trust: Arc<TrustStore>,
    alpn: &[&str],
) -> Result<Crypto, BuildError> {
    if options.ech_lookup.is_some() || options.ech_config_list.is_some() {
        return Ok(Crypto::Ech(Arc::new(QuicTls::new(options, trust, alpn)?)));
    }
    Ok(Crypto::Rustls(concord_tls::quic_client_config(
        options, trust, alpn,
    )?))
}

pub(crate) fn controller(
    congestion: Congestion,
    profile: congestion::BbrProfile,
    cwnd: u32,
) -> Arc<dyn ControllerFactory + Send + Sync> {
    controller_of(congestion, profile, cwnd, INITIAL_PACKET_SIZE)
}

pub(crate) fn controller_of(
    congestion: Congestion,
    profile: congestion::BbrProfile,
    cwnd: u32,
    packet: u64,
) -> Arc<dyn ControllerFactory + Send + Sync> {
    match congestion {
        Congestion::Cubic => Arc::new(concord_quic::cubic(packet)),
        Congestion::NewReno => Arc::new(concord_quic::new_reno(packet)),
        Congestion::Bbr | Congestion::BbrMetaV1 => {
            bbr_factory(bbr_profile(profile), bbr_window_of(cwnd, packet))
        }
    }
}

pub(crate) fn bbr_profile(profile: congestion::BbrProfile) -> BbrProfile {
    match profile {
        congestion::BbrProfile::Standard => BbrProfile::Standard,
        congestion::BbrProfile::Conservative => BbrProfile::Conservative,
        congestion::BbrProfile::Aggressive => BbrProfile::Aggressive,
    }
}

/// The server name and crypto of a QUIC node whose `sni` falls back to its server and whose
/// `alpn` falls back to `default_alpn`.
pub(crate) fn node_crypto(
    tls: &TlsOpts,
    server: &str,
    default_alpn: &str,
    ctx: &BuildCtx,
) -> Result<(String, Crypto), BuildError> {
    let server_name = tls.server_name_or(server).to_string();
    let alpn = if tls.alpn.is_empty() {
        vec![default_alpn.to_string()]
    } else {
        tls.alpn.clone()
    };
    let options = tls_options(
        tls,
        TlsSpec {
            sni: server_name.clone(),
            alpn: alpn.clone(),
        },
        ctx,
        true,
    )?;
    let alpn: Vec<&str> = alpn.iter().map(String::as_str).collect();
    let crypto = quic_crypto(&options, ctx.trust.clone(), &alpn)?;
    Ok((server_name, crypto))
}

fn rustls_crypto(tls: Arc<rustls::ClientConfig>) -> io::Result<QuicClientConfig> {
    QuicClientConfig::try_from(tls).map_err(|err| io::Error::other(format!("quic tls: {err}")))
}

fn bind_udp_socket(
    sockets: &Arc<dyn SocketFactory>,
    remote: SocketAddr,
    opts: &SockOpts,
    connect: bool,
) -> io::Result<Arc<dyn AsyncUdpSocket>> {
    let socket = sockets.bind_udp(remote.ip(), opts)?.into_std()?;
    if connect {
        socket.connect(unmap_socket(remote))?;
    }
    TokioRuntime.wrap_udp_socket(socket)
}

impl QuicLink {
    async fn open_socket(
        &self,
        cx: &DialCx<'_>,
        remote: SocketAddr,
    ) -> io::Result<(Arc<dyn AsyncUdpSocket>, Option<SocketOpener>)> {
        if let Some(session) = self.egress.carrier(cx, remote).await? {
            return Ok((SessionSocket::new(session, remote, &self.tasks), None));
        }
        let opts = SockOpts {
            tunnel_udp_buffers: true,
            ..self.egress.sock_opts(cx.env)
        };
        // A hop changes the server's port under the socket.
        let connect = cfg!(target_vendor = "apple") && self.hop.is_none();
        let raw = bind_udp_socket(&cx.env.sockets, remote, &opts, connect)?;
        let opener = self.hop.as_ref().map(|_| {
            let sockets = Arc::clone(&cx.env.sockets);
            let opener: SocketOpener =
                Arc::new(move || bind_udp_socket(&sockets, remote, &opts, false));
            opener
        });
        Ok((raw, opener))
    }

    /// `remote` with the first port the hopping schedule picked, if any.
    fn first_port(&self, mut remote: SocketAddr) -> SocketAddr {
        if let Some(hop) = &self.hop
            && let Some(&port) = hop.ports.choose(&mut rand::rng())
        {
            remote.set_port(port);
        }
        remote
    }

    async fn offer(&self, cx: &DialCx<'_>, remote: SocketAddr) -> io::Result<Offer> {
        Ok(match &self.crypto {
            Crypto::Rustls(tls) => Offer::Plain(Arc::new(rustls_crypto(tls.clone())?)),
            Crypto::Custom(custom) => Offer::Plain(custom.clone()),
            Crypto::Ech(tls) => {
                let scope = DialScope::from_cx(cx);
                let offer = scope.scoped(tls.offer(&self.name_for(remote))).await?;
                let config = offer.config();
                Offer::Ech(offer, config)
            }
        })
    }

    fn name_for(&self, remote: SocketAddr) -> String {
        self.server_name
            .clone()
            .unwrap_or_else(|| remote.ip().to_string())
    }

    async fn connect_to(
        &self,
        cx: &DialCx<'_>,
        remote: SocketAddr,
        endpoint: EndpointConfig,
    ) -> io::Result<QuicConn> {
        let remote = self.first_port(remote);
        let mut opened = Some(self.open_socket(cx, remote).await?);
        let offer = self.offer(cx, remote).await?;
        let until = handshake_deadline(cx);
        redial_once(offer, |offer| {
            let socket = opened.take();
            let endpoint = endpoint.clone();
            async move {
                within(until, async {
                    let (raw, opener) = match socket {
                        Some(socket) => socket,
                        None => self.open_socket(cx, remote).await?,
                    };
                    self.handshake(cx, raw, opener, remote, endpoint, offer)
                        .await
                })
                .await?
            }
        })
        .await
    }

    /// Dials the server's first address and completes the QUIC handshake, as mihomo's
    /// hysteria does. The hop schedule and the obfuscation are cloned, so one link can
    /// connect again after a drop.
    pub(crate) async fn connect(&self, cx: &DialCx<'_>) -> io::Result<QuicConn> {
        self.connect_endpoint(cx, client_endpoint_config()).await
    }

    pub(crate) async fn connect_endpoint(
        &self,
        cx: &DialCx<'_>,
        endpoint: EndpointConfig,
    ) -> io::Result<QuicConn> {
        let proxy_cx = DialCx::new(cx.env, Initiator::Proxy, cx.deadline);
        let remote = resolve_server(&proxy_cx, &self.server, self.egress.version()).await?;
        self.connect_to(cx, remote, endpoint).await
    }

    /// Like `connect`, but over every address of the server the way mihomo's dialer
    /// carries hysteria2, tuic and shadowquic: in order within a family, and the other
    /// family after a short head start.
    pub(crate) async fn connect_any(&self, cx: &DialCx<'_>) -> io::Result<QuicConn> {
        if self.egress.via().is_some() {
            return self.connect(cx).await;
        }
        let proxy_cx = DialCx::new(cx.env, Initiator::Proxy, cx.deadline);
        let sockets = &cx.env.sockets;
        dial_each(&proxy_cx, &self.server, self.egress.version(), |addr| {
            self.connect_to(cx, sockets.ip4p(addr), client_endpoint_config())
        })
        .await
    }

    /// Like `connect`, over a socket that already reaches `remote`.
    pub(crate) async fn connect_on(
        &self,
        cx: &DialCx<'_>,
        socket: std::net::UdpSocket,
        remote: SocketAddr,
    ) -> io::Result<QuicConn> {
        let raw = TokioRuntime.wrap_udp_socket(socket)?;
        let offer = self.offer(cx, remote).await?;
        let until = handshake_deadline(cx);
        let handshake = self.handshake(cx, raw, None, remote, client_endpoint_config(), offer);
        within(until, handshake)
            .await?
            .map_err(EchFailure::into_error)
    }

    async fn handshake(
        &self,
        cx: &DialCx<'_>,
        raw: Arc<dyn AsyncUdpSocket>,
        opener: Option<SocketOpener>,
        remote: SocketAddr,
        endpoint_config: EndpointConfig,
        offer: Offer,
    ) -> Result<QuicConn, EchFailure<Offer>> {
        let socket = wrap_socket(
            raw,
            &self.obfs,
            self.hop
                .as_ref()
                .map(|hop| (remote.port(), hop.clone(), opener)),
            &self.tasks,
        );
        let endpoint = Endpoint::new_with_abstract_socket(
            endpoint_config,
            None,
            socket,
            Arc::new(TrackedRuntime(self.tasks.clone())),
        )?;
        let name = self.name_for(remote);
        let (crypto, rejection) = match &offer {
            Offer::Plain(crypto) => (crypto.clone(), None),
            Offer::Ech(_, config) => {
                let mut crypto = rustls_crypto(config.clone())?;
                let slot = Arc::new(OnceLock::new());
                let seen = slot.clone();
                crypto.on_handshake_error(move |err| {
                    let _ = seen.set(err.clone());
                });
                let crypto: Arc<dyn quinn::crypto::ClientConfig> = Arc::new(crypto);
                (crypto, Some(slot))
            }
        };
        let (transport, controllers) = self.transport.build();
        let mut config = quinn::ClientConfig::new(crypto);
        config.transport_config(transport);
        let connecting = endpoint
            .connect_with(config, remote, &name)
            .map_err(io_error)?;
        let conn = match connecting.await {
            Ok(conn) => conn,
            Err(err) => {
                let err = io_error(err);
                if let Offer::Ech(offer, _) = offer
                    && let Some(rejected) = rejection.as_ref().and_then(|slot| slot.get())
                    && let Some(config) = offer.retry(rejected)
                {
                    return Err(EchFailure::Rejected(Offer::Ech(offer, config), err));
                }
                return Err(err.into());
            }
        };
        cx.mark(ConnStep::Tls);
        close_on_stop(&self.tasks, conn.clone());
        let mut quic = QuicConn::new(conn, endpoint, self.tasks.clone());
        if let Some(controllers) = controllers {
            quic = quic.with_congestion(controllers);
        }
        Ok(quic)
    }
}

/// Opens a bidirectional QUIC stream on the session `offer` returns, forgetting that session and
/// retrying once within `cx`'s deadline when `open_bi` fails on a closed connection.
pub(crate) async fn open_bi<T, F>(
    slot: &SessionSlot<T>,
    cx: &DialCx<'_>,
    mut offer: impl FnMut() -> F,
    quic: impl Fn(&T) -> &quinn::Connection,
) -> io::Result<(Arc<T>, quinn::SendStream, quinn::RecvStream)>
where
    F: Future<Output = io::Result<Arc<T>>>,
{
    for retried in [false, true] {
        let conn = offer().await?;
        let opened = match cx.remaining() {
            Some(left) => tokio::time::timeout(left, quic(&conn).open_bi())
                .await
                .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?,
            None => quic(&conn).open_bi().await,
        };
        match opened {
            Ok((send, recv)) => return Ok((conn, send, recv)),
            Err(err) => {
                slot.forget(&conn);
                if retried || cx.remaining().is_some_and(|left| left.is_zero()) {
                    return Err(io_error(err));
                }
            }
        }
    }
    Err(io::Error::from(io::ErrorKind::NotConnected))
}

#[cfg(test)]
mod ech_retry_tests;

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::disallowed_methods,
    reason = "the tests talk to a loopback endpoint directly"
)]
mod tests {
    use std::net::Ipv4Addr;
    use std::time::Instant;

    use concord_quic::{QuicStream, transport_config};
    use quinn::crypto::rustls::QuicClientConfig;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;
    use crate::testing::quic_server;

    fn loopback_link(port: u16, hop: Option<Hop>, tasks: Tasks) -> QuicLink {
        let options = TlsOptions {
            server_name: Some("localhost".to_string()),
            alpn: vec!["h3".to_string()],
            skip_cert_verify: true,
            ..TlsOptions::default()
        };
        let trust = TrustStore::new(b"", Vec::new());
        QuicLink {
            egress: crate::node::Egress::new("q", &Default::default()),
            server: Address::new("127.0.0.1", port),
            server_name: Some("localhost".to_string()),
            crypto: Crypto::Rustls(
                concord_tls::quic_client_config(&options, trust, &["h3"]).unwrap(),
            ),
            transport: LinkTransport::Fixed(Arc::new(transport_config())),
            obfs: ObfsSpec::None,
            hop,
            tasks,
        }
    }

    #[tokio::test]
    async fn only_a_fixed_port_on_apple_systems_connects_the_socket() {
        let peer = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let port = peer.local_addr().unwrap().port();
        let (ports, hour) = (vec![port], Duration::from_secs(3600));
        let (min, max) = (hour, hour);
        let hop = Hop { ports, min, max };
        let mapped = Ipv4Addr::LOCALHOST.to_ipv6_mapped();
        let env = crate::testing::test_env();
        let cx = DialCx::new(&env, Initiator::Other, None);
        for (ip, hop) in [
            (Ipv4Addr::LOCALHOST.into(), None),
            (mapped.into(), None),
            (Ipv4Addr::LOCALHOST.into(), Some(hop)),
        ] {
            let connects = hop.is_none() && cfg!(target_vendor = "apple");
            let link = loopback_link(port, hop, crate::testing::test_tasks());
            let remote = SocketAddr::new(ip, port);
            let (socket, _) = link.open_socket(&cx, remote).await.unwrap();
            let from = socket.local_addr().unwrap();
            assert_eq!(!from.ip().is_unspecified(), connects, "{remote}");
            let mut poller = socket.clone().create_io_poller();
            std::future::poll_fn(|cx| poller.as_mut().poll_writable(cx))
                .await
                .unwrap();
            socket
                .try_send(&quinn::udp::Transmit {
                    destination: unmap_socket(remote),
                    ecn: None,
                    contents: b"hello",
                    segment_size: None,
                    src_ip: None,
                })
                .unwrap();
            let mut got = [0; 16];
            let (len, sender) =
                tokio::time::timeout(Duration::from_secs(5), peer.recv_from(&mut got))
                    .await
                    .unwrap()
                    .unwrap();
            assert_eq!((&got[..len], sender.port()), (&b"hello"[..], from.port()));
        }
    }

    #[tokio::test]
    async fn a_closed_port_fails_the_dial_by_its_deadline() {
        let port = concord_test_support::port_to_bind_later();
        let link = loopback_link(port, None, crate::testing::test_tasks());
        let env = crate::testing::test_env();
        let limit = Duration::from_millis(700);
        let start = tokio::time::Instant::now();
        let cx = DialCx::new(&env, Initiator::Other, Some(start + limit));
        let Err(err) = link.connect(&cx).await else {
            panic!("nothing listens there");
        };
        assert_eq!(err.kind(), io::ErrorKind::TimedOut, "{err}");
        assert!(start.elapsed() < limit * 4, "{:?}", start.elapsed());
    }

    fn initial_source_cid_length(config: EndpointConfig) -> usize {
        let options = TlsOptions {
            skip_cert_verify: true,
            ..TlsOptions::default()
        };
        let tls =
            concord_tls::quic_client_config(&options, TrustStore::new(b"", Vec::new()), &["h3"])
                .unwrap();
        let client =
            quinn_proto::ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls).unwrap()));
        let mut endpoint = quinn_proto::Endpoint::new(Arc::new(config), None, true, Some([1; 32]));
        let now = Instant::now();
        let (_, mut conn) = endpoint
            .connect(now, client, (Ipv4Addr::LOCALHOST, 4433).into(), "localhost")
            .unwrap();
        let mut packet = Vec::new();
        let transmit = conn.poll_transmit(now, 1, &mut packet).unwrap();
        let packet = packet.get(..transmit.size).unwrap();
        assert_ne!(packet.first().copied().unwrap() & 0x80, 0);
        let destination_cid_length = usize::from(*packet.get(5).unwrap());
        usize::from(*packet.get(6 + destination_cid_length).unwrap())
    }

    #[test]
    fn single_connection_client_uses_the_reference_source_cid() {
        assert_eq!(initial_source_cid_length(EndpointConfig::default()), 8);
        assert_eq!(initial_source_cid_length(client_endpoint_config()), 0);
    }

    #[tokio::test]
    async fn the_halves_move_data_both_ways_and_the_hold_outlives_both() {
        let (server, port) = quic_server(b"h3", |socket| socket);
        let echo = tokio::spawn(async move {
            let conn = server.accept().await.unwrap().await.unwrap();
            let (mut send, mut recv) = conn.accept_bi().await.unwrap();
            send.write_all(b"down").await.unwrap();
            let mut got = Vec::new();
            recv.read_to_end(1024)
                .await
                .map(|bytes| got.extend(bytes))
                .unwrap();
            send.finish().unwrap();
            let _ = conn.closed().await;
            got
        });
        let options = TlsOptions {
            server_name: Some("localhost".to_string()),
            alpn: vec!["h3".to_string()],
            skip_cert_verify: true,
            ..TlsOptions::default()
        };
        let tls =
            concord_tls::quic_client_config(&options, TrustStore::new(b"", Vec::new()), &["h3"])
                .unwrap();
        let mut endpoint = Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(
            QuicClientConfig::try_from(tls).unwrap(),
        )));
        let conn = endpoint
            .connect(format!("127.0.0.1:{port}").parse().unwrap(), "localhost")
            .unwrap()
            .await
            .unwrap();
        let (send, recv) = conn.open_bi().await.unwrap();
        let witness = Arc::new(());
        let stream: concord_common::BoxStream =
            Box::new(QuicStream::new(send, recv, Box::new(witness.clone())));
        let (mut read, mut write) = stream.into_split();
        let reader = tokio::spawn(async move {
            let mut got = Vec::new();
            read.read_to_end(&mut got).await.unwrap();
            (got, read)
        });
        write.write_all(b"up").await.unwrap();
        write.shutdown().await.unwrap();
        let (got, read) = reader.await.unwrap();
        assert_eq!(got, b"down");
        drop(write);
        assert_eq!(Arc::strong_count(&witness), 2);
        drop(read);
        assert_eq!(Arc::strong_count(&witness), 1);
        conn.close(0u32.into(), b"");
        assert_eq!(echo.await.unwrap(), b"up");
    }

    #[tokio::test]
    async fn a_stop_sends_connection_close_and_the_drivers_end_with_the_connection() {
        let (server, port) = quic_server(b"h3", |socket| socket);
        let peer = tokio::spawn(async move {
            let conn = server.accept().await.unwrap().await.unwrap();
            conn.closed().await
        });
        let tracked = crate::testing::Tracked::new();
        let link = loopback_link(port, None, tracked.tasks.clone());
        let env = crate::testing::test_env();
        let conn = link
            .connect(&DialCx::new(&env, Initiator::Other, None))
            .await
            .unwrap();
        assert!(tracked.running() > 0, "the drivers are not tracked");
        tracked.stop();
        let closed = crate::testing::settled(peer).await;
        assert!(
            matches!(closed, quinn::ConnectionError::ApplicationClosed(_)),
            "{closed}"
        );
        drop(conn);
        assert!(tracked.ended_within(Duration::from_secs(5)).await);
    }
}
