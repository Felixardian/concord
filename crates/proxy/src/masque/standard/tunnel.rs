use std::convert::Infallible;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use bytes::BytesMut;
use concord_common::dial::{POOL_DIALS, bounded, enter_dial};
use concord_common::resets::Resets;
use concord_common::{DialCx, Tasks, shared};
use concord_transport::DialScope;
use gotatun::packet::Packet;
use ipnetwork::IpNetwork;
use tokio::sync::{mpsc, watch};
use tokio_util::sync::CancellationToken;

use super::dial::{Dialer, Held, Opened};
use crate::connect_ip::address::{Assigned, Control, Route};
use crate::connect_ip::datagram::HEADER_MAX;
use crate::connect_ip::icmp::{Head, Reason, error, head};
use crate::connect_ip::link::{Dialect, Inbox, LinkSend, link};
use crate::node::Egress;
use crate::stack::net::{StackTunnel, TunnelNet};
use crate::stack::remote_dns::DnsServer;
use crate::stack::{
    Congestion, OUTBOUND_QUEUE, Stack, StackConfig, StackDriver, StackRecv, StackSend,
    TcpBufferCeilings,
};

const CONNECT_LIMIT: Duration = Duration::from_secs(15);
const BACKOFF_MIN: Duration = Duration::from_secs(1);
const BACKOFF_MAX: Duration = Duration::from_secs(60);

/// What a node's tunnel is inside.
pub(super) struct Inside {
    pub(super) mtu: usize,
    pub(super) congestion: Congestion,
    pub(super) dns: Vec<DnsServer>,
    pub(super) buffers: Option<TcpBufferCeilings>,
    pub(super) tasks: Tasks,
}

#[derive(Clone)]
enum Phase {
    Connecting,
    Ready,
    Failed(Arc<io::Error>),
}

/// The stack of a node, and the sessions that carry it one after another until the last user
/// drops this.
pub(super) struct Tunnel {
    net: TunnelNet,
    phase: watch::Receiver<Phase>,
    stop: CancellationToken,
    _driver: StackDriver,
}

impl Drop for Tunnel {
    fn drop(&mut self) {
        self.stop.cancel();
    }
}

impl StackTunnel for Tunnel {
    fn net(&self) -> &TunnelNet {
        &self.net
    }

    fn usable(&self) -> bool {
        !self.stop.is_cancelled()
    }
}

impl Tunnel {
    pub(super) fn start(
        inside: &Inside,
        dialer: &Arc<Dialer>,
        egress: &Egress,
        resets: &Arc<Resets>,
        cx: &DialCx<'_>,
    ) -> io::Result<Arc<Self>> {
        let chain = enter_dial(&POOL_DIALS, egress.name())?;
        let mut scope = DialScope::from_cx(cx);
        if let Some(env) = &mut scope.env {
            let resolver = env.session_resolver().clone();
            Arc::make_mut(env).resolver = resolver;
        }
        let config = StackConfig {
            addrs: Vec::new(),
            mtu: inside.mtu,
        };
        let wired = Stack::start_framed(&config, HEADER_MAX, inside.buffers, &inside.tasks);
        let (changes, phase) = watch::channel(Phase::Connecting);
        let stop = inside.tasks.child_token();
        let runner = Runner {
            name: egress.name().clone(),
            chain,
            dialer: dialer.clone(),
            scope,
            resets: resets.clone(),
            phase: changes,
            stack: wired.stack.clone(),
            incoming: wired.send,
            outgoing: wired.recv,
        };
        inside.tasks.spawn(runner.run(stop.clone()));
        let version = egress.version();
        Ok(Arc::new(Tunnel {
            net: TunnelNet::new(wired.stack, &inside.dns, version, inside.congestion),
            phase,
            stop,
            _driver: wired.driver,
        }))
    }

    /// Waits for an address, or for why there is none.
    pub(super) async fn ready(&self, left: Option<Duration>) -> io::Result<()> {
        let limit = left.map_or(CONNECT_LIMIT, |left| left.min(CONNECT_LIMIT));
        let mut phase = self.phase.clone();
        bounded(Some(limit), async {
            let settled = phase.wait_for(|phase| !matches!(phase, Phase::Connecting));
            match &*settled.await.map_err(|_| io::ErrorKind::BrokenPipe)? {
                Phase::Failed(err) => Err(shared(err)),
                Phase::Ready | Phase::Connecting => Ok(()),
            }
        })
        .await
    }
}

struct Runner {
    name: Arc<str>,
    /// The nodes the next dial is for: those of the flow that started the tunnel, then this one.
    chain: Vec<Arc<str>>,
    dialer: Arc<Dialer>,
    scope: DialScope,
    resets: Arc<Resets>,
    phase: watch::Sender<Phase>,
    stack: Arc<Stack>,
    incoming: StackSend,
    outgoing: StackRecv,
}

/// Ends only with the stack.
async fn discard(outgoing: &mut StackRecv) {
    let mut packets = Vec::new();
    while outgoing
        .recv_many(&mut packets, OUTBOUND_QUEUE)
        .await
        .is_ok()
    {
        packets.clear();
    }
}

impl Runner {
    async fn run(mut self, stop: CancellationToken) {
        let mut ticket = self.resets.ticket();
        let mut held = Held::default();
        let mut backoff = BACKOFF_MIN;
        loop {
            tokio::select! {
                biased;
                () = stop.cancelled() => return,
                () = ticket.reset() => {
                    ticket = self.resets.ticket();
                    self.dialer.forget();
                    held = Held::default();
                    backoff = BACKOFF_MIN;
                }
                running = self.attempt(&mut held, &mut backoff) => if !running {
                    stop.cancel();
                    return;
                },
            }
        }
    }

    /// One session and the wait after it. `false` once the stack is gone.
    async fn attempt(&mut self, held: &mut Held, backoff: &mut Duration) -> bool {
        self.phase.send_replace(Phase::Connecting);
        let (established, err) = match self.open(held).await {
            Ok(opened) => self.session(opened).await,
            Err(err) => (false, err),
        };
        tracing::warn!("masque {} has no session: {err}", self.name);
        self.phase.send_replace(Phase::Failed(Arc::new(err)));
        if established {
            *backoff = BACKOFF_MIN;
        }
        let wait = *backoff;
        *backoff = (wait * 2).min(BACKOFF_MAX);
        tokio::select! {
            () = tokio::time::sleep(wait) => true,
            () = discard(&mut self.outgoing) => false,
        }
    }

    async fn open(&mut self, held: &mut Held) -> io::Result<Opened> {
        let chain = std::mem::replace(&mut self.chain, vec![self.name.clone()]);
        let cx = self.scope.cx()?;
        let opening = POOL_DIALS.scope(chain, self.dialer.open(&cx, held));
        tokio::select! {
            opened = bounded(Some(CONNECT_LIMIT), opening) => opened,
            () = discard(&mut self.outgoing) => Err(io::ErrorKind::BrokenPipe.into()),
        }
    }

    /// Whether the server had assigned an address when the session ended, and why it did.
    async fn session(&mut self, opened: Opened) -> (bool, io::Error) {
        let (mut send, recv) = link(opened.stream, opened.datagrams, Dialect::Standard);
        let (replies, mut replied) = mpsc::channel(1);
        let inbox = Receiver {
            settings: ArcSwap::default(),
            stack: self.stack.clone(),
            incoming: self.incoming.clone(),
            phase: self.phase.clone(),
            replies,
        };
        let err = tokio::select! {
            err = recv.run(&inbox) => err,
            err = self.send(&mut send, &inbox.settings, &mut replied) => match err {
                Ok(never) => match never {},
                Err(err) => err,
            },
        };
        (!inbox.settings.load().own.is_empty(), err)
    }

    async fn send(
        &mut self,
        send: &mut LinkSend,
        settings: &ArcSwap<Settings>,
        replied: &mut mpsc::Receiver<Reply>,
    ) -> io::Result<Infallible> {
        let any = vec![
            Assigned::unspecified(1, true),
            Assigned::unspecified(2, false),
        ];
        send.control(&Control::Request(any)).await?;
        let mut packets = Vec::new();
        loop {
            tokio::select! {
                Some(reply) = replied.recv() => match reply {
                    Reply::Control(control) => send.control(&control).await?,
                    Reply::Packet(packet) => {
                        send.packet(packet, &[]).await?;
                    }
                },
                received = self.outgoing.recv_many(&mut packets, OUTBOUND_QUEUE) => {
                    received?;
                    let settings = settings.load_full();
                    for packet in packets.drain(..) {
                        if let Some(refused) = settings.pass(send, packet).await? {
                            self.incoming.offer(refused);
                        }
                    }
                }
            }
            send.flush().await?;
        }
    }
}

/// What the server set for a session.
#[derive(Clone, Default)]
struct Settings {
    prefixes: Vec<IpNetwork>,
    /// This end's address in each of `prefixes`.
    own: Vec<IpAddr>,
    /// `None` until the server advertises, when everything goes to it.
    routes: Option<Vec<Route>>,
}

impl Settings {
    fn routes(&self, head: Head) -> bool {
        let protocol = head.protocol.unwrap_or(0);
        self.routes.as_ref().is_none_or(|routes| {
            let mut routes = routes.iter();
            routes.any(|route| route.takes(head.dst, protocol))
        })
    }

    /// Sends a packet of the stack, or returns the ICMP error it gets instead.
    async fn pass(&self, send: &mut LinkSend, packet: Packet) -> io::Result<Option<Packet>> {
        let ip = packet.get(HEADER_MAX..).unwrap_or_default();
        let Some(head) = head(ip).filter(|_| !self.own.is_empty()) else {
            return Ok(None);
        };
        if !self.routes(head) {
            return Ok(error(ip, Reason::NoRoute, &self.own));
        }
        send.packet(packet, &self.own).await
    }
}

/// This end's address in an assigned prefix: the first after the network's, as sing-box takes.
fn local(prefix: IpNetwork) -> IpAddr {
    match prefix {
        IpNetwork::V4(net) if net.prefix() < 32 => {
            Ipv4Addr::from(u32::from(net.network()).wrapping_add(1)).into()
        }
        IpNetwork::V6(net) if net.prefix() < 128 => {
            Ipv6Addr::from(u128::from(net.network()).wrapping_add(1)).into()
        }
        single => single.ip(),
    }
}

enum Reply {
    Control(Control),
    Packet(Packet),
}

struct Receiver {
    settings: ArcSwap<Settings>,
    stack: Arc<Stack>,
    incoming: StackSend,
    phase: watch::Sender<Phase>,
    replies: mpsc::Sender<Reply>,
}

impl Receiver {
    fn assign(&self, entries: &[Assigned]) {
        let given = entries.iter().filter(|entry| !entry.is_refusal());
        let prefixes: Vec<IpNetwork> = given.map(|entry| entry.prefix).collect();
        let settings = self.settings.load();
        if prefixes.is_empty() {
            self.phase.send_replace(if entries.is_empty() {
                Phase::Connecting
            } else {
                let refused = "the MASQUE server refused to assign an address";
                Phase::Failed(Arc::new(io::Error::other(refused)))
            });
        }
        if settings.prefixes == prefixes {
            return;
        }
        let own: Vec<IpAddr> = prefixes.iter().copied().map(local).collect();
        let assigned = !own.is_empty();
        if assigned {
            let first = |v4| own.iter().copied().find(|own| own.is_ipv4() == v4);
            self.stack.set_addrs(first(true), first(false));
        }
        self.settings.store(Arc::new(Settings {
            prefixes,
            own,
            routes: settings.routes.clone(),
        }));
        if assigned {
            self.phase.send_replace(Phase::Ready);
        }
    }
}

impl Inbox for Receiver {
    async fn packet(&self, packet: Packet) -> io::Result<()> {
        let Some(head) = head(&packet) else {
            return Ok(());
        };
        let refused = {
            let settings = self.settings.load();
            let mut prefixes = settings.prefixes.iter();
            if prefixes.any(|prefix| prefix.contains(head.dst)) {
                None
            } else {
                Some(error(&packet, Reason::NoRoute, &settings.own))
            }
        };
        let Some(refused) = refused else {
            return self.incoming.push(packet).await;
        };
        if let Some(refused) = refused {
            let mut framed = BytesMut::zeroed(HEADER_MAX);
            framed.extend_from_slice(&refused);
            let reply = Reply::Packet(Packet::from_bytes(framed));
            let _ = self.replies.try_send(reply);
        }
        Ok(())
    }

    async fn control(&self, control: Control) -> io::Result<()> {
        match control {
            Control::Assign(entries) => self.assign(&entries),
            Control::Routes(routes) => {
                let mut settings = Settings::clone(&self.settings.load());
                settings.routes = Some(routes);
                self.settings.store(Arc::new(settings));
            }
            Control::Request(asked) => {
                let refused = asked
                    .iter()
                    .map(|entry| Assigned::unspecified(entry.id, entry.prefix.is_ipv4()));
                let refused = Reply::Control(Control::Assign(refused.collect()));
                let sent = self.replies.send(refused).await;
                return sent.map_err(|_| io::ErrorKind::BrokenPipe.into());
            }
        }
        Ok(())
    }
}
