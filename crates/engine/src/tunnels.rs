//! The stacks behind the IP tunnels that listeners serve.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context, Poll};

use concord_common::serve::InboundCx;
use concord_common::sync::lock;
use concord_common::waiters::Ticket;
use concord_common::{
    Address, BoxStream, FlowKey, FlowMeta, IcmpAnswer, InboundInfo, Replies, ReplyOut, ReplySource,
    SocketWatcher, UdpFlow, UdpPayload, UdpReply, UdpRound, next_conn,
};
use concord_dns::Resolver;
use concord_net::Sockets;
use concord_proxy::server::{TunnelClients, TunnelPort, TunnelStacks};
use concord_tun::{Device, FlowSink, StackLimits, StackOptions, serve_device};

pub(crate) struct Stacks {
    pub sockets: Arc<Sockets>,
    pub dns: Arc<Resolver>,
    pub limits: StackLimits,
}

impl TunnelStacks for Stacks {
    fn run(&self, port: TunnelPort, cx: Arc<InboundCx>) {
        let mut options = StackOptions::new(cx.tasks.clone());
        options.mtu = port.mtu();
        options.limits = self.limits;
        let sink = Arc::new(Sink {
            clients: port.clients().clone(),
            cx: cx.clone(),
            sockets: self.sockets.clone(),
            dns: self.dns.clone(),
            sources: Mutex::default(),
        });
        match serve_device(options, Port(port), sink, cx.tasks.child_token()) {
            Ok(stack) => {
                cx.tasks.spawn(async move {
                    let _ = stack.await;
                });
            }
            Err(err) => tracing::warn!("listener {}: its IP stack did not start: {err}", cx.name),
        }
    }
}

struct Port(TunnelPort);

impl Device for Port {
    fn poll_recv(&self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        self.0.poll_recv(cx, buf)
    }

    fn poll_send(&self, _cx: &mut Context<'_>, packet: &[u8]) -> Poll<io::Result<usize>> {
        self.0.send(packet);
        Poll::Ready(Ok(packet.len()))
    }
}

/// Hands on the flows of the clients still there, each under its own name.
struct Sink {
    clients: Arc<TunnelClients>,
    cx: Arc<InboundCx>,
    sockets: Arc<Sockets>,
    dns: Arc<Resolver>,
    sources: Mutex<HashMap<SocketAddr, Source>>,
}

/// A UDP source of one client. Another client may get its address later, and another listener
/// may give out the same one, so the address alone does not name its flows.
struct Source {
    inbound: Arc<InboundInfo>,
    stack: Weak<dyn UdpReply>,
    conn: u64,
    /// For what it sends to the server's own address.
    own: Option<(u64, Arc<dyn UdpReply>)>,
}

impl Source {
    /// Whether nothing but `own` still holds the stack's reply.
    fn is_over(&self) -> bool {
        self.stack.strong_count() <= usize::from(self.own.is_some())
    }
}

impl Sink {
    /// Where the host answers for the server's own address.
    fn loopback(&self, dst: SocketAddr) -> Option<SocketAddr> {
        let loopback = match dst {
            SocketAddr::V4(_) => IpAddr::V4(Ipv4Addr::LOCALHOST),
            SocketAddr::V6(_) => IpAddr::V6(Ipv6Addr::LOCALHOST),
        };
        let own = self.clients.is_server(dst.ip());
        own.then(|| SocketAddr::new(loopback, dst.port()))
    }

    fn source(
        &self,
        src: SocketAddr,
        inbound: &Arc<InboundInfo>,
        stack: &Arc<dyn UdpReply>,
        own: bool,
    ) -> (u64, Arc<dyn UdpReply>) {
        let mut sources = lock(&self.sources);
        let known = sources.get(&src).is_some_and(|source| {
            std::ptr::addr_eq(source.stack.as_ptr(), Arc::as_ptr(stack))
                && Arc::ptr_eq(&source.inbound, inbound)
        });
        if !known {
            if sources.len() == sources.capacity() {
                sources.retain(|_, source| !source.is_over());
            }
            let source = Source {
                inbound: inbound.clone(),
                stack: Arc::downgrade(stack),
                conn: next_conn(),
                own: None,
            };
            sources.insert(src, source);
        }
        match sources.get_mut(&src) {
            Some(source) if own => {
                let returned = || -> (u64, Arc<dyn UdpReply>) {
                    let (to, clients) = (stack.clone(), self.clients.clone());
                    (next_conn(), Arc::new(Returned { to, clients }))
                };
                source.own.get_or_insert_with(returned).clone()
            }
            source => (source.map_or(0, |source| source.conn), stack.clone()),
        }
    }
}

impl FlowSink for Sink {
    fn tcp(&self, flow: FlowKey, stream: BoxStream) {
        let Some(inbound) = self.clients.inbound(flow.src.ip()) else {
            return;
        };
        let _owner = self.cx.tasks.enter();
        let meta = FlowMeta {
            dscp: 0,
            network: flow.network,
            inbound: (*inbound).clone(),
            src: flow.src,
            dst: Address::Socket(self.loopback(flow.dst).unwrap_or(flow.dst)),
        };
        self.cx.handler.handle_tcp(meta, stream);
    }

    fn udp(&self, flow: FlowKey, payload: UdpPayload<'_>, reply: &Arc<dyn UdpReply>) {
        let Some(inbound) = self.clients.inbound(flow.src.ip()) else {
            return;
        };
        let loopback = self.loopback(flow.dst);
        let (conn, reply) = self.source(flow.src, &inbound, reply, loopback.is_some());
        let flow = UdpFlow {
            inbound: &inbound,
            src: flow.src,
            conn,
            dst: Address::Socket(loopback.unwrap_or(flow.dst)),
            dscp: 0,
        };
        self.cx.handler.handle_udp(flow, payload, &reply);
    }

    /// The stack answers for the server's own address and for a fake one.
    #[cfg(any(unix, windows))]
    fn icmp(&self, dst: IpAddr, message: &[u8], answer: IcmpAnswer) -> bool {
        if self.clients.is_server(dst) || self.dns.is_fake_ip(dst) {
            return false;
        }
        crate::tun::echo(&self.sockets, &self.cx.tasks, dst, message, answer);
        true
    }

    fn udp_round(&self, round: &mut dyn UdpRound) {
        let _owner = self.cx.tasks.enter();
        self.cx.handler.udp_round(round);
    }
}

/// Replies from loopback come from the server's own address, where the client sent.
struct Returned<T: ?Sized> {
    to: Arc<T>,
    clients: Arc<TunnelClients>,
}

fn sender(clients: &TunnelClients, from: &Address) -> Option<Address> {
    let Address::Socket(from) = from else {
        return None;
    };
    let own = match from.ip() {
        IpAddr::V4(Ipv4Addr::LOCALHOST) => clients.server(true),
        IpAddr::V6(Ipv6Addr::LOCALHOST) => clients.server(false),
        _ => None,
    };
    own.map(|own| Address::Socket(SocketAddr::new(own, from.port())))
}

impl UdpReply for Returned<dyn UdpReply> {
    fn poll_write_back(
        &self,
        cx: &mut Context<'_>,
        ticket: Option<&mut Ticket>,
        payload: &[u8],
        from: &Address,
    ) -> Poll<io::Result<()>> {
        let own = sender(&self.clients, from);
        let from = own.as_ref().unwrap_or(from);
        self.to.poll_write_back(cx, ticket, payload, from)
    }

    fn session_ended(&self) {
        self.to.session_ended();
    }

    fn adopt(&self, source: Arc<dyn ReplySource>) -> Result<(), Arc<dyn ReplySource>> {
        let returned = Returned {
            to: source.clone(),
            clients: self.clients.clone(),
        };
        self.to.adopt(Arc::new(returned)).map_err(|_| source)
    }
}

impl ReplySource for Returned<dyn ReplySource> {
    fn poll_replies(&self, cx: &mut Context<'_>, out: &mut dyn ReplyOut) -> Poll<Replies> {
        let clients = &self.clients;
        self.to.poll_replies(cx, &mut Out { out, clients })
    }

    fn watch(&self, watcher: &dyn SocketWatcher) {
        self.to.watch(watcher);
    }
}

struct Out<'a> {
    out: &'a mut dyn ReplyOut,
    clients: &'a TunnelClients,
}

impl ReplyOut for Out<'_> {
    fn room(&mut self) -> usize {
        self.out.room()
    }

    fn fits(&mut self, len: usize) -> bool {
        self.out.fits(len)
    }

    fn put(&mut self, payload: &[u8], from: &Address) -> io::Result<()> {
        let own = sender(self.clients, from);
        self.out.put(payload, own.as_ref().unwrap_or(from))
    }
}
