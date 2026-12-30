use std::collections::HashMap;
use std::future::poll_fn;
use std::io;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::task::{Context, Poll, ready};

use concord_common::InboundInfo;
use concord_common::serve::InboundCx;
use concord_common::sync::{lock, read, write};
use concord_netstack::wire::{L4Kind, PROTO_ICMP, PROTO_ICMPV6, Parsed, parse_packet};
use gotatun::packet::Packet;
use tokio::sync::mpsc;

use super::BATCH;
use crate::connect_ip::address::Route;
use crate::connect_ip::{datagram, icmp};

/// Packets of each class that wait for one client.
const LEAVING: usize = 2 * BATCH;

pub trait TunnelStacks: Send + Sync {
    /// The stack runs on the tasks of `cx`, and ends with them or once the port reports its end.
    fn run(&self, port: TunnelPort, cx: Arc<InboundCx>);
}

pub struct TunnelPort {
    arriving: Mutex<mpsc::Receiver<Packet>>,
    clients: Arc<TunnelClients>,
    mtu: usize,
}

impl TunnelPort {
    /// The port ends once every clone of the sender is dropped.
    pub(super) fn new(
        clients: Arc<TunnelClients>,
        mtu: usize,
        room: usize,
    ) -> (mpsc::Sender<Packet>, Self) {
        let (sender, arriving) = mpsc::channel(room);
        let port = TunnelPort {
            arriving: Mutex::new(arriving),
            clients,
            mtu,
        };
        (sender, port)
    }

    pub fn mtu(&self) -> usize {
        self.mtu
    }

    pub fn clients(&self) -> &Arc<TunnelClients> {
        &self.clients
    }

    pub fn poll_recv(&self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        let mut arriving = lock(&self.arriving);
        loop {
            let Some(packet) = ready!(arriving.poll_recv(cx)) else {
                return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
            };
            if let Some(room) = buf.get_mut(..packet.len()) {
                room.copy_from_slice(&packet);
                return Poll::Ready(Ok(packet.len()));
            }
        }
    }

    /// Never waits: a client that does not keep up loses the packet, and only that client.
    pub fn send(&self, packet: &[u8]) {
        let Some(head) = icmp::head(packet) else {
            return;
        };
        if let Some(client) = read(&self.clients.by_address).get(&head.dst)
            && let Some(protocol) = head.protocol
            && client.accepts(head.src, protocol)
        {
            client.send_as(class(packet), packet);
        }
    }
}

pub struct TunnelClients {
    own: Vec<IpAddr>,
    by_address: RwLock<HashMap<IpAddr, Arc<Client>>>,
}

pub(super) struct Client {
    inbound: Arc<InboundInfo>,
    routes: Vec<Route>,
    /// Packets with [`datagram::HEADER_MAX`] of room in front.
    leaving: [mpsc::Sender<Packet>; 3],
    dropped: AtomicU64,
}

/// What sing-tun keeps apart on the way to a client (`tun_memory_queue.go:31-33`), so that a
/// download crowds out neither the rest nor the acknowledgments of an upload.
#[derive(Clone, Copy)]
enum Class {
    /// The stack's TCP segments without data.
    Control,
    Data,
    Other,
}

fn class(packet: &[u8]) -> Class {
    match parse_packet(packet) {
        Ok(Parsed::Packet(view)) if view.kind == L4Kind::Tcp => {
            let header = view
                .l4
                .get(12)
                .map_or(0, |offset| usize::from(offset >> 4) * 4);
            if view.l4.len() > header {
                Class::Data
            } else {
                Class::Control
            }
        }
        _ => Class::Other,
    }
}

pub(super) struct Leaving {
    control: mpsc::Receiver<Packet>,
    data: mpsc::Receiver<Packet>,
    other: mpsc::Receiver<Packet>,
    data_next: bool,
}

impl Leaving {
    pub(super) async fn recv(&mut self, batch: &mut Vec<Packet>) {
        poll_fn(|cx| {
            batch.extend(std::iter::from_fn(|| self.pop()).take(BATCH));
            if !batch.is_empty() {
                return Poll::Ready(());
            }
            for queue in [&mut self.control, &mut self.data, &mut self.other] {
                if let Poll::Ready(Some(packet)) = queue.poll_recv(cx) {
                    batch.push(packet);
                    return Poll::Ready(());
                }
            }
            Poll::Pending
        })
        .await;
    }

    fn pop(&mut self) -> Option<Packet> {
        if let Ok(packet) = self.control.try_recv() {
            return Some(packet);
        }
        for _ in 0..2 {
            let queue = if self.data_next {
                &mut self.data
            } else {
                &mut self.other
            };
            self.data_next = !self.data_next;
            if let Ok(packet) = queue.try_recv() {
                return Some(packet);
            }
        }
        None
    }
}

impl Client {
    pub(super) fn new(inbound: InboundInfo, routes: Vec<Route>) -> (Arc<Self>, Leaving) {
        let [(to_control, control), (to_data, data), (to_other, other)] =
            std::array::from_fn(|_| mpsc::channel(LEAVING));
        let client = Client {
            inbound: Arc::new(inbound),
            routes,
            leaving: [to_control, to_data, to_other],
            dropped: AtomicU64::new(0),
        };
        let leaving = Leaving {
            control,
            data,
            other,
            data_next: false,
        };
        (Arc::new(client), leaving)
    }

    pub(super) fn reaches(&self, addr: IpAddr, protocol: u8) -> bool {
        self.routes.iter().any(|route| route.takes(addr, protocol))
    }

    /// Whether a packet from `src` may go to this client: one it could have sent there, or ICMP.
    pub(super) fn accepts(&self, src: IpAddr, protocol: u8) -> bool {
        matches!(protocol, PROTO_ICMP | PROTO_ICMPV6) || self.reaches(src, protocol)
    }

    pub(super) fn send(&self, packet: &[u8]) {
        self.send_as(Class::Other, packet);
    }

    fn send_as(&self, class: Class, packet: &[u8]) {
        let [control, data, other] = &self.leaving;
        let leaving = match class {
            Class::Control => control,
            Class::Data => data,
            Class::Other => other,
        };
        let mut framed = bytes::BytesMut::with_capacity(datagram::HEADER_MAX + packet.len());
        framed.resize(datagram::HEADER_MAX, 0);
        framed.extend_from_slice(packet);
        if leaving.try_send(Packet::from_bytes(framed)).is_err() {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        let (name, dropped) = (&self.inbound.name, *self.dropped.get_mut());
        if dropped > 0 {
            tracing::info!("listener {name}: a tunnel ended that lost {dropped} packets, too slow");
        }
    }
}

impl TunnelClients {
    pub(super) fn new(own: Vec<IpAddr>) -> Self {
        TunnelClients {
            own,
            by_address: RwLock::default(),
        }
    }

    /// Whether `addr` is the server itself, whose flows go to the loopback address.
    pub fn is_server(&self, addr: IpAddr) -> bool {
        self.own.contains(&addr)
    }

    pub fn server(&self, v4: bool) -> Option<IpAddr> {
        self.own.iter().copied().find(|own| own.is_ipv4() == v4)
    }

    pub(super) fn own(&self) -> &[IpAddr] {
        &self.own
    }

    pub fn inbound(&self, src: IpAddr) -> Option<Arc<InboundInfo>> {
        let clients = read(&self.by_address);
        clients.get(&src).map(|client| client.inbound.clone())
    }

    pub(super) fn insert(&self, addr: IpAddr, client: Arc<Client>) {
        write(&self.by_address).insert(addr, client);
    }

    pub(super) fn remove(&self, addr: IpAddr) {
        write(&self.by_address).remove(&addr);
    }

    pub(super) fn get(&self, addr: IpAddr) -> Option<Arc<Client>> {
        read(&self.by_address).get(&addr).cloned()
    }
}

#[cfg(test)]
mod tests;
