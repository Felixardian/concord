//! The node's own UDP sockets, one for each address family.

use std::collections::VecDeque;
use std::future::poll_fn;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::task::{Context, Poll};

use concord_common::{Address, Datagram, RecvBatch};
use concord_platform::{UDP_BATCH, UdpBatch};
use tokio::io::ReadBuf;
use tokio::net::UdpSocket;
use ts_packet::PacketMut;

use crate::types::{EndpointKind, LocalEndpoint};

/// Datagrams held for a socket that takes no more: as many as `data::queue::PLACES`.
const MAX_WAITING: usize = 1024;
/// As many addresses of one IPv6 subnet as Go reports.
const PER_V6_SUBNET: usize = 2;

pub(super) struct Socket {
    udp: UdpSocket,
    batch: UdpBatch,
    received: RecvBatch,
    single: Vec<u8>,
    /// Sent before anything else once the socket takes more.
    waiting: VecDeque<(SocketAddr, PacketMut)>,
}

#[derive(Default)]
pub(super) struct Sockets {
    pub(super) v4: Option<Socket>,
    pub(super) v6: Option<Socket>,
}

/// Nothing after it can be sent or received on that family's socket.
pub(super) struct Broken {
    pub(super) v6: bool,
    pub(super) err: io::Error,
}

fn is_blocked(err: &io::Error) -> bool {
    err.kind() == io::ErrorKind::WouldBlock
}

/// Says something of an earlier packet or of its target, and nothing of the socket.
fn is_passing(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionRefused
            | io::ErrorKind::HostUnreachable
            | io::ErrorKind::NetworkUnreachable
            | io::ErrorKind::Interrupted
    )
}

impl Socket {
    pub(super) fn new(udp: UdpSocket) -> Self {
        Self {
            udp,
            batch: UdpBatch::default(),
            received: RecvBatch::default(),
            single: Vec::new(),
            waiting: VecDeque::new(),
        }
    }

    pub(super) fn port(&self) -> u16 {
        self.udp.local_addr().map_or(0, |addr| addr.port())
    }

    fn send(&mut self, to: SocketAddr, packets: Vec<PacketMut>) -> (usize, io::Result<()>) {
        let mut refused = Ok(());
        let (mut sent, mut bytes) = (0, 0);
        if self.waiting.is_empty() {
            while let Some(rest) = packets.get(sent..).filter(|rest| !rest.is_empty()) {
                match self.try_send(to, rest) {
                    Ok(count) => {
                        bytes += rest
                            .iter()
                            .take(count)
                            .map(|packet| packet.len())
                            .sum::<usize>();
                        sent += count;
                    }
                    Err(err) if is_blocked(&err) => break,
                    Err(err) => {
                        refused = Err(err);
                        sent += 1;
                    }
                }
            }
        }
        let room = MAX_WAITING.saturating_sub(self.waiting.len());
        for packet in packets.into_iter().skip(sent).take(room) {
            bytes += packet.len();
            self.waiting.push_back((to, packet));
        }
        (bytes, refused)
    }

    fn try_send(&self, to: SocketAddr, packets: &[PacketMut]) -> io::Result<usize> {
        if UdpBatch::SENDS && packets.len() > 1 {
            let datagrams: Vec<Datagram<'_>> = packets
                .iter()
                .take(UDP_BATCH)
                .map(|packet| Datagram {
                    payload: packet.as_ref(),
                    dst: to,
                })
                .collect();
            return self.batch.send(&self.udp, &datagrams);
        }
        let Some(first) = packets.first() else {
            return Ok(0);
        };
        self.udp.try_send_to(first.as_ref(), to).map(|_| 1)
    }

    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while let Some((to, packet)) = self.waiting.front() {
            std::task::ready!(self.udp.poll_send_ready(cx))?;
            match self.udp.try_send_to(packet.as_ref(), *to) {
                Err(err) if is_blocked(&err) => continue,
                Err(err) => tracing::trace!("[Tailscale] UDP send: {err}"),
                Ok(_) => {}
            }
            self.waiting.pop_front();
        }
        Poll::Ready(Ok(()))
    }

    fn poll_recv(
        &mut self,
        cx: &mut Context<'_>,
        into: &mut Vec<(SocketAddr, PacketMut)>,
    ) -> Poll<io::Result<()>> {
        loop {
            let read = if UdpBatch::RECEIVES {
                std::task::ready!(self.udp.poll_recv_ready(cx))?;
                UdpBatch::recv(&self.udp, &mut self.received).map(|()| {
                    into.extend(self.received.iter().filter_map(|(bytes, from)| match from {
                        Address::Socket(from) => Some((*from, PacketMut::from(bytes))),
                        _ => None,
                    }));
                })
            } else {
                self.single.resize(concord_common::packet::RECV_SLOT, 0);
                let mut buf = ReadBuf::new(&mut self.single);
                std::task::ready!(self.udp.poll_recv_from(cx, &mut buf))
                    .map(|from| into.push((from, PacketMut::from(buf.filled()))))
            };
            match read {
                Ok(()) if into.is_empty() => {}
                Ok(()) => return Poll::Ready(Ok(())),
                Err(err) if is_blocked(&err) || is_passing(&err) => {}
                Err(err) => return Poll::Ready(Err(err)),
            }
        }
    }
}

impl Sockets {
    fn of(&mut self, v6: bool) -> &mut Option<Socket> {
        if v6 { &mut self.v6 } else { &mut self.v4 }
    }

    /// The bytes taken, and what became of one of `packets` that was refused. The socket takes
    /// some of them later, in order; past [`MAX_WAITING`] they are dropped.
    pub(super) fn send(
        &mut self,
        to: SocketAddr,
        packets: Vec<PacketMut>,
    ) -> (usize, io::Result<()>) {
        match self.of(to.is_ipv6()) {
            Some(socket) => socket.send(to, packets),
            None => (0, Err(io::ErrorKind::NetworkUnreachable.into())),
        }
    }

    /// Whether a socket still holds packets back; more should wait where they are.
    pub(super) fn is_full(&self) -> bool {
        let sockets = [&self.v4, &self.v6];
        let mut held = sockets.into_iter().flatten();
        held.any(|socket| !socket.waiting.is_empty())
    }

    /// Sends what waits, and returns when packets arrived or [`Self::is_full`] turned false.
    /// Cancel-safe.
    pub(super) async fn drive(
        &mut self,
        into: &mut Vec<(SocketAddr, PacketMut)>,
    ) -> Result<(), Broken> {
        let was_full = self.is_full();
        poll_fn(|cx| {
            for v6 in [false, true] {
                let Some(socket) = self.of(v6) else { continue };
                let broken = |err| Poll::Ready(Err(Broken { v6, err }));
                if let Poll::Ready(Err(err)) = socket.poll_flush(cx) {
                    return broken(err);
                }
                if let Poll::Ready(Err(err)) = socket.poll_recv(cx, into) {
                    return broken(err);
                }
            }
            if into.is_empty() && was_full == self.is_full() {
                Poll::Pending
            } else {
                Poll::Ready(Ok(()))
            }
        })
        .await
    }

    /// The device's own addresses, with the ports of these sockets.
    pub(super) fn local_endpoints(&self) -> Vec<LocalEndpoint> {
        let port = |addr: &IpAddr| {
            let socket = if addr.is_ipv6() { &self.v6 } else { &self.v4 };
            socket.as_ref().map(Socket::port)
        };
        usable(concord_platform::interface_addrs())
            .into_iter()
            .filter_map(|ip| {
                Some(LocalEndpoint {
                    addr: SocketAddr::new(ip, port(&ip)?),
                    kind: EndpointKind::Local,
                })
            })
            .collect()
    }
}

fn is_tailscale(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => matches!(ip.octets(), [100, 64..=127, ..]),
        IpAddr::V6(ip) => ip.segments().starts_with(&[0xfd7a, 0x115c, 0xa1e0]),
    }
}

/// Which addresses are worth telling a peer. Link-local IPv4 and unique local IPv6 ones only
/// where there is nothing else: some clouds translate them. Loopback where there is no network.
fn usable(all: Vec<IpAddr>) -> Vec<IpAddr> {
    let (mut regular, mut fallback, mut loopback) = (Vec::new(), Vec::new(), Vec::new());
    let mut subnets: Vec<[u16; 4]> = Vec::new();
    for ip in all.into_iter().map(|ip| ip.to_canonical()) {
        if is_tailscale(&ip) || ip.is_unspecified() {
            continue;
        }
        match ip {
            _ if ip.is_loopback() => loopback.push(ip),
            IpAddr::V4(v4) if v4.is_link_local() => fallback.push(ip),
            IpAddr::V6(v6) if v6.is_unicast_link_local() => {}
            IpAddr::V6(v6) if v6.is_unique_local() => fallback.push(ip),
            IpAddr::V6(v6) => {
                let [a, b, c, d, ..] = v6.segments();
                let subnet = [a, b, c, d];
                if subnets.iter().filter(|held| **held == subnet).count() < PER_V6_SUBNET {
                    regular.push(ip);
                }
                subnets.push(subnet);
            }
            IpAddr::V4(_) => regular.push(ip),
        }
    }
    let mut best = [regular, fallback, loopback]
        .into_iter()
        .find(|addrs| !addrs.is_empty())
        .unwrap_or_default();
    best.sort_unstable();
    best.dedup();
    best
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addrs(texts: &[&str]) -> Vec<IpAddr> {
        texts.iter().map(|text| text.parse().unwrap()).collect()
    }

    #[test]
    fn local_addresses_are_the_ones_a_peer_could_use() {
        let all = addrs(&[
            "127.0.0.1",
            "100.100.1.2",
            "fd7a:115c:a1e0::1",
            "fe80::1",
            "169.254.3.4",
            "fd00::1",
            "2001:db8::3",
            "2001:db8::2",
            "2001:db8::1",
            "192.168.1.2",
        ]);
        let expected = addrs(&["192.168.1.2", "2001:db8::2", "2001:db8::3"]);
        assert_eq!(usable(all), expected);
        let clouds = addrs(&["127.0.0.1", "169.254.3.4", "fd00::1"]);
        assert_eq!(usable(clouds), addrs(&["169.254.3.4", "fd00::1"]));
        assert_eq!(usable(addrs(&["127.0.0.1"])), addrs(&["127.0.0.1"]));
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "a loopback socket of the test's own"
    )]
    async fn bound() -> Sockets {
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        Sockets {
            v4: Some(Socket::new(udp)),
            v6: None,
        }
    }

    #[tokio::test]
    async fn packets_cross_between_two_sockets() {
        let (mut a, mut b) = (bound().await, bound().await);
        let to = SocketAddr::new([127, 0, 0, 1].into(), b.v4.as_ref().unwrap().port());
        let packets = (0..3).map(|n| PacketMut::from(vec![n; 9])).collect();
        a.send(to, packets).1.unwrap();
        let mut got = Vec::new();
        while got.len() < 3 {
            let (mut sent, mut arrived) = (Vec::new(), Vec::new());
            // A new socket takes nothing before its first poll, so `a` may still hold them.
            let driven = tokio::select! {
                driven = a.drive(&mut sent) => driven,
                driven = b.drive(&mut arrived) => driven,
            };
            assert!(driven.is_ok());
            got.append(&mut arrived);
        }
        assert_eq!(got[2].1.as_ref(), [2; 9]);
        let v6 = SocketAddr::new("::1".parse().unwrap(), 1);
        assert!(a.send(v6, vec![PacketMut::from(vec![1])]).1.is_err());
    }

    #[tokio::test]
    async fn what_a_socket_does_not_take_is_held_up_to_a_limit() {
        let mut sockets = bound().await;
        let to = SocketAddr::new([127, 0, 0, 1].into(), 9);
        let socket = sockets.v4.as_mut().unwrap();
        // Behind one that waits, everything waits.
        socket.waiting.push_back((to, PacketMut::from(vec![0])));
        let packets = (0..MAX_WAITING + 5).map(|_| PacketMut::from(vec![0; 2]));
        let (bytes, refused) = sockets.send(to, packets.collect());
        assert!(refused.is_ok());
        assert_eq!(bytes, 2 * (MAX_WAITING - 1));
        assert_eq!(sockets.v4.unwrap().waiting.len(), MAX_WAITING);
    }
}
