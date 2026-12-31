use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::Ordering;

use concord_common::{Network, PacketBuf, RoundPayload, UdpPayload};
use concord_netstack::icmp::build_port_unreachable;
use concord_netstack::wire::{
    DropReason, IpView, L4Checksum, L4Kind, Parsed, UDP_HEADER, UdpView, build_echo_reply,
    parse_packet, parse_udp, parse_udp_unverified,
};
use concord_netstack::{Admit, Gather, TcpInput};

use super::rx::InRound;
use super::{Driver, PoolEgress, QueueRole};
use crate::device::Device;
use crate::dns;
use crate::stack::pool::TxPool;
use crate::stack::stats::StackStats;
use crate::stack::udp::try_write_local_reply;
use crate::stack::{DnsConfig, flow_key};

const TAG_FLOW: u32 = 0;
const TAG_DNS: u32 = 1;

enum Route {
    Local,
    Reserved,
    Forwarded,
}

impl QueueRole {
    /// Hands a segment to its owner, or records a new local reservation for admission.
    fn route_unbound(
        &self,
        local: SocketAddr,
        remote: SocketAddr,
        syn: bool,
        packet: &[u8],
        stats: &StackStats,
    ) -> Route {
        let QueueRole::Multi { index, queues } = self else {
            return Route::Local;
        };
        let owner = if syn {
            queues.claim((local, remote), *index)
        } else {
            queues.owner(&(local, remote)).unwrap_or(*index)
        };
        if owner == *index {
            return if syn { Route::Reserved } else { Route::Local };
        }
        if !queues.forward(owner, packet) {
            stats.rx_handoff.fetch_add(1, Ordering::Relaxed);
        }
        Route::Forwarded
    }
}

fn echo_reply(pool: &TxPool, stats: &StackStats, view: &IpView<'_>) {
    let Some(mut slot) = pool.take_free() else {
        return;
    };
    match build_echo_reply(&mut slot.buf, view) {
        Some(len) => {
            slot.len = len;
            pool.push_filled(slot);
            stats.icmp_echo.fetch_add(1, Ordering::Relaxed);
        }
        None => pool.release(slot),
    }
}

fn is_echo_request(view: &IpView<'_>) -> bool {
    matches!(
        (view.dst, view.l4.first()),
        (IpAddr::V4(_), Some(8)) | (IpAddr::V6(_), Some(128))
    )
}

fn endpoints(view: &IpView<'_>, udp: &UdpView<'_>) -> (SocketAddr, SocketAddr) {
    (
        SocketAddr::new(view.src, udp.src_port),
        SocketAddr::new(view.dst, udp.dst_port),
    )
}

fn udp_headers(view: &IpView<'_>) -> usize {
    view.packet.len() - view.l4.len() + UDP_HEADER
}

impl<D: Device> Driver<D> {
    /// True when `packet` completed a datagram that is to be sent, and its buffer given back,
    /// before more is handled, as in sing-tun (`stack_go_engine.go:1101-1103`).
    pub(super) fn handle_packet<'a>(
        &mut self,
        packet: &'a [u8],
        at: Option<InRound<'_>>,
        gather: &mut Gather<'a>,
    ) -> bool {
        let parsed = match parse_packet(packet) {
            Ok(parsed) => parsed,
            Err(reason) => {
                self.pool.stats.count_drop(reason);
                return false;
            }
        };
        let dst = match &parsed {
            Parsed::Packet(view) => view.dst,
            Parsed::Fragment(view) => view.dst,
        };
        if self.options.broadcast == Some(dst) {
            self.pool.stats.count_drop(DropReason::Martian);
            return false;
        }
        if self.options.refuse_ipv6 && dst.is_ipv6() && self.refuse(&parsed) {
            return false;
        }
        match parsed {
            Parsed::Packet(view) => {
                self.dispatch(&view, at, gather);
                false
            }
            Parsed::Fragment(frag) => {
                self.tcp.flush(gather);
                let whole = self.fragments.push(&frag, self.tcp.now());
                whole.is_some_and(|whole| self.on_reassembled(whole))
            }
        }
    }

    /// False for TCP, whose connections `on_tcp` does not admit.
    fn refuse(&mut self, parsed: &Parsed<'_>) -> bool {
        let udp = match parsed {
            Parsed::Packet(view) if view.kind == L4Kind::Tcp => return false,
            Parsed::Packet(view) if view.kind == L4Kind::Udp => view,
            _ => {
                self.pool.stats.count_drop(DropReason::Martian);
                return true;
            }
        };
        if self.tcp.may_refuse()
            && let Some(mut slot) = self.pool.take_free()
        {
            match build_port_unreachable(&mut slot.buf, udp.packet) {
                Some(len) => {
                    slot.len = len;
                    self.pool.push_filled(slot);
                }
                None => self.pool.release(slot),
            }
        }
        true
    }

    fn on_reassembled(&mut self, mut whole: PacketBuf) -> bool {
        let udp = match parse_packet(whole.as_slice()) {
            Ok(Parsed::Packet(view)) if view.kind == L4Kind::Udp => {
                self.parse_udp(&view).map(|udp| {
                    let (src, dst) = endpoints(&view, &udp);
                    (src, dst, udp_headers(&view), udp.payload.len())
                })
            }
            Ok(Parsed::Packet(view)) => {
                let mut own = Gather::default();
                self.dispatch(&view, None, &mut own);
                self.tcp.flush(&mut own);
                return false;
            }
            Ok(Parsed::Fragment(_)) => Err(DropReason::Fragment),
            Err(reason) => Err(reason),
        };
        match udp {
            Ok((src, dst, headers, len)) => {
                whole.consume(headers);
                whole.truncate(len);
                self.on_udp(src, dst, UdpPayload::Owned(whole));
                true
            }
            Err(reason) => {
                self.pool.stats.count_drop(reason);
                false
            }
        }
    }

    fn parse_udp<'a>(&self, view: &IpView<'a>) -> Result<UdpView<'a>, DropReason> {
        match self.pool.checksum {
            L4Checksum::Full => parse_udp(view),
            L4Checksum::Pseudo => parse_udp_unverified(view),
        }
    }

    fn dispatch<'a>(
        &mut self,
        view: &IpView<'a>,
        at: Option<InRound<'_>>,
        gather: &mut Gather<'a>,
    ) {
        match view.kind {
            L4Kind::Icmp => self.on_icmp(view, gather),
            L4Kind::Udp => match self.parse_udp(view) {
                Ok(udp) => {
                    let (src, dst) = endpoints(view, &udp);
                    let payload = match at {
                        Some(InRound { start, kept }) => {
                            let start = start + udp_headers(view);
                            UdpPayload::Round(RoundPayload::new(udp.payload, start, kept))
                        }
                        None => UdpPayload::Borrowed(udp.payload),
                    };
                    self.on_udp(src, dst, payload);
                }
                Err(reason) => self.pool.stats.count_drop(reason),
            },
            L4Kind::Tcp => self.on_tcp(view, gather),
        }
    }

    fn on_icmp<'a>(&mut self, view: &IpView<'a>, gather: &mut Gather<'a>) {
        // A forwarded UDP session gets no ICMP error, as in sing-tun (`stack_go_dial.go:217-222`).
        if !is_echo_request(view) {
            self.tcp.flush(gather);
            let mut egress = PoolEgress::new(&self.pool, &self.dev, self.tx_empty());
            self.tcp.icmp_error(view, &mut egress);
            return;
        }
        if !self.options.disable_icmp_forwarding {
            let request = view.packet.to_vec();
            let pool = Arc::clone(&self.pool);
            let stats = Arc::clone(&self.pool.stats);
            let answer = Box::new(move || {
                if let Ok(Parsed::Packet(view)) = parse_packet(&request) {
                    echo_reply(&pool, &stats, &view);
                }
            });
            if self.sink.icmp(view.dst, view.l4, answer) {
                return;
            }
        }
        echo_reply(&self.pool, &self.pool.stats, view);
    }

    fn hijacks(dns: Option<&DnsConfig>, dst: SocketAddr) -> bool {
        dns.is_some_and(|dns| dns.matcher.matches(dst))
    }

    fn on_udp(&mut self, src: SocketAddr, dst: SocketAddr, payload: UdpPayload<'_>) {
        self.pool.stats.udp_packets.fetch_add(1, Ordering::Relaxed);
        if Self::hijacks(self.options.dns.as_deref(), dst) {
            self.pool.stats.dns_hijacked.fetch_add(1, Ordering::Relaxed);
            if let Some(dns) = self.options.dns.as_ref() {
                let handler = Arc::clone(&dns.handler);
                let query = payload.as_slice().to_vec();
                let pool = Arc::clone(&self.pool);
                let mtu = self.options.mtu;
                self.options.tasks.spawn(async move {
                    if let Some(answer) = dns::answer_udp(handler.as_ref(), &query).await {
                        try_write_local_reply(&pool, mtu, src, dst, &answer);
                    }
                });
            }
            return;
        }
        let reply = self.udp.reply_for(src);
        self.sink
            .udp(flow_key(Network::Udp, src, dst), payload, reply);
    }

    pub(super) fn drain_handoffs(&mut self) -> bool {
        let QueueRole::Multi { index, queues } = &self.queue else {
            return false;
        };
        let handoffs = queues.take(*index);
        if handoffs.refused {
            self.want_sweep(self.tcp.now());
        }
        let any = !handoffs.packets.is_empty();
        for packet in handoffs.packets {
            let mut own = Gather::default();
            self.handle_packet(&packet, None, &mut own);
            self.tcp.flush(&mut own);
        }
        any
    }

    fn on_tcp<'a>(&mut self, view: &IpView<'a>, gather: &mut Gather<'a>) {
        let tx_empty = self.tx_empty();
        let arrival = match self.tcp.arrival(view.src, view.dst, view.l4) {
            Ok(arrival) => arrival,
            Err(reason) => return self.pool.stats.count_drop(reason),
        };
        let reserved = if let Some((local, remote, syn)) = arrival.unbound() {
            match self
                .queue
                .route_unbound(local, remote, syn, view.packet, &self.pool.stats)
            {
                Route::Forwarded => return,
                Route::Reserved => Some((local, remote)),
                Route::Local => None,
            }
        } else {
            None
        };
        let dns = self.options.dns.as_deref();
        let refuses = self.options.refuse_ipv6 && view.dst.is_ipv6();
        let mut egress = PoolEgress::new(&self.pool, &self.dev, tx_empty);
        let result = arrival.deliver(
            &mut egress,
            |_, local| match Self::hijacks(dns, local) {
                _ if refuses => Admit::Reject,
                true => Admit::Accept(TAG_DNS),
                false => Admit::Accept(TAG_FLOW),
            },
            gather,
        );
        if let Some(key) = reserved
            && let QueueRole::Multi { index, queues } = &self.queue
            && !self.tcp.owns(key.0, key.1)
        {
            queues.release_unopened(&key, *index);
        }
        match result {
            TcpInput::Refused => {
                self.pool.stats.tcp_refused.fetch_add(1, Ordering::Relaxed);
            }
            TcpInput::Dropped(reason) => self.pool.stats.count_drop(reason),
            TcpInput::Handled | TcpInput::Opened | TcpInput::Reset => {}
        }
    }

    pub(super) fn announce(&mut self) {
        while let Some(accepted) = self.tcp.take_accepted() {
            self.pool.stats.tcp_accepted.fetch_add(1, Ordering::Relaxed);
            if accepted.tag == TAG_DNS {
                self.pool.stats.dns_hijacked.fetch_add(1, Ordering::Relaxed);
                if let Some(dns) = &self.options.dns {
                    self.options
                        .tasks
                        .spawn(dns::serve_tcp(accepted.stream, Arc::clone(&dns.handler)));
                }
                continue;
            }
            self.sink.tcp(
                flow_key(Network::Tcp, accepted.remote, accepted.local),
                Box::new(accepted.stream),
            );
        }
    }
}
