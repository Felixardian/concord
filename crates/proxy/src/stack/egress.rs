use std::collections::VecDeque;
use std::io::{self, IoSlice};
use std::net::SocketAddr;

use concord_netstack::Egress;
use concord_netstack::wire::{
    IPV6_HEADER, L4Checksum, UDP_HEADER, build_udp, emit_udp_head, fragment_count, ip_header_len,
    write_fragment,
};
use gotatun::packet::{Ip, Packet, PacketBufPool};
use gotatun::tun::{IpRecv, MtuWatcher};
use tokio::sync::mpsc;

use super::direct::DirectTx;

/// The MTU Tailscale gives its TUN device (`tstun.DefaultTUNMTU`).
pub const TAILSCALE_MTU: usize = 1280;
pub const OUTBOUND_QUEUE: usize = 1024;
pub(super) const GSO_MAX_SEGMENTS: usize = 128;
pub(super) const MAX_TX_BACKLOG: usize = 256;
pub(super) const GSO_SEGMENT_LIMIT: usize = 61_440;

pub(super) struct TxState {
    pub(super) queue: VecDeque<Packet>,
    pool: PacketBufPool,
    pub(super) mtu: usize,
    headroom: usize,
    ident: u32,
    pub(super) direct: Option<Box<dyn DirectTx>>,
    /// A packet for `direct` that has no payload to be taken from where it lies.
    scratch: Vec<u8>,
}

impl TxState {
    pub(super) fn new(mtu: usize, headroom: usize, direct: Option<Box<dyn DirectTx>>) -> Self {
        Self {
            queue: VecDeque::new(),
            pool: PacketBufPool::new(0),
            mtu,
            headroom,
            ident: rand::random(),
            direct,
            scratch: Vec::new(),
        }
    }

    /// The caller checks [`has_room`](Self::has_room). Fragments, cut as sing-tun's `GoUDPConn` cuts
    /// them, go past the backlog limit together: one left out would waste the rest.
    pub(super) fn send_udp(
        &mut self,
        src: SocketAddr,
        dst: SocketAddr,
        data: &[u8],
    ) -> io::Result<()> {
        let unsendable = || {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "datagram does not fit an IP packet",
            )
        };
        let build = |buf: &mut [u8]| build_udp(buf, src, dst, data, L4Checksum::Full).ok();
        let len = ip_header_len(dst.ip()) + UDP_HEADER + data.len();
        let mtu = self.mtu;
        if len <= mtu {
            if let Some(direct) = &mut self.direct {
                let mut head = [0; IPV6_HEADER + UDP_HEADER];
                let len = emit_udp_head(&mut head, src, dst, data, L4Checksum::Full)
                    .map_err(|_| unsendable())?;
                let head = head.get(..len).unwrap_or_default();
                direct.send(head, &[IoSlice::new(data)], 0);
                return Ok(());
            }
            let queued = self.enqueue(0, &mut |buf| build(buf));
            return queued.then_some(()).ok_or_else(unsendable);
        }
        let mut whole = vec![0; len];
        build(&mut whole).ok_or_else(unsendable)?;
        let count = fragment_count(&whole, mtu).ok_or_else(unsendable)?;
        self.ident = self.ident.wrapping_add(1);
        let ident = self.ident;
        for index in 0..count {
            self.enqueue(0, &mut |buf| write_fragment(&whole, mtu, ident, index, buf));
        }
        Ok(())
    }

    pub(super) fn has_room(&self) -> bool {
        match &self.direct {
            Some(direct) => direct.has_room(),
            None => self.queue.len() < MAX_TX_BACKLOG,
        }
    }

    fn enqueue(&mut self, segment: u16, build: &mut dyn FnMut(&mut [u8]) -> Option<usize>) -> bool {
        if let Some(direct) = &mut self.direct {
            let mut frame = Vec::new();
            let (packet, room) = match segment {
                0 => (&mut self.scratch, self.mtu),
                _ => (&mut frame, usize::from(u16::MAX)),
            };
            packet.resize(room, 0);
            let built = build(packet).and_then(|len| packet.get(..len));
            if let Some(packet) = built {
                direct.send(packet, &[], segment);
            }
            return built.is_some();
        }
        let start = self.headroom;
        let mut packet = self.pool.get();
        packet.buf_mut().resize(start + self.mtu, 0);
        let Some(len) = packet.get_mut(start..).and_then(build) else {
            return false;
        };
        packet.truncate(start + len);
        self.queue.push_back(packet);
        true
    }
}

/// Only a carrier with a queue of its own takes frames above the MTU, which it cuts itself.
impl Egress for TxState {
    fn gso_checksum(&self) -> L4Checksum {
        L4Checksum::Pseudo
    }

    fn segment_limit(&self) -> usize {
        match self.direct {
            Some(_) => GSO_SEGMENT_LIMIT,
            None => 0,
        }
    }

    fn max_segments(&self) -> usize {
        GSO_MAX_SEGMENTS
    }

    fn sums_in_place(&self, _len: usize) -> bool {
        self.direct.is_some()
    }

    fn send_in_place(&mut self, segment: u16, head: &[u8], payload: &[IoSlice<'_>]) -> bool {
        match &mut self.direct {
            Some(direct) if direct.has_room() => direct.send(head, payload, segment),
            _ => return false,
        }
        true
    }

    fn send(&mut self, build: &mut dyn FnMut(&mut [u8]) -> Option<usize>) -> bool {
        self.send_segmented(0, build)
    }

    fn send_segmented(
        &mut self,
        segment: u16,
        build: &mut dyn FnMut(&mut [u8]) -> Option<usize>,
    ) -> bool {
        if !self.has_room() {
            return false;
        }
        self.enqueue(segment, build);
        true
    }
}

pub struct StackRecv {
    pub(super) rx: mpsc::Receiver<Packet>,
    pub(super) mtu: MtuWatcher,
}

impl StackRecv {
    /// Waits for the stack's next packet and takes up to `max` in all into `out`, for a
    /// carrier that seals and sends a batch at a time.
    pub async fn recv_many(&mut self, out: &mut Vec<Packet>, max: usize) -> io::Result<()> {
        if max > 0 && self.rx.recv_many(out, max).await == 0 {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
        }
        Ok(())
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.rx.is_empty()
    }
}

impl IpRecv for StackRecv {
    async fn recv<'a>(
        &'a mut self,
        _pool: &mut PacketBufPool,
    ) -> io::Result<impl Iterator<Item = Packet<Ip>> + Send + 'a> {
        loop {
            let Some(packet) = self.rx.recv().await else {
                return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
            };
            if let Ok(ip) = packet.try_into_ip() {
                return Ok(std::iter::once(ip));
            }
        }
    }

    fn mtu(&self) -> MtuWatcher {
        self.mtu.clone()
    }
}
