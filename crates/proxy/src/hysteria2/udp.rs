use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicU16, AtomicU32, Ordering};
use std::task::{Context, Poll};

use bytes::Bytes;
use concord_common::packet::{Take, poll_recv_lent};
use concord_common::waiters::Ticket;
use concord_common::{Address, PacketBuf, PacketSession};
use concord_quic::{DatagramHub, Inbox, Sessions};

use super::wire::{MAX_UDP, UdpHeader, parse_udp, put_udp_header, udp_header_len};
use crate::quic::InboxSlot;

/// Hands the datagrams of one connection to the session they belong to.
#[derive(Default)]
pub(crate) struct Hub {
    sessions: Sessions<String>,
    next: AtomicU32,
}

impl Hub {
    pub(crate) fn register(&self) -> Option<(u32, Inbox)> {
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        self.sessions.register(|_| Some(id))
    }
}

impl DatagramHub for Hub {
    fn close_all(&self) {
        self.sessions.close();
    }

    fn dispatch(&self, datagram: &Bytes) {
        let Ok(message) = parse_udp(datagram) else {
            return;
        };
        self.sessions
            .deliver(message.session, message.into_fragment(), |addr| {
                Address::parse(&addr)
            });
    }
}

/// Sends the datagrams of one session, in pieces when one does not fit.
pub(crate) struct Sender {
    id: u32,
    conn: quinn::Connection,
    packet_id: AtomicU16,
    udp_mtu: usize,
}

impl Sender {
    pub(crate) fn new(id: u32, conn: quinn::Connection, udp_mtu: usize) -> Self {
        Sender {
            id,
            conn,
            packet_id: AtomicU16::new(0),
            udp_mtu,
        }
    }

    pub(crate) fn send(&self, payload: &[u8], dst: &Address) -> io::Result<()> {
        if payload.len() > MAX_UDP {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "datagram too large",
            ));
        }
        let addr = dst.to_string();
        if payload.len() + udp_header_len(&addr) <= self.udp_mtu {
            let packet = self.packet_id.fetch_add(1, Ordering::Relaxed);
            match self.send_piece(payload, &addr, packet, (0, 1)) {
                Ok(()) => return Ok(()),
                Err(quinn::SendDatagramError::TooLarge) => {}
                Err(err) => return Err(send_error(err)),
            }
        }
        let limit = self
            .conn
            .max_datagram_size()
            .map_or(self.udp_mtu, |size| size.min(self.udp_mtu));
        self.send_pieces(payload, &addr, limit)
    }

    fn send_piece(
        &self,
        piece: &[u8],
        addr: &str,
        packet: u16,
        (fragment, fragments): (u8, u8),
    ) -> Result<(), quinn::SendDatagramError> {
        let mut out = Vec::with_capacity(udp_header_len(addr) + piece.len());
        put_udp_header(
            &mut out,
            &UdpHeader {
                session: self.id,
                packet,
                fragment,
                fragments,
                addr,
            },
        );
        out.extend_from_slice(piece);
        self.conn.send_datagram(Bytes::from(out))
    }

    fn send_pieces(&self, payload: &[u8], addr: &str, limit: usize) -> io::Result<()> {
        let room = limit.saturating_sub(udp_header_len(addr)).max(1);
        let pieces: Vec<&[u8]> = if payload.is_empty() {
            vec![payload]
        } else {
            payload.chunks(room).collect()
        };
        let total = u8::try_from(pieces.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "datagram too large"))?;
        let packet = self.packet_id.fetch_add(1, Ordering::Relaxed);
        for (index, piece) in pieces.into_iter().enumerate() {
            self.send_piece(piece, addr, packet, (index as u8, total))
                .map_err(send_error)?;
        }
        Ok(())
    }
}

/// The datagrams of one `associate`, which the server relays to any destination.
pub(crate) struct Hy2Packets {
    sender: Sender,
    incoming: InboxSlot,
    _hold: Arc<dyn Send + Sync>,
}

impl Hy2Packets {
    pub(crate) fn new(
        conn: quinn::Connection,
        hub: &Hub,
        udp_mtu: usize,
        hold: Arc<dyn Send + Sync>,
    ) -> io::Result<Self> {
        let (id, incoming) = hub
            .register()
            .ok_or_else(|| io::Error::other("hysteria2: no free session id"))?;
        Ok(Hy2Packets {
            sender: Sender::new(id, conn, udp_mtu),
            incoming: InboxSlot::new(incoming),
            _hold: hold,
        })
    }
}

fn send_error(err: quinn::SendDatagramError) -> io::Error {
    match err {
        quinn::SendDatagramError::TooLarge => {
            io::Error::new(io::ErrorKind::InvalidInput, "datagram too large")
        }
        other => io::Error::other(other),
    }
}

impl PacketSession for Hy2Packets {
    fn poll_send_with(
        &self,
        cx: &mut Context<'_>,
        ticket: Option<&mut Ticket>,
        pkt: &mut PacketBuf,
        dst: &Address,
    ) -> Poll<io::Result<()>> {
        self.poll_send_slice(cx, ticket, &mut None, pkt.as_slice(), dst)
    }

    fn poll_send_slice(
        &self,
        _cx: &mut Context<'_>,
        _ticket: Option<&mut Ticket>,
        _copy: &mut Option<PacketBuf>,
        payload: &[u8],
        dst: &Address,
    ) -> Poll<io::Result<()>> {
        if self.incoming.is_closed() {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        Poll::Ready(self.sender.send(payload, dst))
    }

    fn poll_recv(&self, cx: &mut Context<'_>, buf: &mut PacketBuf) -> Poll<io::Result<Address>> {
        poll_recv_lent(self, cx, buf)
    }

    fn poll_lend(&self, cx: &mut Context<'_>, take: &mut Take<'_>) -> Poll<io::Result<()>> {
        self.incoming.poll_lend(cx, Inbox::poll_recv, take)
    }

    fn close(&self) {
        self.incoming.close();
    }
}

impl Drop for Hy2Packets {
    fn drop(&mut self) {
        self.close();
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "unit tests")]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_datagram_is_lent_from_where_it_arrived() {
        let (client, ..) = crate::tuic::udp::test_quic_pair(|_| {}).await;
        let hub = Hub::default();
        let packets = Hy2Packets::new(client, &hub, 1200, Arc::new(())).unwrap();
        let mut message = Vec::new();
        put_udp_header(
            &mut message,
            &UdpHeader {
                session: packets.sender.id,
                packet: 0,
                fragment: 0,
                fragments: 1,
                addr: "1.1.1.1:53",
            },
        );
        message.extend_from_slice(b"reply");
        hub.dispatch(&message.into());
        let (data, from) = crate::testing::recv_in_place(&packets).await;
        assert_eq!(data, b"reply");
        assert_eq!(from, Address::parse("1.1.1.1:53").unwrap());
    }
}
