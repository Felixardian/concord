use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};

use bytes::Bytes;
use concord_common::packet::{Take, poll_recv_lent};
use concord_common::waiters::Ticket;
use concord_common::{Address, PacketBuf, PacketSession, Tasks};
use concord_quic::{DatagramHub, Fragment, Inbox, QuicStream, Sessions};
use rand::RngExt;
use tokio::io::AsyncReadExt;
use tokio::task::JoinHandle;

use super::wire::{UdpHeader, parse_udp, put_udp_header, udp_header_len};
use crate::quic::{InboxSlot, datagram_error};

/// Hands the datagrams of one connection to the session they belong to.
#[derive(Default)]
pub(super) struct Hub {
    sessions: Sessions<Address>,
}

impl Hub {
    fn register(&self, id: u32) -> Option<Inbox> {
        let (_, inbox) = self.sessions.register(|_| Some(id))?;
        Some(inbox)
    }

    fn remove(&self, id: u32) {
        self.sessions.remove(id);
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
        let part = Fragment {
            packet: message.message,
            index: message.fragment,
            total: message.fragments,
            addr: Some(Address::new(message.host, message.port)),
            data: datagram.slice_ref(message.data),
        };
        self.sessions.deliver(message.session, part, Some);
    }
}

/// The datagrams of one `associate`; the server relays them to any destination.
pub(super) struct Hy1Packets {
    id: u32,
    conn: quinn::Connection,
    hub: Arc<Hub>,
    incoming: InboxSlot,
    closed: Arc<AtomicBool>,
    hold: JoinHandle<()>,
    _conn_hold: Arc<dyn Send + Sync>,
}

impl Hy1Packets {
    /// `control` is the stream the session was requested on; the server ends the
    /// session when it closes, and so does this side when the server closes it.
    pub(super) fn new(
        conn: quinn::Connection,
        hub: Arc<Hub>,
        id: u32,
        control: QuicStream,
        conn_hold: Arc<dyn Send + Sync>,
        tasks: &Tasks,
    ) -> io::Result<Self> {
        let incoming = hub
            .register(id)
            .ok_or_else(|| io::Error::other("hysteria: the UDP session cannot be opened"))?;
        let closed = Arc::new(AtomicBool::new(false));
        let hold = {
            let (hub, closed) = (hub.clone(), closed.clone());
            tasks.spawn(async move {
                let mut control = control;
                let mut sink = [0u8; 1024];
                while matches!(control.read(&mut sink).await, Ok(n) if n > 0) {}
                closed.store(true, Ordering::Relaxed);
                hub.remove(id);
            })
        };
        Ok(Hy1Packets {
            id,
            conn,
            hub,
            incoming: InboxSlot::new(incoming),
            closed,
            hold,
            _conn_hold: conn_hold,
        })
    }

    fn send_datagram(&self, datagram: Vec<u8>) -> io::Result<()> {
        self.conn
            .send_datagram(Bytes::from(datagram))
            .map_err(datagram_error)
    }

    fn send(&self, payload: &[u8], dst: &Address) -> io::Result<()> {
        let data_len = u16::try_from(payload.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "datagram too large"))?;
        let host = dst.host_string();
        let head = udp_header_len(&host);
        let limit = self
            .conn
            .max_datagram_size()
            .ok_or_else(|| io::Error::other("datagrams are not supported by the server"))?;
        let header = |message, fragment, fragments, data_len| UdpHeader {
            session: self.id,
            host: &host,
            port: dst.port(),
            message,
            fragment,
            fragments,
            data_len,
        };
        if head + payload.len() <= limit {
            let mut out = Vec::with_capacity(head + payload.len());
            put_udp_header(&mut out, &header(0, 0, 1, data_len));
            out.extend_from_slice(payload);
            return self.send_datagram(out);
        }
        let room = limit.saturating_sub(head);
        let pieces = payload.len().div_ceil(room.max(1));
        let fragments = u8::try_from(pieces)
            .ok()
            .filter(|_| room > 0)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "datagram too large"))?;
        let message = rand::rng().random_range(1..=u16::MAX);
        for (index, piece) in payload.chunks(room).enumerate() {
            let mut out = Vec::with_capacity(head + piece.len());
            let piece_len = u16::try_from(piece.len()).unwrap_or(u16::MAX);
            put_udp_header(
                &mut out,
                &header(
                    message,
                    u8::try_from(index).unwrap_or(0),
                    fragments,
                    piece_len,
                ),
            );
            out.extend_from_slice(piece);
            self.send_datagram(out)?;
        }
        Ok(())
    }
}

impl PacketSession for Hy1Packets {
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
        if self.closed.load(Ordering::Relaxed) {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        Poll::Ready(self.send(payload, dst))
    }

    fn poll_recv(&self, cx: &mut Context<'_>, buf: &mut PacketBuf) -> Poll<io::Result<Address>> {
        poll_recv_lent(self, cx, buf)
    }

    fn poll_lend(&self, cx: &mut Context<'_>, take: &mut Take<'_>) -> Poll<io::Result<()>> {
        self.incoming.poll_lend(cx, Inbox::poll_recv, take)
    }

    fn close(&self) {
        self.closed.store(true, Ordering::Relaxed);
        self.hub.remove(self.id);
    }
}

impl Drop for Hy1Packets {
    fn drop(&mut self) {
        self.hold.abort();
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "unit tests")]
mod tests {
    use super::*;

    #[test]
    fn datagrams_whose_pieces_interleave_all_arrive() {
        let hub = Hub::default();
        let mut inbox = hub.register(7).unwrap();
        for (message, fragment, data) in [(1, 0, "a"), (2, 0, "x"), (1, 1, "b"), (2, 1, "y")] {
            let mut datagram = Vec::new();
            put_udp_header(
                &mut datagram,
                &UdpHeader {
                    session: 7,
                    host: "1.1.1.1",
                    port: 53,
                    message,
                    fragment,
                    fragments: 2,
                    data_len: 1,
                },
            );
            datagram.extend_from_slice(data.as_bytes());
            hub.dispatch(&datagram.into());
        }
        let mut got = Vec::new();
        let mut cx = Context::from_waker(std::task::Waker::noop());
        while let Poll::Ready(Some((_, data))) = inbox.poll_recv(&mut cx) {
            got.push(data);
        }
        assert_eq!(got, [&b"ab"[..], b"xy"]);
    }
}
