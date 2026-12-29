use std::future::poll_fn;
use std::io::{self, IoSlice};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::Poll;

use bytes::{Bytes, BytesMut};
use concord_common::{
    Address, BoxRead, BoxWrite, Datagram, DialCx, PacketBuf, PacketSession, RecvBatch, SockOpts,
    recv_packet, send_packet,
};
use concord_platform::{UDP_BATCH, UdpBatch, is_unconnected_icmp_report};
use gotatun::packet::Packet;
use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::UdpSocket;

use super::wire::{is_control, is_data, opcode};
use crate::node::{Egress, resolve_server};

const FRAME_LIMIT: usize = u16::MAX as usize;
pub(super) const LENGTH_PREFIX: usize = 2;
const TCP_BUFFER: usize = 2 * (2 + FRAME_LIMIT);
const EARLY_DATA: usize = 256;

/// The connection to the OpenVPN server, the sending side. UDP send errors drop the
/// datagram, as mihomo's datagram writer does; the reliable layer and ping-restart cover
/// the loss.
pub(super) enum Link {
    Udp {
        socket: Arc<UdpSocket>,
        peer: SocketAddr,
        batch: UdpBatch,
    },
    Session {
        session: Arc<dyn PacketSession>,
        peer: Address,
    },
    Tcp(tokio::sync::Mutex<BoxWrite>),
}

/// The receiving side, held by the handshake and then by the data path.
pub(super) struct Reader {
    source: Source,
    /// Data the server sent before the handshake was over.
    early: Vec<Vec<u8>>,
}

enum Source {
    Udp {
        socket: Arc<UdpSocket>,
        peer: SocketAddr,
        batch: Box<RecvBatch>,
        one: Vec<u8>,
    },
    Session {
        session: Arc<dyn PacketSession>,
    },
    Tcp {
        read: BoxRead,
        buf: Vec<u8>,
        start: usize,
        end: usize,
    },
}

pub(super) async fn open(
    cx: &DialCx<'_>,
    egress: &Egress,
    server: &Address,
    tcp: bool,
) -> io::Result<(Link, Reader)> {
    if tcp {
        let (read, write) = egress.dial(cx, server).await?.into_split();
        return Ok((Link::Tcp(tokio::sync::Mutex::new(write)), Reader::tcp(read)));
    }
    let peer = resolve_server(cx, server, egress.version()).await?;
    if let Some(session) = egress.carrier(cx, peer).await? {
        return Ok((
            Link::Session {
                session: session.clone(),
                peer: Address::from(peer),
            },
            Reader::new(Source::Session { session }),
        ));
    }
    let opts = SockOpts {
        tunnel_udp_buffers: true,
        ..egress.sock_opts(cx.env)
    };
    let socket = Arc::new(cx.env.sockets.bind_udp(peer.ip(), &opts)?);
    Ok((
        Link::Udp {
            socket: socket.clone(),
            peer,
            batch: UdpBatch::default(),
        },
        Reader::new(Source::Udp {
            socket,
            peer,
            batch: Box::default(),
            one: Vec::new(),
        }),
    ))
}

impl Link {
    pub(super) fn is_tcp(&self) -> bool {
        matches!(self, Link::Tcp(_))
    }

    pub(super) async fn send(&self, packet: Vec<u8>) -> io::Result<()> {
        let packet = BytesMut::from(Bytes::from(packet));
        self.send_all(&mut [Packet::from_bytes(packet)]).await
    }

    /// Sends what each of `packets` holds after its first `LENGTH_PREFIX` bytes, which are the
    /// link's to fill in.
    pub(super) async fn send_all(&self, packets: &mut [Packet]) -> io::Result<()> {
        match self {
            Link::Udp {
                socket,
                peer,
                batch,
            } => {
                if UdpBatch::SENDS && packets.len() > 1 {
                    send_batch(socket, *peer, batch, packets).await;
                } else {
                    for packet in packets {
                        let _ = socket.send_to(unframed(packet), *peer).await;
                    }
                }
                Ok(())
            }
            Link::Session { session, peer } => {
                for packet in packets {
                    let mut out = PacketBuf::with_headroom(session.headroom());
                    out.extend_from_slice(unframed(packet));
                    send_packet(&**session, &mut out, peer).await?;
                }
                Ok(())
            }
            Link::Tcp(write) => {
                for packet in &mut *packets {
                    let len = u16::try_from(unframed(packet).len()).map_err(|_| {
                        io::Error::new(io::ErrorKind::InvalidInput, "OpenVPN TCP packet too large")
                    })?;
                    if let Some(slot) = packet.first_chunk_mut::<LENGTH_PREFIX>() {
                        *slot = len.to_be_bytes();
                    }
                }
                let mut write = write.lock().await;
                write_frames(&mut *write, packets).await?;
                write.flush().await
            }
        }
    }
}

fn unframed(packet: &Packet) -> &[u8] {
    packet.get(LENGTH_PREFIX..).unwrap_or_default()
}

async fn write_frames(write: &mut (impl AsyncWrite + Unpin), frames: &[Packet]) -> io::Result<()> {
    if let [frame] = frames {
        return write.write_all(frame).await;
    }
    if !write.is_write_vectored() {
        let mut joined = Vec::with_capacity(frames.iter().map(|frame| frame.len()).sum());
        for frame in frames {
            joined.extend_from_slice(frame);
        }
        return write.write_all(&joined).await;
    }
    let mut slices: Vec<_> = frames.iter().map(|frame| IoSlice::new(frame)).collect();
    let mut rest = slices.as_mut_slice();
    while !rest.is_empty() {
        let written = poll_fn(|cx| Pin::new(&mut *write).poll_write_vectored(cx, rest)).await?;
        if written == 0 {
            return Err(io::ErrorKind::WriteZero.into());
        }
        IoSlice::advance_slices(&mut rest, written);
    }
    Ok(())
}

async fn send_batch(socket: &UdpSocket, peer: SocketAddr, batch: &UdpBatch, packets: &[Packet]) {
    let mut rest = packets;
    while !rest.is_empty() {
        let datagrams: Vec<Datagram<'_>> = rest
            .iter()
            .take(UDP_BATCH)
            .map(|packet| Datagram {
                payload: unframed(packet),
                dst: peer,
            })
            .collect();
        if socket.writable().await.is_err() {
            return;
        }
        match batch.send(socket, &datagrams) {
            Ok(sent) => rest = rest.get(sent.max(1)..).unwrap_or_default(),
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {}
            Err(_) => rest = rest.get(1..).unwrap_or_default(),
        }
    }
}

impl Reader {
    fn new(source: Source) -> Reader {
        let early = Vec::new();
        Reader { source, early }
    }

    pub(super) fn tcp(read: BoxRead) -> Reader {
        Reader::new(Source::Tcp {
            read,
            buf: vec![0; TCP_BUFFER],
            start: 0,
            end: 0,
        })
    }

    /// Waits for packets, adds the control ones to `out` and keeps data for [`Reader::recv`].
    pub(super) async fn recv_control(&mut self, out: &mut Vec<Vec<u8>>) -> io::Result<()> {
        let early = &mut self.early;
        let each = |raw: &[u8]| match raw.first().map(|first| opcode(*first)) {
            Some(op) if is_control(op) => out.push(raw.to_vec()),
            Some(op) if is_data(op) && early.len() < EARLY_DATA => early.push(raw.to_vec()),
            _ => {}
        };
        self.source.recv(each).await
    }

    /// Hands `each` the data the handshake kept, then what [`Source::recv`] brings.
    pub(super) async fn recv(&mut self, mut each: impl FnMut(&[u8])) -> io::Result<()> {
        if self.early.is_empty() {
            return self.source.recv(each).await;
        }
        for raw in std::mem::take(&mut self.early) {
            each(&raw);
        }
        Ok(())
    }
}

impl Source {
    /// Waits for at least one packet from the server and hands each one now available to
    /// `each`. Datagrams from any other source are not the server's and are skipped.
    async fn recv(&mut self, mut each: impl FnMut(&[u8])) -> io::Result<()> {
        match self {
            Source::Udp {
                socket,
                peer,
                batch,
                one,
            } => {
                if UdpBatch::CARRIER_RECEIVES {
                    poll_fn(|cx| {
                        loop {
                            match socket.poll_recv_ready(cx) {
                                Poll::Ready(Ok(())) => match UdpBatch::recv(socket, batch) {
                                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => continue,
                                    other => return Poll::Ready(other),
                                },
                                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                                Poll::Pending => return Poll::Pending,
                            }
                        }
                    })
                    .await?;
                    for (data, from) in batch.iter() {
                        if *from == Address::Socket(*peer) {
                            each(data);
                        }
                    }
                    return Ok(());
                }
                one.resize(FRAME_LIMIT + 1, 0);
                loop {
                    match socket.recv_from(one).await {
                        Ok((len, from)) if from == *peer => {
                            each(one.get(..len).unwrap_or_default());
                            return Ok(());
                        }
                        Ok(_) => {}
                        Err(err) if is_unconnected_icmp_report(&err) => {}
                        Err(err) => return Err(err),
                    }
                }
            }
            Source::Session { session } => {
                let (data, _) = recv_packet(&**session).await?;
                each(data.as_slice());
                Ok(())
            }
            Source::Tcp {
                read,
                buf,
                start,
                end,
            } => loop {
                let mut delivered = false;
                while let Some((head, rest)) = buf
                    .get(*start..*end)
                    .and_then(<[u8]>::split_first_chunk::<2>)
                {
                    let len = usize::from(u16::from_be_bytes(*head));
                    if len == 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "empty OpenVPN TCP packet",
                        ));
                    }
                    let Some(frame) = rest.get(..len) else {
                        break;
                    };
                    each(frame);
                    *start += 2 + len;
                    delivered = true;
                }
                if delivered {
                    return Ok(());
                }
                if *start > 0 {
                    buf.copy_within(*start..*end, 0);
                    *end -= *start;
                    *start = 0;
                }
                let read_len = read.read(buf.get_mut(*end..).unwrap_or_default()).await?;
                if read_len == 0 {
                    return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
                }
                *end += read_len;
            },
        }
    }
}
