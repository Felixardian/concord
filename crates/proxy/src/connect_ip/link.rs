use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use bytes::{Buf, Bytes, BytesMut};
use concord_common::stream_buffer::{COPY_BUFFER_SIZE, ReadBufferOptions, StreamBuffer};
use concord_common::sync::lock;
use concord_common::{BoxRead, BoxStream, BoxWrite};
use concord_netstack::icmp::{PACKET_TOO_BIG_MAX, build_packet_too_big};
use gotatun::packet::{Packet, PacketBufPool};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;

use super::address::Control;
use super::icmp::{Reason, error};
use super::{MIN_LINK_MTU, capsule, datagram};

const MAX_CAPSULE: u64 = 1 << 20;
const MAX_PACKET: u64 = 65_535;
const STREAM_QUEUE: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Dialect {
    /// Cloudflare's: the addresses are the profile's, so capsules about them are ignored, and a
    /// DATAGRAM capsule has no context ID. Longer packets than `mtu` in one are dropped.
    Cloudflare {
        mtu: usize,
    },
    Standard,
}

/// The links of one QUIC connection. Each reads the connection's datagrams and hands on those of
/// another.
#[derive(Clone, Default)]
pub(crate) struct Streams(Arc<Mutex<HashMap<u64, mpsc::Sender<Bytes>>>>);

impl Streams {
    fn forward(&self, stream: u64, datagram: Bytes) {
        if let Some(link) = lock(&self.0).get(&stream) {
            let _ = link.try_send(datagram);
        }
    }
}

pub(crate) struct Datagrams {
    conn: quinn::Connection,
    stream: u64,
    header: usize,
    shared: Option<Handed>,
}

struct Handed {
    streams: Streams,
    stream: u64,
    queue: mpsc::Receiver<Bytes>,
}

impl Drop for Handed {
    fn drop(&mut self) {
        lock(&self.streams.0).remove(&self.stream);
    }
}

impl Datagrams {
    /// For a connection with no other link.
    pub(crate) fn new(conn: quinn::Connection, stream: u64) -> io::Result<Self> {
        let header = datagram::header_len(stream)?;
        Ok(Datagrams {
            conn,
            stream,
            header,
            shared: None,
        })
    }

    pub(crate) fn shared(
        conn: quinn::Connection,
        stream: u64,
        streams: &Streams,
    ) -> io::Result<Self> {
        let mut datagrams = Datagrams::new(conn, stream)?;
        let (link, queue) = mpsc::channel(STREAM_QUEUE);
        lock(&streams.0).insert(stream, link);
        datagrams.shared = Some(Handed {
            streams: streams.clone(),
            stream,
            queue,
        });
        Ok(datagrams)
    }

    async fn next(&mut self) -> io::Result<Bytes> {
        let Some(shared) = &mut self.shared else {
            return Ok(self.conn.read_datagram().await?);
        };
        loop {
            let received = tokio::select! {
                biased;
                Some(own) = shared.queue.recv() => return Ok(own),
                received = self.conn.read_datagram() => received?,
            };
            match datagram::owner(&received) {
                Ok((stream, _)) if stream != self.stream => {
                    shared.streams.forward(stream, received);
                }
                _ => return Ok(received),
            }
        }
    }
}

struct Outgoing {
    conn: quinn::Connection,
    stream: u64,
    header: usize,
}

pub(crate) struct LinkSend {
    write: BoxWrite,
    /// Packets framed for the stream. Pooled, and none is held between batches.
    capsules: StreamBuffer,
    datagrams: Option<Outgoing>,
    dialect: Dialect,
}

pub(crate) struct LinkRecv {
    read: BoxRead,
    datagrams: Option<Datagrams>,
    dialect: Dialect,
}

/// The two directions of an accepted request. Without `datagrams` packets go as capsules.
pub(crate) fn link(
    stream: BoxStream,
    datagrams: Option<Datagrams>,
    dialect: Dialect,
) -> (LinkSend, LinkRecv) {
    let (read, write) = stream.into_split();
    let send = LinkSend {
        write,
        capsules: StreamBuffer::default(),
        datagrams: datagrams.as_ref().map(|datagrams| Outgoing {
            conn: datagrams.conn.clone(),
            stream: datagrams.stream,
            header: datagrams.header,
        }),
        dialect,
    };
    let recv = LinkRecv {
        read,
        datagrams,
        dialect,
    };
    (send, recv)
}

impl LinkSend {
    /// Sends the IP packet that starts [`datagram::HEADER_MAX`] into `packet`. One the path cannot
    /// carry comes back as the ICMP error for its sender, from this end's address in `own`.
    /// Capsules wait for a [`flush`](Self::flush).
    pub(crate) async fn packet(
        &mut self,
        mut packet: Packet,
        own: &[IpAddr],
    ) -> io::Result<Option<Packet>> {
        let Some(datagrams) = &self.datagrams else {
            match self.dialect {
                Dialect::Cloudflare { .. } => capsule::encode(0, packet.buf_mut())?,
                Dialect::Standard => capsule::encode_datagram(packet.buf_mut())?,
            }
            if packet.len() > self.capsules.tailroom() {
                self.write_capsules().await?;
                self.capsules =
                    ReadBufferOptions::for_copy(Default::default(), Default::default())?
                        .take_for_read(COPY_BUFFER_SIZE.max(packet.len()), 0)?;
            }
            let room = self.capsules.append(packet.len())?;
            room.copy_from_slice(&packet);
            return Ok(None);
        };
        datagram::encode(datagrams.stream, packet.buf_mut())?;
        let bytes = packet.buf_mut().split().freeze();
        let sent = match self.dialect {
            Dialect::Cloudflare { .. } => datagrams.conn.send_datagram(bytes.clone()),
            Dialect::Standard => datagrams.conn.send_datagram_wait(bytes.clone()).await,
        };
        match sent {
            Ok(()) => Ok(None),
            Err(quinn::SendDatagramError::TooLarge) => {
                let Some(limit) = datagrams.conn.max_datagram_size() else {
                    return Err(io::Error::other("MASQUE peer disabled QUIC datagrams"));
                };
                let packet = bytes.get(datagrams.header..).unwrap_or_default();
                self.too_big(packet, limit.saturating_sub(datagrams.header), own)
            }
            Err(err) => Err(io::Error::other(err)),
        }
    }

    fn too_big(&self, packet: &[u8], mtu: usize, own: &[IpAddr]) -> io::Result<Option<Packet>> {
        if self.dialect != Dialect::Standard {
            let mut buf = BytesMut::zeroed(PACKET_TOO_BIG_MAX);
            return Ok(build_packet_too_big(&mut buf, packet, mtu).map(|len| {
                buf.truncate(len);
                Packet::from_bytes(buf)
            }));
        }
        if mtu < MIN_LINK_MTU {
            return Err(io::Error::other(format!(
                "the QUIC connection cannot carry packets of {MIN_LINK_MTU} bytes"
            )));
        }
        Ok(error(packet, Reason::TooBig(mtu), own))
    }

    pub(crate) async fn control(&mut self, control: &Control) -> io::Result<()> {
        let (kind, payload) = control.encode()?;
        self.write_capsules().await?;
        capsule::send(&mut self.write, kind, &payload).await
    }

    /// Lets packets go that wait as capsules.
    pub(crate) async fn flush(&mut self) -> io::Result<()> {
        if self.datagrams.is_some() {
            return Ok(());
        }
        self.write_capsules().await?;
        self.write.flush().await
    }

    async fn write_capsules(&mut self) -> io::Result<()> {
        let batch = self.capsules.take_owned();
        self.write.write_all(batch.as_slice()).await
    }

    pub(crate) async fn close(&mut self) -> io::Result<()> {
        self.write.shutdown().await
    }
}

pub(crate) trait Inbox: Sync {
    /// `packet` is unchecked. The link reads on once this is done.
    fn packet(&self, packet: Packet) -> impl Future<Output = io::Result<()>> + Send;

    /// Never called for [`Dialect::Cloudflare`].
    fn control(&self, control: Control) -> impl Future<Output = io::Result<()>> + Send;
}

impl LinkRecv {
    /// Runs until the peer ends the link, which is an error too, or `inbox` returns one.
    pub(crate) async fn run(self, inbox: &impl Inbox) -> io::Error {
        let LinkRecv {
            mut read,
            datagrams,
            dialect,
        } = self;
        let pool = PacketBufPool::new(0);
        let ended = match (datagrams, dialect) {
            (None, _) => capsules(&mut read, dialect, inbox, &pool).await,
            (Some(mut datagrams), Dialect::Standard) => tokio::select! {
                ended = receive(&mut datagrams, inbox, &pool) => ended,
                ended = capsules(&mut read, dialect, inbox, &pool) => ended,
            },
            (Some(mut datagrams), Dialect::Cloudflare { .. }) => tokio::select! {
                ended = receive(&mut datagrams, inbox, &pool) => ended,
                ended = drain(&mut read) => ended,
            },
        };
        match ended {
            Ok(never) => match never {},
            Err(err) => err,
        }
    }
}

type Ended = io::Result<std::convert::Infallible>;

async fn receive(datagrams: &mut Datagrams, inbox: &impl Inbox, pool: &PacketBufPool) -> Ended {
    loop {
        let received = datagrams.next().await?;
        let start = match datagram::decode(datagrams.stream, &received) {
            Ok(Some(payload)) if !payload.is_empty() => received.len() - payload.len(),
            _ => continue,
        };
        inbox.packet(ip_packet(received, start, pool)).await?;
    }
}

async fn drain(read: &mut BoxRead) -> Ended {
    loop {
        let _kind = capsule::varint(read).await?;
        let len = capsule::varint(read).await?;
        capsule::skip(read, len).await?;
    }
}

async fn capsules(
    read: &mut BoxRead,
    dialect: Dialect,
    inbox: &impl Inbox,
    pool: &PacketBufPool,
) -> Ended {
    loop {
        let kind = u32::try_from(capsule::varint(read).await?).ok();
        let mut len = capsule::varint(read).await?;
        let mut max = MAX_PACKET;
        match dialect {
            Dialect::Cloudflare { mtu } => max = mtu as u64,
            Dialect::Standard if len > MAX_CAPSULE => {
                let why = format!("a capsule of {len} bytes is too long");
                return Err(io::Error::new(io::ErrorKind::InvalidData, why));
            }
            Dialect::Standard => {}
        }
        match kind {
            Some(capsule::DATAGRAM) => {}
            Some(
                kind @ (capsule::ADDRESS_ASSIGN
                | capsule::ADDRESS_REQUEST
                | capsule::ROUTE_ADVERTISEMENT),
            ) if dialect == Dialect::Standard => {
                let mut payload = Vec::new();
                if read.take(len).read_to_end(&mut payload).await? as u64 != len {
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
                if let Some(control) = Control::decode(kind, &payload)? {
                    inbox.control(control).await?;
                }
                continue;
            }
            _ => {
                capsule::skip(read, len).await?;
                continue;
            }
        }
        let mut context = 0;
        if dialect == Dialect::Standard {
            let mut body = read.take(len);
            context = capsule::varint(&mut body).await?;
            len = body.limit();
        }
        if context != 0 || len == 0 || len > max {
            capsule::skip(read, len).await?;
            continue;
        }
        let mut packet = pool.get();
        packet
            .buf_mut()
            .resize(usize::try_from(len).map_err(io::Error::other)?, 0);
        read.read_exact(&mut packet).await?;
        inbox.packet(packet).await?;
    }
}

/// The IP packet from `start` on in `datagram`. Linux and Android receive a run of datagrams into
/// one allocation, and a packet kept in place there would hold all of it.
pub(crate) fn ip_packet(datagram: Bytes, start: usize, pool: &PacketBufPool) -> Packet {
    let datagram = if cfg!(any(target_os = "linux", target_os = "android")) {
        datagram
    } else {
        match datagram.try_into_mut() {
            Ok(mut own) => {
                own.advance(start.min(own.len()));
                return Packet::from_bytes(own);
            }
            Err(shared) => shared,
        }
    };
    let mut packet = pool.get();
    packet.buf_mut().clear();
    packet
        .buf_mut()
        .extend_from_slice(datagram.get(start..).unwrap_or_default());
    packet
}

#[cfg(test)]
mod tests;
