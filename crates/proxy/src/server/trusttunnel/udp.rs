//! The datagrams of one `_udp2` stream. A client puts all its flows on it and tells them apart
//! by the source address each frame carries, which is also how a reply is told apart.

use std::collections::HashMap;
use std::io;
use std::sync::{Arc, Weak};
use std::task::{Context, Poll};

use bytes::{Buf, BytesMut};
use concord_common::serve::{InboundCx, Peer};
use concord_common::waiters::{Ticket, send_future};
use concord_common::{
    Address, BoxRead, BoxStream, InboundInfo, PacketBuf, SendFuture, UdpFlow, UdpPayload, UdpReply,
    next_conn, open_udp_assoc,
};
use tokio::io::AsyncReadExt;

use crate::dgram::{INITIAL_READ_BUFFER, StreamOutbox};
use crate::trusttunnel::wire::ENDPOINT;
use crate::trusttunnel::wire::server::{Upload, read_upload, write_reply};

type Source = [u8; ENDPOINT];

struct SourceReply {
    source: Source,
    outbox: Arc<StreamOutbox<()>>,
}

impl SourceReply {
    fn poll_send(
        &self,
        cx: &mut Context<'_>,
        ticket: Option<&mut Ticket>,
        payload: &[u8],
        from: &Address,
    ) -> Poll<io::Result<()>> {
        self.outbox.poll_enqueue(cx, ticket, |(), frames| {
            write_reply(frames, payload, from, &self.source)
        })
    }
}

impl UdpReply for SourceReply {
    fn poll_write_back(
        &self,
        cx: &mut Context<'_>,
        payload: &[u8],
        from: &Address,
    ) -> Poll<io::Result<()>> {
        self.poll_send(cx, None, payload, from)
    }

    fn write_back<'a>(&'a self, payload: &'a [u8], from: &'a Address) -> SendFuture<'a> {
        send_future(move |cx, ticket| self.poll_send(cx, ticket, payload, from))
    }
}

/// The sources with a live flow, whose handler holds the reply; the tunnel bounds how many.
#[derive(Default)]
struct Sources {
    open: HashMap<Source, (u64, Weak<SourceReply>)>,
    sweep_at: usize,
}

impl Sources {
    fn reply(
        &mut self,
        source: Source,
        outbox: &Arc<StreamOutbox<()>>,
    ) -> (u64, Arc<dyn UdpReply>) {
        if let Some((conn, reply)) = self.open.get(&source)
            && let Some(reply) = reply.upgrade()
        {
            return (*conn, reply);
        }
        if self.open.len() >= self.sweep_at {
            self.open.retain(|_, (_, reply)| reply.strong_count() > 0);
            self.sweep_at = 2 * self.open.len() + 1;
        }
        let conn = next_conn();
        let outbox = outbox.clone();
        let reply = Arc::new(SourceReply { source, outbox });
        self.open.insert(source, (conn, Arc::downgrade(&reply)));
        (conn, reply)
    }
}

struct Uploads {
    io: BoxRead,
    buf: BytesMut,
    /// What is still to come of a frame that is not read.
    skip: u64,
}

impl Uploads {
    async fn next(&mut self, packet: &mut PacketBuf) -> io::Result<(Source, Address)> {
        loop {
            let skipped = usize::try_from(self.skip)
                .unwrap_or(usize::MAX)
                .min(self.buf.len());
            self.buf.advance(skipped);
            self.skip -= skipped as u64;
            match read_upload(&self.buf) {
                Upload::Skip(frame) => {
                    self.skip = frame;
                    continue;
                }
                Upload::Packet {
                    source,
                    dst,
                    payload,
                } => {
                    let end = payload.end;
                    packet.extend_from_slice(self.buf.get(payload).unwrap_or_default());
                    self.buf.advance(end);
                    return Ok((source, Address::Socket(dst)));
                }
                Upload::NeedMore => {}
            }
            self.buf.reserve(INITIAL_READ_BUFFER);
            if self.io.read_buf(&mut self.buf).await? == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
        }
    }
}

pub(super) async fn serve(stream: BoxStream, inbound: InboundInfo, peer: Peer, cx: Arc<InboundCx>) {
    let (io, write) = stream.into_split();
    let stop = cx.tasks.child_token();
    let tasks = cx.tasks.with_stop(stop.clone());
    // Replies still queued when the client ends its stream have nobody to read them.
    let _writer = stop.drop_guard();
    let outbox = Arc::new(StreamOutbox::new(write, (), &tasks));
    let assoc = open_udp_assoc(cx.handler.clone());
    let mut sources = Sources::default();
    let mut uploads = Uploads {
        io,
        buf: BytesMut::new(),
        skip: 0,
    };
    loop {
        let mut packet = PacketBuf::take();
        let Ok((source, dst)) = uploads.next(&mut packet).await else {
            return;
        };
        let (conn, reply) = sources.reply(source, &outbox);
        let flow = UdpFlow {
            inbound: &inbound,
            src: peer.src,
            conn,
            dst,
            dscp: 0,
        };
        assoc.handle(flow, UdpPayload::Owned(packet), &reply);
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "test code")]

    use tokio::io::{AsyncWriteExt, duplex};

    use super::*;

    #[tokio::test]
    async fn the_source_table_follows_the_live_flows_and_not_the_past_ones() {
        let (io, _peer) = duplex(64);
        let tasks = crate::testing::test_tasks();
        let outbox = Arc::new(StreamOutbox::new(Box::new(io), (), &tasks));
        let source = |n: u32| {
            let mut source = [0; ENDPOINT];
            source
                .first_chunk_mut()
                .unwrap()
                .clone_from(&n.to_be_bytes());
            source
        };
        let mut sources = Sources::default();
        let held: Vec<_> = (0..10).map(|n| sources.reply(source(n), &outbox)).collect();
        for n in 10..10_000 {
            sources.reply(source(n), &outbox);
            assert!(sources.open.len() <= 2 * held.len() + 1);
        }
        for (n, (conn, reply)) in (0..).zip(&held) {
            let (again, same) = sources.reply(source(n), &outbox);
            assert_eq!(again, *conn);
            assert!(Arc::ptr_eq(&same, reply));
        }
        let (conn, reply) = sources.reply(source(11), &outbox);
        drop(reply);
        assert_ne!(sources.reply(source(11), &outbox).0, conn);
    }

    #[tokio::test]
    async fn frames_of_a_wrong_length_are_dropped_unbuffered_and_the_next_is_read() {
        let good = {
            let mut frame = 40u32.to_be_bytes().to_vec();
            frame.extend([0; 2 * ENDPOINT + 1]);
            frame.extend(b"abc");
            frame
        };
        let (mut client, io) = duplex(1 << 20);
        let mut uploads = Uploads {
            io: Box::new(io),
            buf: BytesMut::new(),
            skip: 0,
        };
        let written = tokio::spawn(async move {
            for length in [0u32, 5, 36, 37 + 255 + 65536, 8 << 20] {
                client.write_all(&length.to_be_bytes()).await.unwrap();
                let filler = vec![0; length.try_into().unwrap()];
                client.write_all(&filler).await.unwrap();
                client.write_all(&good).await.unwrap();
            }
            client.write_all(&u32::MAX.to_be_bytes()).await.unwrap();
            client.write_all(&vec![0; 8 << 20]).await.unwrap();
        });
        for _ in 0..5 {
            let mut packet = PacketBuf::take();
            uploads.next(&mut packet).await.unwrap();
            assert_eq!(packet.as_slice(), b"abc");
            assert!(uploads.buf.capacity() <= 1 << 18);
        }
        assert!(uploads.next(&mut PacketBuf::take()).await.is_err());
        assert!(uploads.buf.capacity() <= 1 << 18);
        written.await.unwrap();
    }
}
