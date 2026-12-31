use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet, VecDeque};
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};

use bytes::Bytes;
use concord_common::packet::{Take, poll_recv_lent};
use concord_common::waiters::Ticket;
use concord_common::{Address, PacketBuf, PacketSession, Stream, Tasks};
use concord_quic::{DatagramHub, QuicStream};
use tokio::io::AsyncWriteExt;
use tokio::sync::{Notify, mpsc};

use super::wire::{control_entry, datagram, read_control_entry, split_datagram, stream_packet};
use crate::quic::{InboxSlot, datagram_error, poll_enqueue};
use crate::util::lock;

const MAX_PENDING_PER_ID: usize = 32;
const MAX_PENDING: usize = 128;
const INBOX: usize = 128;
const WRITER_QUEUE: usize = 64;

type Packet = (Address, Vec<u8>);
type Inbox = mpsc::Sender<Packet>;
type WeakInbox = mpsc::WeakSender<Packet>;

#[derive(Default)]
struct RecvSlots {
    introduced: HashMap<u16, (Inbox, Address)>,
    /// Packets of ids not introduced, oldest first.
    pending: VecDeque<(u16, Vec<u8>)>,
    closed: bool,
}

#[derive(Default)]
struct SendIds {
    next: u16,
    active: HashSet<u16>,
}

/// What every association of one connection shares: the ids the server and
/// this side have handed out, and the packets that arrived before their id was
/// introduced.
#[derive(Default)]
pub(crate) struct Shared {
    recv: Mutex<RecvSlots>,
    send: Mutex<SendIds>,
    introduced: Notify,
}

impl Shared {
    fn allocate(&self) -> Option<u16> {
        let mut ids = lock(&self.send);
        let start = ids.next;
        loop {
            let id = ids.next;
            ids.next = ids.next.wrapping_add(1);
            if ids.active.insert(id) {
                return Some(id);
            }
            if ids.next == start {
                return None;
            }
        }
    }

    fn release(&self, ids: &HashSet<u16>) {
        let mut send = lock(&self.send);
        for id in ids {
            send.active.remove(id);
        }
    }

    fn introduce(&self, id: u16, inbox: &Inbox, addr: &Address) {
        let pending = {
            let mut recv = lock(&self.recv);
            if recv.closed {
                return;
            }
            recv.introduced.insert(id, (inbox.clone(), addr.clone()));
            let (pending, rest) = std::mem::take(&mut recv.pending)
                .into_iter()
                .partition::<VecDeque<_>, _>(|(of, _)| *of == id);
            recv.pending = rest;
            pending
        };
        self.introduced.notify_waiters();
        for (_, packet) in pending {
            let _ = inbox.try_send((addr.clone(), packet));
        }
    }

    fn forget(&self, ids: &HashSet<u16>, inbox: &Inbox) {
        let mut recv = lock(&self.recv);
        for id in ids {
            let ours = recv
                .introduced
                .get(id)
                .is_some_and(|(held, _)| held.same_channel(inbox));
            if ours {
                recv.introduced.remove(id);
            }
        }
    }

    fn deliver(&self, id: u16, payload: &[u8]) {
        let mut recv = lock(&self.recv);
        if let Some((inbox, addr)) = recv.introduced.get(&id) {
            let _ = inbox.try_send((addr.clone(), payload.to_vec()));
            return;
        }
        let of_id = recv.pending.iter().filter(|(of, _)| *of == id).count();
        if recv.closed || of_id == MAX_PENDING_PER_ID {
            return;
        }
        // A packet that comes after its association ended waits for good, so the oldest gives way.
        if recv.pending.len() == MAX_PENDING {
            recv.pending.pop_front();
        }
        recv.pending.push_back((id, payload.to_vec()));
    }

    /// The packets of a unidirectional stream belong to an id the server may
    /// introduce only after the stream was opened.
    pub(crate) async fn target(&self, id: u16) -> io::Result<(WeakInbox, Address)> {
        loop {
            let introduced = self.introduced.notified();
            tokio::pin!(introduced);
            introduced.as_mut().enable();
            {
                let recv = lock(&self.recv);
                if recv.closed {
                    return Err(io::ErrorKind::BrokenPipe.into());
                }
                if let Some((inbox, addr)) = recv.introduced.get(&id) {
                    return Ok((inbox.downgrade(), addr.clone()));
                }
            }
            introduced.await;
        }
    }
}

impl DatagramHub for Shared {
    fn dispatch(&self, message: &Bytes) {
        if let Some((id, payload)) = split_datagram(message) {
            self.deliver(id, payload);
        }
    }

    fn close_all(&self) {
        let mut recv = lock(&self.recv);
        recv.closed = true;
        recv.introduced.clear();
        recv.pending.clear();
        drop(recv);
        self.introduced.notify_waiters();
    }
}

/// What one send leaves to the writer; `entry` introduces a new `id`.
struct Job {
    id: u16,
    entry: Option<Vec<u8>>,
    /// A packet behind its length, as its stream carries it.
    packet: Option<Vec<u8>>,
}

/// One UDP association, whose control entries and stream packets a writer task sends.
pub(crate) struct ShadowPackets {
    conn: quinn::Connection,
    shared: Arc<Shared>,
    inbox: WeakInbox,
    incoming: InboxSlot<mpsc::Receiver<Packet>, Vec<u8>>,
    sends: Mutex<HashMap<Address, u16>>,
    recv_ids: Arc<Mutex<HashSet<u16>>>,
    jobs: mpsc::Sender<Job>,
    over_stream: bool,
    closed: Arc<AtomicBool>,
    _hold: Arc<dyn Send + Sync>,
}

impl ShadowPackets {
    pub(crate) fn new(
        conn: quinn::Connection,
        shared: Arc<Shared>,
        control: QuicStream,
        over_stream: bool,
        hold: Arc<dyn Send + Sync>,
        tasks: &Tasks,
    ) -> Self {
        let (inbox, incoming) = mpsc::channel(INBOX);
        let weak_inbox = inbox.downgrade();
        let (jobs, mut queued) = mpsc::channel::<Job>(WRITER_QUEUE);
        let closed = Arc::new(AtomicBool::new(false));
        let (mut control_read, mut control_write) = Box::new(control).into_split();
        let recv_ids = Arc::new(Mutex::new(HashSet::<u16>::new()));
        let serving = {
            let (conn, closed) = (conn.clone(), closed.clone());
            let (shared, recv_ids) = (shared.clone(), recv_ids.clone());
            async move {
                let write = async {
                    let mut streams: HashMap<u16, quinn::SendStream> = HashMap::new();
                    while let Some(job) = queued.recv().await {
                        if let Some(entry) = job.entry
                            && control_write.write_all(&entry).await.is_err()
                        {
                            break;
                        }
                        if let Some(packet) = job.packet
                            && write_stream_packet(&conn, &mut streams, job.id, packet.into())
                                .await
                                .is_err()
                        {
                            break;
                        }
                    }
                    closed.store(true, Ordering::Relaxed);
                    for stream in streams.values_mut() {
                        let _ = stream.finish();
                    }
                    let _ = control_write.shutdown().await;
                };
                let read = async {
                    while let Ok((addr, id)) = read_control_entry(&mut control_read).await {
                        let mut ids = lock(&recv_ids);
                        if !closed.load(Ordering::Relaxed) {
                            ids.insert(id);
                            shared.introduce(id, &inbox, &addr);
                        }
                    }
                };
                tokio::select! {
                    () = write => {}
                    () = read => {}
                }
                closed.store(true, Ordering::Relaxed);
                shared.forget(&lock(&recv_ids), &inbox);
            }
        };
        tasks.spawn(serving);
        ShadowPackets {
            conn,
            shared,
            inbox: weak_inbox,
            incoming: InboxSlot::new(incoming),
            sends: Mutex::new(HashMap::new()),
            recv_ids,
            jobs,
            over_stream,
            closed,
            _hold: hold,
        }
    }

    /// `Ready` once the writer's queue holds what this packet needs; no id is taken before.
    fn poll_id(
        &self,
        cx: &mut Context<'_>,
        ticket: Option<&mut Ticket>,
        dst: &Address,
        payload: &[u8],
    ) -> Poll<io::Result<u16>> {
        let mut sends = lock(&self.sends);
        let known = sends.get(dst).copied();
        if let Some(id) = known
            && !self.over_stream
        {
            return Poll::Ready(Ok(id));
        }
        let mut id = known.unwrap_or_default();
        ready!(poll_enqueue(&self.jobs, cx, ticket, || {
            let packet = self
                .over_stream
                .then(|| stream_packet(payload))
                .transpose()?;
            let mut entry = None;
            if known.is_none() {
                let (fresh, introduction) = self.introduction(dst)?;
                id = fresh;
                entry = Some(introduction);
            }
            Ok(Job { id, entry, packet })
        }))?;
        if known.is_none() {
            sends.insert(dst.clone(), id);
        }
        Poll::Ready(Ok(id))
    }

    fn introduction(&self, dst: &Address) -> io::Result<(u16, Vec<u8>)> {
        let id = self
            .shared
            .allocate()
            .ok_or_else(|| io::Error::other("shadowquic: too many udp contexts"))?;
        match control_entry(dst, id) {
            Ok(entry) => Ok((id, entry)),
            Err(err) => {
                self.shared.release(&HashSet::from([id]));
                Err(err)
            }
        }
    }

    fn release(&self) {
        let ids: HashSet<u16> = lock(&self.sends).values().copied().collect();
        self.shared.release(&ids);
    }
}

async fn write_stream_packet(
    conn: &quinn::Connection,
    streams: &mut HashMap<u16, quinn::SendStream>,
    id: u16,
    packet: Bytes,
) -> io::Result<()> {
    if let Entry::Vacant(slot) = streams.entry(id) {
        let mut stream = conn.open_uni().await.map_err(io::Error::other)?;
        stream.write_all(&id.to_be_bytes()).await?;
        slot.insert(stream);
    }
    let stream = streams
        .get_mut(&id)
        .ok_or_else(|| io::Error::from(io::ErrorKind::BrokenPipe))?;
    stream.write_chunk(packet).await?;
    Ok(())
}

impl PacketSession for ShadowPackets {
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
        cx: &mut Context<'_>,
        ticket: Option<&mut Ticket>,
        _copy: &mut Option<PacketBuf>,
        payload: &[u8],
        dst: &Address,
    ) -> Poll<io::Result<()>> {
        if self.closed.load(Ordering::Relaxed) {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if payload.len() > usize::from(u16::MAX) {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "shadowquic: packet too large",
            )));
        }
        let id = ready!(self.poll_id(cx, ticket, dst, payload))?;
        if self.over_stream {
            return Poll::Ready(Ok(()));
        }
        let sent = self.conn.send_datagram(Bytes::from(datagram(id, payload)));
        Poll::Ready(sent.map_err(datagram_error))
    }

    fn poll_recv(&self, cx: &mut Context<'_>, buf: &mut PacketBuf) -> Poll<io::Result<Address>> {
        poll_recv_lent(self, cx, buf)
    }

    fn poll_lend(&self, cx: &mut Context<'_>, take: &mut Take<'_>) -> Poll<io::Result<()>> {
        self.incoming.poll_lend(cx, mpsc::Receiver::poll_recv, take)
    }

    fn close(&self) {
        self.closed.store(true, Ordering::Relaxed);
    }
}

impl Drop for ShadowPackets {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::Relaxed);
        self.release();
        if let Some(inbox) = self.inbox.upgrade() {
            self.shared.forget(&lock(&self.recv_ids), &inbox);
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "unit tests")]
mod tests {
    use std::pin::pin;
    use std::time::Duration;

    use concord_test_support::Watched;
    use tokio::sync::oneshot::error::TryRecvError;

    use super::*;

    fn held(shared: &Shared) -> usize {
        lock(&shared.recv).pending.len()
    }

    #[test]
    fn packets_of_ids_never_introduced_are_bounded_and_make_room() {
        let shared = Shared::default();
        let addr = Address::Socket(([192, 0, 2, 1], 53).into());
        let (inbox, mut packets) = mpsc::channel(INBOX);
        shared.introduce(1, &inbox, &addr);
        for id in 2..=u16::MAX {
            shared.deliver(id, b"late");
        }
        assert_eq!(held(&shared), MAX_PENDING);

        shared.deliver(1, b"known");
        assert_eq!(packets.try_recv().unwrap().1, b"known");

        shared.deliver(0, b"first");
        shared.deliver(0, b"second");
        assert_eq!(held(&shared), MAX_PENDING);
        shared.introduce(0, &inbox, &addr);
        assert_eq!(packets.try_recv().unwrap().1, b"first");
        assert_eq!(packets.try_recv().unwrap().1, b"second");
        assert_eq!(held(&shared), MAX_PENDING - 2);

        shared.forget(&HashSet::from([0, 1]), &inbox);
        for _ in 0..MAX_PENDING {
            shared.deliver(1, b"late");
        }
        let of_one = |(id, _): &&(u16, Vec<u8>)| *id == 1;
        let kept = lock(&shared.recv).pending.iter().filter(of_one).count();
        assert_eq!((kept, held(&shared)), (MAX_PENDING_PER_ID, MAX_PENDING));

        shared.close_all();
        shared.deliver(3, b"late");
        assert_eq!(held(&shared), 0);
    }

    /// The peer's window is smaller than the packet, so quinn takes it in parts.
    #[tokio::test]
    async fn a_packet_over_a_stream_is_sent_from_its_own_memory() {
        let limit = Duration::from_secs(5);
        for stopped in [false, true] {
            let (client, server, _client_ep, _server_ep) = crate::tuic::udp::test_quic_pair(|t| {
                t.stream_receive_window(1024u32.into());
            })
            .await;
            let payload: Vec<u8> = (0..4096).map(|n| (n % 251) as u8).collect();
            let (packet, mut released) = Watched::new(payload.clone());
            let mut streams = HashMap::new();
            let packet = Bytes::from_owner(packet);
            {
                let mut write = pin!(write_stream_packet(&client, &mut streams, 7, packet));
                let mut stream = tokio::select! {
                    biased;
                    wrote = &mut write => panic!("written past the peer's window: {wrote:?}"),
                    stream = server.accept_uni() => stream.unwrap(),
                };
                if stopped {
                    stream.stop(0u32.into()).unwrap();
                    let wrote = tokio::time::timeout(limit, write).await.unwrap();
                    assert!(wrote.is_err());
                } else {
                    // Checked in the poll that ends the write, before any acknowledgement of it.
                    let write = async { (write.await, released.try_recv()) };
                    let mut got = vec![0; 2 + payload.len()];
                    let both = async { tokio::join!(write, stream.read_exact(&mut got)) };
                    let ((wrote, held), read) = tokio::time::timeout(limit, both).await.unwrap();
                    wrote.unwrap();
                    read.unwrap();
                    assert_eq!(held, Err(TryRecvError::Empty), "copied");
                    assert_eq!(got.split_first_chunk(), Some((&[0, 7], payload.as_slice())));
                }
            }
            drop(streams);
            tokio::time::timeout(limit, released)
                .await
                .expect("the packet outlived its stream")
                .unwrap_err();
        }
    }
}
