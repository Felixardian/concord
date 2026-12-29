use super::*;

/// One session's datagrams in one driver round. sing-tun's upload array holds 32 for a whole
/// engine (`goPacketBatchSize`); this cap is per session and per round, and a round reads at
/// most 64 packets, so it does not bind first (`.agents/reference-choices.md`).
pub(super) const BATCH_DATAGRAMS: usize = 64;

/// One receive round's datagrams for sessions that send in batches, and the round's last flow.
/// They stay in the reader's buffer, except those a session frames in place, which are copied
/// into packet buffers, and those borrowed from elsewhere, which are copied into `bytes`.
/// It is per thread, so a round lives inside one synchronous call: see [`BatchRound`].
#[derive(Default)]
pub(super) struct Batch {
    /// The second an open round began, which stands for all its datagrams.
    open: Option<u32>,
    pub(super) bytes: Vec<u8>,
    owned: Vec<PacketBuf>,
    pub(super) staged: Vec<Staged>,
    pub(super) sessions: Vec<Held>,
    packed: usize,
    packets: Vec<HeldDatagram>,
    /// A session's index in `sessions`, keyed by its address.
    held_at: HashMap<usize, usize, BuildHasherDefault<AddressHasher>>,
    flow: Option<(FlowId, Arc<Flow>)>,
    /// Counts the round flows forgotten, so one taken out for a datagram does not go back
    /// stale.
    forgotten: u32,
}

pub(super) struct Held {
    session: Arc<Session>,
    first: usize,
    last: usize,
}

enum Kept {
    Round(Range<usize>),
    Bytes(Range<usize>),
    Owned(usize),
    Packet(PacketBuf),
}

pub(super) struct Staged {
    kept: Kept,
    dst: SocketAddr,
    /// The session's next datagram in `staged`.
    next: Option<usize>,
}

/// Hashes a session's address. Its low bits are alignment zeros, which a multiply keeps, so
/// `finish` brings the product's high bits down to where the table picks a bucket.
#[derive(Default)]
pub(super) struct AddressHasher(u64);

impl Hasher for AddressHasher {
    fn finish(&self) -> u64 {
        self.0.rotate_left(32)
    }

    fn write(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            self.write_u64(u64::from(byte));
        }
    }

    fn write_u64(&mut self, value: u64) {
        self.0 = (self.0.rotate_left(5) ^ value).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    }

    fn write_usize(&mut self, value: usize) {
        self.write_u64(value as u64);
    }
}

fn address(session: &Arc<Session>) -> usize {
    Arc::as_ptr(session) as usize
}

thread_local! {
    pub(super) static BATCH: RefCell<Batch> = RefCell::default();
}

/// One receive round on this thread: datagrams for sessions that send in batches wait until it
/// flushes, and the round remembers its last flow. It is neither `Send` nor `Sync`, so it ends
/// on the thread that began it and cannot be held across an await in a spawned task.
pub(crate) struct BatchRound<'a> {
    inner: &'a Arc<Inner>,
    buffer: &'a [u8],
    _thread: PhantomData<*const ()>,
}

impl<'a> BatchRound<'a> {
    pub(crate) fn begin(inner: &'a Arc<Inner>) -> Self {
        let _ = BATCH.try_with(|batch| {
            let mut batch = batch.borrow_mut();
            debug_assert!(batch.open.is_none(), "a UDP batch began inside another");
            debug_assert!(
                batch.bytes.is_empty() && batch.staged.is_empty() && batch.sessions.is_empty(),
                "a UDP batch began with datagrams held"
            );
            batch.open = Some(inner.nat.now());
        });
        BatchRound {
            inner,
            buffer: &[],
            _thread: PhantomData,
        }
    }

    pub(crate) fn flush(&self, buffer: &[u8]) {
        flush_batch(self.inner, buffer);
    }

    /// Sends what waits, from `buffer` where it was read. A round dropped without this one
    /// loses the datagrams it left there.
    pub(crate) fn finish(mut self, buffer: &'a [u8]) {
        self.buffer = buffer;
    }
}

impl Drop for BatchRound<'_> {
    fn drop(&mut self) {
        let flow = BATCH.try_with(|batch| {
            let mut batch = batch.borrow_mut();
            batch.open = None;
            batch.flow.take()
        });
        drop(flow);
        flush_batch(self.inner, self.buffer);
    }
}

/// The round's last flow if it is the one from `src` to `dst`, taken out while a datagram is
/// delivered to it, and the lease that puts a flow back.
pub(super) fn take_round_flow(
    src: SocketAddr,
    conn: u64,
    dst: &Address,
) -> (Option<(FlowId, Arc<Flow>)>, RoundLease) {
    BATCH
        .try_with(|batch| {
            let mut batch = batch.borrow_mut();
            let flow = batch.flow.take_if(|(id, _)| {
                id.src == nat_src(src, conn) && id.conn == conn && id.dst == *dst
            });
            let (now, forgotten) = (batch.open, batch.forgotten);
            (flow, RoundLease { now, forgotten })
        })
        .unwrap_or((None, RoundLease::default()))
}

/// One datagram's hold on the round's flow, from [`take_round_flow`].
#[must_use]
#[derive(Default)]
pub(super) struct RoundLease {
    pub(super) now: Option<u32>,
    forgotten: u32,
}

impl RoundLease {
    /// Remembers `flow` for the rest of the round unless a flow was forgotten since the lease
    /// was taken.
    pub(super) fn keep(self, id: FlowId, flow: Arc<Flow>) {
        let replaced = BATCH.try_with(|batch| {
            let mut batch = batch.borrow_mut();
            if batch.open.is_some() && batch.forgotten == self.forgotten {
                batch.flow.replace((id, flow))
            } else {
                None
            }
        });
        drop(replaced);
    }
}

/// For a flow that leaves the table during a round, which a later datagram must not reach
/// through the round. Only this thread's removals take effect at once; another thread's (the
/// idle sweep, a failed establish, a receive loop that ends) reach the round's flow at the next
/// round, as sing-tun's `packetFlows` is cleared only at each park (`stack_go_engine.go:362`).
pub(super) fn forget_round_flow() {
    let forgotten = BATCH.try_with(|batch| {
        let mut batch = batch.borrow_mut();
        batch.forgotten = batch.forgotten.wrapping_add(1);
        batch.flow.take()
    });
    drop(forgotten);
}

fn packed(room: usize, payload: &[u8]) -> PacketBuf {
    let mut packet = PacketBuf::with_headroom_for(room, payload.len());
    packet.extend_from_slice(payload);
    packet
}

pub(super) fn stage(session: &Arc<Session>, payload: &mut UdpPayload<'_>, dst: SocketAddr) -> bool {
    let room = session.inner.batch_room();
    let staged = BATCH.try_with(|batch| {
        let mut batch = batch.borrow_mut();
        let batch = &mut *batch;
        if batch.open.is_none() {
            return false;
        }
        let kept = match (room, std::mem::replace(payload, UdpPayload::Borrowed(&[]))) {
            (Some(_), UdpPayload::Owned(packet)) if batch.packed < BATCH_DATAGRAMS => {
                batch.packed += 1;
                Kept::Packet(packet)
            }
            (_, UdpPayload::Owned(packet)) => {
                batch.owned.push(packet);
                Kept::Owned(batch.owned.len() - 1)
            }
            (Some(room), payload) if batch.packed < BATCH_DATAGRAMS => {
                batch.packed += 1;
                Kept::Packet(packed(room, payload.as_slice()))
            }
            (_, UdpPayload::Round(payload)) => Kept::Round(payload.keep()),
            (_, payload) => {
                let start = batch.bytes.len();
                batch.bytes.extend_from_slice(payload.as_slice());
                Kept::Bytes(start..batch.bytes.len())
            }
        };
        let index = batch.staged.len();
        batch.staged.push(Staged {
            kept,
            dst,
            next: None,
        });
        let held_at = batch.held_at.get(&address(session)).copied();
        match held_at.and_then(|at| batch.sessions.get_mut(at)) {
            Some(held) => {
                if let Some(last) = batch.staged.get_mut(held.last) {
                    last.next = Some(index);
                }
                held.last = index;
            }
            None => {
                batch.held_at.insert(address(session), batch.sessions.len());
                batch.sessions.push(Held {
                    session: session.clone(),
                    first: index,
                    last: index,
                });
            }
        }
        true
    });
    staged.unwrap_or(false)
}

pub(super) fn is_staged(session: &Arc<Session>) -> bool {
    BATCH
        .try_with(|batch| batch.borrow().held_at.contains_key(&address(session)))
        .unwrap_or(false)
}

/// The batch is taken out while it is sent, so a session that calls back into the tunnel
/// finds an empty one rather than a borrowed one.
fn flush_batch(inner: &Arc<Inner>, buffer: &[u8]) {
    let Ok((mut bytes, mut owned, mut staged, mut sessions, mut packets)) =
        BATCH.try_with(|batch| {
            let mut batch = batch.borrow_mut();
            batch.held_at.clear();
            batch.packed = 0;
            (
                std::mem::take(&mut batch.bytes),
                std::mem::take(&mut batch.owned),
                std::mem::take(&mut batch.staged),
                std::mem::take(&mut batch.sessions),
                std::mem::take(&mut batch.packets),
            )
        })
    else {
        return;
    };
    if !sessions.is_empty() {
        let from = Sources {
            buffer,
            bytes: &bytes,
            owned: &owned,
        };
        send_held(inner, from, &mut staged, &sessions, &mut packets);
    }
    bytes.clear();
    owned.clear();
    staged.clear();
    sessions.clear();
    let _ = BATCH.try_with(|batch| {
        let mut batch = batch.borrow_mut();
        batch.bytes = bytes;
        batch.owned = owned;
        batch.staged = staged;
        batch.sessions = sessions;
        batch.packets = packets;
    });
}

struct Sources<'a> {
    buffer: &'a [u8],
    bytes: &'a [u8],
    owned: &'a [PacketBuf],
}

fn send_held(
    inner: &Arc<Inner>,
    from: Sources<'_>,
    staged: &mut [Staged],
    sessions: &[Held],
    packets: &mut Vec<HeldDatagram>,
) {
    let unsent = Datagram {
        payload: &[],
        dst: SocketAddr::from(([0, 0, 0, 0], 0)),
    };
    let mut datagrams = [unsent; BATCH_DATAGRAMS];
    for held in sessions {
        let room = held.session.inner.batch_room();
        let mut next = Some(held.first);
        while next.is_some() {
            let mut count = 0;
            while count + packets.len() < BATCH_DATAGRAMS
                && let Some(one) = next.take().and_then(|index| staged.get_mut(index))
            {
                next = one.next;
                let dst = one.dst;
                let payload = match std::mem::replace(&mut one.kept, Kept::Bytes(0..0)) {
                    Kept::Round(range) => from.buffer.get(range),
                    Kept::Bytes(range) => from.bytes.get(range),
                    Kept::Owned(index) => from.owned.get(index).map(PacketBuf::as_slice),
                    Kept::Packet(packet) => {
                        packets.push(held_datagram(packet, dst));
                        continue;
                    }
                };
                debug_assert!(
                    payload.is_some() || std::thread::panicking(),
                    "a staged datagram lies outside its buffer"
                );
                let Some(payload) = payload else { continue };
                if let Some(room) = room {
                    packets.push(held_datagram(packed(room, payload), dst));
                } else if let Some(slot) = datagrams.get_mut(count) {
                    *slot = Datagram { payload, dst };
                    count += 1;
                }
            }
            if packets.is_empty() {
                let datagrams = datagrams.get_mut(..count).unwrap_or_default();
                send_batch(inner, &held.session, datagrams);
            } else {
                send_batch(inner, &held.session, packets);
                packets.clear();
            }
        }
    }
}

fn held_datagram(packet: PacketBuf, dst: SocketAddr) -> HeldDatagram {
    HeldDatagram {
        payload_len: packet.len(),
        packet,
        dst,
        framed: false,
    }
}

pub(super) trait Batched: Sized {
    fn poll_send(
        wire: &dyn PacketSession,
        cx: &mut Context<'_>,
        batch: &mut [Self],
    ) -> Poll<io::Result<usize>>;
    fn payload_len(&self) -> usize;
    fn dst(&self) -> SocketAddr;
    fn waiting(&self) -> Option<(Queued, UdpTarget)>;
}

impl Batched for Datagram<'_> {
    fn poll_send(
        wire: &dyn PacketSession,
        cx: &mut Context<'_>,
        batch: &mut [Self],
    ) -> Poll<io::Result<usize>> {
        wire.poll_send_batch(cx, batch)
    }

    fn payload_len(&self) -> usize {
        self.payload.len()
    }

    fn dst(&self) -> SocketAddr {
        self.dst
    }

    fn waiting(&self) -> Option<(Queued, UdpTarget)> {
        Some((Queued::unsent(self.payload), self.dst.into()))
    }
}

impl Batched for HeldDatagram {
    fn poll_send(
        wire: &dyn PacketSession,
        cx: &mut Context<'_>,
        batch: &mut [Self],
    ) -> Poll<io::Result<usize>> {
        wire.poll_send_in_place(cx, batch)
    }

    fn payload_len(&self) -> usize {
        self.payload_len
    }

    fn dst(&self) -> SocketAddr {
        self.dst
    }

    fn waiting(&self) -> Option<(Queued, UdpTarget)> {
        (!self.framed).then(|| (Queued::unsent(self.packet.as_slice()), self.dst.into()))
    }
}

pub(super) fn send_batch<D: Batched>(
    inner: &Arc<Inner>,
    session: &Arc<Session>,
    datagrams: &mut [D],
) {
    let claimed = session
        .overflow
        .claim(datagrams, |all| all.iter().filter_map(D::waiting));
    let Some(mut rest) = claimed else {
        return;
    };
    while !rest.is_empty() {
        if session.cancelled() {
            return session.overflow.clear();
        }
        match poll_inline(|cx| D::poll_send(&*session.inner, cx, rest)) {
            Poll::Ready(Ok(sent)) if sent > 0 => {
                let sent = sent.min(rest.len());
                let (done, left) = std::mem::take(&mut rest).split_at_mut(sent);
                let bytes = done.iter().map(|datagram| datagram.payload_len() as u64);
                session.registration.tracked().uploaded(bytes.sum());
                rest = left;
            }
            Poll::Ready(Ok(_)) | Poll::Pending => break,
            Poll::Ready(Err(err)) => {
                if let Some(datagram) = rest.first()
                    && send_failed(inner, session, datagram.dst(), &err)
                {
                    return session.overflow.clear();
                }
                rest = std::mem::take(&mut rest).get_mut(1..).unwrap_or_default();
            }
        }
    }
    hand_over(inner, session, rest.iter().filter_map(D::waiting));
}
