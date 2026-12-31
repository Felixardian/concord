//! The two bounded queues between a stack and the packet task. Each side names the identity it
//! acts for, and a queue serves the one in force alone.

use std::collections::VecDeque;
use std::io::IoSlice;
use std::mem;
use std::num::NonZeroU16;
use std::sync::{Arc, Mutex};

use concord_common::sync::lock;
use tokio::sync::Notify;
use ts_packet::PacketMut;
use ts_tunnel::HEADROOM;

use super::segment;
use crate::types::IdentityEpoch;

/// wireguard-go's `DefaultQueueOutboundSize` and `DefaultQueueInboundSize`, on iOS too.
pub(crate) const PLACES: usize = 1024;
/// The MTU of tsnet's TUN device. A longer packet from a peer takes a place for each.
const PLACE_BYTES: usize = 1280;
/// wireguard-go's `conn.IdealBatchSize`.
const BATCH: usize = 128;
/// Padding and tag, 16 bytes each, as wireguard-go allocates.
const SEAL_ROOM: usize = 32;

pub(super) fn sealable(len: usize) -> PacketMut {
    let mut packet = PacketMut::with_capacity(HEADROOM + len + SEAL_ROOM);
    packet.extend_from_slice(&[0; HEADROOM]);
    packet
}

pub(super) fn contents(packet: &mut PacketMut) -> &mut [u8] {
    packet.get_mut(HEADROOM..).unwrap_or_default()
}

fn places(len: usize) -> usize {
    len.div_ceil(PLACE_BYTES).max(1)
}

pub(crate) struct Outgoing {
    pub(crate) packet: PacketMut,
    /// Cut from the same frame as the one before it.
    pub(crate) follows: bool,
}

#[derive(Default)]
struct Tx {
    epoch: IdentityEpoch,
    blocked: bool,
    waiting: VecDeque<Outgoing>,
}

#[derive(Default)]
struct Rx {
    epoch: IdentityEpoch,
    open: bool,
    places: usize,
    waiting: Vec<PacketMut>,
}

impl Rx {
    fn shut(&mut self) -> Vec<PacketMut> {
        self.open = false;
        self.places = 0;
        mem::take(&mut self.waiting)
    }
}

#[derive(Default)]
struct Shared {
    tx: Mutex<Tx>,
    rx: Mutex<Rx>,
    sent: Notify,
    arrived: Arc<Notify>,
}

/// The only sender of its queue, so the room it saw is still there when it sends.
pub struct Outbound {
    shared: Arc<Shared>,
    epoch: IdentityEpoch,
}

pub struct Inbound {
    shared: Arc<Shared>,
    epoch: IdentityEpoch,
    lent: Vec<PacketMut>,
}

pub(crate) struct Queues {
    shared: Arc<Shared>,
}

pub(crate) fn queues() -> (Inbound, Queues) {
    let shared = Arc::<Shared>::default();
    let inbound = Inbound {
        shared: shared.clone(),
        epoch: IdentityEpoch::default(),
        lent: Vec::new(),
    };
    (inbound, Queues { shared })
}

impl Outbound {
    /// `None` when the identity is over, and what is sent goes nowhere.
    pub fn has_room(&self) -> Option<bool> {
        let mut tx = lock(&self.shared.tx);
        (tx.epoch == self.epoch).then(|| {
            tx.blocked = tx.waiting.len() >= PLACES;
            !tx.blocked
        })
    }

    /// With a `segment` it is a frame, whose packets the queue takes past its limit too.
    pub fn send(&self, head: &[u8], payload: &[IoSlice<'_>], segment: u16) {
        let mut packets = Vec::new();
        if let Some(segment) = NonZeroU16::new(segment) {
            if let Err(why) = segment::split(head, payload, segment, &mut packets) {
                tracing::trace!("[Tailscale] outgoing packet: {why}");
                return;
            }
        } else {
            let len = payload.iter().map(|part| part.len()).sum::<usize>();
            let mut packet = sealable(head.len() + len);
            packet.extend_from_slice(head);
            payload
                .iter()
                .for_each(|part| packet.extend_from_slice(part));
            packets.push(packet);
        }
        let first = {
            let mut tx = lock(&self.shared.tx);
            if tx.epoch != self.epoch {
                return;
            }
            let was_empty = tx.waiting.is_empty();
            let outgoing = packets.into_iter().enumerate();
            tx.waiting.extend(outgoing.map(|(index, packet)| Outgoing {
                packet,
                follows: index != 0,
            }));
            was_empty
        };
        if first {
            self.shared.sent.notify_one();
        }
    }
}

impl Inbound {
    pub fn open(&mut self, epoch: IdentityEpoch) -> bool {
        let (stale, current) = {
            let mut rx = lock(&self.shared.rx);
            let stale = rx.shut();
            rx.open = rx.epoch == epoch;
            (stale, rx.open)
        };
        drop(stale);
        self.epoch = epoch;
        current
    }

    pub fn outbound(&self) -> Outbound {
        Outbound {
            shared: self.shared.clone(),
            epoch: self.epoch,
        }
    }

    pub fn close(&mut self) {
        let stale = lock(&self.shared.rx).shut();
        drop(stale);
    }

    /// Each slice stays valid until `visit` returns. The queue is not locked meanwhile.
    pub fn drain(&mut self, visit: &mut dyn FnMut(&[&[u8]])) {
        {
            let mut rx = lock(&self.shared.rx);
            rx.places = 0;
            mem::swap(&mut rx.waiting, &mut self.lent);
        }
        for batch in self.lent.chunks(BATCH) {
            let mut views: [&[u8]; BATCH] = [&[]; BATCH];
            for (view, packet) in views.iter_mut().zip(batch) {
                *view = packet.as_ref();
            }
            visit(views.get(..batch.len()).unwrap_or_default());
        }
        self.lent.clear();
    }

    pub fn prepare_park(&mut self) -> bool {
        !lock(&self.shared.rx).waiting.is_empty()
    }

    pub fn wake(&self) -> Arc<Notify> {
        self.shared.arrived.clone()
    }
}

impl Drop for Inbound {
    fn drop(&mut self) {
        self.close();
    }
}

impl Queues {
    /// Moves up to a batch of outgoing packets into `into`, waiting for the first. Cancel-safe.
    pub(crate) async fn recv(&self, into: &mut Vec<Outgoing>) {
        tokio::task::coop::consume_budget().await;
        while !self.take(into) {
            self.shared.sent.notified().await;
        }
    }

    fn take(&self, into: &mut Vec<Outgoing>) -> bool {
        let blocked = {
            let mut tx = lock(&self.shared.tx);
            if tx.waiting.is_empty() {
                return false;
            }
            let count = tx.waiting.len().min(BATCH);
            into.extend(tx.waiting.drain(..count));
            tx.waiting.len() < PLACES && mem::take(&mut tx.blocked)
        };
        if blocked {
            self.shared.arrived.notify_one();
        }
        true
    }

    /// Never waits; empties `packets` and returns how many were dropped.
    pub(crate) fn deliver(&self, packets: &mut Vec<PacketMut>) -> usize {
        let mut dropped = 0;
        let first = {
            let mut rx = lock(&self.shared.rx);
            let was_empty = rx.waiting.is_empty();
            for packet in packets.drain(..) {
                let places = places(packet.len());
                if rx.open && rx.places + places <= PLACES {
                    rx.places += places;
                    rx.waiting.push(packet);
                } else {
                    dropped += 1;
                }
            }
            was_empty && !rx.waiting.is_empty()
        };
        if first {
            self.shared.arrived.notify_one();
        }
        dropped
    }

    /// Drops both queues; `epoch` is served once a stack opens for it.
    pub(crate) fn seal(&self, epoch: IdentityEpoch) {
        let unsent = {
            let mut tx = lock(&self.shared.tx);
            if tx.epoch == epoch {
                return;
            }
            mem::replace(
                &mut *tx,
                Tx {
                    epoch,
                    ..Tx::default()
                },
            )
        };
        self.shared.arrived.notify_one();
        let unread = {
            let mut rx = lock(&self.shared.rx);
            rx.epoch = epoch;
            rx.shut()
        };
        drop((unsent, unread));
    }
}

#[cfg(test)]
mod tests {
    use std::pin::{Pin, pin};
    use std::task::{Context, Poll, Waker};

    use super::*;

    fn poll<F: Future>(future: Pin<&mut F>) -> Poll<F::Output> {
        future.poll(&mut Context::from_waker(Waker::noop()))
    }

    fn opened(inbound: &mut Inbound, epoch: IdentityEpoch) -> Outbound {
        assert!(inbound.open(epoch));
        inbound.outbound()
    }

    fn arrive(queues: &Queues, byte: u8) -> usize {
        queues.deliver(&mut vec![PacketMut::from(&[byte])])
    }

    fn drained(inbound: &mut Inbound) -> Vec<Vec<u8>> {
        let mut all = Vec::new();
        inbound.drain(&mut |batch| all.extend(batch.iter().map(|packet| packet.to_vec())));
        all
    }

    #[tokio::test]
    async fn an_old_identity_neither_sends_nor_opens_after_the_seal() {
        let (mut inbound, queues) = queues();
        let old = IdentityEpoch::default();
        let new = old.next();
        let before = opened(&mut inbound, old);
        assert_eq!(before.has_room(), Some(true));
        before.send(b"x", &[], 0);
        assert_eq!(arrive(&queues, 1), 0);

        queues.seal(new);
        assert_eq!(before.has_room(), None);
        before.send(b"x", &[], 0);
        let mut sent = Vec::new();
        assert!(poll(pin!(queues.recv(&mut sent))).is_pending());
        assert_eq!(arrive(&queues, 2), 1);
        assert!(!inbound.open(old));
        assert_eq!(inbound.outbound().has_room(), None);

        let after = opened(&mut inbound, new);
        assert!(drained(&mut inbound).is_empty());
        after.send(b"y", &[IoSlice::new(b"z")], 0);
        assert!(poll(pin!(queues.recv(&mut sent))).is_ready());
        assert_eq!(contents(&mut sent[0].packet), b"yz");
        assert_eq!(before.has_room(), None);
    }

    #[tokio::test]
    async fn a_full_queue_wakes_the_stack_once_it_has_room() {
        let (mut inbound, queues) = queues();
        let outbound = opened(&mut inbound, IdentityEpoch::default());
        let wake = inbound.wake();
        while outbound.has_room() == Some(true) {
            outbound.send(b"x", &[], 0);
        }
        assert!(poll(pin!(wake.notified())).is_pending());

        let mut sent = Vec::new();
        queues.recv(&mut sent).await;
        assert_eq!(sent.len(), BATCH);
        assert!(poll(pin!(wake.notified())).is_ready());
        assert_eq!(outbound.has_room(), Some(true));
        queues.recv(&mut sent).await;
        assert!(poll(pin!(wake.notified())).is_pending(), "nobody waits");
    }

    #[tokio::test]
    async fn a_frame_goes_in_whole_and_leaves_in_batches() {
        let (mut inbound, queues) = queues();
        let outbound = opened(&mut inbound, IdentityEpoch::default());
        for _ in 1..PLACES {
            outbound.send(b"x", &[], 0);
        }
        let payload = vec![7; 60_000];
        let frame = segment::tests::frame(&payload);
        let (head, body) = frame.split_at(frame.len() - payload.len());
        assert_eq!(outbound.has_room(), Some(true));
        outbound.send(head, &[IoSlice::new(body)], 1000);
        assert_eq!(outbound.has_room(), Some(false));

        let mut sent = Vec::new();
        while sent.len() < PLACES - 1 + 60 {
            let before = sent.len();
            queues.recv(&mut sent).await;
            assert!(sent.len() - before <= BATCH);
        }
        let follows: Vec<bool> = sent[PLACES - 1..].iter().map(|sent| sent.follows).collect();
        assert_eq!(follows.len(), 60);
        assert!(!follows[0] && follows[1..].iter().all(|follows| *follows));
    }

    #[tokio::test]
    async fn a_seal_wakes_a_stack_that_waits_for_room() {
        let (mut inbound, queues) = queues();
        let epoch = IdentityEpoch::default();
        let outbound = opened(&mut inbound, epoch);
        while outbound.has_room() == Some(true) {
            outbound.send(b"x", &[], 0);
        }
        queues.seal(epoch.next());
        assert!(poll(pin!(inbound.wake().notified())).is_ready());
        assert_eq!(outbound.has_room(), None);
    }

    #[tokio::test]
    async fn no_wakeup_is_lost_between_the_look_and_the_wait() {
        let (mut inbound, queues) = queues();
        let outbound = opened(&mut inbound, IdentityEpoch::default());
        let wake = inbound.wake();
        assert!(!inbound.prepare_park());
        assert_eq!(arrive(&queues, 1), 0);
        assert!(poll(pin!(wake.notified())).is_ready());
        assert!(inbound.prepare_park());

        let mut sent = Vec::new();
        assert!(poll(pin!(queues.recv(&mut sent))).is_pending());
        outbound.send(b"x", &[], 0);
        assert!(poll(pin!(queues.recv(&mut sent))).is_ready());
        assert_eq!(sent.len(), 1);
    }

    #[test]
    fn a_stack_reopens_for_the_same_identity() {
        let (mut inbound, queues) = queues();
        let epoch = IdentityEpoch::default();
        assert!(inbound.open(epoch));
        arrive(&queues, 1);
        inbound.close();
        assert_eq!(arrive(&queues, 2), 1);
        assert!(inbound.open(epoch));
        assert!(drained(&mut inbound).is_empty());
        arrive(&queues, 3);
        assert_eq!(drained(&mut inbound), [[3]]);
    }
}
