//! The two bounded queues between a stack and the packet task. Each side names the identity it
//! acts for, and a queue serves the one in force alone.

use std::collections::VecDeque;
use std::mem;
use std::sync::{Arc, Mutex};

use concord_common::sync::lock;
use tokio::sync::Notify;
use ts_packet::PacketMut;

use crate::types::IdentityEpoch;

/// wireguard-go's `DefaultQueueOutboundSize` and `DefaultQueueInboundSize`, on iOS too.
const PLACES: usize = 1024;
/// The MTU of tsnet's TUN device. A longer packet takes a place per this many bytes, which
/// bounds the bytes a queue holds as well.
const PLACE_BYTES: usize = 1280;
/// wireguard-go's `conn.IdealBatchSize`.
const BATCH: usize = 128;
/// What sealing adds in place: header, padding and tag, 16 bytes each, as wireguard-go allocates.
pub(super) const SEAL_ROOM: usize = 48;

fn places(len: usize) -> usize {
    len.div_ceil(PLACE_BYTES).max(1)
}

pub(crate) struct Outgoing {
    pub(crate) packet: PacketMut,
    pub(crate) gso_size: u16,
}

#[derive(Default)]
struct Tx {
    epoch: IdentityEpoch,
    open: bool,
    blocked: bool,
    places: usize,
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
    room: Notify,
    arrived: Arc<Notify>,
}

impl Shared {
    fn submit(&self, epoch: IdentityEpoch, item: Outgoing) -> Option<bool> {
        let places = places(item.packet.len());
        let first = {
            let mut tx = lock(&self.tx);
            if tx.epoch != epoch {
                return None;
            }
            if !tx.open || tx.places + places > PLACES {
                tx.blocked = true;
                return Some(false);
            }
            tx.places += places;
            tx.waiting.push_back(item);
            tx.waiting.len() == 1
        };
        if first {
            self.sent.notify_one();
        }
        Some(true)
    }
}

#[derive(Clone)]
pub struct Outbound {
    shared: Arc<Shared>,
}

pub struct Inbound {
    shared: Arc<Shared>,
    lent: Vec<PacketMut>,
}

pub(crate) struct Queues {
    shared: Arc<Shared>,
}

pub(crate) fn queues() -> (Outbound, Inbound, Queues) {
    let shared = Arc::<Shared>::default();
    let outbound = Outbound {
        shared: shared.clone(),
    };
    let inbound = Inbound {
        shared: shared.clone(),
        lent: Vec::new(),
    };
    (outbound, inbound, Queues { shared })
}

impl Outbound {
    /// Takes packets, each with the segment size of a large one or 0, until the queue is full,
    /// and says how many; none before a stack has opened. `None` when `epoch` is no longer the
    /// identity in force.
    pub fn send<'p>(
        &self,
        epoch: IdentityEpoch,
        packets: impl IntoIterator<Item = (&'p [u8], u16)>,
    ) -> Option<usize> {
        let mut taken = 0;
        for (bytes, gso_size) in packets {
            let mut packet = PacketMut::with_capacity(bytes.len() + SEAL_ROOM);
            packet.extend_from_slice(bytes);
            if !self.shared.submit(epoch, Outgoing { packet, gso_size })? {
                return Some(taken);
            }
            taken += 1;
        }
        (lock(&self.shared.tx).epoch == epoch).then_some(taken)
    }

    pub async fn writable(&self) {
        loop {
            // Made before the look, so it misses no `notify_waiters` that follows.
            let room = self.shared.room.notified();
            if !lock(&self.shared.tx).blocked {
                return;
            }
            room.await;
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
        if !current {
            return false;
        }
        let blocked = {
            let mut tx = lock(&self.shared.tx);
            if tx.epoch != epoch {
                return false;
            }
            tx.open = true;
            mem::take(&mut tx.blocked)
        };
        if blocked {
            self.shared.room.notify_waiters();
        }
        true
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

    pub fn drain_single(&mut self, visit: &mut dyn FnMut(&[u8]) -> bool) -> bool {
        let packet = {
            let mut rx = lock(&self.shared.rx);
            if rx.waiting.len() != 1 {
                return false;
            }
            rx.places = 0;
            rx.waiting.pop()
        };
        let Some(packet) = packet else {
            return false;
        };
        if visit(packet.as_ref()) {
            return true;
        }
        {
            let mut rx = lock(&self.shared.rx);
            if !rx.open {
                return false;
            }
            rx.places += places(packet.len());
            rx.waiting.insert(0, packet);
        }
        self.shared.arrived.notify_one();
        false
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
            let start = into.len();
            let count = tx.waiting.len().min(BATCH);
            into.extend(tx.waiting.drain(..count));
            let taken = into.get(start..).unwrap_or_default();
            tx.places -= taken
                .iter()
                .map(|item| places(item.packet.len()))
                .sum::<usize>();
            mem::take(&mut tx.blocked)
        };
        if blocked {
            self.shared.room.notify_waiters();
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
        self.shared.room.notify_waiters();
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

    fn one(outbound: &Outbound, epoch: IdentityEpoch) -> Option<usize> {
        outbound.send(epoch, [(&b"x"[..], 0)])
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
        let (outbound, mut inbound, queues) = queues();
        let old = IdentityEpoch::default();
        let new = old.next();
        assert_eq!(one(&outbound, old), Some(0));
        assert!(inbound.open(old));
        assert_eq!(one(&outbound, old), Some(1));
        assert_eq!(arrive(&queues, 1), 0);

        queues.seal(new);
        assert_eq!(one(&outbound, old), None);
        assert_eq!(outbound.send(old, []), None);
        assert_eq!(one(&outbound, new), Some(0));
        assert_eq!(arrive(&queues, 2), 1);
        assert!(!inbound.open(old));
        assert_eq!(one(&outbound, new), Some(0));

        assert!(inbound.open(new));
        assert!(drained(&mut inbound).is_empty());
        let mut sent = Vec::new();
        assert!(poll(pin!(queues.recv(&mut sent))).is_pending());
        assert_eq!(one(&outbound, new), Some(1));
    }

    #[tokio::test]
    async fn a_full_queue_refuses_and_room_wakes_the_sender() {
        let (outbound, mut inbound, queues) = queues();
        let epoch = IdentityEpoch::default();
        assert!(inbound.open(epoch));
        let packets = std::iter::repeat_n((&b"x"[..], 0), PLACES + 1);
        assert_eq!(outbound.send(epoch, packets), Some(PLACES));
        let mut writable = pin!(outbound.writable());
        assert!(poll(writable.as_mut()).is_pending());

        let mut sent = Vec::new();
        queues.recv(&mut sent).await;
        assert_eq!(sent.len(), BATCH);
        assert!(poll(writable).is_ready());

        let packets = std::iter::repeat_n((&b"x"[..], 0), BATCH + 1);
        assert_eq!(outbound.send(epoch, packets), Some(BATCH));
        queues.recv(&mut sent).await;
        assert!(poll(pin!(outbound.writable())).is_ready());
    }

    #[test]
    fn large_packets_take_places_by_their_length() {
        let (outbound, mut inbound, _queues) = queues();
        let epoch = IdentityEpoch::default();
        assert!(inbound.open(epoch));
        let large = vec![0; 48 * PLACE_BYTES];
        let packets = std::iter::repeat_n((&large[..], 1240), PLACES);
        assert_eq!(outbound.send(epoch, packets), Some(PLACES / 48));
    }

    #[test]
    fn opening_wakes_a_sender_refused_before_it() {
        let (outbound, mut inbound, _queues) = queues();
        let epoch = IdentityEpoch::default();
        assert_eq!(one(&outbound, epoch), Some(0));
        let mut writable = pin!(outbound.writable());
        assert!(poll(writable.as_mut()).is_pending());
        assert!(inbound.open(epoch));
        assert!(poll(writable).is_ready());
    }

    #[tokio::test]
    async fn no_wakeup_is_lost_between_the_look_and_the_wait() {
        let (outbound, mut inbound, queues) = queues();
        let epoch = IdentityEpoch::default();
        assert!(inbound.open(epoch));
        let wake = inbound.wake();
        assert!(!inbound.prepare_park());
        assert_eq!(arrive(&queues, 1), 0);
        assert!(poll(pin!(wake.notified())).is_ready());
        assert!(inbound.prepare_park());

        let mut sent = Vec::new();
        assert!(poll(pin!(queues.recv(&mut sent))).is_pending());
        assert_eq!(one(&outbound, epoch), Some(1));
        assert!(poll(pin!(queues.recv(&mut sent))).is_ready());
        assert_eq!(sent.len(), 1);
    }

    #[test]
    fn a_refused_packet_is_kept_unless_the_identity_changed() {
        let (_outbound, mut inbound, queues) = queues();
        let epoch = IdentityEpoch::default();
        assert!(inbound.open(epoch));
        arrive(&queues, 1);
        assert!(!inbound.drain_single(&mut |_| false));
        arrive(&queues, 2);
        assert!(!inbound.drain_single(&mut |_| true));
        assert_eq!(drained(&mut inbound), [[1], [2]]);

        arrive(&queues, 3);
        assert!(!inbound.drain_single(&mut |_| {
            queues.seal(epoch.next());
            false
        }));
        assert!(!inbound.prepare_park());
    }

    #[test]
    fn a_stack_reopens_for_the_same_identity() {
        let (_outbound, mut inbound, queues) = queues();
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
