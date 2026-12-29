use std::io::{self, IoSlice};
use std::sync::atomic::Ordering;
use std::task::{Context, Poll, Waker};

use concord_netstack::Egress;
use concord_netstack::wire::{L4Checksum, L4Kind, Parsed, parse_packet, parse_tcp};

use super::{Driver, MAX_FRAME};
use crate::device::{Device, MAX_BATCH};
use crate::stack::pool::{Slot, TxPool};

/// Builds the stack's packets in place in the device's transmit pool, or hands a payload
/// straight to the device while nothing waits ahead of it.
pub(super) struct PoolEgress<'a, D> {
    pool: &'a TxPool,
    dev: &'a D,
    direct: bool,
    /// How many more packets this turn takes. Without offload it is what the pool holds, so a turn
    /// ends, and the driver reads again, where it would have with copies.
    room: usize,
}

impl<'a, D: Device> PoolEgress<'a, D> {
    pub(super) fn new(pool: &'a TxPool, dev: &'a D, queue_empty: bool) -> Self {
        let direct = queue_empty && !pool.has_filled();
        let room = match pool.checksum {
            L4Checksum::Full => pool.capacity(),
            L4Checksum::Pseudo => usize::MAX,
        };
        PoolEgress {
            pool,
            dev,
            direct,
            room,
        }
    }
}

impl<D: Device> Egress for PoolEgress<'_, D> {
    fn checksum(&self) -> L4Checksum {
        self.pool.checksum
    }

    fn segment_limit(&self) -> usize {
        self.pool.segment_limit.load(Ordering::Relaxed)
    }

    fn send(&mut self, build: &mut dyn FnMut(&mut [u8]) -> Option<usize>) -> bool {
        self.send_segmented(0, build)
    }

    fn send_segmented(
        &mut self,
        segment: u16,
        build: &mut dyn FnMut(&mut [u8]) -> Option<usize>,
    ) -> bool {
        if self.room == 0 {
            return false;
        }
        let Some(mut slot) = self.pool.take_free() else {
            return false;
        };
        if segment > 0 {
            self.pool.grow(&mut slot, MAX_FRAME);
        }
        match build(&mut slot.buf) {
            Some(len) => {
                slot.len = len;
                slot.segment = segment;
                self.pool.push_filled(slot);
                self.direct = false;
                self.room -= 1;
            }
            None => self.pool.release(slot),
        }
        true
    }

    fn sums_in_place(&self, len: usize) -> bool {
        self.direct && self.room > 0 && self.dev.sends_parts(len)
    }

    fn send_in_place(&mut self, segment: u16, head: &[u8], payload: &[IoSlice<'_>]) -> bool {
        if !self.direct {
            return false;
        }
        let mut parts = [IoSlice::new(&[]); 1 + concord_netstack::PAYLOAD_SLICES];
        let Some((first, rest)) = parts.split_first_mut() else {
            return false;
        };
        let Some(tail) = rest.get_mut(..payload.len()) else {
            return false;
        };
        *first = IoSlice::new(head);
        tail.copy_from_slice(payload);
        let count = payload.len() + 1;
        self.direct = self
            .dev
            .try_send_parts(parts.get(..count).unwrap_or_default(), segment)
            .is_ok();
        self.room -= usize::from(self.direct);
        self.direct
    }
}

/// Writes each packet to the device at once and drops it when the device does not take it
/// then: for the resets a stopping stack sends, which no later pass would flush.
pub(super) struct DeviceEgress<'a, D> {
    dev: &'a D,
    checksum: L4Checksum,
    buf: Vec<u8>,
}

impl<'a, D: Device> DeviceEgress<'a, D> {
    pub(super) fn new(dev: &'a D, checksum: L4Checksum, mtu: usize) -> Self {
        DeviceEgress {
            dev,
            checksum,
            buf: vec![0; mtu],
        }
    }
}

impl<D: Device> Egress for DeviceEgress<'_, D> {
    fn checksum(&self) -> L4Checksum {
        self.checksum
    }

    fn send(&mut self, build: &mut dyn FnMut(&mut [u8]) -> Option<usize>) -> bool {
        if let Some(packet) = build(&mut self.buf).and_then(|len| self.buf.get(..len)) {
            let _ = self
                .dev
                .poll_send(&mut Context::from_waker(Waker::noop()), packet);
        }
        true
    }
}

const RETRY_BUDGET: u64 = 3750;

pub(super) struct BlockedFrame {
    packet: Vec<u8>,
    pub(super) deadline: u64,
}

fn plain_tcp_data<D: Device>(slot: &Slot) -> bool {
    D::TCP_WRITE_RETRY
        && matches!(parse_packet(slot.packet()), Ok(Parsed::Packet(view))
        if view.kind == L4Kind::Tcp && parse_tcp(view.l4).is_ok_and(|seg| !seg.payload.is_empty()))
}

impl<D: Device> Driver<D> {
    pub(super) fn tx_empty(&self) -> bool {
        self.inflight.is_empty() && self.blocked_frame.is_none()
    }

    pub(super) fn flush(&mut self, cx: &mut Context<'_>) -> bool {
        if !self.retry_blocked_frame(cx) {
            return false;
        }
        let batch = self.dev.send_batch().clamp(1, MAX_BATCH);
        let mut released = false;
        loop {
            while self.inflight.len() < batch
                && let Some(slot) = self.pool.pop_filled()
            {
                self.inflight.push_back(slot);
            }
            if self.inflight.is_empty() {
                return released;
            }
            if let Some(front) = self.inflight.front()
                && front.segment > 0
            {
                let Poll::Ready(result) =
                    self.dev
                        .poll_send_segmented(cx, front.packet(), front.segment)
                else {
                    return released;
                };
                if let Err(err) = result {
                    self.pool.stats.tx_errors.fetch_add(1, Ordering::Relaxed);
                    if err.kind() == io::ErrorKind::InvalidInput {
                        tracing::warn!("tun refused a segmented frame, sending segments: {err}");
                        self.pool.segment_limit.store(0, Ordering::Relaxed);
                    }
                }
                if let Some(slot) = self.inflight.pop_front() {
                    self.pool.release(slot);
                }
                released = true;
                continue;
            }
            let plain = self
                .inflight
                .iter()
                .take_while(|slot| slot.segment == 0 && !plain_tcp_data::<D>(slot))
                .count();
            if plain == 0
                && let Some(slot) = self.inflight.front()
            {
                let Poll::Ready(result) = self.dev.poll_try_send_tcp(cx, slot.packet()) else {
                    return released;
                };
                if let Err(err) = result {
                    if err.kind() == io::ErrorKind::WouldBlock {
                        self.blocked_frame = Some(BlockedFrame {
                            packet: slot.packet().to_vec(),
                            deadline: self.tcp.now() + RETRY_BUDGET,
                        });
                    } else {
                        self.pool.stats.tx_errors.fetch_add(1, Ordering::Relaxed);
                    }
                }
                if let Some(slot) = self.inflight.pop_front() {
                    self.pool.release(slot);
                }
                if self.blocked_frame.is_some() {
                    return true;
                }
                released = true;
                continue;
            }
            let mut packets: [&[u8]; MAX_BATCH] = [&[]; MAX_BATCH];
            for (packet, slot) in packets.iter_mut().zip(&self.inflight) {
                *packet = slot.packet();
            }
            let mut failed = 0;
            let ready = packets.get(..plain).unwrap_or_default();
            let Poll::Ready(sent) = self.dev.poll_send_batch(cx, ready, &mut failed) else {
                return released;
            };
            if sent == 0 {
                return released;
            }
            self.pool
                .stats
                .tx_errors
                .fetch_add(failed as u64, Ordering::Relaxed);
            for slot in self.inflight.drain(..sent.min(self.inflight.len())) {
                self.pool.release(slot);
            }
            released = true;
        }
    }

    fn retry_blocked_frame(&mut self, cx: &mut Context<'_>) -> bool {
        let Some(frame) = &self.blocked_frame else {
            return true;
        };
        let sent = if self.tcp.now() >= frame.deadline {
            false
        } else {
            let Poll::Ready(result) = self.dev.poll_send(cx, &frame.packet) else {
                return false;
            };
            result.is_ok()
        };
        if !sent {
            self.pool.stats.tx_errors.fetch_add(1, Ordering::Relaxed);
        }
        self.blocked_frame = None;
        true
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "test setup and assertions")]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::AtomicUsize;

    use super::*;

    #[derive(Default)]
    struct Gathers(AtomicUsize);

    impl Device for Gathers {
        fn poll_recv(&self, _: &mut Context<'_>, _: &mut [u8]) -> Poll<io::Result<usize>> {
            Poll::Pending
        }

        fn poll_send(&self, _: &mut Context<'_>, _: &[u8]) -> Poll<io::Result<usize>> {
            Poll::Pending
        }

        fn sends_parts(&self, _: usize) -> bool {
            true
        }

        fn try_send_parts(&self, _: &[IoSlice<'_>], _: u16) -> io::Result<usize> {
            self.0.fetch_add(1, Ordering::Relaxed);
            Ok(1)
        }
    }

    fn place(egress: &mut PoolEgress<'_, Gathers>) -> bool {
        egress.sums_in_place(1500) && egress.send_in_place(0, b"head", &[IoSlice::new(b"payload")])
    }

    #[test]
    fn a_payload_does_not_pass_a_queued_packet() {
        let (pool, dev) = (TxPool::new(4, 1500, Arc::default()), Gathers::default());
        pool.push_filled(pool.take_free().unwrap());
        let mut egress = PoolEgress::new(&pool, &dev, true);
        assert!(!place(&mut egress));
        assert_eq!(dev.0.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn a_turn_ends_after_as_many_packets_as_the_pool_holds() {
        let (pool, dev) = (TxPool::new(4, 1500, Arc::default()), Gathers::default());
        let mut egress = PoolEgress::new(&pool, &dev, true);
        assert!((0..3).all(|_| place(&mut egress)));
        assert!(egress.send(&mut |_| Some(1)));
        assert!(!egress.send(&mut |_| Some(1)));

        let mut egress = PoolEgress::new(&pool, &dev, true);
        assert!(!place(&mut egress), "the pooled packet goes first");
        drop(pool.pop_filled());
        let mut egress = PoolEgress::new(&pool, &dev, true);
        assert!((0..4).all(|_| place(&mut egress)));
        assert!(!place(&mut egress));
    }
}
