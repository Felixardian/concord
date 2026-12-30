use std::cell::Cell;
use std::io;
use std::ops::ControlFlow;
use std::sync::atomic::Ordering;
use std::task::{Context, Poll};

use concord_common::{UdpRound, under_memory_pressure};
use concord_netstack::Gather;
use concord_netstack::wire::DropReason;
use concord_platform::SparseBuf;

use super::{Driver, READ_RETRY_INITIAL, ROUND_READ_BYTES, RX_BATCH, RX_IDLE};
use crate::device::{Device, MAX_BATCH};

pub(super) struct ReadRound {
    packets: usize,
    bytes: usize,
    /// The device's last batch: `received` packets of `lens` from `base`, handled up to `next`.
    lens: [usize; MAX_BATCH],
    received: usize,
    next: usize,
    base: usize,
}

impl Default for ReadRound {
    fn default() -> Self {
        ReadRound {
            packets: 0,
            bytes: 0,
            lens: [0; MAX_BATCH],
            received: 0,
            next: 0,
            base: 0,
        }
    }
}

impl ReadRound {
    fn has_room(&self) -> bool {
        self.packets < RX_BATCH && self.bytes < ROUND_READ_BYTES
    }
}

#[derive(Clone, Copy)]
pub(super) struct InRound<'a> {
    pub(super) start: usize,
    pub(super) kept: &'a Cell<bool>,
}

pub(super) struct RxRound<'a, 'c, D: Device> {
    driver: &'a mut Driver<D>,
    cx: &'a mut Context<'c>,
    round: ReadRound,
    pub(super) drained: io::Result<bool>,
}

impl<'a, 'c, D: Device> RxRound<'a, 'c, D> {
    pub(super) fn new(driver: &'a mut Driver<D>, cx: &'a mut Context<'c>) -> Self {
        let drained = Ok(false);
        RxRound {
            driver,
            cx,
            round: ReadRound::default(),
            drained,
        }
    }
}

impl<D: Device> UdpRound for RxRound<'_, '_, D> {
    fn read(&mut self) -> bool {
        let Some(read) = self.driver.drain_rx(self.cx, &mut self.round) else {
            return true;
        };
        let handed = self.driver.drain_handoffs();
        self.drained = read.map(|read| handed | read);
        false
    }

    fn buffer(&self) -> &[u8] {
        &self.driver.rx_buf
    }
}

impl<D: Device> Driver<D> {
    /// Gives a grown read buffer and grown transmit slots back once nothing has been read for
    /// `RX_IDLE`, or at once under memory pressure; returns when to look next. A slot in use then
    /// waits another `RX_IDLE`.
    pub(super) fn retire_buffers(&mut self, now: u64) -> Option<u64> {
        if !self.rx_extended && !self.pool.has_grown() {
            return None;
        }
        let since = *self.rx_idle_since.get_or_insert(now);
        let due = since + RX_IDLE;
        if now < due && !under_memory_pressure() {
            return Some(due);
        }
        if std::mem::take(&mut self.rx_extended) {
            self.rx_buf = SparseBuf::zeroed(self.rx_stride * RX_BATCH);
        }
        if self.pool.has_grown() {
            self.pool.shrink_free();
        }
        self.rx_idle_since = self.pool.has_grown().then_some(now);
        self.rx_idle_since.map(|since| since + RX_IDLE)
    }

    /// `None` when it stopped to have what is held sent; the next call goes on from there.
    pub(super) fn drain_rx(
        &mut self,
        cx: &mut Context<'_>,
        round: &mut ReadRound,
    ) -> Option<io::Result<bool>> {
        let mut buf = std::mem::take(&mut self.rx_buf);
        let mut outcome = Ok(());
        let kept = Cell::new(false);
        let stopped = loop {
            let mut gather = Gather::default();
            let read = self.read_into(cx, &mut buf, round, &mut outcome, &mut gather, &kept);
            self.tcp.flush(&mut gather);
            if let ControlFlow::Break(stopped) = read {
                break stopped;
            }
        };
        self.rx_buf = buf;
        if round.packets != 0 {
            self.rx_idle_since = None;
        }
        // A later read in this same round can fail after the device delivered data.
        if round.bytes != 0 {
            self.read_retry = READ_RETRY_INITIAL;
        }
        (!stopped).then(|| outcome.map(|()| round.packets > 0))
    }

    /// Reads packets into `buf`, each right after the last; continues when `gather` holds none of
    /// them, nor does `kept`, and the batch goes on, so the next read can start over at the front.
    fn read_into<'a>(
        &mut self,
        cx: &mut Context<'_>,
        buf: &'a mut [u8],
        round: &mut ReadRound,
        outcome: &mut io::Result<()>,
        gather: &mut Gather<'a>,
        kept: &Cell<bool>,
    ) -> ControlFlow<bool> {
        let device_batch = D::BATCH.clamp(1, MAX_BATCH);
        let stride = self.rx_stride;
        let capacity = buf.len();
        let resumed = round.next < round.received;
        let at = if resumed { round.base } else { 0 };
        let mut free: &'a mut [u8] = buf.get_mut(at..).unwrap_or_default();
        if resumed && self.handle_received(&mut free, capacity, round, gather, kept) {
            return ControlFlow::Break(true);
        }
        while round.has_room() {
            if gather.is_empty() && !kept.get() && free.len() < capacity {
                return ControlFlow::Continue(());
            }
            let want = self
                .rx_batch
                .min(RX_BATCH - round.packets)
                .min(free.len() / stride);
            if want == 0 {
                return ControlFlow::Break(false);
            }
            round.lens = [0; MAX_BATCH];
            let wanted = round.lens.get_mut(..want).unwrap_or_default();
            let received = match self.dev.poll_recv_batch(cx, free, stride, wanted) {
                Poll::Pending => return ControlFlow::Break(false),
                Poll::Ready(Err(err)) => {
                    *outcome = Err(err);
                    return ControlFlow::Break(false);
                }
                Poll::Ready(Ok(received)) => received.min(want),
            };
            if device_batch > 1 {
                if received == want {
                    self.rx_batch = (want * 2).min(device_batch);
                } else if received * 2 < want {
                    self.rx_batch = (want / 2).max(1);
                }
            }
            round.packets += received.max(1);
            round.bytes += round.lens.iter().take(received).sum::<usize>();
            self.pool
                .stats
                .rx_packets
                .fetch_add(received as u64, Ordering::Relaxed);
            round.received = received;
            round.next = 0;
            round.base = capacity - free.len();
            if self.handle_received(&mut free, capacity, round, gather, kept) {
                return ControlFlow::Break(true);
            }
        }
        ControlFlow::Break(false)
    }

    /// Handles the rest of the device's last batch, off the front of `free`; true when stopped.
    fn handle_received<'a>(
        &mut self,
        free: &mut &'a mut [u8],
        capacity: usize,
        round: &mut ReadRound,
        gather: &mut Gather<'a>,
        kept: &Cell<bool>,
    ) -> bool {
        let (stride, offset) = (self.rx_stride, self.dev.rx_offset());
        let used = match round.received.checked_sub(1) {
            Some(last) => last * stride + offset + round.lens.get(last).copied().unwrap_or(0),
            None => 0,
        };
        let rest = std::mem::take(free);
        let (filled, rest) = rest.split_at_mut(used.min(rest.len()));
        *free = rest;
        self.rx_extended |= capacity - free.len() > stride;
        let filled: &'a [u8] = filled;
        while round.next < round.received {
            let start = round.next * stride + offset;
            let len = round.lens.get(round.next).copied().unwrap_or(0);
            round.next += 1;
            let packet = filled.get(start..start + len);
            let Some(packet) = packet.filter(|packet| !packet.is_empty()) else {
                self.pool.stats.count_drop(DropReason::Malformed);
                continue;
            };
            let start = round.base + start;
            if self.handle_packet(packet, Some(InRound { start, kept }), gather) {
                return true;
            }
        }
        false
    }
}
