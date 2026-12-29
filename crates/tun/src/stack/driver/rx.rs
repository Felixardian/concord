use std::cell::Cell;
use std::io;
use std::sync::atomic::Ordering;
use std::task::{Context, Poll};

use concord_common::{UdpRound, under_memory_pressure};
use concord_netstack::Gather;
use concord_netstack::wire::DropReason;
use concord_platform::SparseBuf;

use super::{Driver, READ_RETRY_INITIAL, ROUND_READ_BYTES, RX_BATCH, RX_IDLE};
use crate::device::{Device, MAX_BATCH};

#[derive(Default)]
struct ReadRound {
    packets: usize,
    bytes: usize,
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
    pub(super) drained: io::Result<bool>,
}

impl<'a, 'c, D: Device> RxRound<'a, 'c, D> {
    pub(super) fn new(driver: &'a mut Driver<D>, cx: &'a mut Context<'c>) -> Self {
        let drained = Ok(false);
        RxRound {
            driver,
            cx,
            drained,
        }
    }
}

impl<D: Device> UdpRound for RxRound<'_, '_, D> {
    fn read(&mut self) {
        let read = self.driver.drain_rx(self.cx);
        self.drained = read.map(|read| self.driver.drain_handoffs() | read);
    }

    fn buffer(&self) -> &[u8] {
        &self.driver.rx_buf
    }
}

impl<D: Device> Driver<D> {
    /// Gives a grown read buffer back once nothing has been read for `RX_IDLE`, or at once
    /// under memory pressure; until then, returns when that is due.
    pub(super) fn retire_rx(&mut self, now: u64) -> Option<u64> {
        if !self.rx_extended {
            return None;
        }
        let since = *self.rx_idle_since.get_or_insert(now);
        let due = since + RX_IDLE;
        if now < due && !under_memory_pressure() {
            return Some(due);
        }
        self.rx_buf = SparseBuf::zeroed(self.rx_stride * RX_BATCH);
        self.rx_extended = false;
        None
    }

    pub(super) fn drain_rx(&mut self, cx: &mut Context<'_>) -> io::Result<bool> {
        let mut buf = std::mem::take(&mut self.rx_buf);
        let mut round = ReadRound::default();
        let mut outcome = Ok(());
        let kept = Cell::new(false);
        loop {
            let mut gather = Gather::default();
            let again = self.read_into(cx, &mut buf, &mut round, &mut outcome, &mut gather, &kept);
            self.tcp.flush(&mut gather);
            if !again {
                break;
            }
        }
        self.rx_buf = buf;
        if round.packets != 0 {
            self.rx_idle_since = None;
        }
        // A later read in this same round can fail after the device delivered data.
        if round.bytes != 0 {
            self.read_retry = READ_RETRY_INITIAL;
        }
        outcome.map(|()| round.packets > 0)
    }

    /// Reads packets into `buf`, each right after the last; true when `gather` holds none of
    /// them, nor does `kept`, and the batch goes on, so the next read can start over at the front.
    fn read_into<'a>(
        &mut self,
        cx: &mut Context<'_>,
        buf: &'a mut [u8],
        round: &mut ReadRound,
        outcome: &mut io::Result<()>,
        gather: &mut Gather<'a>,
        kept: &Cell<bool>,
    ) -> bool {
        let device_batch = D::BATCH.clamp(1, MAX_BATCH);
        let stride = self.rx_stride;
        let offset = self.dev.rx_offset();
        let lens = [0usize; MAX_BATCH];
        let capacity = buf.len();
        let mut free: &'a mut [u8] = buf;
        while round.has_room() {
            let want = self
                .rx_batch
                .min(RX_BATCH - round.packets)
                .min(free.len() / stride);
            if want == 0 {
                return false;
            }
            let mut lens = lens;
            let wanted = lens.get_mut(..want).unwrap_or_default();
            let received = match self.dev.poll_recv_batch(cx, free, stride, wanted) {
                Poll::Pending => return false,
                Poll::Ready(Err(err)) => {
                    *outcome = Err(err);
                    return false;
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
            round.bytes += lens.iter().take(received).sum::<usize>();
            self.pool
                .stats
                .rx_packets
                .fetch_add(received as u64, Ordering::Relaxed);
            let used = match received.checked_sub(1) {
                Some(last) => last * stride + offset + lens.get(last).copied().unwrap_or(0),
                None => 0,
            };
            let base = capacity - free.len();
            let rest = std::mem::take(&mut free);
            let (filled, rest) = rest.split_at_mut(used.min(rest.len()));
            free = rest;
            self.rx_extended |= capacity - free.len() > stride;
            let filled: &'a [u8] = filled;
            for (index, len) in lens.iter().take(received).enumerate() {
                let start = index * stride + offset;
                match filled
                    .get(start..start + len)
                    .filter(|packet| !packet.is_empty())
                {
                    Some(packet) => {
                        let start = base + start;
                        self.handle_packet(packet, Some(InRound { start, kept }), gather);
                    }
                    None => self.pool.stats.count_drop(DropReason::Malformed),
                }
            }
            if gather.is_empty() && !kept.get() && round.has_room() {
                return true;
            }
        }
        false
    }
}
