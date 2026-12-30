use std::collections::VecDeque;
use std::io::{self, IoSlice};
use std::sync::Arc;

use gotatun::packet::{Ip, Packet};
use gotatun::tun::IpSend;
use tokio::sync::{Notify, mpsc, oneshot};

/// Receives the exclusive `DirectRx` back once `Stack`'s driver exits and closes it.
pub type RxReturn = oneshot::Receiver<Box<dyn DirectRx>>;
pub(super) type RxReturnTx = oneshot::Sender<Box<dyn DirectRx>>;

/// Exclusive pull-based batch packet source owned by one `Stack` driver (`Send + !Sync`),
/// avoiding an intermediate relay task and enforcing single-consumer ownership across stack swaps.
pub trait DirectRx: Send + 'static {
    /// Discards stale batches and opens the source for this driver.
    fn open(&mut self);
    /// Where the packets of this driver go, asked for once it is open; without one they go to
    /// [`StackRecv`](super::StackRecv).
    fn sender(&self) -> Option<Box<dyn DirectTx>> {
        None
    }
    /// Stops accepting incoming batches and wakes any blocked producer.
    fn close(&mut self);
    /// Drains ready batches. Each `visit` slice stays valid until `visit` returns so `Gather` can
    /// coalesce writes across the whole batch before buffers are recycled.
    fn drain_batches(&mut self, visit: &mut dyn FnMut(&[&[u8]]));
    /// Returns the wakeup handle signaled when the producer wakes a parked driver.
    fn wake(&self) -> Arc<Notify>;
    /// Called before `drive_loop` parks; returns `true` if packets arrived concurrently so the
    /// loop must drain again instead of sleeping.
    fn prepare_park(&mut self) -> bool {
        false
    }
}

/// The carrier's own queue, which the stack writes its packets into under its lock. Nothing is sent
/// through it once the driver has handed the [`DirectRx`] back.
pub trait DirectTx: Send + 'static {
    /// Asked before each send. After a `false` the carrier signals [`DirectRx::wake`] once there is
    /// room, or once what is sent no longer matters.
    fn has_room(&self) -> bool;
    /// Takes the packet that starts with `head` and goes on with `payload`. One with a `segment`
    /// stands for as many as it takes to carry that much payload each, and only they have to have
    /// their checksums right.
    fn send(&mut self, head: &[u8], payload: &[IoSlice<'_>], segment: u16);
}

/// The `DirectRx` a driver holds, with the sender that hands it back. A panic mid-drain drops
/// both, which `RxReturn` reports as an error.
pub(super) struct Direct {
    pub(super) source: Box<dyn DirectRx>,
    pub(super) return_tx: RxReturnTx,
}

impl Direct {
    pub(super) fn close_and_return(mut self) {
        self.source.close();
        let _ = self.return_tx.send(self.source);
    }
}

#[derive(Clone)]
pub struct StackSend {
    pub(super) tx: mpsc::Sender<Packet>,
}

impl StackSend {
    /// Queues `packet` for the stack without waiting; a full queue drops it.
    pub(crate) fn offer(&self, packet: Packet) {
        let _ = self.tx.try_send(packet);
    }

    /// Queues `packet` for the stack, waiting for room.
    pub(crate) async fn push(&self, packet: Packet) -> io::Result<()> {
        let queued = self.tx.send(packet).await;
        queued.map_err(|_| io::ErrorKind::BrokenPipe.into())
    }
}

impl IpSend for StackSend {
    async fn send(&mut self, packet: Packet<Ip>) -> io::Result<()> {
        self.push(packet.into_bytes()).await
    }
}

pub(super) enum RxSource {
    Channel(mpsc::Receiver<Packet>),
    Direct,
}

impl RxSource {
    pub(super) async fn recv_channel(&mut self) -> Option<Packet> {
        match self {
            RxSource::Channel(rx) => rx.recv().await,
            RxSource::Direct => std::future::pending().await,
        }
    }

    pub(super) fn drain_channel_ready(&mut self, queue: &mut VecDeque<Packet>, limit: usize) {
        if let RxSource::Channel(rx) = self {
            while queue.len() < limit {
                match rx.try_recv() {
                    Ok(more) => queue.push_back(more),
                    Err(_) => break,
                }
            }
        }
    }

    pub(super) async fn drain_channel_to_end(&mut self) {
        if let RxSource::Channel(rx) = self {
            while rx.recv().await.is_some() {}
        }
    }
}
