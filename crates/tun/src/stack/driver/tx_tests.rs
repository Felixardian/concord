use std::io;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use concord_common::MemoryPressure;
use concord_common::pressure::PressurePublisher;
use concord_common::sync::lock;
use concord_netstack::Egress;

use super::Driver;
use super::rx_tests::{PRESSURE, QUIET, TICK, Wakes, driver_on};
use super::tx::PoolEgress;
use crate::device::Device;

const FRAME: usize = 20_000;

/// Takes nothing while shut, and keeps what it took.
#[derive(Default)]
struct Gate {
    shut: bool,
    sent: Vec<Vec<u8>>,
}

impl Device for Mutex<Gate> {
    fn poll_recv(&self, _: &mut Context<'_>, _: &mut [u8]) -> Poll<io::Result<usize>> {
        Poll::Pending
    }

    fn poll_send(&self, _: &mut Context<'_>, packet: &[u8]) -> Poll<io::Result<usize>> {
        let mut gate = lock(self);
        if gate.shut {
            return Poll::Pending;
        }
        gate.sent.push(packet.to_vec());
        Poll::Ready(Ok(packet.len()))
    }
}

struct Rig {
    driver: Driver<Mutex<Gate>>,
    wakes: Arc<Wakes>,
}

impl Rig {
    fn new() -> Self {
        Rig {
            driver: driver_on(Mutex::default(), &Arc::default()),
            wakes: Arc::default(),
        }
    }

    fn send(&mut self, segment: u16, frames: &[Vec<u8>]) {
        let mut egress = PoolEgress::new(&self.driver.pool, &self.driver.dev, false);
        for frame in frames {
            assert!(egress.send_segmented(segment, &mut |buf| {
                buf[..frame.len()].copy_from_slice(frame);
                Some(frame.len())
            }));
        }
        self.pass();
    }

    fn pass(&mut self) {
        let waker = Waker::from(Arc::clone(&self.wakes));
        let mut cx = Context::from_waker(&waker);
        assert!(self.driver.poll_run(&mut cx).is_pending());
    }

    async fn wakes_in(&self, time: Duration) -> usize {
        self.wakes.0.store(0, Ordering::Relaxed);
        tokio::time::advance(time).await;
        self.wakes.0.load(Ordering::Relaxed)
    }

    /// How many free slots hold more than a packet of the MTU.
    fn grown(&self) -> usize {
        let mut free = Vec::new();
        self.driver.pool.take_up_to(&mut free, usize::MAX);
        let mtu = self.driver.options.mtu;
        assert!(free.iter().all(|slot| slot.buf.len() >= mtu));
        let grown = free.iter().filter(|slot| slot.buf.len() > mtu).count();
        self.driver.pool.give_back(&mut free, 0);
        grown
    }
}

fn frames() -> [Vec<u8>; 3] {
    [1, 2, 3].map(|byte| vec![byte; FRAME])
}

#[tokio::test(start_paused = true)]
async fn slots_grown_by_segmented_frames_go_back_at_one_wake_per_quiet_spell() {
    let _calm = PRESSURE.lock().await;
    let mut rig = Rig::new();
    for _ in 0..2 {
        rig.send(1200, &frames());
        assert!(rig.grown() > 0, "given back as soon as it grew");
        assert_eq!(rig.wakes_in(QUIET - TICK).await, 0);
        rig.pass();
        assert!(rig.grown() > 0, "given back early");

        assert_eq!(rig.wakes_in(TICK * 2).await, 1);
        rig.pass();
        assert_eq!(rig.grown(), 0, "kept through the quiet spell");
        assert_eq!(rig.wakes_in(QUIET * 10).await, 0);
    }
}

#[tokio::test(start_paused = true)]
async fn a_queued_frame_keeps_its_slot_until_the_device_takes_it() {
    let _calm = PRESSURE.lock().await;
    let mut rig = Rig::new();
    lock(&rig.driver.dev).shut = true;
    rig.send(1200, &frames());
    tokio::time::advance(QUIET + TICK).await;
    rig.pass();

    lock(&rig.driver.dev).shut = false;
    rig.pass();
    assert!(lock(&rig.driver.dev).sent == frames(), "a frame changed");
    assert!(rig.grown() > 0);

    tokio::time::advance(QUIET + TICK).await;
    rig.pass();
    assert_eq!(rig.grown(), 0);
}

#[tokio::test(start_paused = true)]
async fn slots_that_never_grew_wake_nobody() {
    let mut rig = Rig::new();
    rig.send(0, &[vec![1; 1000]]);

    assert_eq!(lock(&rig.driver.dev).sent.len(), 1);
    assert_eq!(rig.wakes_in(QUIET * 20).await, 0);
}

#[tokio::test(start_paused = true)]
async fn memory_pressure_takes_grown_slots_back_at_once() {
    let _alone = PRESSURE.lock().await;
    let mut rig = Rig::new();
    let publisher = PressurePublisher::new();
    publisher.set(MemoryPressure::Warning);

    rig.send(1200, &frames());

    assert_eq!(lock(&rig.driver.dev).sent.len(), 3);
    assert_eq!(rig.grown(), 0);
}
