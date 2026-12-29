use std::collections::VecDeque;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Wake, Waker};
use std::time::Duration;

use concord_common::sync::lock;
use concord_common::{BoxStream, FlowKey, Tasks, UdpPayload, UdpReply};
use concord_netstack::wire::{
    FLAG_ACK, FLAG_SYN, L4Checksum, Parsed, TcpHeader, TcpOptions, build_udp, emit_tcp,
    parse_packet, parse_tcp,
};
use tokio_util::sync::CancellationToken;

use super::budget::QueueBudget;
use super::{Driver, QueueRole, drive};
use crate::device::Device;
use crate::stack::queues::Queues;
use crate::stack::stats::StackStats;
use crate::stack::{FlowSink, StackOptions};

const TEN_MINUTES: u64 = 600;
const NEVER: [u64; 0] = [];

#[derive(Default)]
struct Wire {
    reads: Mutex<VecDeque<Vec<u8>>>,
    writes: Mutex<Vec<Vec<u8>>>,
}

struct Port {
    wire: Arc<Wire>,
    failing: bool,
}

impl Device for Port {
    fn poll_recv(&self, _: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        if self.failing {
            return Poll::Ready(Err(io::ErrorKind::OutOfMemory.into()));
        }
        let Some(packet) = lock(&self.wire.reads).pop_front() else {
            return Poll::Pending;
        };
        buf[..packet.len()].copy_from_slice(&packet);
        Poll::Ready(Ok(packet.len()))
    }

    fn poll_send(&self, _: &mut Context<'_>, packet: &[u8]) -> Poll<io::Result<usize>> {
        lock(&self.wire.writes).push(packet.to_vec());
        Poll::Ready(Ok(packet.len()))
    }
}

/// Keeps every connection it is given open.
#[derive(Default)]
struct Holding(Mutex<Vec<BoxStream>>);

impl FlowSink for Holding {
    fn tcp(&self, _: FlowKey, stream: BoxStream) {
        lock(&self.0).push(stream);
    }

    fn udp(&self, _: FlowKey, _: UdpPayload<'_>, _: &Arc<dyn UdpReply>) {}
}

#[derive(Default)]
struct Wakes(AtomicUsize);

impl Wake for Wakes {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

struct Rig {
    task: Pin<Box<dyn Future<Output = io::Result<()>>>>,
    wire: Arc<Wire>,
    wakes: Arc<Wakes>,
    stats: Arc<StackStats>,
    sink: Arc<Holding>,
}

impl Rig {
    fn new(role: QueueRole, failing: bool) -> Self {
        let mut options = StackOptions::new(Tasks::current(Default::default(), Default::default()));
        options.udp_timeout = Duration::from_secs(45);
        let stats = Arc::clone(&options.stats);
        let budget = QueueBudget::split(&crate::StackLimits::default(), 1)
            .unwrap()
            .remove(0);
        let (wire, sink) = (Arc::<Wire>::default(), Arc::<Holding>::default());
        let port = Port {
            wire: Arc::clone(&wire),
            failing,
        };
        let driver = Driver::new(options, budget, port, Arc::clone(&sink) as _, role);
        let ready = tokio::sync::oneshot::channel().0;
        let mut rig = Rig {
            task: Box::pin(drive(driver, CancellationToken::new(), ready)),
            wire,
            wakes: Arc::default(),
            stats,
            sink,
        };
        rig.settle();
        rig
    }

    /// Polls until the driver no longer asks to run again at once.
    fn settle(&mut self) {
        let waker = Waker::from(Arc::clone(&self.wakes));
        for _ in 0..10 {
            self.wakes.0.store(0, Ordering::Relaxed);
            let polled = self.task.as_mut().poll(&mut Context::from_waker(&waker));
            assert!(polled.is_pending());
            if self.wakes.0.load(Ordering::Relaxed) == 0 {
                return;
            }
        }
        panic!("the driver keeps waking itself");
    }

    fn receive(&mut self, packet: Vec<u8>) {
        lock(&self.wire.reads).push_back(packet);
        self.settle();
    }

    /// The seconds from now at which something woke the driver.
    async fn woken_within(&mut self, seconds: u64) -> Vec<u64> {
        let mut woken = Vec::new();
        for second in 1..=seconds {
            tokio::time::advance(Duration::from_secs(1)).await;
            if self.wakes.0.load(Ordering::Relaxed) > 0 {
                woken.push(second);
                self.settle();
            }
        }
        woken
    }

    fn udp_sessions(&self) -> usize {
        self.stats.snapshot().udp_sessions
    }
}

fn datagram() -> Vec<u8> {
    let mut packet = vec![0; 64];
    let (src, dst) = ("10.0.0.2:5000", "8.8.4.4:9999");
    let (src, dst) = (src.parse().unwrap(), dst.parse().unwrap());
    let len = build_udp(&mut packet, src, dst, b"hello", L4Checksum::Full).unwrap();
    packet.truncate(len);
    packet
}

fn segment((src, dst): (SocketAddr, SocketAddr), seq: u32, ack: u32, flags: u8) -> Vec<u8> {
    let mut packet = vec![0; 64];
    let header = TcpHeader {
        src,
        dst,
        seq,
        ack,
        flags,
        window: 65_535,
    };
    let options = TcpOptions::default();
    let fill = |_: &mut [u8]| Some(());
    let len = emit_tcp(&mut packet, &header, &options, 0, L4Checksum::Full, fill).unwrap();
    packet.truncate(len);
    packet
}

fn multi(queues: &Arc<Queues>, index: usize) -> QueueRole {
    QueueRole::Multi {
        index,
        queues: Arc::clone(queues),
    }
}

#[tokio::test(start_paused = true)]
async fn an_idle_stack_is_never_woken_with_or_without_an_idle_connection() {
    let mut empty = Rig::new(QueueRole::Single, false);
    assert_eq!(empty.woken_within(TEN_MINUTES).await, NEVER);

    let queues = Arc::new(Queues::new(2));
    let mut rig = Rig::new(multi(&queues, 0), false);
    let client = "10.0.0.2:5000".parse().unwrap();
    let server = "192.0.2.1:443".parse().unwrap();
    rig.receive(segment((client, server), 100, 0, FLAG_SYN));
    let answer = lock(&rig.wire.writes).pop().unwrap();
    let Ok(Parsed::Packet(ip)) = parse_packet(&answer) else {
        panic!("the SYN-ACK is an IP packet")
    };
    let ack = parse_tcp(ip.l4).unwrap().seq.wrapping_add(1);
    rig.receive(segment((client, server), 101, ack, FLAG_ACK));
    assert_eq!(lock(&rig.sink.0).len(), 1);
    // The handshake's retransmit timer still runs out once.
    assert_eq!(rig.woken_within(60).await, [1]);

    assert_eq!(rig.woken_within(TEN_MINUTES).await, NEVER);
    assert_eq!(queues.owner(&(server, client)), Some(0));
}

#[tokio::test(start_paused = true)]
async fn an_idle_udp_session_is_swept_on_time_and_nothing_wakes_after_it() {
    let mut rig = Rig::new(QueueRole::Single, false);
    for spell in 0..2 {
        rig.receive(datagram());
        assert_eq!(rig.udp_sessions(), 1, "spell {spell}");

        assert_eq!(rig.woken_within(59).await, [30], "spell {spell}");
        assert_eq!(rig.udp_sessions(), 1, "spell {spell}");

        assert_eq!(rig.woken_within(TEN_MINUTES).await, [1], "spell {spell}");
        assert_eq!(rig.udp_sessions(), 0, "spell {spell}");
    }
}

#[tokio::test(start_paused = true)]
async fn an_address_left_by_a_refused_handoff_is_released_on_time() {
    for failing in [false, true] {
        let queues = Arc::new(Queues::new(2));
        let mut rig = Rig::new(multi(&queues, 1), failing);
        let key = (
            "192.0.2.1:443".parse().unwrap(),
            "10.0.0.2:5000".parse().unwrap(),
        );
        assert_eq!(queues.claim(key, 1), 1);
        while queues.forward(1, b"x") {}
        // A driver backing off from a failed read comes back within a second.
        rig.woken_within(1).await;

        rig.woken_within(28).await;
        assert_eq!(queues.owner(&key), Some(1), "failing reads: {failing}");
        rig.woken_within(4).await;
        assert_eq!(queues.owner(&key), None, "failing reads: {failing}");

        if !failing {
            assert_eq!(rig.woken_within(TEN_MINUTES).await, NEVER);
        }
    }
}
