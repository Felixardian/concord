use std::collections::VecDeque;
use std::io;
use std::ops::Range;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Wake, Waker};
use std::time::Duration;

use concord_common::pressure::PressurePublisher;
use concord_common::sync::lock;
use concord_common::{BoxStream, FlowKey, MemoryPressure, Tasks, UdpPayload, UdpReply, UdpRound};
use concord_netstack::Congestion;
use concord_netstack::wire::{L4Checksum, build_udp, finish, sum_bytes};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use super::budget::QueueBudget;
use super::rx::RxRound;
use super::{Driver, QueueRole, RX_BATCH, RX_IDLE, drive};
use crate::device::Device;
use crate::stack::{FlowSink, StackOptions};

const OFFSET: usize = 4;

/// Delivers its reads in order, several packets to a call, then has nothing more.
struct Script(Mutex<VecDeque<io::Result<Vec<u8>>>>);

impl Device for Script {
    const BATCH: usize = 3;

    fn poll_recv(&self, _: &mut Context<'_>, _: &mut [u8]) -> Poll<io::Result<usize>> {
        Poll::Pending
    }

    fn poll_send(&self, _: &mut Context<'_>, packet: &[u8]) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(packet.len()))
    }

    fn rx_offset(&self) -> usize {
        OFFSET
    }

    fn poll_recv_batch(
        &self,
        _: &mut Context<'_>,
        buf: &mut [u8],
        stride: usize,
        lens: &mut [usize],
    ) -> Poll<io::Result<usize>> {
        let mut reads = lock(&self.0);
        let mut count = 0;
        while count < lens.len() && matches!(reads.front(), Some(Ok(_))) {
            let packet = reads.pop_front().unwrap().unwrap();
            buf[count * stride + OFFSET..][..packet.len()].copy_from_slice(&packet);
            lens[count] = packet.len();
            count += 1;
        }
        if count > 0 {
            return Poll::Ready(Ok(count));
        }
        match reads.pop_front() {
            Some(failed) => Poll::Ready(failed.map(|_| 0)),
            None => Poll::Pending,
        }
    }
}

struct Handed {
    at: usize,
    range: Range<usize>,
}

/// Leaves every datagram where it was read.
#[derive(Default)]
struct Keeping {
    handed: Mutex<Vec<Handed>>,
    /// What each datagram's range holds once its round has been read.
    seen: Mutex<Vec<Vec<u8>>>,
}

impl FlowSink for Keeping {
    fn tcp(&self, _: FlowKey, _: BoxStream) {}

    fn udp(&self, _: FlowKey, payload: UdpPayload<'_>, _: &Arc<dyn UdpReply>) {
        let at = payload.as_slice().as_ptr() as usize;
        let UdpPayload::Round(payload) = payload else {
            panic!("a datagram read in a round came without its place");
        };
        let range = payload.keep();
        lock(&self.handed).push(Handed { at, range });
    }

    fn udp_round(&self, round: &mut dyn UdpRound) {
        lock(&self.handed).clear();
        round.read();
        let buffer = round.buffer();
        *lock(&self.seen) = lock(&self.handed)
            .iter()
            .map(|handed| {
                let bytes = &buffer[handed.range.clone()];
                assert_eq!(bytes.as_ptr() as usize, handed.at, "the payload moved");
                bytes.to_vec()
            })
            .collect();
    }
}

fn driver(sink: &Arc<Keeping>) -> Driver<Script> {
    driver_on(Script(Mutex::default()), sink)
}

fn driver_on<D: Device>(dev: D, sink: &Arc<Keeping>) -> Driver<D> {
    Driver::new(
        StackOptions::new(Tasks::current(Default::default(), Default::default())),
        QueueBudget::split(&crate::StackLimits::default(), 1)
            .unwrap()
            .remove(0),
        dev,
        Arc::clone(sink) as Arc<dyn FlowSink>,
        QueueRole::Single,
    )
}

fn round(
    driver: &mut Driver<Script>,
    sink: &Keeping,
    reads: impl IntoIterator<Item = io::Result<Vec<u8>>>,
) -> io::Result<bool> {
    lock(&driver.dev.0).extend(reads);
    let mut cx = Context::from_waker(Waker::noop());
    let mut round = RxRound::new(driver, &mut cx);
    sink.udp_round(&mut round);
    round.drained
}

fn datagram(v6: bool, payload: &[u8]) -> Vec<u8> {
    let (src, dst) = if v6 {
        ("[fd00::2]:5000", "[2001:db8::1]:9999")
    } else {
        ("10.0.0.2:5000", "8.8.4.4:9999")
    };
    let mut packet = vec![0; 48 + payload.len()];
    let (src, dst) = (src.parse().unwrap(), dst.parse().unwrap());
    let len = build_udp(&mut packet, src, dst, payload, L4Checksum::Full).unwrap();
    packet.truncate(len);
    packet
}

fn with_ip_options(mut packet: Vec<u8>) -> Vec<u8> {
    packet.splice(20..20, [1; 8]);
    packet[0] = 0x47;
    let total = u16::try_from(packet.len()).unwrap();
    packet[2..4].copy_from_slice(&total.to_be_bytes());
    packet[10..12].fill(0);
    let sum = finish(sum_bytes(0, &packet[..28]));
    packet[10..12].copy_from_slice(&sum.to_be_bytes());
    packet
}

#[tokio::test]
async fn datagrams_kept_in_a_round_stay_where_they_were_read_until_it_ends() {
    let sink = Arc::new(Keeping::default());
    let mut driver = driver(&sink);
    let full = vec![7; 1400];
    let reads = [
        datagram(false, b"a"),
        with_ip_options(datagram(false, b"behind options")),
        vec![0xff; 40],
        datagram(true, &full),
        datagram(false, b""),
        datagram(true, b"b"),
        datagram(false, &full),
        datagram(false, b"last"),
    ];

    assert!(round(&mut driver, &sink, reads.map(Ok)).unwrap());

    let expected: [&[u8]; 7] = [b"a", b"behind options", &full, b"", b"b", &full, b"last"];
    assert_eq!(*lock(&sink.seen), expected);
}

#[tokio::test]
async fn a_round_keeps_no_more_datagrams_than_one_read_batch() {
    let sink = Arc::new(Keeping::default());
    let mut driver = driver(&sink);
    let all: Vec<_> = (0..70u8).map(|index| vec![index; 3]).collect();
    let reads = all.iter().map(|payload| Ok(datagram(false, payload)));

    assert!(round(&mut driver, &sink, reads).unwrap());
    assert_eq!(*lock(&sink.seen), all[..RX_BATCH]);
    assert!(round(&mut driver, &sink, []).unwrap());
    assert_eq!(*lock(&sink.seen), all[RX_BATCH..]);
}

#[tokio::test]
async fn the_read_buffer_comes_back_however_a_round_ends() {
    let sink = Arc::new(Keeping::default());
    let mut driver = driver(&sink);
    let buffer = driver.rx_buf.as_ptr();
    let two = || [b"one", b"two"].map(|payload| Ok(datagram(false, payload)));
    assert!(round(&mut driver, &sink, two()).unwrap());
    let first = lock(&sink.handed)[0].range.start;

    let failed = io::Error::from(io::ErrorKind::BrokenPipe);
    let cut = round(&mut driver, &sink, two().into_iter().chain([Err(failed)]));

    assert_eq!(cut.unwrap_err().kind(), io::ErrorKind::BrokenPipe);
    assert_eq!(*lock(&sink.seen), [b"one", b"two"]);
    assert_eq!(driver.rx_buf.as_ptr(), buffer);
    assert!(round(&mut driver, &sink, two()).unwrap());
    assert_eq!(lock(&sink.handed)[0].range.start, first);
    assert_eq!(*lock(&sink.seen), [b"one", b"two"]);
}

const QUIET: Duration = Duration::from_micros(RX_IDLE);
const TICK: Duration = Duration::from_millis(1);

/// Memory pressure is process-wide: held by each test that sets it or that it would upset.
static PRESSURE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[derive(Default)]
struct Wakes(AtomicUsize);

impl Wake for Wakes {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

struct Rig {
    driver: Driver<Script>,
    sink: Arc<Keeping>,
    wakes: Arc<Wakes>,
}

impl Rig {
    fn new() -> Self {
        let sink = Arc::new(Keeping::default());
        Rig {
            driver: driver(&sink),
            sink,
            wakes: Arc::default(),
        }
    }

    fn reads(&mut self, payloads: &[&[u8]]) {
        let reads = payloads.iter().map(|payload| Ok(datagram(false, payload)));
        assert!(round(&mut self.driver, &self.sink, reads).unwrap());
        assert_eq!(*lock(&self.sink.seen), payloads);
        self.pass();
    }

    fn pass(&mut self) {
        let waker = Waker::from(Arc::clone(&self.wakes));
        let mut cx = Context::from_waker(&waker);
        assert!(self.driver.poll_run(&mut cx).is_pending());
    }

    fn buffer(&self) -> *const u8 {
        self.driver.rx_buf.as_ptr()
    }

    fn woken(&self) -> usize {
        self.wakes.0.load(Ordering::Relaxed)
    }

    fn connect(&mut self) -> concord_netstack::NetStream {
        let (local, remote) = ("10.0.0.1:1234", "10.0.0.2:80");
        self.driver
            .tcp
            .connect(
                local.parse().unwrap(),
                remote.parse().unwrap(),
                Congestion::Cubic,
            )
            .unwrap()
    }
}

#[tokio::test(start_paused = true)]
async fn datagrams_that_grew_the_read_buffer_give_it_back_at_one_wake_per_quiet_spell() {
    let _calm = PRESSURE.lock().await;
    let mut rig = Rig::new();
    for spell in 0..2 {
        let grown = rig.buffer();
        rig.reads(&[&[1; 1000], &[2; 1000]]);
        tokio::time::advance(QUIET - TICK).await;
        assert_eq!(rig.woken(), spell);
        rig.pass();
        assert_eq!(rig.buffer(), grown, "given back early");

        tokio::time::advance(TICK * 2).await;
        assert_eq!(rig.woken(), spell + 1, "no wake to give the buffer back");
        rig.pass();
        assert_ne!(rig.buffer(), grown, "kept through the quiet spell");

        tokio::time::advance(QUIET * 10).await;
        assert_eq!(rig.woken(), spell + 1, "woken with nothing to give back");
    }
}

#[tokio::test(start_paused = true)]
async fn a_read_buffer_that_never_grew_wakes_nobody() {
    let mut rig = Rig::new();
    let buffer = rig.buffer();
    rig.reads(&[&[1; 1000]]);

    tokio::time::advance(QUIET * 20).await;

    assert_eq!(rig.woken(), 0);
    rig.pass();
    assert_eq!(rig.buffer(), buffer);
}

#[tokio::test(start_paused = true)]
async fn only_the_devices_silence_gives_a_grown_read_buffer_back_not_tcp() {
    let _calm = PRESSURE.lock().await;
    let mut rig = Rig::new();
    let buffer = rig.buffer();
    for _ in 0..6 {
        let stream = rig.connect();
        rig.reads(&[&[1; 1000], &[2; 1000]]);
        drop(stream);
        rig.pass();
        assert!(rig.driver.tcp.is_empty());
        assert_eq!(rig.buffer(), buffer, "replaced under steady datagrams");
        tokio::time::advance(QUIET / 2).await;
    }

    let _open = rig.connect();
    tokio::time::advance(QUIET).await;
    rig.pass();
    assert_ne!(rig.buffer(), buffer, "kept while a connection stays open");
}

#[tokio::test(start_paused = true)]
async fn memory_pressure_takes_a_grown_read_buffer_back_at_once() {
    let _alone = PRESSURE.lock().await;
    let mut rig = Rig::new();
    let buffer = rig.buffer();
    let publisher = PressurePublisher::new();
    publisher.set(MemoryPressure::Warning);

    rig.reads(&[&[1; 1000], &[2; 1000]]);

    assert_ne!(rig.buffer(), buffer);
}

/// Grows the read buffer with its first read and fails every later one, noting when and into
/// which buffer.
#[derive(Clone)]
struct Failing {
    script: Arc<Script>,
    started: Instant,
    failed: Arc<Mutex<Vec<(u128, usize)>>>,
}

impl Device for Failing {
    const BATCH: usize = 3;

    fn poll_recv(&self, _: &mut Context<'_>, _: &mut [u8]) -> Poll<io::Result<usize>> {
        Poll::Pending
    }

    fn poll_send(&self, _: &mut Context<'_>, packet: &[u8]) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(packet.len()))
    }

    fn rx_offset(&self) -> usize {
        OFFSET
    }

    fn poll_recv_batch(
        &self,
        cx: &mut Context<'_>,
        buf: &mut [u8],
        stride: usize,
        lens: &mut [usize],
    ) -> Poll<io::Result<usize>> {
        let read = self.script.poll_recv_batch(cx, buf, stride, lens);
        if read.is_ready() {
            return read;
        }
        let at = self.started.elapsed().as_millis();
        lock(&self.failed).push((at, buf.as_ptr() as usize));
        Poll::Ready(Err(io::ErrorKind::OutOfMemory.into()))
    }
}

#[tokio::test(start_paused = true)]
async fn failing_reads_neither_delay_the_buffers_return_nor_gain_a_retry() {
    let _calm = PRESSURE.lock().await;
    let grow = [1, 2].map(|byte| Ok(datagram(false, &[byte; 1000])));
    let dev = Failing {
        script: Arc::new(Script(Mutex::new(grow.into()))),
        started: Instant::now(),
        failed: Arc::default(),
    };
    let driver = driver_on(dev.clone(), &Arc::default());
    let wakes = Arc::new(Wakes::default());
    let waker = Waker::from(Arc::clone(&wakes));
    let ready = tokio::sync::oneshot::channel().0;
    let mut task = std::pin::pin!(drive(driver, CancellationToken::new(), ready));
    let mut poll = || task.as_mut().poll(&mut Context::from_waker(&waker));
    assert!(poll().is_pending());

    let mut woken = Vec::new();
    for ms in 1..=1300 {
        tokio::time::advance(TICK).await;
        if wakes.0.swap(0, Ordering::Relaxed) > 0 {
            woken.push(ms);
            assert!(poll().is_pending());
        }
    }

    assert_eq!(woken, [5, 15, 35, 75, 155, 315, 635, 1000, 1275]);
    let (at, buffers): (Vec<_>, Vec<_>) = lock(&dev.failed).iter().copied().unzip();
    assert_eq!(at, [0, 5, 15, 35, 75, 155, 315, 635, 1275]);
    // The first read failed further into the buffer, behind the packets that grew it.
    assert!(buffers[1..8].iter().all(|buffer| *buffer == buffers[1]));
    assert_ne!(buffers[8], buffers[1]);
}
