use std::collections::VecDeque;
use std::io;
use std::ops::Range;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use concord_common::sync::lock;
use concord_common::{BoxStream, FlowKey, Tasks, UdpPayload, UdpReply, UdpRound};
use concord_netstack::wire::{L4Checksum, build_udp, finish, sum_bytes};

use super::budget::QueueBudget;
use super::rx::RxRound;
use super::{Driver, QueueRole, RX_BATCH};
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

    fn poll_send(&self, _: &mut Context<'_>, _: &[u8]) -> Poll<io::Result<usize>> {
        Poll::Pending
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
    Driver::new(
        StackOptions::new(Tasks::current(Default::default(), Default::default())),
        QueueBudget::split(&crate::StackLimits::default(), 1)
            .unwrap()
            .remove(0),
        Script(Mutex::default()),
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
