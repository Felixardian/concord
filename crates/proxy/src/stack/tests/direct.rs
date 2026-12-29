//! A stack whose carrier has a queue of its own.

use std::io::IoSlice;
use std::sync::{Arc, Mutex};

use super::*;
use crate::stack::egress::GSO_MAX_SEGMENTS;

struct Frame {
    packet: Vec<u8>,
    segment: u16,
}

/// Both halves of a carrier: what the stack sent, and what it is to receive.
#[derive(Default)]
struct Carrier {
    full: AtomicBool,
    sender_gone: AtomicBool,
    sent: Mutex<Vec<Frame>>,
    sending: Notify,
    arrived: Mutex<Vec<Packet>>,
    wake: Arc<Notify>,
}

struct Rx(Arc<Carrier>);

impl DirectRx for Rx {
    fn open(&mut self) {}

    fn sender(&self) -> Option<Box<dyn DirectTx>> {
        Some(Box::new(Tx(self.0.clone())))
    }

    fn close(&mut self) {
        assert!(self.0.sender_gone.load(Ordering::SeqCst));
    }

    fn drain_batches(&mut self, visit: &mut dyn FnMut(&[&[u8]])) {
        for packet in std::mem::take(&mut *lock(&self.0.arrived)) {
            visit(&[packet.as_ref()]);
        }
    }

    fn wake(&self) -> Arc<Notify> {
        self.0.wake.clone()
    }
}

struct Tx(Arc<Carrier>);

impl DirectTx for Tx {
    fn has_room(&self) -> bool {
        !self.0.full.load(Ordering::SeqCst)
    }

    fn send(&mut self, head: &[u8], payload: &[IoSlice<'_>], segment: u16) {
        assert!(self.has_room() || segment == 0);
        let mut packet = head.to_vec();
        payload
            .iter()
            .for_each(|part| packet.extend_from_slice(part));
        lock(&self.0.sent).push(Frame { packet, segment });
        self.0.sending.notify_one();
    }
}

impl Drop for Tx {
    fn drop(&mut self) {
        self.0.sender_gone.store(true, Ordering::SeqCst);
    }
}

impl Carrier {
    fn arrive(&self, packet: Packet) {
        lock(&self.arrived).push(packet);
        self.wake.notify_one();
    }

    fn taken(&self) -> Vec<Frame> {
        std::mem::take(&mut *lock(&self.sent))
    }

    async fn next(&self) -> Vec<Frame> {
        loop {
            let frames = self.taken();
            if !frames.is_empty() {
                return frames;
            }
            tokio::time::timeout(Duration::from_secs(5), self.sending.notified())
                .await
                .expect("the stack sent nothing");
        }
    }
}

fn started() -> (Arc<Carrier>, Wired) {
    let carrier = Arc::<Carrier>::default();
    let wired = Stack::start_with_rx(
        &StackConfig {
            addrs: vec![ADDR.into()],
            mtu: 1280,
        },
        None,
        &crate::testing::test_tasks(),
        Some(Box::new(Rx(carrier.clone()))),
    );
    (carrier, wired)
}

const PEER_ISS: u32 = 30_000;

struct Peer {
    addr: SocketAddr,
    local: SocketAddr,
    next: u32,
}

impl Peer {
    fn acks(&self) -> Packet {
        let ack = PEER_ISS.wrapping_add(1);
        tcp_packet(self.addr, self.local, ack, self.next, FLAG_ACK, &[])
    }
}

async fn connected(carrier: &Carrier, wired: &Wired, mss: Option<u16>) -> (TcpConn, Peer) {
    let addr: SocketAddr = "100.64.0.1:8082".parse().unwrap();
    let mut conn = wired
        .stack
        .connect_tcp(addr, Congestion::default())
        .unwrap();
    let sent = carrier.next().await;
    let ip = parse_ip(&sent[0].packet).unwrap();
    let syn = parse_tcp(ip.l4).unwrap();
    let peer = Peer {
        addr,
        local: SocketAddr::new(ip.src, syn.src_port),
        next: syn.seq.wrapping_add(1),
    };
    let options = TcpOptions {
        mss,
        window_scale: Some(8),
        ..TcpOptions::default()
    };
    let flags = FLAG_SYN | FLAG_ACK;
    carrier.arrive(tcp_packet_with_options(
        addr,
        peer.local,
        PEER_ISS,
        peer.next,
        flags,
        &options,
        &[],
    ));
    std::future::poll_fn(|cx| conn.poll_established(cx))
        .await
        .unwrap();
    (conn, peer)
}

fn intact(packet: &[u8]) -> bool {
    let ip = parse_ip(packet).unwrap();
    let pseudo = pseudo_header(ip.src, ip.dst, ip.packet[9], ip.l4.len());
    finish(sum_bytes(pseudo, ip.l4)) == 0
}

#[tokio::test]
async fn it_gets_frames_that_it_can_cut() {
    for mss in [None, Some(100)] {
        let (carrier, wired) = started();
        let (mut conn, mut peer) = connected(&carrier, &wired, mss).await;
        let payload: Vec<u8> = (0..256 * 1024).map(|i| (i % 251) as u8).collect();
        let expected = payload.clone();
        let writer = tokio::spawn(async move {
            conn.write_all(&payload).await.unwrap();
            conn
        });
        let mut received = Vec::new();
        let mut most = 0;
        while received.len() < expected.len() {
            for Frame { packet, segment } in carrier.next().await {
                let ip = parse_ip(&packet).unwrap();
                let seg = parse_tcp(ip.l4).unwrap();
                match usize::from(segment) {
                    0 => assert!(packet.len() <= 1280 && intact(&packet)),
                    size => {
                        let segments = seg.payload.len().div_ceil(size);
                        assert!((2..=GSO_MAX_SEGMENTS).contains(&segments));
                        assert!(packet.len() - seg.payload.len() + size <= 1280);
                        most = most.max(segments);
                    }
                }
                if seg.seq == peer.next {
                    received.extend_from_slice(seg.payload);
                    peer.next = peer.next.wrapping_add(seg.payload.len() as u32);
                }
            }
            carrier.arrive(peer.acks());
        }
        assert!(received == expected);
        assert!(most > 16, "{most} at most");
        drop(writer.await.unwrap());
    }
}

#[tokio::test]
async fn without_room_it_is_sent_nothing_until_it_wakes_the_stack() {
    let (carrier, wired) = started();
    let (mut conn, _peer) = connected(&carrier, &wired, None).await;
    let port = wired.stack.bind_udp().unwrap();
    // The last of the handshake.
    tokio::time::sleep(Duration::from_millis(20)).await;
    carrier.taken();
    carrier.full.store(true, Ordering::SeqCst);

    conn.write_all(&[7; 4096]).await.unwrap();
    let to = "100.64.0.1:53".parse().unwrap();
    let datagram = tokio::spawn(async move { port.send_to(b"query", to).await });
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(!datagram.is_finished());
    assert!(carrier.taken().is_empty());

    carrier.full.store(false, Ordering::SeqCst);
    carrier.wake.notify_one();
    tokio::time::timeout(Duration::from_secs(5), datagram)
        .await
        .expect("it was not woken")
        .unwrap()
        .unwrap();
    let mut protocols = Vec::new();
    while !(protocols.contains(&6) && protocols.contains(&17)) {
        let sent = carrier.next().await;
        protocols.extend(sent.iter().map(|frame| frame.packet[9]));
    }
}

#[tokio::test]
async fn a_datagram_arrives_whole_or_in_fragments() {
    let (carrier, wired) = started();
    let port = wired.stack.bind_udp().unwrap();
    let to: SocketAddr = "100.64.0.1:53".parse().unwrap();
    port.send_to(b"query", to).await.unwrap();
    let [frame] = &carrier.taken()[..] else {
        panic!("not one packet");
    };
    assert!(frame.segment == 0 && intact(&frame.packet));
    let ip = parse_ip(&frame.packet).unwrap();
    let datagram = parse_udp(&ip).unwrap();
    assert_eq!((ip.dst, datagram.dst_port), (to.ip(), to.port()));
    assert_eq!(datagram.payload, b"query");

    port.send_to(&[7; 3000], to).await.unwrap();
    let fragments = carrier.taken();
    assert_eq!(fragments.len(), 3);
    assert!(fragments.iter().all(|frame| frame.packet.len() <= 1280));
}

#[tokio::test]
async fn it_has_seen_the_last_packet_when_it_gets_its_receive_side_back() {
    let (carrier, wired) = started();
    let (mut conn, _peer) = connected(&carrier, &wired, None).await;
    wired.driver.stop();
    wired.rx_return.await.unwrap();
    carrier.taken();
    let _ = conn.write_all(b"late").await;
    assert!(carrier.taken().is_empty());
}
