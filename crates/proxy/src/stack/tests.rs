#![allow(clippy::unwrap_used, reason = "tests assert on fixed packets")]
#![allow(clippy::disallowed_methods, reason = "loopback sockets in stack tests")]

use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use concord_netstack::frag::Reassembler;
use concord_netstack::testing::parse_ip;
use concord_netstack::wire::{
    FLAG_ACK, FLAG_SYN, L4Checksum, PROTO_ICMP, PROTO_ICMPV6, Parsed, TcpHeader, TcpOptions,
    emit_ip, emit_tcp, finish, parse_packet, parse_tcp, parse_udp, pseudo_header, sum_bytes,
};
use gotatun::tun::IpSend;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use super::*;

mod checksum;
mod direct;

impl StackSend {
    pub(crate) fn channel(capacity: usize) -> (Self, mpsc::Receiver<Packet>) {
        let (tx, rx) = mpsc::channel(capacity);
        (Self { tx }, rx)
    }
}

const ADDR: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 2);
const ADDR6: Ipv6Addr = Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 2);
const PEER6: Ipv6Addr = Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 1);
const NEIGHBOR_SOLICITATION: u8 = 135;

fn icmp(src: IpAddr, dst: IpAddr, kind: u8) -> Packet {
    let (proto, header) = if src.is_ipv4() {
        (PROTO_ICMP, 20)
    } else {
        (PROTO_ICMPV6, 40)
    };
    let mut raw = vec![0u8; header + 12];
    emit_ip(&mut raw, src, dst, proto, 12).unwrap();
    let body = &mut raw[header..];
    body.copy_from_slice(&[kind, 0, 0, 0, 0, 7, 0, 1, 1, 2, 3, 4]);
    let pseudo = if src.is_ipv4() {
        0
    } else {
        pseudo_header(src, dst, proto, 12)
    };
    let sum = finish(sum_bytes(pseudo, body));
    body[2..4].copy_from_slice(&sum.to_be_bytes());
    Packet::from_bytes(raw.as_slice().into())
}

fn tcp_packet(
    src: SocketAddr,
    dst: SocketAddr,
    seq: u32,
    ack: u32,
    flags: u8,
    payload: &[u8],
) -> Packet {
    tcp_packet_with_options(src, dst, seq, ack, flags, &TcpOptions::default(), payload)
}

fn tcp_packet_with_options(
    src: SocketAddr,
    dst: SocketAddr,
    seq: u32,
    ack: u32,
    flags: u8,
    options: &TcpOptions,
    payload: &[u8],
) -> Packet {
    let mut raw = vec![0u8; 80 + payload.len()];
    let header = TcpHeader {
        src,
        dst,
        seq,
        ack,
        flags,
        window: 65_535,
    };
    let len = emit_tcp(
        &mut raw,
        &header,
        options,
        payload.len(),
        L4Checksum::Full,
        |dst_body| {
            dst_body.copy_from_slice(payload);
            Some(())
        },
    )
    .unwrap();
    raw.truncate(len);
    Packet::from_bytes(raw.as_slice().into())
}

#[tokio::test]
async fn a_stopped_stack_ends_its_listeners() {
    let wired = Stack::start_within(
        &StackConfig {
            addrs: vec![ADDR.into()],
            mtu: 1280,
        },
        None,
        &crate::testing::test_tasks(),
    );
    let mut accepted = wired.stack.listen_tcp(1);
    wired.driver.stop();
    let ended = tokio::time::timeout(Duration::from_secs(5), accepted.recv()).await;
    assert!(matches!(ended, Ok(None)));
}

fn unwired() -> Wired {
    Stack::start_within(
        &StackConfig {
            addrs: vec![ADDR.into()],
            mtu: 1280,
        },
        None,
        &crate::testing::test_tasks(),
    )
}

async fn stop(driver: &StackDriver) {
    driver.stop();
    driver.wait_exited().await;
}

fn peer_at(port: u16) -> SocketAddr {
    SocketAddr::new(Ipv4Addr::new(100, 64, 0, 1).into(), port)
}

#[tokio::test]
async fn a_stopped_stack_refuses_a_udp_send_it_has_room_for() {
    let wired = unwired();
    let port = wired.stack.bind_udp().unwrap();
    let cx = &mut Context::from_waker(Waker::noop());
    let before = port.poll_send_with(cx, None, b"x", peer_at(53));
    assert!(matches!(before, Poll::Ready(Ok(()))));
    stop(&wired.driver).await;
    let Poll::Ready(Err(err)) = port.poll_send_with(cx, None, b"x", peer_at(53)) else {
        panic!("a stopped stack took a datagram");
    };
    assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
}

#[tokio::test]
async fn a_datagram_past_the_mtu_leaves_in_fragments_that_rebuild_it() {
    let mtu = 1280;
    let mut wired = Stack::start_within(
        &StackConfig {
            addrs: vec![ADDR.into(), ADDR6.into()],
            mtu,
        },
        None,
        &crate::testing::test_tasks(),
    );
    let port = wired.stack.bind_udp().unwrap();
    let data: Vec<u8> = (0..3000u32).map(|i| (i % 251) as u8).collect();
    for peer in [peer_at(53), SocketAddr::new(PEER6.into(), 53)] {
        port.send_to(&data, peer).await.unwrap();
        let mut reassembler = Reassembler::default();
        let mut whole = None;
        while whole.is_none() {
            let mut out = Vec::new();
            let received = wired.recv.recv_many(&mut out, 8);
            let received = tokio::time::timeout(Duration::from_secs(5), received).await;
            received.expect("the datagram never left").unwrap();
            for packet in &out {
                assert!(packet.len() <= mtu);
                let Ok(Parsed::Fragment(view)) = parse_packet(packet) else {
                    panic!("expected a fragment");
                };
                whole = whole.or(reassembler.push(&view, 0));
            }
        }
        let whole = whole.unwrap();
        let Ok(Parsed::Packet(view)) = parse_packet(whole.as_slice()) else {
            panic!("expected a whole packet");
        };
        assert_eq!(view.dst, peer.ip());
        assert_eq!(parse_udp(&view).unwrap().payload, &data[..]);
    }
}

#[tokio::test]
async fn a_udp_receive_parked_when_the_stack_stops_fails() {
    let wired = unwired();
    let port = wired.stack.bind_udp().unwrap();
    let cx = &mut Context::from_waker(Waker::noop());
    assert!(port.poll_recv(cx).is_pending());
    stop(&wired.driver).await;
    let Poll::Ready(Err(err)) = port.poll_recv(cx) else {
        panic!("the receive waits on a stopped stack");
    };
    assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
}

#[tokio::test]
async fn a_stopped_stack_delivers_no_queued_datagram() {
    let wired = unwired();
    let port = wired.stack.bind_udp().unwrap();
    {
        let mut inner = lock(&wired.stack.inner);
        let slot = inner.udp.get_mut(&port.port).unwrap();
        let data = b"queued".to_vec();
        slot.queued_bytes += datagram_cost(&data);
        slot.queue.push_back((peer_at(53), data));
    }
    stop(&wired.driver).await;
    let cx = &mut Context::from_waker(Waker::noop());
    let Poll::Ready(Err(err)) = port.poll_recv(cx) else {
        panic!("a stopped stack delivered a datagram");
    };
    assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
}

#[tokio::test]
async fn a_closed_udp_socket_leaves_the_next_one_on_its_port_alone() {
    let wired = unwired();
    let closed = wired.stack.bind_udp().unwrap();
    closed.close();
    lock(&wired.stack.inner).next_port = closed.port;
    let next = wired.stack.bind_udp().unwrap();
    assert_eq!(next.port, closed.port);
    let cx = &mut Context::from_waker(Waker::noop());
    closed.put_back(peer_at(53), b"late".to_vec());
    let Poll::Ready(Err(err)) = closed.poll_recv(cx) else {
        panic!("a closed socket received");
    };
    assert_eq!(err.kind(), io::ErrorKind::NotConnected);
    closed.close();
    drop(closed);
    assert!(next.poll_recv(cx).is_pending());
    stop(&wired.driver).await;
}

#[tokio::test]
async fn a_stopped_stack_opens_no_tcp_connection() {
    let wired = unwired();
    stop(&wired.driver).await;
    let Err(err) = wired.stack.connect_tcp(peer_at(80), Congestion::default()) else {
        panic!("a stopped stack opened a connection");
    };
    assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
}

#[tokio::test]
async fn a_stopped_stack_binds_no_udp_port() {
    let wired = unwired();
    stop(&wired.driver).await;
    let Err(err) = wired.stack.bind_udp() else {
        panic!("a stopped stack bound a port");
    };
    assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
}

#[tokio::test]
async fn a_listener_opened_on_a_stopped_stack_is_already_over() {
    let wired = unwired();
    stop(&wired.driver).await;
    let mut accepted = wired.stack.listen_tcp(1);
    assert!(matches!(
        accepted.try_recv(),
        Err(mpsc::error::TryRecvError::Disconnected)
    ));
}

#[tokio::test]
async fn answers_pings_to_its_own_addresses_only() {
    let wired = Stack::start_within(
        &StackConfig {
            addrs: vec![ADDR.into(), ADDR6.into()],
            mtu: 1280,
        },
        None,
        &crate::testing::test_tasks(),
    );
    let (mut send, mut recv) = (wired.send, wired.recv);
    let peer = IpAddr::from(Ipv4Addr::new(100, 64, 0, 1));
    let peer6 = IpAddr::from(PEER6);
    for (src, dst, kind) in [
        (peer, Ipv4Addr::new(100, 64, 0, 9).into(), 8),
        (
            peer6,
            Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 9).into(),
            128,
        ),
        (peer6, ADDR6.into(), NEIGHBOR_SOLICITATION),
        (peer, ADDR.into(), 8),
        (peer6, ADDR6.into(), 128),
    ] {
        send.send(icmp(src, dst, kind).try_into_ip().unwrap())
            .await
            .unwrap();
    }
    let mut out = Vec::new();
    while out.len() < 2 {
        recv.recv_many(&mut out, 8).await.unwrap();
    }
    let replies: Vec<_> = out
        .iter()
        .map(|reply| {
            let view = parse_ip(reply).unwrap();
            (view.src, view.dst, view.l4[0])
        })
        .collect();
    assert_eq!(
        replies,
        [
            (IpAddr::from(ADDR), peer, 0),
            (IpAddr::from(ADDR6), peer6, 129)
        ]
    );
}

#[tokio::test]
async fn multiple_tcp_segments_reach_an_attached_socket_in_order() {
    let wired = Stack::start_within(
        &StackConfig {
            addrs: vec![ADDR.into()],
            mtu: 1280,
        },
        None,
        &crate::testing::test_tasks(),
    );
    let peer: SocketAddr = "100.64.0.1:8080".parse().unwrap();
    let mut conn = wired
        .stack
        .connect_tcp(peer, Congestion::default())
        .unwrap();
    let (mut send, mut recv) = (wired.send, wired.recv);
    let mut out = Vec::new();
    recv.recv_many(&mut out, 4).await.unwrap();
    let syn_ip = parse_ip(&out[0]).unwrap();
    let syn = parse_tcp(syn_ip.l4).unwrap();
    let local = SocketAddr::new(syn_ip.src, syn.src_port);
    let peer_iss = 10_000u32;
    send.send(
        tcp_packet(
            peer,
            local,
            peer_iss,
            syn.seq.wrapping_add(1),
            FLAG_SYN | FLAG_ACK,
            &[],
        )
        .try_into_ip()
        .unwrap(),
    )
    .await
    .unwrap();
    std::future::poll_fn(|cx| conn.poll_established(cx))
        .await
        .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (client, accepted) = tokio::join!(
        TcpStream::connect(listener.local_addr().unwrap()),
        listener.accept(),
    );
    let mut client = client.unwrap();
    let (socket, _) = accepted.unwrap();
    let attached = conn
        .direct()
        .unwrap()
        .attach_owned(&mut Some(socket.into()))
        .unwrap();

    let mut expected = Vec::new();
    let mut seq = peer_iss.wrapping_add(1);
    let mut batch = Vec::new();
    for index in 0..8u8 {
        let chunk = vec![index.wrapping_add(1); 1000];
        expected.extend_from_slice(&chunk);
        batch.push(tcp_packet(
            peer,
            local,
            seq,
            syn.seq.wrapping_add(1),
            FLAG_ACK,
            &chunk,
        ));
        seq = seq.wrapping_add(chunk.len() as u32);
    }
    for packet in batch {
        send.send(packet.try_into_ip().unwrap()).await.unwrap();
    }

    let mut received = vec![0u8; expected.len()];
    tokio::time::timeout(Duration::from_secs(2), client.read_exact(&mut received))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(received, expected);
    tokio::time::timeout(Duration::from_secs(2), async {
        while attached.moved().0 < expected.len() as u64 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(attached.moved().0, expected.len() as u64);
}

struct CountingRx {
    wake: Arc<Notify>,
    parks: Arc<AtomicUsize>,
}

impl DirectRx for CountingRx {
    fn open(&mut self) {}

    fn close(&mut self) {}

    fn drain_batches(&mut self, _visit: &mut dyn FnMut(&[&[u8]])) {}

    fn wake(&self) -> Arc<Notify> {
        self.wake.clone()
    }

    fn prepare_park(&mut self) -> bool {
        self.parks.fetch_add(1, Ordering::SeqCst);
        false
    }
}

#[tokio::test(start_paused = true)]
async fn an_idle_stack_without_tcp_timers_stays_parked() {
    let wake = Arc::new(Notify::new());
    let parks = Arc::new(AtomicUsize::new(0));
    let wired = Stack::start_with_rx(
        &StackConfig {
            addrs: vec![ADDR.into()],
            mtu: 1280,
        },
        None,
        &crate::testing::test_tasks(),
        Some(Box::new(CountingRx {
            wake: wake.clone(),
            parks: parks.clone(),
        })),
    );
    yield_until(|| parks.load(Ordering::SeqCst) > 0).await;
    let parked = parks.load(Ordering::SeqCst);

    tokio::time::sleep(Duration::from_secs(4 * 60 * 60)).await;
    assert_eq!(parks.load(Ordering::SeqCst), parked);

    wake.notify_one();
    yield_until(|| parks.load(Ordering::SeqCst) > parked).await;
    drop(wired);
}

#[tokio::test(start_paused = true)]
async fn an_idle_stack_gives_back_a_datagram_whose_fragments_stop_coming() {
    let wired = unwired();
    let mut raw = [0; 28];
    emit_ip(&mut raw, peer_at(0).ip(), ADDR.into(), 17, 8).unwrap();
    raw[6] = 0x20;
    raw[10..12].fill(0);
    let sum = finish(sum_bytes(0, &raw[..20]));
    raw[10..12].copy_from_slice(&sum.to_be_bytes());
    let packet = Packet::from_bytes(raw.as_slice().into());
    wired.send.tx.try_send(packet).unwrap();
    let held = || lock(&wired.stack.inner).fragments.len();
    yield_until(|| held() == 1).await;

    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(held(), 1);
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(held(), 0, "kept until the next fragment");
}

/// Lets the driver run without moving the paused clock.
async fn yield_until(done: impl Fn() -> bool) {
    for _ in 0..1000 {
        if done() {
            return;
        }
        tokio::task::yield_now().await;
    }
    panic!("the driver never got there");
}

#[test]
fn dropped_driver_future_closes_direct_rx() {
    struct CloseTracker {
        wake: Arc<Notify>,
        closed: Arc<AtomicBool>,
    }

    impl DirectRx for CloseTracker {
        fn open(&mut self) {}
        fn close(&mut self) {
            self.closed.store(true, Ordering::SeqCst);
        }
        fn drain_batches(&mut self, _visit: &mut dyn FnMut(&[&[u8]])) {}
        fn wake(&self) -> Arc<Notify> {
            self.wake.clone()
        }
    }

    let closed = Arc::new(AtomicBool::new(false));
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let wired = rt.block_on(async {
        let tasks = crate::testing::test_tasks();
        let wired = Stack::start_with_rx(
            &StackConfig {
                addrs: vec![ADDR.into()],
                mtu: 1280,
            },
            None,
            &tasks,
            Some(Box::new(CloseTracker {
                wake: Arc::new(Notify::new()),
                closed: closed.clone(),
            })),
        );
        tokio::task::yield_now().await;
        wired
    });
    drop(rt);
    assert!(closed.load(Ordering::SeqCst));
    let mut rx_return = wired.rx_return;
    assert!(rx_return.try_recv().is_ok());
}

#[test]
fn unpolled_driver_future_drop_closes_direct_rx_and_marks_finished() {
    struct UnpolledTracker {
        wake: Arc<Notify>,
        closed: Arc<AtomicBool>,
    }

    impl DirectRx for UnpolledTracker {
        fn open(&mut self) {}
        fn close(&mut self) {
            self.closed.store(true, Ordering::SeqCst);
        }
        fn drain_batches(&mut self, _visit: &mut dyn FnMut(&[&[u8]])) {}
        fn wake(&self) -> Arc<Notify> {
            self.wake.clone()
        }
    }

    let closed = Arc::new(AtomicBool::new(false));
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    // Return WITHOUT yielding so the spawned driver task is never polled even once.
    let (driver, mut rx_return) = rt.block_on(async {
        let tasks = crate::testing::test_tasks();
        let wired = Stack::start_with_rx(
            &StackConfig {
                addrs: vec![ADDR.into()],
                mtu: 1280,
            },
            None,
            &tasks,
            Some(Box::new(UnpolledTracker {
                wake: Arc::new(Notify::new()),
                closed: closed.clone(),
            })),
        );
        (wired.driver, wired.rx_return)
    });
    assert!(!closed.load(Ordering::SeqCst));
    assert!(!driver.is_finished());

    drop(rt);
    assert!(
        closed.load(Ordering::SeqCst),
        "dropping an unpolled driver future must still close DirectRx"
    );
    assert!(
        driver.is_finished(),
        "dropping an unpolled driver future must publish finished after close/return"
    );
    assert!(rx_return.try_recv().is_ok());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stop_while_driver_draining_closes_and_returns_only_after_drain_exits() {
    use std::sync::mpsc as std_mpsc;

    struct PausingDrainRx {
        wake: Arc<Notify>,
        entered: std_mpsc::SyncSender<()>,
        release: Arc<Mutex<std_mpsc::Receiver<()>>>,
        closed: Arc<AtomicBool>,
    }

    impl DirectRx for PausingDrainRx {
        fn open(&mut self) {}
        fn close(&mut self) {
            self.closed.store(true, Ordering::SeqCst);
        }
        fn drain_batches(&mut self, _visit: &mut dyn FnMut(&[&[u8]])) {
            let _ = self.entered.try_send(());
            let _ = lock(&self.release).recv_timeout(Duration::from_secs(5));
        }
        fn wake(&self) -> Arc<Notify> {
            self.wake.clone()
        }
    }

    let (entered_tx, entered_rx) = std_mpsc::sync_channel(1);
    let (release_tx, release_rx) = std_mpsc::sync_channel(1);
    let closed = Arc::new(AtomicBool::new(false));
    let tasks = crate::testing::test_tasks();
    let wired = Stack::start_with_rx(
        &StackConfig {
            addrs: vec![ADDR.into()],
            mtu: 1280,
        },
        None,
        &tasks,
        Some(Box::new(PausingDrainRx {
            wake: Arc::new(Notify::new()),
            entered: entered_tx,
            release: Arc::new(Mutex::new(release_rx)),
            closed: closed.clone(),
        })),
    );
    entered_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("driver did not enter drain_batches within timeout");

    wired.driver.stop();
    let mut rx_return = wired.rx_return;
    assert!(
        !wired
            .driver
            .wait_finished(Instant::now() + Duration::from_millis(50))
            .await,
        "wait_finished must time out while driver is still inside drain_batches"
    );
    assert!(rx_return.try_recv().is_err());
    assert!(!closed.load(Ordering::SeqCst));
    assert!(!wired.driver.is_finished());

    release_tx.send(()).unwrap();
    assert!(
        wired
            .driver
            .wait_finished(Instant::now() + Duration::from_secs(2))
            .await,
        "wait_finished must resolve once drain_batches exits and Stopped::drop runs"
    );
    assert!(closed.load(Ordering::SeqCst));
    assert!(wired.driver.is_finished());
    assert!(rx_return.try_recv().is_ok());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn drain_panic_loses_the_direct_source_and_errs_rx_return() {
    use std::sync::mpsc as std_mpsc;

    struct PanickingDrainRx {
        wake: Arc<Notify>,
        entered: std_mpsc::SyncSender<()>,
    }

    impl DirectRx for PanickingDrainRx {
        fn open(&mut self) {}
        fn close(&mut self) {}
        fn drain_batches(&mut self, _visit: &mut dyn FnMut(&[&[u8]])) {
            let _ = self.entered.try_send(());
            panic!("simulated DirectRx panic during drain_batches");
        }
        fn wake(&self) -> Arc<Notify> {
            self.wake.clone()
        }
    }

    let (entered_tx, entered_rx) = std_mpsc::sync_channel(1);
    let tasks = crate::testing::test_tasks();
    let wired = Stack::start_with_rx(
        &StackConfig {
            addrs: vec![ADDR.into()],
            mtu: 1280,
        },
        None,
        &tasks,
        Some(Box::new(PanickingDrainRx {
            wake: Arc::new(Notify::new()),
            entered: entered_tx,
        })),
    );
    entered_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("driver did not enter panicking drain_batches");

    assert!(
        wired
            .driver
            .wait_finished(Instant::now() + Duration::from_secs(2))
            .await
    );
    assert!(wired.driver.is_finished());
    let mut rx_return = wired.rx_return;
    assert!(
        matches!(
            rx_return.try_recv(),
            Err(oneshot::error::TryRecvError::Closed)
        ),
        "rx_return must be closed when drain_batches unwinds and drops return_tx"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dropped_rx_return_still_closes_the_direct_source() {
    struct CloseTracker {
        wake: Arc<Notify>,
        closed: Arc<AtomicBool>,
    }

    impl DirectRx for CloseTracker {
        fn open(&mut self) {}
        fn close(&mut self) {
            self.closed.store(true, Ordering::SeqCst);
        }
        fn drain_batches(&mut self, _visit: &mut dyn FnMut(&[&[u8]])) {}
        fn wake(&self) -> Arc<Notify> {
            self.wake.clone()
        }
    }

    let closed = Arc::new(AtomicBool::new(false));
    let tasks = crate::testing::test_tasks();
    let wired = Stack::start_with_rx(
        &StackConfig {
            addrs: vec![ADDR.into()],
            mtu: 1280,
        },
        None,
        &tasks,
        Some(Box::new(CloseTracker {
            wake: Arc::new(Notify::new()),
            closed: closed.clone(),
        })),
    );
    drop(wired.rx_return);

    wired.driver.stop();
    assert!(
        wired
            .driver
            .wait_finished(Instant::now() + Duration::from_secs(2))
            .await
    );
    assert!(closed.load(Ordering::SeqCst));
    assert!(wired.driver.is_finished());
}

struct QueueRx {
    wake: Arc<Notify>,
    queue: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl DirectRx for QueueRx {
    fn open(&mut self) {}

    fn close(&mut self) {}

    fn drain_batches(&mut self, visit: &mut dyn FnMut(&[&[u8]])) {
        let packets = std::mem::take(&mut *self.queue.lock().unwrap());
        if !packets.is_empty() {
            let slices: Vec<&[u8]> = packets.iter().map(Vec::as_slice).collect();
            visit(&slices);
        }
    }

    fn wake(&self) -> Arc<Notify> {
        self.wake.clone()
    }
}

#[tokio::test]
async fn a_packet_too_big_through_the_direct_source_shrinks_the_tcp_segments() {
    let wake = Arc::new(Notify::new());
    let queue = Arc::new(Mutex::new(Vec::new()));
    let feed = |packet: &[u8]| {
        queue.lock().unwrap().push(packet.to_vec());
        wake.notify_one();
    };
    let wired = Stack::start_with_rx(
        &StackConfig {
            addrs: vec![ADDR.into()],
            mtu: 1280,
        },
        None,
        &crate::testing::test_tasks(),
        Some(Box::new(QueueRx {
            wake: wake.clone(),
            queue: queue.clone(),
        })),
    );
    let mut recv = wired.recv;
    let mut out = Vec::new();
    let peer: SocketAddr = "100.64.0.1:9000".parse().unwrap();
    let mut conn = wired
        .stack
        .connect_tcp(peer, Congestion::default())
        .unwrap();
    recv.recv_many(&mut out, 8).await.unwrap();
    let ip = parse_ip(&out[0]).unwrap();
    let syn = parse_tcp(ip.l4).unwrap();
    assert!(syn.has(FLAG_SYN));
    let local = SocketAddr::new(ip.src, syn.src_port);
    let syn_ack = tcp_packet_with_options(
        peer,
        local,
        70_000,
        syn.seq.wrapping_add(1),
        FLAG_SYN | FLAG_ACK,
        &TcpOptions {
            mss: Some(1240),
            ..TcpOptions::default()
        },
        &[],
    );
    feed(&syn_ack);
    std::future::poll_fn(|cx| conn.poll_established(cx))
        .await
        .unwrap();

    conn.write_all(&[7u8; 4000]).await.unwrap();
    let first = loop {
        out.clear();
        recv.recv_many(&mut out, 8).await.unwrap();
        if let Some(data) = out.iter().find(|packet| {
            parse_ip(packet)
                .is_ok_and(|ip| parse_tcp(ip.l4).is_ok_and(|seg| !seg.payload.is_empty()))
        }) {
            break data.to_vec();
        }
    };
    assert_eq!(first.len(), 1280);
    let mut ptb = vec![0; concord_netstack::icmp::PACKET_TOO_BIG_MAX];
    let len = concord_netstack::icmp::build_packet_too_big(&mut ptb, &first, 1000).unwrap();
    feed(&ptb[..len]);
    let first_seq = parse_tcp(parse_ip(&first).unwrap().l4).unwrap().seq;
    let resent = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            out.clear();
            recv.recv_many(&mut out, 8).await.unwrap();
            if let Some(packet) = out.iter().find(|packet| {
                parse_ip(packet)
                    .is_ok_and(|ip| parse_tcp(ip.l4).is_ok_and(|seg| seg.seq == first_seq))
            }) {
                break packet.len();
            }
        }
    })
    .await
    .expect("the stack never resent the segment the Packet Too Big quoted");
    assert_eq!(resent, 1000);
    wired.driver.stop();
}
