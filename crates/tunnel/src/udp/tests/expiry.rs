use std::future::{Future, poll_fn};

use super::lifecycle::{GateOutbound, test_runtime};
use super::*;

const DNS: u16 = 53;
const QUIC: u16 = 443;
const OTHER: u16 = 27015;

struct Nat {
    _tunnel: Tunnel,
    inner: Arc<Inner>,
    gate: Arc<GateOutbound>,
    _runtime: Arc<crate::runtime::Runtime>,
    reply: Arc<dyn UdpReply>,
}

impl Nat {
    fn new() -> Nat {
        let (tunnel, inner) = inner();
        let wires = std::iter::repeat_with(|| Arc::new(Wire::default()) as Arc<dyn PacketSession>);
        let gate = GateOutbound::arc(false, wires.take(4));
        let runtime = test_runtime(&tunnel, &inner, gate.clone());
        Nat {
            _tunnel: tunnel,
            inner,
            gate,
            _runtime: runtime,
            reply: Arc::new(Client::default()),
        }
    }

    fn id(port: u16) -> FlowId {
        FlowId {
            src: source(),
            conn: 0,
            dst: Address::Socket(SocketAddr::new([1, 1, 1, 1].into(), port)),
        }
    }

    async fn send(&self, port: u16) {
        let flow = UdpFlow {
            inbound: &InboundInfo::new(InboundKind::Socks5),
            src: source(),
            conn: 0,
            dst: Self::id(port).dst,
            dscp: 0,
        };
        handle(&self.inner, flow, UdpPayload::Borrowed(b"ask"), &self.reply);
        tokio::time::sleep(Duration::from_millis(1)).await;
    }

    fn holds(&self, port: u16) -> bool {
        self.inner.nat.flows.contains_key(&Self::id(port))
    }
}

#[tokio::test(start_paused = true)]
async fn a_flow_expires_within_a_second_after_its_limit() {
    for (port, limit) in [(DNS, 10), (QUIC, 30), (OTHER, 300)] {
        for into_the_second in [100, 900] {
            let nat = Nat::new();
            tokio::time::sleep(Duration::from_millis(into_the_second)).await;
            nat.send(port).await;
            tokio::time::sleep(Duration::from_secs(limit) - Duration::from_millis(2)).await;
            assert!(nat.holds(port), "{port} went before its limit");
            tokio::time::sleep(Duration::from_secs(1)).await;
            assert!(!nat.holds(port), "{port} outlived its limit by a second");
            assert!(nat.inner.nat.slots.is_empty());
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_flow_with_steady_packets_outlives_its_limit() {
    let nat = Nat::new();
    for _ in 0..20 {
        nat.send(DNS).await;
        assert_eq!(nat.gate.dials.load(Ordering::SeqCst), 1);
        tokio::time::sleep(Duration::from_secs(9)).await;
        assert!(nat.holds(DNS));
    }
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(!nat.holds(DNS));
}

#[tokio::test(start_paused = true)]
async fn the_scanner_sleeps_until_an_end_and_hears_of_an_earlier_one() {
    let nat = Nat::new();
    nat.inner.nat.scanning.store(true, Ordering::Release);
    nat.send(OTHER).await;
    let polls = Arc::new(AtomicUsize::new(0));
    let scanner = tokio::spawn({
        let (polls, inner) = (polls.clone(), nat.inner.clone());
        async move {
            let mut scan = std::pin::pin!(super::sweep::scan(inner));
            poll_fn(|cx| {
                polls.fetch_add(1, Ordering::Relaxed);
                scan.as_mut().poll(cx)
            })
            .await;
        }
    });
    tokio::time::sleep(Duration::from_secs(200)).await;
    assert_eq!(polls.load(Ordering::Relaxed), 1, "woke with nothing due");

    nat.send(DNS).await;
    tokio::time::sleep(Duration::from_secs(11)).await;
    assert!(
        !nat.holds(DNS),
        "the shorter flow waited for the longer one"
    );
    assert!(nat.holds(OTHER));

    tokio::time::sleep(Duration::from_secs(90)).await;
    assert!(!nat.holds(OTHER));

    // The session they shared last sent at 200 s.
    tokio::time::sleep(Duration::from_secs(200)).await;
    assert!(nat.inner.nat.slots.is_empty());
    assert!(scanner.is_finished());
}

#[tokio::test(start_paused = true)]
async fn the_scanner_ends_with_the_last_session() {
    let nat = Nat::new();
    nat.send(OTHER).await;
    let open = nat
        .inner
        .nat
        .slots
        .iter()
        .find_map(|slot| slot.value().ready().cloned())
        .expect("the flow has a session");
    assert!(nat.inner.nat.scanning.load(Ordering::Acquire));
    retire(&nat.inner, &open);
    tokio::time::sleep(Duration::from_millis(1)).await;
    assert!(!nat.holds(OTHER));
    assert!(
        !nat.inner.nat.scanning.load(Ordering::Acquire),
        "shutdown would wait for the scanner"
    );
}
