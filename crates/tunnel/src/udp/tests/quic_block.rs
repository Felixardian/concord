use async_trait::async_trait;
use concord_common::intercept::SERVER_NAME_WAIT;
use concord_common::{BoxStream, TunnelMode};

use super::lifecycle::{GateOutbound, profile_of, quic_dispatcher, test_runtime_with_profile};
use super::*;
use crate::intercept::{ConnInterceptor, InterceptFlow, Offer};
use crate::runtime::{LiveOptions, Runtime, Tunnel};
use crate::sniff::testdata::QUIC_NGINX;
use crate::sniff::{Dispatcher, DispatcherConfig};

const ADDRESS: &str = "192.0.2.1";
const SNI: &str = "quic.nginx.org";

struct Blocker {
    listed: &'static str,
    reads: bool,
    asked: Mutex<Vec<(String, Instant)>>,
}

#[async_trait]
impl ConnInterceptor for Blocker {
    async fn offer(&self, _: &InterceptFlow, _: BoxStream, _: Vec<u8>) -> Offer {
        unreachable!()
    }

    fn drop_quic(&self, flow: &InterceptFlow) -> bool {
        let name = match (flow.name.rule(), flow.dst_ip) {
            (Some(host), _) => host.to_string(),
            (None, ip) => ip.map(|ip| ip.to_string()).unwrap_or_default(),
        };
        let drop = name == self.listed;
        lock(&self.asked).push((name, Instant::now()));
        drop
    }

    fn reads_quic_name(&self, flow: &InterceptFlow) -> bool {
        self.reads && !flow.name.is_sniffed()
    }
}

#[derive(Debug, PartialEq)]
struct Seen {
    /// What each decision was asked about, and whether it waited out the sniffer.
    asked: Vec<(String, bool)>,
    dials: usize,
    flows: usize,
    /// Whether a rule for the server name routed a flow.
    by_name: bool,
}

struct Rig {
    _tunnel: Tunnel,
    inner: Arc<Inner>,
    outbound: Arc<GateOutbound>,
    runtime: Arc<Runtime>,
    blocker: Arc<Blocker>,
    reply: Arc<dyn UdpReply>,
}

impl Rig {
    fn new(listed: &'static str, reads: bool, sniffer: Dispatcher) -> Rig {
        let (tunnel, inner) = inner();
        let outbound = GateOutbound::arc(false, []);
        // A forwarded flow is sent to the name it was sniffed as, which must not be looked up
        // on the network.
        let profile = profile_of(&format!(
            "hosts: {{{SNI}: {ADDRESS}}}\nrules: ['DOMAIN,{SNI},DIRECT', 'MATCH,DIRECT']"
        ));
        let runtime =
            test_runtime_with_profile(&tunnel, &inner, outbound.clone(), sniffer, profile);
        runtime.program.set_stats_enabled(true);
        tunnel.set_live(LiveOptions {
            mode: TunnelMode::Rule,
            ..Default::default()
        });
        let blocker = Arc::new(Blocker {
            listed,
            reads,
            asked: Mutex::default(),
        });
        tunnel.set_interceptor(blocker.clone());
        Rig {
            _tunnel: tunnel,
            inner,
            outbound,
            runtime,
            blocker,
            reply: Arc::new(Client::default()),
        }
    }

    fn send(&self, payloads: &[Vec<u8>]) {
        let inbound = InboundInfo::new(InboundKind::Socks5);
        for payload in payloads {
            let flow = UdpFlow {
                inbound: &inbound,
                src: source(),
                conn: 0,
                dst: Address::Socket(SocketAddr::new(ADDRESS.parse().unwrap(), 443)),
                dscp: 0,
            };
            handle(
                &self.inner,
                flow,
                UdpPayload::Borrowed(payload),
                &self.reply,
            );
        }
    }

    fn dials(&self) -> usize {
        self.outbound.dials.load(Ordering::SeqCst)
    }

    async fn run(&self, rounds: &[&[Vec<u8>]]) -> Seen {
        let mut asked = Vec::new();
        for round in rounds {
            let sent = Instant::now();
            self.send(round);
            sleep(QUIC_WAIT * 2).await;
            asked.extend(
                lock(&self.blocker.asked)
                    .drain(..)
                    .map(|(name, at)| (name, at - sent >= QUIC_WAIT)),
            );
        }
        Seen {
            asked,
            dials: self.dials(),
            flows: self.inner.nat.flows.len(),
            by_name: self.runtime.program.rules_activity()[0].hit_count > 0,
        }
    }
}

async fn send_to(listed: &'static str, sniffer: Dispatcher, rounds: &[&[Vec<u8>]]) -> Seen {
    Rig::new(listed, false, sniffer).run(rounds).await
}

fn unsniffed() -> Dispatcher {
    Dispatcher::new(DispatcherConfig::default())
}

fn client_hello() -> Vec<Vec<u8>> {
    QUIC_NGINX[..2]
        .iter()
        .map(|packet| hex::decode(packet).unwrap())
        .collect()
}

fn blocked(name: &str, waited: bool) -> Seen {
    Seen {
        asked: vec![(name.to_string(), waited)],
        dials: 0,
        flows: 0,
        by_name: false,
    }
}

fn forwarded(name: &str, waited: bool) -> Seen {
    Seen {
        asked: vec![(name.to_string(), waited)],
        dials: 1,
        flows: 1,
        by_name: name == SNI,
    }
}

#[tokio::test(start_paused = true)]
async fn quic_to_an_unlisted_address_is_dropped_by_its_listed_server_name() {
    let hello = client_hello();
    let seen = send_to(SNI, quic_dispatcher(), &[&hello]).await;
    assert_eq!(seen, blocked(SNI, false));
}

#[tokio::test(start_paused = true)]
async fn a_dropped_quic_flow_is_sniffed_and_dropped_again_when_retransmitted() {
    let hello = client_hello();
    let seen = send_to(SNI, quic_dispatcher(), &[&hello, &hello]).await;
    assert_eq!(
        seen,
        Seen {
            asked: vec![(SNI.to_string(), false); 2],
            dials: 0,
            flows: 0,
            by_name: false,
        }
    );
}

#[tokio::test(start_paused = true)]
async fn quic_with_an_unlisted_server_name_is_forwarded() {
    let hello = client_hello();
    let seen = send_to("other.test", quic_dispatcher(), &[&hello]).await;
    assert_eq!(seen, forwarded(SNI, false));
}

#[tokio::test(start_paused = true)]
async fn a_failed_quic_sniff_leaves_the_decision_to_the_address() {
    let short_header = [vec![0x40; 32]];
    let seen = send_to(SNI, quic_dispatcher(), &[&short_header]).await;
    assert_eq!(seen, forwarded(ADDRESS, false));
    let seen = send_to(ADDRESS, quic_dispatcher(), &[&short_header]).await;
    assert_eq!(seen, blocked(ADDRESS, false));
}

#[tokio::test(start_paused = true)]
async fn a_timed_out_quic_sniff_leaves_the_decision_to_the_address() {
    let partial = [client_hello().swap_remove(0)];
    let seen = send_to(SNI, quic_dispatcher(), &[&partial]).await;
    assert_eq!(seen, forwarded(ADDRESS, true));
    let seen = send_to(ADDRESS, quic_dispatcher(), &[&partial]).await;
    assert_eq!(seen, blocked(ADDRESS, true));
}

#[tokio::test(start_paused = true)]
async fn without_a_quic_sniffer_the_decision_is_by_the_address() {
    let first = [client_hello().swap_remove(0)];
    let seen = send_to(SNI, unsniffed(), &[&first]).await;
    assert_eq!(seen, forwarded(ADDRESS, false));
    let seen = send_to(ADDRESS, unsniffed(), &[&first]).await;
    assert_eq!(seen, blocked(ADDRESS, false));
}

#[tokio::test(start_paused = true)]
async fn an_unsniffed_quic_flow_is_dropped_by_the_server_name_read_for_the_interceptor() {
    let hello = client_hello();
    let rig = Rig::new(SNI, true, unsniffed());
    let asked = vec![(ADDRESS.to_string(), false), (SNI.to_string(), false)];
    let dropped = Seen {
        asked,
        ..blocked(SNI, false)
    };
    assert_eq!(rig.run(&[&hello]).await, dropped);

    let rig = Rig::new(SNI, true, unsniffed());
    rig.send(&hello[..1]);
    sleep(SERVER_NAME_WAIT / 2).await;
    rig.send(&hello[1..]);
    sleep(QUIC_WAIT).await;
    assert_eq!((rig.dials(), rig.inner.nat.flows.len()), (0, 0));
}

#[tokio::test(start_paused = true)]
async fn a_server_name_read_for_the_interceptor_does_not_route_the_flow() {
    let hello = client_hello();
    let seen = Rig::new("other.test", true, unsniffed())
        .run(&[&hello])
        .await;
    let asked = vec![(ADDRESS.to_string(), false), (SNI.to_string(), false)];
    let forwarded = Seen {
        asked,
        ..forwarded(ADDRESS, false)
    };
    assert_eq!(seen, forwarded);
}

#[tokio::test(start_paused = true)]
async fn quic_whose_server_name_does_not_come_goes_on_after_300_ms() {
    let rig = Rig::new(SNI, true, unsniffed());
    rig.send(&client_hello()[..1]);
    sleep(Duration::from_millis(295)).await;
    assert_eq!(rig.dials(), 0);
    sleep(Duration::from_millis(10)).await;
    assert_eq!(rig.dials(), 1);
    assert_eq!(lock(&rig.blocker.asked).len(), 1);

    let rig = Rig::new(SNI, true, unsniffed());
    rig.send(&[vec![0x40; 32]]);
    sleep(Duration::from_millis(5)).await;
    assert_eq!(
        rig.dials(),
        1,
        "not a QUIC handshake, so nothing to wait for"
    );
}
