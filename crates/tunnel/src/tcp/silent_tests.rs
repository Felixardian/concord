use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use concord_common::sync::lock;
use concord_common::{
    Address, BoxStream, CoreEvent, EventSink, FlowHandler as _, FlowMeta, InboundInfo, InboundKind,
    Network, Special, Undecrypted,
};
use concord_net::LoopbackGuard;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::time::timeout;

use super::answering_tests::Held;
use crate::intercept::{ConnInterceptor, InterceptFlow, Offer};
use crate::runtime::Tunnel;
use crate::table::ConnTable;
use crate::udp::tests::lifecycle::test_runtime;

const WITHIN: Duration = Duration::from_secs(5);

/// Hears nothing from a client until it is offered with its first bytes, which it then notes and
/// takes when `takes` is set.
struct Hears {
    takes: bool,
    heads: Mutex<Vec<Vec<u8>>>,
    server_first: AtomicUsize,
}

#[async_trait::async_trait]
impl ConnInterceptor for Hears {
    async fn offer(&self, _: &InterceptFlow, stream: BoxStream, head: Vec<u8>) -> Offer {
        if head.is_empty() {
            return Offer::Silent { stream };
        }
        lock(&self.heads).push(head.clone());
        if self.takes {
            return Offer::Serve(Box::pin(async move { drop(stream) }));
        }
        Offer::Declined {
            stream,
            head: head.into(),
            why: None,
        }
    }

    fn server_spoke_first(&self, _: &InterceptFlow) -> Option<Undecrypted> {
        self.server_first.fetch_add(1, Ordering::Relaxed);
        Some(Undecrypted::ServerFirst)
    }

    fn drop_quic(&self, _: &InterceptFlow) -> bool {
        false
    }
}

#[derive(Default)]
struct Opened(AtomicUsize);

impl EventSink for Opened {
    fn enabled(&self) -> bool {
        true
    }

    fn publish(&self, event: CoreEvent) {
        if matches!(event, CoreEvent::Request(_)) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }
}

struct Rig {
    tunnel: Tunnel,
    held: Arc<Held>,
    hears: Arc<Hears>,
    opened: Arc<Opened>,
    client: DuplexStream,
}

impl Rig {
    /// A client that has said nothing, whose server is being dialed.
    async fn dialing(takes: bool, fail: Option<std::io::ErrorKind>) -> Rig {
        let opened = Arc::new(Opened::default());
        let table = ConnTable::new(opened.clone(), crate::test_tasks());
        let tunnel =
            Tunnel::with_udp_flows(table, LoopbackGuard::new(false), crate::test_tasks(), None);
        let held = Held::arc(fail);
        let _runtime = test_runtime(&tunnel, tunnel.inner(), held.clone());
        let hears = Arc::new(Hears {
            takes,
            heads: Mutex::default(),
            server_first: AtomicUsize::new(0),
        });
        tunnel.set_interceptor(hears.clone());
        let mut inbound = InboundInfo::new(InboundKind::Tun);
        inbound.special = Some(Arc::new(Special {
            proxy: Some(Arc::from("DIRECT")),
            rules: None,
        }));
        let meta = FlowMeta {
            dscp: 0,
            network: Network::Tcp,
            inbound,
            src: std::net::SocketAddr::from(([127, 0, 0, 1], 40000)),
            dst: Address::new("192.0.2.1", 443),
        };
        let (client, far) = tokio::io::duplex(64);
        tunnel.handle_tcp(meta, Box::new(far));
        timeout(WITHIN, held.entered.notified()).await.unwrap();
        Rig {
            tunnel,
            held,
            hears,
            opened,
            client,
        }
    }

    async fn dialed(takes: bool) -> (Rig, DuplexStream) {
        let rig = Rig::dialing(takes, None).await;
        rig.held.open.notify_one();
        let server = timeout(WITHIN, async {
            loop {
                if let Some(far) = lock(&rig.held.far).take() {
                    return far;
                }
                tokio::task::yield_now().await;
            }
        });
        let server = server.await.unwrap();
        (rig, server)
    }

    fn opened(&self) -> usize {
        self.opened.0.load(Ordering::Relaxed)
    }

    fn heads(&self) -> Vec<Vec<u8>> {
        lock(&self.hears.heads).clone()
    }
}

async fn reads(stream: &mut DuplexStream, expected: &[u8]) {
    let mut read = vec![0; expected.len()];
    let all = timeout(WITHIN, stream.read_exact(&mut read)).await;
    all.expect("nothing came through").unwrap();
    assert_eq!(read, expected);
}

async fn ends(stream: &mut DuplexStream) {
    let read = timeout(WITHIN, stream.read(&mut [0])).await;
    assert_eq!(read.expect("left open").unwrap(), 0);
}

#[tokio::test(start_paused = true)]
async fn a_client_that_speaks_after_an_hour_is_offered_again_and_relayed_when_declined() {
    let (mut rig, mut server) = Rig::dialed(false).await;
    tokio::time::sleep(Duration::from_secs(3600)).await;
    assert_eq!((rig.heads().len(), rig.opened()), (0, 0));
    rig.client.write_all(b"hello").await.unwrap();
    reads(&mut server, b"hello").await;
    server.write_all(b"answer").await.unwrap();
    reads(&mut rig.client, b"answer").await;
    assert_eq!(rig.heads(), [b"hello"]);
    assert_eq!((rig.opened(), rig.tunnel.table().len()), (1, 1));
}

#[tokio::test(start_paused = true)]
async fn a_late_client_that_is_taken_leaves_its_server_and_is_not_listed_here() {
    let (mut rig, mut server) = Rig::dialed(true).await;
    rig.client.write_all(b"hello").await.unwrap();
    ends(&mut server).await;
    ends(&mut rig.client).await;
    assert_eq!(rig.heads(), [b"hello"]);
    assert_eq!(rig.opened(), 0);
}

#[tokio::test(start_paused = true)]
async fn a_client_that_speaks_during_the_dial_is_offered_without_waiting_for_it() {
    let mut rig = Rig::dialing(true, None).await;
    rig.client.write_all(b"hello").await.unwrap();
    ends(&mut rig.client).await;
    assert_eq!(rig.heads(), [b"hello"]);
}

#[tokio::test(start_paused = true)]
async fn a_server_that_speaks_first_is_relayed_and_its_client_not_offered_again() {
    let (mut rig, mut server) = Rig::dialed(true).await;
    server.write_all(b"220 ready").await.unwrap();
    reads(&mut rig.client, b"220 ready").await;
    rig.client.write_all(b"EHLO").await.unwrap();
    reads(&mut server, b"EHLO").await;
    assert!(rig.heads().is_empty());
    assert_eq!(rig.hears.server_first.load(Ordering::Relaxed), 1);
    assert_eq!(rig.opened(), 1);
    let record = rig.tunnel.table().snapshot().pop().unwrap();
    assert_eq!(record.download.load(Ordering::Relaxed), 9);
}

#[tokio::test(start_paused = true)]
async fn a_silent_client_ends_with_either_side() {
    let (rig, mut server) = Rig::dialed(true).await;
    drop(rig.client);
    ends(&mut server).await;
    assert_eq!(rig.hears.server_first.load(Ordering::Relaxed), 0);

    let (mut rig, server) = Rig::dialed(true).await;
    drop(server);
    ends(&mut rig.client).await;
    assert_eq!(rig.hears.server_first.load(Ordering::Relaxed), 0);
}

#[tokio::test(start_paused = true)]
async fn closing_all_connections_ends_the_silent_ones_dialing_or_dialed() {
    let (mut rig, mut server) = Rig::dialed(true).await;
    rig.tunnel.table().close_all();
    ends(&mut server).await;
    ends(&mut rig.client).await;

    let mut rig = Rig::dialing(true, None).await;
    rig.tunnel.table().close_all();
    ends(&mut rig.client).await;
}

#[tokio::test(start_paused = true)]
async fn a_silent_client_whose_server_cannot_be_reached_is_closed() {
    let mut rig = Rig::dialing(true, Some(std::io::ErrorKind::ConnectionRefused)).await;
    rig.held.open.notify_one();
    ends(&mut rig.client).await;
    assert!(rig.heads().is_empty());
}
