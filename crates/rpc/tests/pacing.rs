//! When a `connection.watch` with a long window sends, over a server and the core's own bus.

use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::Duration;

use concord_api::{Control, ControlOptions, EventBus};
use concord_common::{
    ConnMeta, ConnRecord, CoreEvent, EventSink, Host, InboundInfo, InboundKind, Network,
};
use concord_engine::{Engine, EngineConfig, EventCapacities, HostProfile};
use concord_platform::NativePlatform;
use concord_rpc::Server;
use serde_json::{Value, json};
use tokio::time::{Instant, timeout};

mod support;
use support::MemoryChannel;

const WINDOW: Duration = Duration::from_secs(60);
const HALF: usize = 4;

struct Watch {
    channel: MemoryChannel,
    bus: Arc<EventBus>,
    sub: u64,
}

impl Watch {
    async fn open(credit: u32) -> Watch {
        let bus = EventBus::with_capacities(EventCapacities {
            connections: NonZeroUsize::new(HALF * 2).unwrap(),
            ..EventCapacities::default()
        });
        let engine = Engine::new(EngineConfig {
            sink: bus.clone(),
            host: HostProfile::native(),
            platform: Arc::new(NativePlatform::new()),
        });
        let control = Control::new(engine, bus.clone(), ControlOptions::default());
        let (channel, theirs) = MemoryChannel::pair(16);
        tokio::spawn(async move { Server::new(control).serve(theirs).await });
        let mut watch = Watch {
            channel,
            bus,
            sub: 0,
        };
        watch
            .call(
                "core.hello",
                json!({"protocol": {"min": 1, "max": 1}, "client": {"name": "t", "version": "0"}}),
            )
            .await;
        let window = u64::try_from(WINDOW.as_millis()).unwrap();
        let opened = watch
            .call(
                "connection.watch",
                json!({"counters": false, "credit": credit, "maxBatchMs": window}),
            )
            .await;
        watch.sub = opened["result"]["sub"].as_u64().expect("a subscription");
        watch
    }

    async fn call(&mut self, method: &str, params: Value) -> Value {
        let call = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
        assert!(self.channel.send(call.to_string().into_bytes()).await);
        serde_json::from_slice(&self.channel.recv().await.unwrap()).unwrap()
    }

    async fn credit(&self, n: u32) {
        let params = json!({"sub": self.sub, "n": n});
        let note = json!({"jsonrpc": "2.0", "method": "$/credit", "params": params});
        assert!(self.channel.send(note.to_string().into_bytes()).await);
        settle().await;
    }

    async fn connect(&self, count: usize) {
        for _ in 0..count {
            self.bus.publish(CoreEvent::Request(record()));
        }
        settle().await;
    }

    /// How many connections the next batch opens, and how long it took to come.
    async fn batch(&mut self) -> (usize, Duration) {
        let start = Instant::now();
        let bytes = timeout(WINDOW * 2, self.channel.recv())
            .await
            .expect("no batch came")
            .unwrap();
        let event: Value = serde_json::from_slice(&bytes).unwrap();
        let deltas = event["params"]["data"].as_array().expect("a batch");
        let opened = deltas
            .iter()
            .map(|delta| delta["opened"].as_array().map_or(0, Vec::len))
            .sum();
        (opened, start.elapsed())
    }

    async fn silent(&mut self) {
        let waited = timeout(WINDOW * 3, self.channel.recv()).await;
        assert!(waited.is_err(), "unexpected message: {waited:?}");
    }
}

async fn settle() {
    for _ in 0..20 {
        tokio::task::yield_now().await;
    }
}

fn record() -> Arc<ConnRecord> {
    let meta = ConnMeta {
        network: Network::Tcp,
        inbound: InboundInfo::new(InboundKind::Socks5),
        src: "127.0.0.1:1000".parse().unwrap(),
        dst_ip: None,
        dst_port: 443,
        host: Host::from("example.com"),
        sniff_host: Host::default(),
        dns_mode: None,
        uid: None,
        process: String::new(),
        process_path: String::new(),
        remote_destination: String::new(),
        src_geoip: None,
        dst_geoip: None,
        src_asn: String::new(),
        dst_asn: String::new(),
        rematch_name: String::new(),
        special_rules: String::new(),
        special_proxy: String::new(),
        dscp: 0,
    };
    Arc::new(ConnRecord::new(
        meta,
        Box::new([]),
        Box::new([]),
        Arc::from("MATCH"),
        Arc::from(""),
        true,
        0,
    ))
}

fn is_early(waited: Duration) -> bool {
    waited < Duration::from_secs(1)
}

#[tokio::test(start_paused = true)]
async fn a_half_full_queue_is_sent_before_the_window_is_over() {
    let mut watch = Watch::open(8).await;
    for _ in 0..3 {
        watch.connect(1).await;
        watch.connect(HALF).await;
        let (opened, waited) = watch.batch().await;
        assert_eq!(opened, HALF + 1);
        assert!(is_early(waited), "{waited:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn events_below_half_do_not_shorten_the_window() {
    let mut watch = Watch::open(8).await;
    let start = Instant::now();
    for _ in 1..HALF {
        watch.connect(1).await;
        tokio::time::sleep(WINDOW / 6).await;
    }
    let (opened, _) = watch.batch().await;
    assert_eq!(opened, HALF - 1);
    let waited = start.elapsed();
    assert!(waited >= WINDOW && is_early(waited - WINDOW), "{waited:?}");
}

#[tokio::test(start_paused = true)]
async fn a_credit_of_zero_sends_what_is_held_or_else_the_next_event() {
    let mut watch = Watch::open(8).await;
    watch.connect(1).await;
    watch.credit(0).await;
    let (opened, waited) = watch.batch().await;
    assert!(opened == 1 && is_early(waited), "{opened} {waited:?}");

    watch.credit(0).await;
    watch.credit(0).await;
    watch.silent().await;
    watch.connect(1).await;
    let (opened, waited) = watch.batch().await;
    assert!(opened == 1 && is_early(waited), "{opened} {waited:?}");

    watch.connect(1).await;
    let (_, waited) = watch.batch().await;
    assert!(waited >= WINDOW, "asked once more than it sent: {waited:?}");
}

#[tokio::test(start_paused = true)]
async fn without_credit_neither_a_half_full_queue_nor_a_credit_of_zero_sends() {
    let mut watch = Watch::open(0).await;
    watch.connect(HALF).await;
    watch.silent().await;
    watch.credit(0).await;
    watch.silent().await;
}

#[tokio::test(start_paused = true)]
async fn what_came_while_there_was_no_credit_shortens_one_window() {
    let mut watch = Watch::open(0).await;
    watch.connect(HALF).await;
    watch.credit(0).await;
    watch.credit(8).await;
    let (opened, waited) = watch.batch().await;
    assert!(opened == HALF && is_early(waited), "{opened} {waited:?}");

    watch.connect(1).await;
    let (opened, waited) = watch.batch().await;
    assert!(opened == 1 && waited >= WINDOW, "{opened} {waited:?}");
}
