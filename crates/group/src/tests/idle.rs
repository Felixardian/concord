use concord_common::session_slot::SessionSlot;
use concord_common::{IdleConnections, Underlay};
use concord_config::proxy::ProxyDef;
use tokio::sync::Semaphore;

use super::*;
use crate::health::History;

/// What a session's server grants and does; `dials` counts the sessions made.
struct Server {
    streams: usize,
    closes: bool,
    dials: AtomicUsize,
}

struct Session(Arc<Semaphore>);

/// A node whose streams share one session that ends with its last holder.
struct SessionNode {
    info: OutboundInfo,
    via: String,
    session: SessionSlot<Session>,
    server: Arc<Server>,
}

#[async_trait]
impl Outbound for SessionNode {
    fn info(&self) -> &OutboundInfo {
        &self.info
    }

    fn underlay(&self) -> Underlay<'_> {
        match (self.via.as_str(), self.info.kind) {
            ("", _) => Underlay::Own,
            (via, OutboundKind::Tailscale) => Underlay::Policy(via),
            (via, _) => Underlay::Dialer(via),
        }
    }

    fn idle(&self) -> Option<&dyn IdleConnections> {
        Some(&self.session)
    }

    async fn connect(&self, cx: &DialCx<'_>, _: &Address) -> io::Result<BoxStream> {
        let dial = async |_: &DialCx<'_>| {
            self.server.dials.fetch_add(1, Ordering::SeqCst);
            let streams = Semaphore::new(self.server.streams);
            Ok(Arc::new(Session(Arc::new(streams))))
        };
        let session = self.session.offer(cx, |_| true, dial, drop).await?;
        let stream = session.0.clone().acquire_owned().await.unwrap();
        let (client, mut server) = tokio::io::duplex(4096);
        let closes = self.server.closes;
        tokio::spawn(async move {
            let _using = (session, stream);
            let mut seen = Vec::new();
            while !matches!(server.read_buf(&mut seen).await, Ok(0) | Err(_)) {
                if !seen.ends_with(b"\r\n\r\n") {
                    continue;
                }
                seen.clear();
                let close = if closes { "Connection: close\r\n" } else { "" };
                let reply = format!("HTTP/1.1 204 X\r\n{close}\r\n");
                if server.write_all(reply.as_bytes()).await.is_err() || closes {
                    return;
                }
            }
        });
        Ok(Box::new(client))
    }

    async fn associate(&self, _: &DialCx<'_>, _: &Address) -> io::Result<Arc<dyn PacketSession>> {
        Err(io::ErrorKind::Unsupported.into())
    }
}

struct SessionFactory {
    fake: FakeFactory,
    server: Arc<Server>,
}

impl NodeFactory for SessionFactory {
    fn builtin(&self, which: Builtin) -> Arc<dyn Outbound> {
        self.fake.builtin(which)
    }

    fn build_def(&self, def: &ProxyDef) -> Result<Arc<dyn Outbound>, ConfigError> {
        let info = self.fake.build_def(def)?.info().clone();
        let kind = match def.name.as_str() {
            "tailnet" => OutboundKind::Tailscale,
            _ => info.kind,
        };
        Ok(Arc::new(SessionNode {
            info: OutboundInfo { kind, ..info },
            via: def.common.dialer_proxy.clone(),
            session: SessionSlot::default(),
            server: self.server.clone(),
        }))
    }

    fn build_map(
        &self,
        map: &Map<String, Value>,
        parsed: &mut dyn FnMut(&mut ProxyDef),
    ) -> Result<Arc<dyn Outbound>, ConfigError> {
        self.fake.build_map(map, parsed)
    }
}

fn rig(yaml: &str, streams: usize, closes: bool) -> (Rig, Arc<Server>) {
    let server = Arc::new(Server {
        streams,
        closes,
        dials: AtomicUsize::new(0),
    });
    let served = server.clone();
    let rig = Rig::with_factory(yaml, move |book| {
        Arc::new(SessionFactory {
            fake: FakeFactory { book },
            server: served,
        })
    });
    (rig, server)
}

fn is_open(rig: &Rig, name: &str) -> bool {
    let Some(crate::Node::Leaf(leaf)) = rig.out.node(name) else {
        panic!("{name} is no node");
    };
    leaf.outbound().idle().unwrap().hold().is_some()
}

/// Tests every node, then says which still have a session once all is quiet.
async fn kept(rig: &Rig, names: &[&'static str]) -> Vec<&'static str> {
    for name in names {
        assert!(rig.test(name).await > 0, "{name}");
    }
    tokio::time::sleep(Duration::from_millis(1)).await;
    let open = names.iter().filter(|name| is_open(rig, name));
    open.copied().collect()
}

const NODE: &str = "  - {name: a, type: direct}\n";

#[tokio::test(start_paused = true)]
async fn a_delay_test_dials_an_unkept_node_once_though_its_server_closes_each_stream() {
    let (rig, server) = rig(&format!("proxies:\n{NODE}"), 100, true);
    assert!(rig.test("a").await > 0);
    assert_eq!(server.dials.load(Ordering::SeqCst), 1);
    tokio::time::sleep(Duration::from_millis(1)).await;
    assert!(!is_open(&rig, "a"), "the test left its session open");
}

#[tokio::test(start_paused = true)]
async fn a_delay_test_needs_no_second_stream_at_a_time() {
    let (rig, server) = rig(&format!("proxies:\n{NODE}"), 1, false);
    assert!(rig.test("a").await > 0, "the test waited for a stream");
    assert_eq!(server.dials.load(Ordering::SeqCst), 1);
}

#[tokio::test(start_paused = true)]
async fn only_the_nodes_traffic_reaches_now_stay_open() {
    let (rig, _) = rig(
        "proxies:
  - {name: a, type: direct, dialer-proxy: hops}
  - {name: b, type: direct}
  - {name: c, type: direct}
  - {name: d, type: direct}
  - {name: hop, type: direct}
  - {name: spare, type: direct}
  - {name: tailnet, type: direct, dialer-proxy: carrier}
  - {name: carrier, type: direct}
proxy-groups:
  - {name: hops, type: select, proxies: [hop, spare]}
  - {name: inner, type: select, proxies: [a, b]}
  - {name: outer, type: select, proxies: [inner, c]}
  - {name: spread, type: load-balance, proxies: [c, d]}
",
        100,
        false,
    );
    let all = ["a", "b", "c", "d", "hop", "spare", "tailnet", "carrier"];
    assert!(
        kept(&rig, &all).await.is_empty(),
        "nothing refers to a node"
    );
    rig.out.refer_to(["outer"]);
    assert_eq!(kept(&rig, &all).await, ["a", "hop"]);
    rig.out.refer_to(["outer", "spread"]);
    assert_eq!(kept(&rig, &all).await, ["a", "c", "d", "hop"]);
    rig.out.select("inner", "b").await.unwrap();
    rig.out.refer_to(["outer", "tailnet", "unknown"]);
    assert_eq!(kept(&rig, &all).await, ["b", "tailnet", "carrier"]);
    rig.out.refer_to([]);
    assert!(kept(&rig, &all).await.is_empty());
}

async fn stream_to(rig: &Rig, name: &str) -> BoxStream {
    let Some(crate::Node::Leaf(leaf)) = rig.out.node(name) else {
        panic!("{name} is no node");
    };
    let env = rig.out.env();
    let cx = DialCx::new(&env, Initiator::Other, None);
    let stream = leaf.outbound().connect(&cx, &Address::new("x", 80)).await;
    stream.unwrap()
}

async fn ends(stream: BoxStream) {
    drop(stream);
    tokio::time::sleep(Duration::from_millis(1)).await;
}

const TWO: &str = "proxies:\n  - {name: a, type: direct}\n  - {name: b, type: direct}\n";

#[tokio::test(start_paused = true)]
async fn closing_the_idle_spares_what_is_in_use_and_keeps_no_other_node() {
    let (rig, server) = rig(TWO, 100, false);
    rig.out.refer_to(["a"]);
    assert_eq!(kept(&rig, &["a"]).await, ["a"]);
    rig.out.close_idle();
    assert!(!is_open(&rig, "a"), "nothing used it");

    let (used, other) = (stream_to(&rig, "a").await, stream_to(&rig, "b").await);
    assert_eq!(server.dials.load(Ordering::SeqCst), 3);
    rig.out.close_idle();
    assert!(is_open(&rig, "a"), "closed under a stream");
    ends(used).await;
    assert!(is_open(&rig, "a"), "no longer kept");
    ends(other).await;
    assert!(!is_open(&rig, "b"), "a node nothing refers to is kept");
}

#[tokio::test(start_paused = true)]
async fn closing_the_idle_while_the_pick_moves_keeps_only_the_last_pick() {
    let (rig, _) = rig(TWO, 100, false);
    let streams = [stream_to(&rig, "a").await, stream_to(&rig, "b").await];
    let out = &rig.out;
    std::thread::scope(|threads| {
        threads.spawn(|| (0..2000).for_each(|_| out.close_idle()));
        threads.spawn(|| {
            for _ in 0..1000 {
                out.refer_to(["a"]);
                out.refer_to(["b"]);
            }
        });
    });
    for stream in streams {
        ends(stream).await;
    }
    assert!(!is_open(&rig, "a"));
    assert!(is_open(&rig, "b"));
}

#[tokio::test(start_paused = true)]
async fn a_pick_that_moves_to_a_node_of_the_same_name_moves_the_route() {
    let rig = Rig::new(&format!(
        "proxy-providers:
  p: {{type: inline, payload: [{{name: hk, type: direct}}]}}
  q: {{type: inline, payload: [{{name: hk, type: direct}}]}}
proxy-groups:
  - {{name: u, type: url-test, use: [p, q], url: '{TEST_URL}', interval: 0}}
"
    ));
    let group = rig.out.group("u").unwrap();
    let members = group.members();
    let [first, second] = &group.listed(&members)[..] else {
        panic!("two members");
    };
    let measured = |node: &crate::Node, delay| {
        let health = node.health();
        health.record(History::Configured, &key(TEST_URL), completed(delay));
    };
    measured(first, 100);
    measured(second, 900);
    rig.out.refresh_picks();
    let before = rig.moved.count();
    rig.out.refresh_picks();
    assert_eq!(rig.moved.count(), before, "nothing changed");
    measured(first, 900);
    measured(second, 100);
    rig.out.refresh_picks();
    assert_eq!(rig.moved.count(), before + 1);
}
