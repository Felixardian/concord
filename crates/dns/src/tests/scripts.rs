use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use concord_common::scripts::{DnsScriptAnswer, RuleScriptRequest, ScriptHooks};
use concord_common::sync::lock;
use concord_common::{HostResolver, Initiator, IpVersion};
use concord_config::hosts::{HostEntry, HostValue, HostsConfig};
use hickory_proto::rr::RecordType;

use super::support::*;
use crate::Resolver;

pub(crate) struct Answers {
    pub(crate) runs: AtomicUsize,
    answer: DnsScriptAnswer,
    generation: AtomicU64,
}

#[async_trait]
impl ScriptHooks for Answers {
    async fn rule(&self, _name: &str, _request: &RuleScriptRequest) -> bool {
        false
    }

    async fn dns(&self, name: &str, _domain: &str) -> DnsScriptAnswer {
        assert_eq!(name, "pick");
        self.runs.fetch_add(1, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(50)).await;
        self.answer.clone()
    }

    fn generation(&self) -> u64 {
        self.generation.load(Ordering::SeqCst)
    }
}

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

pub(crate) fn scripted(upstream: &str, answer: DnsScriptAnswer) -> (Arc<Resolver>, Arc<Answers>) {
    let hooks = Arc::new(Answers {
        runs: AtomicUsize::new(0),
        answer,
        generation: AtomicU64::new(0),
    });
    let hosts = HostsConfig {
        entries: vec![HostEntry {
            domain: "+.picked.test".into(),
            value: HostValue::Script("pick".into()),
        }],
    };
    let mut deps = deps(&Arc::new(Sink::default()));
    deps.scripts = hooks.clone();
    let mut config = config(&[upstream.to_string()]);
    config.use_hosts = true;
    let resolver = Resolver::new(&config, &hosts, deps).unwrap();
    (resolver, hooks)
}

pub(crate) async fn v4(resolver: &Resolver, host: &str) -> Vec<IpAddr> {
    resolver
        .lookup(host, IpVersion::Ipv4, Initiator::App)
        .await
        .unwrap()
        .v4
}

#[tokio::test]
async fn a_script_s_addresses_answer_and_are_kept_for_their_ttl_with_one_run_for_concurrent_asks() {
    let upstream = serve_udp(answer_with(Ipv4Addr::new(10, 0, 0, 1)), Duration::ZERO).await;
    let answer = DnsScriptAnswer::Addresses {
        ips: vec![ip("192.0.2.7"), ip("2001:db8::7")],
        ttl: Some(Duration::from_secs(60)),
    };
    let (resolver, hooks) = scripted(&upstream.udp_url(), answer);
    let (one, two) = tokio::join!(
        v4(&resolver, "a.picked.test"),
        v4(&resolver, "a.picked.test")
    );
    assert_eq!((one, two), (vec![ip("192.0.2.7")], vec![ip("192.0.2.7")]));
    assert_eq!(v4(&resolver, "a.picked.test").await, vec![ip("192.0.2.7")]);
    assert_eq!(hooks.runs.load(Ordering::SeqCst), 1);
    let reply = parse(
        &resolver
            .handle_query(&query_bytes("a.picked.test", RecordType::A), Initiator::App)
            .await
            .unwrap(),
    );
    assert_eq!(crate::msg::answer_ips(&reply), vec![ip("192.0.2.7")]);
    assert_eq!(reply.answers.first().map(|record| record.ttl), Some(60));
    assert_eq!(upstream.hits(), 0);
}

#[tokio::test]
async fn an_unscripted_lookup_passes_a_script_entry_without_running_it() {
    let upstream = serve_udp(answer_with(Ipv4Addr::new(192, 0, 2, 1)), Duration::ZERO).await;
    let (resolver, hooks) = scripted(
        &upstream.udp_url(),
        DnsScriptAnswer::Addresses {
            ips: vec![ip("192.0.2.2")],
            ttl: None,
        },
    );
    let answer = resolver
        .unscripted()
        .lookup("a.picked.test", IpVersion::Ipv4, Initiator::App)
        .await
        .unwrap();
    assert_eq!(answer.v4, [ip("192.0.2.1")]);
    assert_eq!(hooks.runs.load(Ordering::SeqCst), 0);
    assert_eq!(v4(&resolver, "a.picked.test").await, [ip("192.0.2.2")]);
}

#[tokio::test]
async fn an_answer_without_a_ttl_is_asked_again() {
    let upstream = serve_udp(answer_with(Ipv4Addr::new(10, 0, 0, 1)), Duration::ZERO).await;
    let answer = DnsScriptAnswer::Addresses {
        ips: vec![ip("192.0.2.8")],
        ttl: None,
    };
    let (resolver, hooks) = scripted(&upstream.udp_url(), answer);
    v4(&resolver, "picked.test").await;
    v4(&resolver, "picked.test").await;
    assert_eq!(hooks.runs.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn a_script_leaving_the_domain_to_the_resolver_falls_through_to_the_nameservers() {
    let upstream = serve_udp(answer_with(Ipv4Addr::new(10, 0, 0, 1)), Duration::ZERO).await;
    let (resolver, hooks) = scripted(&upstream.udp_url(), DnsScriptAnswer::Resolve);
    assert_eq!(v4(&resolver, "picked.test").await, vec![ip("10.0.0.1")]);
    let reply = parse(
        &resolver
            .handle_query(&query_bytes("picked.test", RecordType::A), Initiator::App)
            .await
            .unwrap(),
    );
    assert_eq!(crate::msg::answer_ips(&reply), vec![ip("10.0.0.1")]);
    assert_eq!(hooks.runs.load(Ordering::SeqCst), 2);
    assert_eq!(v4(&resolver, "other.test").await, vec![ip("10.0.0.1")]);
    assert_eq!(hooks.runs.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn the_servers_a_script_names_answer_in_place_of_the_nameservers() {
    let upstream = serve_udp(answer_with(Ipv4Addr::new(10, 0, 0, 1)), Duration::ZERO).await;
    let named = serve_udp(answer_with(Ipv4Addr::new(10, 0, 0, 2)), Duration::ZERO).await;
    let servers: Vec<SocketAddr> = vec![named.addr];
    let (resolver, _) = scripted(&upstream.udp_url(), DnsScriptAnswer::Servers(servers));
    assert_eq!(v4(&resolver, "picked.test").await, vec![ip("10.0.0.2")]);
    let reply = parse(
        &resolver
            .handle_query(&query_bytes("picked.test", RecordType::A), Initiator::App)
            .await
            .unwrap(),
    );
    assert_eq!(crate::msg::answer_ips(&reply), vec![ip("10.0.0.2")]);
    assert_eq!(upstream.hits(), 0);
}

pub(crate) async fn ask_a(resolver: &Resolver, host: &str) -> hickory_proto::op::Message {
    parse(
        &resolver
            .handle_query(&query_bytes(host, RecordType::A), Initiator::App)
            .await
            .unwrap(),
    )
}

#[tokio::test]
async fn the_reply_of_a_script_s_servers_is_kept_for_its_ttl_until_the_scripts_change() {
    let upstream = serve_udp(answer_with(Ipv4Addr::new(10, 0, 0, 1)), Duration::ZERO).await;
    let named = serve_udp(answer_with(Ipv4Addr::new(10, 0, 0, 2)), Duration::ZERO).await;
    let (resolver, hooks) = scripted(
        &upstream.udp_url(),
        DnsScriptAnswer::Servers(vec![named.addr]),
    );
    ask_a(&resolver, "picked.test").await;
    let again = ask_a(&resolver, "Picked.test").await;
    assert_eq!(crate::msg::answer_ips(&again), vec![ip("10.0.0.2")]);
    assert!(again.answers.iter().all(|record| record.ttl <= 60));
    assert_eq!(v4(&resolver, "picked.test").await, vec![ip("10.0.0.2")]);
    assert_eq!((hooks.runs.load(Ordering::SeqCst), named.hits()), (1, 1));

    hooks.generation.store(1, Ordering::SeqCst);
    ask_a(&resolver, "picked.test").await;
    assert_eq!((hooks.runs.load(Ordering::SeqCst), named.hits()), (2, 2));
    assert_eq!(upstream.hits(), 0);
}

#[tokio::test]
async fn a_reply_with_no_ttl_to_keep_it_by_is_asked_again() {
    let upstream = serve_udp(answer_with(Ipv4Addr::new(10, 0, 0, 1)), Duration::ZERO).await;
    let zero: Handler = Arc::new(|req| {
        let query = req.queries.first()?;
        let mut resp = crate::msg::empty_answer(req);
        resp.answers.push(crate::msg::a_record(
            &query.name,
            0,
            Ipv4Addr::new(10, 0, 0, 3),
        ));
        Some(resp)
    });
    let named = serve_udp(zero, Duration::ZERO).await;
    let (resolver, hooks) = scripted(
        &upstream.udp_url(),
        DnsScriptAnswer::Servers(vec![named.addr]),
    );
    ask_a(&resolver, "picked.test").await;
    ask_a(&resolver, "picked.test").await;
    assert_eq!((hooks.runs.load(Ordering::SeqCst), named.hits()), (2, 2));
}

#[tokio::test]
async fn addresses_kept_from_a_script_go_when_the_scripts_change() {
    let upstream = serve_udp(answer_with(Ipv4Addr::new(10, 0, 0, 1)), Duration::ZERO).await;
    let answer = DnsScriptAnswer::Addresses {
        ips: vec![ip("192.0.2.9")],
        ttl: Some(Duration::from_secs(60)),
    };
    let (resolver, hooks) = scripted(&upstream.udp_url(), answer);
    v4(&resolver, "picked.test").await;
    hooks.generation.store(1, Ordering::SeqCst);
    v4(&resolver, "picked.test").await;
    assert_eq!(hooks.runs.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn what_a_script_gave_goes_with_the_dns_cache() {
    let upstream = serve_udp(answer_with(Ipv4Addr::new(10, 0, 0, 1)), Duration::ZERO).await;
    let named = serve_udp(answer_with(Ipv4Addr::new(10, 0, 0, 2)), Duration::ZERO).await;
    let addresses = DnsScriptAnswer::Addresses {
        ips: vec![ip("192.0.2.9")],
        ttl: Some(Duration::from_secs(60)),
    };
    for answer in [addresses, DnsScriptAnswer::Servers(vec![named.addr])] {
        let (resolver, hooks) = scripted(&upstream.udp_url(), answer);
        ask_a(&resolver, "picked.test").await;
        ask_a(&resolver, "picked.test").await;
        assert_eq!(hooks.runs.load(Ordering::SeqCst), 1);
        resolver.clear_cache();
        ask_a(&resolver, "picked.test").await;
        assert_eq!(hooks.runs.load(Ordering::SeqCst), 2);
        resolver.reset_connections_and_clear_cache();
        ask_a(&resolver, "picked.test").await;
        assert_eq!(hooks.runs.load(Ordering::SeqCst), 3);
    }
    assert_eq!(named.hits(), 3);
}

#[tokio::test]
async fn a_reply_a_script_s_servers_gave_across_a_reset_is_not_kept() {
    let upstream = serve_udp(answer_with(Ipv4Addr::new(10, 0, 0, 1)), Duration::ZERO).await;
    let named = serve_udp(
        answer_with(Ipv4Addr::new(10, 0, 0, 2)),
        Duration::from_millis(300),
    )
    .await;
    let (resolver, hooks) = scripted(
        &upstream.udp_url(),
        DnsScriptAnswer::Servers(vec![named.addr]),
    );
    let before = async {
        while named.hits() == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        resolver.reset_connections();
    };
    tokio::join!(ask_a(&resolver, "picked.test"), before);
    ask_a(&resolver, "picked.test").await;
    assert_eq!(hooks.runs.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn a_kept_answer_past_its_ttl_is_asked_again() {
    let upstream = serve_udp(answer_with(Ipv4Addr::new(10, 0, 0, 1)), Duration::ZERO).await;
    let answer = DnsScriptAnswer::Addresses {
        ips: vec![ip("192.0.2.9")],
        ttl: Some(Duration::from_millis(100)),
    };
    let (resolver, hooks) = scripted(&upstream.udp_url(), answer);
    v4(&resolver, "picked.test").await;
    v4(&resolver, "picked.test").await;
    assert_eq!(hooks.runs.load(Ordering::SeqCst), 1);
    tokio::time::sleep(Duration::from_millis(150)).await;
    v4(&resolver, "picked.test").await;
    assert_eq!(hooks.runs.load(Ordering::SeqCst), 2);
}

/// A kept answer's lookup with 5000 other domains kept, run by hand:
/// `cargo test -p concord-dns --release --lib kept_answer_lookup -- --ignored --nocapture`.
#[tokio::test]
#[ignore = "a measurement, run by hand"]
async fn kept_answer_lookup_time_among_5000_others() {
    let upstream = serve_udp(answer_with(Ipv4Addr::new(10, 0, 0, 1)), Duration::ZERO).await;
    let answer = DnsScriptAnswer::Addresses {
        ips: vec![ip("192.0.2.7")],
        ttl: Some(Duration::from_secs(600)),
    };
    let (resolver, _hooks) = scripted(&upstream.udp_url(), answer);
    let mut fill = tokio::task::JoinSet::new();
    for n in 0..5000 {
        let resolver = resolver.clone();
        fill.spawn(async move {
            let other = query_bytes(&format!("n{n}.picked.test"), RecordType::A);
            resolver.handle_query(&other, Initiator::App).await.unwrap();
        });
    }
    fill.join_all().await;
    let query = query_bytes("a.picked.test", RecordType::A);
    resolver.handle_query(&query, Initiator::App).await.unwrap();
    let mut times: Vec<f64> = Vec::new();
    for _ in 0..20_000 {
        let started = std::time::Instant::now();
        std::hint::black_box(resolver.handle_query(&query, Initiator::App).await.unwrap());
        times.push(started.elapsed().as_secs_f64() * 1e6);
    }
    times.sort_by(f64::total_cmp);
    println!(
        "MM-KEPT median {:.2} us, p90 {:.2} us",
        times[10_000], times[18_000]
    );
}

struct GatedScript {
    entered: tokio::sync::Notify,
    release: tokio::sync::Notify,
    stall_first: std::sync::atomic::AtomicBool,
    runs: AtomicUsize,
    answer: DnsScriptAnswer,
}

#[async_trait]
impl ScriptHooks for GatedScript {
    async fn rule(&self, _name: &str, _request: &RuleScriptRequest) -> bool {
        false
    }

    async fn dns(&self, _name: &str, _domain: &str) -> DnsScriptAnswer {
        self.runs.fetch_add(1, Ordering::SeqCst);
        if self.stall_first.swap(false, Ordering::SeqCst) {
            self.entered.notify_waiters();
            self.release.notified().await;
        }
        self.answer.clone()
    }

    fn generation(&self) -> u64 {
        0
    }
}

fn gated(upstream: &str) -> (Arc<Resolver>, Arc<GatedScript>) {
    let hooks = Arc::new(GatedScript {
        entered: tokio::sync::Notify::new(),
        release: tokio::sync::Notify::new(),
        stall_first: std::sync::atomic::AtomicBool::new(true),
        runs: AtomicUsize::new(0),
        answer: DnsScriptAnswer::Addresses {
            ips: vec![ip("192.0.2.42")],
            ttl: Some(Duration::from_secs(60)),
        },
    });
    let hosts = HostsConfig {
        entries: vec![HostEntry {
            domain: "+.picked.test".into(),
            value: HostValue::Script("pick".into()),
        }],
    };
    let mut deps = deps(&Arc::new(Sink::default()));
    deps.scripts = hooks.clone();
    let mut config = config(&[upstream.to_owned()]);
    config.use_hosts = true;
    (Resolver::new(&config, &hosts, deps).unwrap(), hooks)
}

#[tokio::test]
async fn a_lookup_after_a_reset_does_not_wait_on_a_run_from_before() {
    let upstream = serve_udp(answer_with(Ipv4Addr::new(10, 0, 0, 1)), Duration::ZERO).await;
    let (resolver, hooks) = gated(&upstream.udp_url());
    let entered = hooks.entered.notified();
    let stalled = tokio::spawn({
        let resolver = resolver.clone();
        async move { v4(&resolver, "run.picked.test").await }
    });
    entered.await;
    resolver.reset_connections();
    let after = tokio::time::timeout(Duration::from_secs(5), v4(&resolver, "run.picked.test"));
    let after = after.await.expect("joined the run from before the reset");
    assert_eq!(after, [ip("192.0.2.42")]);
    stalled.abort();
}

#[tokio::test]
async fn cancelling_a_running_script_releases_its_slot_and_allows_retry() {
    let upstream = serve_udp(answer_with(Ipv4Addr::new(10, 0, 0, 1)), Duration::ZERO).await;
    let (resolver, hooks) = gated(&upstream.udp_url());

    let entered = hooks.entered.notified();
    let cancelled = tokio::spawn({
        let resolver = resolver.clone();
        async move {
            let _ = resolver
                .lookup("cancel.picked.test", IpVersion::Ipv4, Initiator::App)
                .await;
        }
    });
    entered.await;
    assert_eq!(resolver.scripts.counts(), (1, 0, 0));

    cancelled.abort();
    let _ = cancelled.await;
    assert_eq!(
        resolver.scripts.counts(),
        (0, 0, 0),
        "aborted caller must release its Running slot"
    );

    assert_eq!(
        v4(&resolver, "cancel.picked.test").await,
        vec![ip("192.0.2.42")]
    );
    assert_eq!(hooks.runs.load(Ordering::SeqCst), 2);
    assert_eq!(resolver.scripts.counts(), (0, 1, 0));
}

#[tokio::test]
async fn scripted_answers_and_replies_are_bounded_at_4096_distinct_domains() {
    let upstream = serve_udp(answer_with(Ipv4Addr::new(10, 0, 0, 1)), Duration::ZERO).await;
    let answer = DnsScriptAnswer::Addresses {
        ips: vec![ip("192.0.2.55")],
        ttl: Some(Duration::from_secs(600)),
    };
    let hooks = Arc::new(GatedScript {
        entered: tokio::sync::Notify::new(),
        release: tokio::sync::Notify::new(),
        stall_first: std::sync::atomic::AtomicBool::new(false),
        runs: AtomicUsize::new(0),
        answer,
    });
    let hosts = HostsConfig {
        entries: vec![HostEntry {
            domain: "+.picked.test".into(),
            value: HostValue::Script("pick".into()),
        }],
    };
    let mut deps = deps(&Arc::new(Sink::default()));
    deps.scripts = hooks;
    let mut config = config(&[upstream.udp_url()]);
    config.use_hosts = true;
    let resolver = Resolver::new(&config, &hosts, deps).unwrap();

    let script: Arc<str> = Arc::from("pick");
    for n in 0..4200 {
        let host = format!("d{n}.picked.test");
        let _ = resolver.scripts.answer(&script, &host).await;
        let query = crate::msg::build_query(&host, RecordType::A).unwrap();
        let reply = answer_with(Ipv4Addr::new(10, 0, 0, 2))(&query).unwrap();
        resolver
            .scripts
            .keep_reply(&script, &host, resolver.scripts.era(), &reply);
    }
    let (running, answers, replies) = resolver.scripts.counts();
    assert_eq!(running, 0);
    assert_eq!(answers, 4096);
    assert_eq!(replies, 4096);
}

#[tokio::test]
async fn ordinary_script_selected_listener_still_receives_the_query() {
    let listener = serve_udp(answer_with(Ipv4Addr::new(198, 18, 0, 4)), Duration::ZERO).await;
    let main = serve_udp(answer_with(Ipv4Addr::new(192, 0, 2, 10)), Duration::ZERO).await;
    let hooks = Arc::new(Answers {
        runs: AtomicUsize::new(0),
        answer: DnsScriptAnswer::Servers(vec![listener.addr]),
        generation: AtomicU64::new(0),
    });
    let hosts = HostsConfig {
        entries: vec![HostEntry {
            domain: "picked.test".into(),
            value: HostValue::Script("pick".into()),
        }],
    };
    let mut deps = deps(&Arc::new(Sink::default()));
    deps.scripts = hooks.clone();
    let mut config = super::fake_ip_config(main.udp_url());
    config.use_hosts = true;
    let addr = listener.addr;
    let resolver = Resolver::replacing(
        &config,
        &hosts,
        deps,
        None,
        Some(Arc::new(move || Some(addr))),
    )
    .unwrap();
    assert_eq!(
        crate::msg::answer_ips(&ask_a(&resolver, "picked.test").await),
        [ip("198.18.0.4")]
    );
    assert_eq!(hooks.runs.load(Ordering::SeqCst), 1);
    assert_eq!(listener.hits(), 1);
    assert_eq!(main.hits(), 0);
}

/// A server that answers A with `ip`, or neither family when `ip` is `None`, and the types asked.
async fn noting(ip: Option<Ipv4Addr>) -> (Server, Arc<Mutex<BTreeSet<String>>>) {
    let asked = Arc::new(Mutex::new(BTreeSet::new()));
    let note = asked.clone();
    let handler: Handler = Arc::new(move |req| {
        let kind = req.queries.first()?.query_type.to_string();
        lock(&note).insert(kind);
        answer_with(ip?)(req)
    });
    (serve_udp(handler, Duration::ZERO).await, asked)
}

#[tokio::test]
async fn a_script_s_servers_are_asked_only_for_the_wanted_families() {
    let upstream = serve_udp(silent(), Duration::ZERO).await;
    for (version, ipv6, want) in [
        (IpVersion::Ipv4, true, &["A"][..]),
        (IpVersion::Ipv6, true, &["AAAA"][..]),
        (IpVersion::Dual, true, &["A", "AAAA"][..]),
        (IpVersion::Dual, false, &["A"][..]),
    ] {
        let (named, asked) = noting(Some(Ipv4Addr::new(10, 0, 0, 2))).await;
        let answer = DnsScriptAnswer::Servers(vec![named.addr]);
        let (resolver, _) = scripted(&upstream.udp_url(), answer);
        resolver.set_ipv6(ipv6);
        let _ = resolver
            .lookup("picked.test", version, Initiator::App)
            .await;
        let asked: Vec<String> = lock(&asked).iter().cloned().collect();
        assert_eq!(asked, want, "{version:?} with ipv6 {ipv6}");
    }
}

#[tokio::test]
async fn a_script_s_servers_are_asked_for_both_families_at_once() {
    let upstream = serve_udp(silent(), Duration::ZERO).await;
    let (named, asked) = noting(None).await;
    let answer = DnsScriptAnswer::Servers(vec![named.addr]);
    let (resolver, _) = scripted(&upstream.udp_url(), answer);
    let lookup = resolver.lookup("picked.test", IpVersion::Dual, Initiator::App);
    // Short of the deadline of the first question, which nothing answers.
    let both = tokio::time::timeout(Duration::from_secs(2), async {
        while lock(&asked).len() < 2 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    });
    tokio::select! {
        _ = lookup => panic!("nothing answers the lookup"),
        both = both => both.expect("the second family waited for the first"),
    }
}
