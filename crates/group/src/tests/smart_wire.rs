use std::sync::atomic::Ordering;

use concord_common::CoreError;

use super::*;
use crate::FlowEnd;

fn config() -> String {
    format!(
        "proxies:
  - {{name: a, type: direct}}
  - {{name: b, type: direct}}
  - {{name: c, type: direct}}
proxy-groups:
  - {{name: s, type: smart, proxies: [a, b, c], url: '{TEST_URL}'}}
  - {{name: o, type: select, proxies: [s]}}
"
    )
}

fn chain(names: &[&str]) -> Vec<Arc<str>> {
    names.iter().map(|name| Arc::from(*name)).collect()
}

async fn delays(rig: &Rig, values: &[(&str, u64)]) {
    for (name, millis) in values {
        rig.book.get(name).set_delay(*millis);
        rig.test(name).await;
    }
}

fn budget(rig: &Rig, on: &[Arc<str>], tried: &[Arc<str>]) -> Option<Duration> {
    let flow = Rig::flow("example.com");
    if !rig.out.smart_has_more(on, &flow, None, tried) {
        return None;
    }
    rig.out.smart_budget(on, rig.traffic("example.com"))?.short
}

fn target_refused() -> io::Error {
    CoreError::TargetRefused("the target said no".into()).into()
}

fn timed_out() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "i/o timeout")
}

#[tokio::test(start_paused = true)]
async fn a_site_stays_on_its_node_when_probes_later_favour_another() {
    let rig = Rig::new(&config());
    assert_eq!(rig.leaf_at("s", "one.org"), "a");
    assert_eq!(rig.leaf_at("s", "two.org"), "a");
    delays(&rig, &[("a", 200), ("b", 20), ("c", 100)]).await;
    assert_eq!(rig.leaf_at("s", "one.org"), "a");
    assert_eq!(rig.leaf_at("s", "two.org"), "a");
    assert_eq!(rig.leaf_at("s", "three.org"), "b");
}

#[tokio::test(start_paused = true)]
async fn a_refusing_target_moves_only_its_site() {
    let rig = Rig::new(&config());
    assert_eq!(rig.leaf_at("s", "one.org"), "a");
    assert_eq!(rig.leaf_at("s", "two.org"), "a");
    rig.smart_failed(
        &chain(&["a", "s"]),
        Some("one.org"),
        &target_refused(),
        Duration::from_millis(40),
        false,
    );
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_ne!(rig.leaf_at("s", "one.org"), "a");
    assert_eq!(rig.leaf_at("s", "two.org"), "a");
    assert_eq!(rig.leaf_at("s", "three.org"), "a");
}

#[tokio::test(start_paused = true)]
async fn five_corroborated_timeouts_in_a_row_eject_the_node() {
    let rig = Rig::new(&config());
    assert_eq!(rig.leaf_at("s", "one.org"), "a");
    for _ in 0..4 {
        rig.smart_failed(
            &chain(&["a", "s"]),
            None,
            &timed_out(),
            Duration::from_secs(5),
            true,
        );
    }
    assert_eq!(rig.leaf_at("s", "two.org"), "a");
    rig.smart_failed(
        &chain(&["a", "s"]),
        None,
        &timed_out(),
        Duration::from_secs(5),
        true,
    );
    assert_ne!(rig.leaf_at("s", "three.org"), "a");
    assert_ne!(rig.leaf_at("s", "one.org"), "a");
}

#[tokio::test(start_paused = true)]
async fn refusals_behind_another_address_failure_are_booked_without_a_test() {
    let rig = Rig::new(&config());
    assert_eq!(rig.leaf_at("s", "one.org"), "a");
    let joined = io::Error::new(
        io::ErrorKind::NetworkUnreachable,
        concord_common::Joined(vec![
            io::Error::from(io::ErrorKind::NetworkUnreachable),
            refused_by_the_system(),
        ]),
    );
    let fail = || {
        rig.smart_failed(
            &chain(&["a", "s"]),
            None,
            &joined,
            Duration::from_millis(3),
            false,
        );
    };
    fail();
    tokio::time::sleep(Duration::from_secs(1)).await;
    for name in ["a", "b", "c"] {
        assert_eq!(
            rig.book.get(name).requests.load(Ordering::SeqCst),
            0,
            "{name} was tested"
        );
    }
    for _ in 0..4 {
        fail();
    }
    assert_ne!(rig.leaf_at("s", "two.org"), "a");
}

#[tokio::test(start_paused = true)]
async fn a_dial_error_that_says_nothing_about_the_node_counts_for_nothing() {
    let rig = Rig::new(&config());
    assert_eq!(rig.leaf_at("s", "one.org"), "a");
    let ignored = [
        io::Error::from(CoreError::UdpUnsupported("a".into())),
        io::Error::from(CoreError::Loopback("a".into())),
        io::Error::from(CoreError::DialerLoop("a".into())),
        io::Error::from(CoreError::Rejected("a".into())),
        io::Error::from(CoreError::FdPressure),
    ];
    for err in &ignored {
        for _ in 0..6 {
            rig.smart_failed(&chain(&["a", "s"]), None, err, Duration::from_secs(5), true);
        }
    }
    assert_eq!(rig.leaf_at("s", "two.org"), "a");
}

#[tokio::test(start_paused = true)]
async fn a_tls_flow_the_remote_closed_first_without_a_byte_demotes_the_node_for_its_site() {
    let rig = Rig::new(&config());
    assert_eq!(rig.leaf_at("s", "one.org"), "a");
    assert_eq!(rig.leaf_at("s", "two.org"), "a");
    let site = rig.traffic("one.org");
    let flow = rig
        .out
        .smart_flow(&rig.dialed(&["a", "s"]), site)
        .expect("the chain has a smart group")
        .with_handshake(true);
    flow.on_upload();
    flow.finish(FlowEnd {
        download: 0,
        remote_first: Some(true),
        cancelled: false,
        remote_failed: None,
    });
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_ne!(rig.leaf_at("s", "one.org"), "a");
    assert_eq!(rig.leaf_at("s", "two.org"), "a");
}

#[tokio::test(start_paused = true)]
async fn a_flow_that_got_its_bytes_demotes_nothing() {
    let rig = Rig::new(&config());
    assert_eq!(rig.leaf_at("s", "one.org"), "a");
    let site = rig.traffic("one.org");
    let flow = rig
        .out
        .smart_flow(&rig.dialed(&["a", "s"]), site)
        .expect("the chain has a smart group")
        .with_handshake(true);
    flow.on_upload();
    flow.on_download();
    flow.finish(FlowEnd {
        download: 100,
        remote_first: Some(true),
        cancelled: false,
        remote_failed: None,
    });
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(rig.leaf_at("s", "one.org"), "a");
    assert!(rig.out.smart_flow(&chain(&["a", "DIRECT"]), site).is_none());
}

#[tokio::test(start_paused = true)]
async fn a_network_change_makes_the_next_pick_of_a_site_start_fresh() {
    let rig = Rig::new(&config());
    assert_eq!(rig.leaf_at("s", "one.org"), "a");
    delays(&rig, &[("a", 200), ("b", 20)]).await;
    assert_eq!(rig.leaf_at("s", "one.org"), "a");
    let before = rig.book.get("c").connects.load(Ordering::SeqCst);
    rig.out.network_changed(None);
    assert_eq!(rig.leaf_at("s", "one.org"), "b");
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(rig.book.get("c").connects.load(Ordering::SeqCst) > before);
}

#[tokio::test(start_paused = true)]
async fn a_redial_skips_what_was_tried_and_keeps_the_outer_part_of_the_chain() {
    let rig = Rig::new(&config());
    delays(&rig, &[("a", 50), ("b", 20), ("c", 100)]).await;
    let Resolved::Route(Route { chain: first, .. }) = rig.resolve("o") else {
        panic!("o does not resolve to a route");
    };
    assert_eq!(
        first.iter().map(|name| &**name).collect::<Vec<_>>(),
        ["b", "s", "o"]
    );
    let meta = Rig::flow("example.com");
    let member = rig
        .out
        .smart_member(&first)
        .expect("a smart group is on the chain");
    assert_eq!(&*member, "b");

    let (resolved, chosen) = rig
        .out
        .smart_retry(&first, &meta, None, std::slice::from_ref(&member))
        .expect("two members are left");
    let Route {
        leaf,
        chain: retried,
        provider_chain,
        ..
    } = resolved;
    assert_eq!(&*chosen, "a");
    assert_eq!(&*leaf.info().name, "a");
    assert_eq!(
        retried.iter().map(|name| &**name).collect::<Vec<_>>(),
        ["a", "s", "o"]
    );
    assert_eq!(provider_chain.len(), retried.len());

    let (_, next) = rig
        .out
        .smart_retry(&first, &meta, None, &[member.clone(), chosen])
        .expect("one member is left");
    assert_eq!(&*next, "c");
    let all = chain(&["a", "b", "c"]);
    assert!(rig.out.smart_retry(&first, &meta, None, &all).is_none());
    assert!(
        rig.out
            .smart_retry(&chain(&["a", "DIRECT"]), &meta, None, &[])
            .is_none()
    );
}

#[tokio::test(start_paused = true)]
async fn a_redial_budget_waits_for_a_connect_sample_and_follows_it() {
    let rig = Rig::new(&config());
    let on_a = rig.dialed(&["a", "s"]);
    let tried = chain(&["a"]);
    assert_eq!(budget(&rig, &on_a, &tried), None);
    assert_eq!(budget(&rig, &chain(&["a", "DIRECT"]), &tried), None);
    rig.out
        .smart_dial_succeeded(&on_a, None, Duration::from_millis(200));
    let short = budget(&rig, &on_a, &tried).expect("a sample exists");
    assert_eq!((short.as_secs_f32() * 1000.0).round(), 600.0);
    for _ in 0..3 {
        rig.out
            .smart_dial_succeeded(&on_a, None, Duration::from_secs(4));
    }
    let slow = budget(&rig, &on_a, &tried).expect("a sample exists");
    assert!(slow > Duration::from_secs(4), "{slow:?}");
    assert_eq!(budget(&rig, &chain(&["b", "s"]), &chain(&["b"])), None);
}

#[tokio::test(start_paused = true)]
async fn the_last_member_left_and_a_pinned_group_get_no_budget() {
    let rig = Rig::new(&config());
    let on_a = rig.dialed(&["a", "s"]);
    rig.out
        .smart_dial_succeeded(&on_a, None, Duration::from_millis(200));
    assert!(budget(&rig, &on_a, &chain(&["a", "b"])).is_some());
    assert_eq!(
        budget(&rig, &on_a, &chain(&["c", "b", "a"])),
        None,
        "every member was tried"
    );
    rig.out.select("s", "a").await.unwrap();
    assert_eq!(rig.out.selection("s"), "a");
    assert_eq!(budget(&rig, &on_a, &chain(&["a"])), None);
}

#[tokio::test(start_paused = true)]
async fn an_ejected_member_left_untried_does_not_cut_an_attempt_short() {
    let rig = Rig::new(&config());
    let on_a = rig.dialed(&["a", "s"]);
    rig.out
        .smart_dial_succeeded(&on_a, None, Duration::from_millis(200));
    for _ in 0..5 {
        rig.smart_failed(
            &chain(&["b", "s"]),
            None,
            &timed_out(),
            Duration::from_secs(5),
            true,
        );
    }
    assert!(budget(&rig, &on_a, &chain(&["a", "b"])).is_some());
    assert_eq!(
        budget(&rig, &on_a, &chain(&["a", "c"])),
        None,
        "only the ejected b is left"
    );
    let meta = Rig::flow("example.com");
    let (_, member) = rig
        .out
        .smart_retry(&on_a, &meta, None, &chain(&["a", "c"]))
        .expect("an ejected member is still a redial's last resort");
    assert_eq!(&*member, "b");
}

#[tokio::test(start_paused = true)]
async fn a_pinned_smart_group_does_not_redial() {
    let rig = Rig::new(&config());
    rig.out.select("s", "b").await.unwrap();
    assert_eq!(rig.out.selection("s"), "b");
    let first = chain(&["b", "s", "o"]);
    let meta = Rig::flow("example.com");
    assert!(
        rig.out
            .smart_retry(&first, &meta, None, &chain(&["b"]))
            .is_none()
    );
    rig.out.shared.selections.set("s", "gone");
    assert!(
        rig.out
            .smart_retry(&first, &meta, None, &chain(&["b"]))
            .is_some(),
        "a selection of a proxy that is no longer a member pins nothing"
    );
}

#[test]
fn only_node_level_failures_are_worth_a_redial() {
    assert!(Outbounds::smart_retryable(&timed_out()));
    assert!(Outbounds::smart_retryable(&io::Error::from(
        io::ErrorKind::ConnectionRefused
    )));
    assert!(Outbounds::smart_retryable(&io::Error::from(
        io::ErrorKind::ConnectionReset
    )));
    assert!(!Outbounds::smart_retryable(&target_refused()));
    assert!(!Outbounds::smart_retryable(&io::Error::from(
        CoreError::UdpUnsupported("a".into())
    )));
    assert!(!Outbounds::smart_retryable(&io::Error::from(
        CoreError::Rejected("a".into())
    )));
    assert!(!Outbounds::smart_retryable(&io::Error::from(
        CoreError::FdPressure
    )));
    let wrapped = |core: CoreError| concord_common::error::context(core.into(), "ws handshake");
    assert!(!Outbounds::smart_retryable(&wrapped(CoreError::Rejected(
        "a".into()
    ))));
    assert!(!Outbounds::smart_retryable(&wrapped(
        CoreError::BarredNode("a".into())
    )));
}

#[test]
fn a_refused_target_lets_a_dial_go_back_and_a_failure_of_this_device_does_not() {
    assert!(Outbounds::smart_returnable(&timed_out()));
    assert!(Outbounds::smart_returnable(&target_refused()));
    for core in [
        CoreError::FdPressure,
        CoreError::Rejected("a".into()),
        CoreError::BarredNode("a".into()),
    ] {
        assert!(!Outbounds::smart_returnable(&core.into()));
    }
}

#[test]
fn a_site_is_the_registrable_domain_or_the_address_and_of_udp_only_what_http3_uses() {
    let memory = crate::SmartMemory::default();
    let key = |flow: &FlowMeta, host| memory.site_key(flow, host);
    let example = key(&Rig::flow("example.com"), None);
    assert!(example.is_some());
    assert_eq!(key(&Rig::flow("a.b.example.com"), None), example);
    assert_ne!(key(&Rig::flow("example.org"), None), example);
    assert_eq!(key(&Rig::flow("co.uk"), None), None);

    let mut by_ip = Rig::flow("example.com");
    by_ip.dst = Address::Socket(SocketAddr::from(([9, 9, 9, 9], 443)));
    assert_eq!(key(&by_ip, None), key(&Rig::flow("9.9.9.9"), None));
    assert_eq!(key(&by_ip, Some("www.example.com")), example);

    let mut udp = by_ip;
    udp.network = Network::Udp;
    assert_eq!(key(&udp, Some("www.example.com")), example);
    udp.dst = Address::Socket(SocketAddr::from(([9, 9, 9, 9], 3478)));
    assert_eq!(key(&udp, Some("www.example.com")), None);
}

#[tokio::test(start_paused = true)]
async fn has_smart_sees_a_smart_group_outside_the_leaf_only() {
    let rig = Rig::new(&config());
    assert!(rig.out.has_smart(&chain(&["a", "s"])));
    assert!(rig.out.has_smart(&chain(&["a", "s", "o"])));
    assert!(!rig.out.has_smart(&chain(&["a", "o"])));
    assert!(!rig.out.has_smart(&chain(&["s"])));
}

#[tokio::test(start_paused = true)]
async fn a_test_round_begun_before_a_network_change_books_nothing() {
    let rig = Rig::new(&config());
    assert_eq!(rig.leaf_at("s", "one.org"), "a");
    let [a, b, c] = ["a", "b", "c"].map(|name| rig.out.node(name).unwrap());
    let results = [(&a, false), (&b, true), (&c, true)];
    let before = rig.out.shared.network.current();
    rig.out.network_changed(None);
    tokio::time::sleep(Duration::from_secs(1)).await;
    for _ in 0..5 {
        rig.out.feed_smart(&key(TEST_URL), &results, before);
    }
    assert_eq!(rig.leaf_at("s", "two.org"), "a");
    let now = rig.out.shared.network.current();
    for _ in 0..5 {
        rig.out.feed_smart(&key(TEST_URL), &results, now);
    }
    assert_ne!(rig.leaf_at("s", "three.org"), "a");
}

#[tokio::test(start_paused = true)]
async fn a_provider_round_keeps_a_namesakes_failure_out_of_a_smart_group() {
    let rig = Rig::new(&format!(
        "proxy-providers:
  a:
    type: inline
    health-check: {{enable: true, url: '{TEST_URL}'}}
    payload: [{{name: n, type: direct}}]
  b:
    type: inline
    health-check: {{enable: true, url: '{TEST_URL}'}}
    payload: [{{name: n, type: direct}}]
proxy-groups:
  - {{name: s, type: smart, use: [b]}}
"
    ));
    let group = rig.out.group("s").unwrap();
    let state = group.smart().unwrap().state();
    rig.book.get("n").fail.store(true, Ordering::SeqCst);
    rig.out.provider("a").unwrap().health_check(&rig.out).await;
    assert_eq!(state.held().0, 0);
    rig.out.provider("b").unwrap().health_check(&rig.out).await;
    assert_eq!(state.held().0, 1);
}

#[tokio::test(start_paused = true)]
async fn a_failed_test_of_a_member_moves_the_group_off_it() {
    let rig = Rig::new(&config());
    delays(&rig, &[("a", 100), ("b", 200), ("c", 300)]).await;
    let group = rig.out.group("s").unwrap();
    let flow = Rig::flow("example.com");
    assert_eq!(group.now(&flow), "a");
    rig.book.get("a").fail.store(true, Ordering::SeqCst);
    rig.test("a").await;
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert_eq!(group.now(&flow), "b");
    assert_eq!(rig.leaf_at("s", "new.org"), "b");
}

/// Another config of the same home.
fn next(rig: &Rig, yaml: &str) -> Rig {
    Rig::with(&profile(yaml), Arc::new(SelectionStore::new()), Some(rig))
}

fn refuse(rig: &Rig, site: &str) -> String {
    let from = rig.leaf_at("s", site);
    rig.smart_failed(
        &chain(&[&from, "s"]),
        Some(site),
        &target_refused(),
        Duration::from_millis(40),
        true,
    );
    let to = rig.leaf_at("s", site);
    assert_ne!(from, to);
    to
}

#[tokio::test(start_paused = true)]
async fn a_replaced_config_files_what_it_learned_under_the_network_it_was_on() {
    let old = Rig::new(&config());
    old.out.begin_network(Some("home"));
    let moved = refuse(&old, "one.org");
    let new = next(&old, &config());
    new.out.network_changed(Some("office"));
    new.out.begin_network(Some("home"));

    let file = old.out.sync_smart(&[]).expect("something was learned");
    new.out.sync_smart(&file);
    assert_eq!(new.leaf_at("s", "one.org"), "a", "it is in the office");
    let back = next(&old, &config());
    back.out.begin_network(Some("home"));
    back.out.sync_smart(&file);
    assert_eq!(back.leaf_at("s", "one.org"), moved);
}

#[tokio::test(start_paused = true)]
async fn a_network_that_cannot_be_told_from_others_is_not_filed_and_never_the_same_one() {
    let rig = Rig::new(&config());
    rig.out.begin_network(None);
    refuse(&rig, "one.org");
    let empty = rig.out.sync_smart(&[]).unwrap();
    assert_eq!(rig.out.sync_smart(&empty), None);
    rig.out.network_changed(None);
    assert_eq!(rig.out.sync_smart(&empty), None);
    assert_eq!(rig.leaf_at("s", "one.org"), "a");
}

#[tokio::test(start_paused = true)]
async fn what_is_left_behind_is_filed_even_when_the_network_moves_on_at_once() {
    let rig = Rig::new(&config());
    rig.out.begin_network(Some("home"));
    let moved = refuse(&rig, "one.org");
    for network in [Some("office"), None, Some("train")] {
        rig.out.network_changed(network);
    }
    let file = rig.out.sync_smart(&[]).unwrap();
    rig.out.network_changed(Some("home"));
    rig.out.sync_smart(&file);
    assert_eq!(rig.leaf_at("s", "one.org"), moved);
}

#[tokio::test]
async fn members_of_a_provider_that_loads_after_the_file_was_read_find_their_sites() {
    let yaml = format!(
        "proxies: [{{name: own, type: direct}}]
proxy-providers:
  p: {{type: file, path: p.yaml}}
proxy-groups:
  - {{name: s, type: smart, proxies: [own], use: [p], url: '{TEST_URL}'}}
"
    );
    let load = async |rig: &Rig| {
        let list = "proxies: [{name: a, type: direct}]";
        let provider = rig.out.provider("p").unwrap();
        provider.side_load(list.as_bytes()).await.unwrap();
    };
    let first = Rig::new(&yaml);
    first.out.begin_network(Some("home"));
    load(&first).await;
    assert_eq!(refuse(&first, "one.org"), "a");
    let file = first.out.sync_smart(&[]).unwrap();

    let second = next(&first, &yaml);
    second.out.begin_network(Some("home"));
    second.out.sync_smart(&file);
    assert_eq!(second.leaf_at("s", "one.org"), "own");
    assert_eq!(second.out.sync_smart(&file), None, "the file stands");
    load(&second).await;
    assert_eq!(second.leaf_at("s", "one.org"), "a");
}

#[tokio::test(start_paused = true)]
async fn the_members_health_is_read_once_each() {
    let rig = Rig::new(&config());
    delays(&rig, &[("a", 200), ("b", 20), ("c", 100)]).await;
    crate::health::take_lock_calls();
    rig.leaf_at("s", "one.org");
    assert_eq!(crate::health::take_lock_calls(), 3);
}

#[tokio::test(start_paused = true)]
async fn a_redial_can_go_back_to_a_member_unless_the_group_is_pinned() {
    let rig = Rig::new(&config());
    let meta = Rig::flow("example.com");
    let on_c = chain(&["c", "s", "o"]);
    let back = |member: &str| rig.out.smart_return(&on_c, &meta, None, member);
    let (Route { chain, .. }, member) = back("a").unwrap();
    assert_eq!(&*member, "a");
    assert_eq!(
        chain.iter().map(|name| &**name).collect::<Vec<_>>(),
        ["a", "s", "o"]
    );
    assert!(back("gone").is_none());
    rig.out.select("s", "b").await.unwrap();
    assert!(back("a").is_none());
}
