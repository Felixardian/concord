use super::*;
use crate::FlowEnd;
use crate::health::History;
use tokio::time::advance;

fn group(options: &str) -> Rig {
    let rig = Rig::new(&format!(
        "proxies:
  - {{name: a, type: direct}}
  - {{name: b, type: direct}}
  - {{name: c, type: direct}}
proxy-groups:
  - {{name: s, type: smart, proxies: [a, b, c], url: '{TEST_URL}'{options}}}"
    ));
    probes(&rig, [20, 60, 100]);
    rig
}

fn probes(rig: &Rig, delays: [u16; 3]) {
    for (name, delay) in ["a", "b", "c"].into_iter().zip(delays) {
        rig.out.node(name).unwrap().health().record(
            History::Configured,
            &key(TEST_URL),
            completed(delay),
        );
    }
}

fn route(rig: &Rig, site: &str) -> Box<[Arc<str>]> {
    let Resolved::Route(Route { chain, .. }) =
        rig.out.resolve("s", &Rig::flow(site), None, Touch::Yes)
    else {
        panic!("no route");
    };
    chain
}

fn preview(rig: &Rig, site: &str) -> String {
    rig.out.group("s").unwrap().now(&Rig::flow(site))
}

fn tap(rig: &Rig, chain: &[Arc<str>], site: &str) -> crate::SmartFlow {
    let flow = rig.out.smart_flow(chain, rig.traffic(site)).unwrap();
    rig.out
        .smart_dial_succeeded(chain, Some(&flow), Duration::from_millis(5));
    flow.with_handshake(true)
}

/// A connection to `site` that connects in 5 ms and gets its reply after the rest of `ms`.
async fn visit(rig: &Rig, site: &str, ms: u64) -> String {
    let chain = route(rig, site);
    let flow = tap(rig, &chain, site);
    flow.on_upload();
    advance(Duration::from_millis(ms - 5)).await;
    flow.on_download();
    flow.finish(FlowEnd {
        download: 1,
        remote_first: None,
        cancelled: false,
        remote_failed: None,
    });
    chain[0].to_string()
}

#[tokio::test(start_paused = true)]
async fn a_slow_connect_and_a_slow_reply_count_as_one_wait() {
    let rig = group("");
    for site in ["x.org", "y.org"] {
        for _ in 0..2 {
            let chain = route(&rig, site);
            assert_eq!(&*chain[0], "a");
            let flow = rig.out.smart_flow(&chain, rig.traffic(site)).unwrap();
            let flow = flow.with_handshake(true);
            let connect = if site == "x.org" { 100 } else { 50 };
            rig.out
                .smart_dial_succeeded(&chain, Some(&flow), Duration::from_millis(connect));
            flow.on_upload();
            advance(Duration::from_millis(100)).await;
            flow.on_download();
        }
    }
    assert_eq!(preview(&rig, "x.org"), "b", "200 ms is over 3 * 60");
    assert_eq!(preview(&rig, "y.org"), "a", "150 ms is not");
}

#[tokio::test(start_paused = true)]
async fn only_a_measured_tls_first_byte_counts_regardless_of_transfer_size() {
    let rig = group("");
    visit(&rig, "x.org", 50).await;
    for (tls, upload, download, bytes) in [
        (true, true, true, 1),
        (true, true, true, 1_000_000),
        (true, false, true, 100),
        (true, true, false, 100),
        (false, true, true, 1_000_000),
        (true, true, false, 0),
    ] {
        for _ in 0..2 {
            let chain = route(&rig, "x.org");
            let tap = tap(&rig, &chain, "x.org").with_handshake(tls);
            if upload {
                tap.on_upload();
            }
            let slow_transfer = tls && upload && download;
            advance(Duration::from_millis(if slow_transfer { 50 } else { 900 })).await;
            if download {
                tap.on_download();
            }
            if slow_transfer {
                advance(Duration::from_millis(if bytes == 1 { 200 } else { 8000 })).await;
                tap.on_download();
            }
            tap.finish(FlowEnd {
                download: bytes,
                remote_first: None,
                cancelled: bytes == 0,
                remote_failed: None,
            });
            assert_eq!(rig.leaf_at("s", "x.org"), "a");
        }
    }
    for _ in 0..2 {
        visit(&rig, "x.org", 900).await;
    }
    assert_eq!(rig.leaf_at("s", "x.org"), "b");
}

#[tokio::test(start_paused = true)]
async fn an_override_wins_even_when_the_site_and_default_would_leave_it() {
    let rig = group("");
    for site in ["x.org", "y.org", "z.org"] {
        for _ in 0..2 {
            assert_eq!(visit(&rig, site, 600).await, "a");
        }
    }
    rig.out.select("s", "a").await.unwrap();
    assert_eq!(rig.leaf_at("s", "x.org"), "a");
    assert_eq!(rig.leaf_at("s", "fresh.org"), "a");
    assert_eq!(rig.out.smart_due(), None);
    rig.out.select("s", "").await.unwrap();
    assert_eq!(rig.leaf_at("s", "x.org"), "b");
    assert_eq!(rig.leaf_at("s", "fresh.org"), "b");
}

#[tokio::test(start_paused = true)]
async fn the_tolerance_and_the_priority_apply_to_waits_too() {
    for (options, ms, on) in [
        ("", 190, "b"),
        (", tolerance: 140", 190, "a"),
        (", tolerance: 140", 210, "b"),
        (", policy-priority: '^a$:2'", 190, "a"),
        (", policy-priority: '^a$:2'", 380, "b"),
    ] {
        let rig = group(options);
        for _ in 0..2 {
            assert_eq!(visit(&rig, "x.org", ms).await, "a");
        }
        assert_eq!(preview(&rig, "x.org"), on, "{options} {ms}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_preview_moves_nothing_and_a_member_without_a_test_is_no_alternative() {
    let rig = group("");
    for _ in 0..2 {
        visit(&rig, "x.org", 900).await;
    }
    for _ in 0..3 {
        assert_eq!(preview(&rig, "x.org"), "b");
    }
    // Were the site on `b` already, it would stay there.
    probes(&rig, [20, 60, 10]);
    assert_eq!(rig.leaf_at("s", "x.org"), "c");

    let unknown = Rig::new(
        "proxies: [{name: a, type: direct}, {name: b, type: direct}]
proxy-groups: [{name: s, type: smart, proxies: [a, b]}]",
    );
    for _ in 0..3 {
        assert_eq!(visit(&unknown, "x.org", 600).await, "a");
    }
    assert_eq!(unknown.leaf_at("s", "x.org"), "a");
}

#[tokio::test(start_paused = true)]
async fn a_redial_tries_first_what_served_the_site_well() {
    let rig = group("");
    let refused = io::Error::from(concord_common::CoreError::TargetRefused("refused".into()));
    let (on_a, on_b) = (
        [Arc::from("a"), Arc::from("s")],
        [Arc::from("b"), Arc::from("s")],
    );
    let elapsed = Duration::from_millis(1);
    visit(&rig, "x.org", 40).await;
    rig.smart_failed(&on_a, Some("x.org"), &refused, elapsed, true);
    assert_eq!(visit(&rig, "x.org", 900).await, "b");
    rig.smart_failed(&on_b, Some("x.org"), &refused, elapsed, true);
    assert_eq!(visit(&rig, "x.org", 90).await, "c");
    let retry = |site: &str| {
        let tried = [Arc::from("a")];
        let next = rig
            .out
            .smart_retry(&on_a, &Rig::flow(site), None, &tried)
            .unwrap();
        next.1.to_string()
    };
    assert_eq!(retry("other.org"), "b");
    assert_eq!(retry("x.org"), "c");
}

#[tokio::test(start_paused = true)]
async fn http3_has_its_own_sites_and_other_datagrams_use_the_default() {
    let rig = group("");
    let mut quic = Rig::flow("x.org");
    quic.network = Network::Udp;
    let mut call = quic.clone();
    call.dst = Address::Domain("x.org".into(), 3478);
    let on = |flow: &FlowMeta| {
        let Resolved::Route(Route { chain, .. }) = rig.out.resolve("s", flow, None, Touch::Yes)
        else {
            panic!("no route");
        };
        chain
    };
    let chain = on(&quic);
    assert_eq!(&*chain[0], "a");
    let traffic = rig.out.smart_traffic(&quic, None);
    let refused = io::Error::from(concord_common::CoreError::TargetRefused("refused".into()));
    let failure = crate::DialFailure {
        err: &refused,
        elapsed: Duration::from_millis(1),
        cut: crate::Cut::No,
        corroborated: true,
    };
    rig.out
        .smart_dial_failed(rig.out.network_epoch(), &chain, traffic, &failure);
    assert_eq!(&*on(&quic)[0], "b");
    assert_eq!(&*on(&call)[0], "a");
    assert_eq!(rig.leaf_at("s", "x.org"), "a");
    let call = rig.out.smart_traffic(&call, None);
    assert!(rig.out.smart_flow(&chain, call).is_none());
}

#[tokio::test(start_paused = true)]
async fn namesakes_in_two_providers_do_not_disable_learning_on_other_members() {
    let rig = Rig::new(&format!(
        "proxy-providers:
  east:
    type: inline
    payload: [{{name: a, type: direct}}, {{name: shared, type: direct}}]
  west:
    type: inline
    payload: [{{name: b, type: direct}}, {{name: shared, type: direct}}]
proxy-groups:
  - {{name: s, type: smart, use: [east, west], url: '{TEST_URL}'}}"
    ));
    let members = rig.out.group("s").unwrap().members();
    assert_eq!(members.nodes().len(), 4);
    assert!(!members.has_unique_names());
    for (node, ms) in members.nodes().iter().zip([20, 230, 60, 240]) {
        node.health()
            .record(History::Configured, &key(TEST_URL), completed(ms));
    }
    for _ in 0..2 {
        assert_eq!(visit(&rig, "x.org", 900).await, "a");
    }
    assert_eq!(rig.leaf_at("s", "x.org"), "b");
    for (node, ms) in members.nodes().iter().zip([120, 10, 60, 200]) {
        for _ in 0..10 {
            node.health()
                .record(History::Configured, &key(TEST_URL), completed(ms));
        }
    }
    for _ in 0..3 {
        assert_eq!(visit(&rig, "pair.org", 900).await, "shared");
    }
}
