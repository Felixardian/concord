use std::time::Duration;

use concord_common::sync::lock;

use super::flow::FlowRef;
use super::tests::{
    A, B, TestCands, at, base, cands, dial_failed, key, names, penalty, state,
    take_site_name_lookups, take_summaries, tcp, udp,
};
use super::*;
use crate::TestUrl;
use crate::group::Members;
use crate::health::{History, NodeHealth, ProbeResult};

/// Two members, `a` with the faster tests, and what flows wait through each.
struct World {
    state: Arc<SmartState>,
    members: TestCands,
    now: Stamp,
}

impl World {
    fn new(delays: &[u16]) -> World {
        World {
            state: state(),
            members: cands(&names(&["a", "b", "c"])[..delays.len()], delays),
            now: base(),
        }
    }

    fn pick(&self, to: Traffic) -> usize {
        let view = self.members.view();
        self.state.pick(self.now, to, &view, None, true).0
    }

    fn a(&self) -> &Arc<str> {
        self.members.names().next().unwrap()
    }

    fn preview(&self, to: Traffic) -> usize {
        let view = self.members.view();
        self.state.pick(self.now, to, &view, None, false).0
    }

    fn flow(&self, node: usize, to: Traffic, ms: u64, run: impl FnOnce(&FlowRef<'_>)) {
        let id = self.state.flows.fetch_add(1, Ordering::Relaxed);
        let view = self.members.view();
        run(&FlowRef {
            id,
            node: view.name(node).unwrap(),
            site: to.site.unwrap(),
            network: to.network,
            handshake: true,
            dial: Some(Duration::from_millis(ms) / 2),
            upload_at: Some(self.now),
        });
    }

    /// A flow through `node` that waited `ms`, half of it for the connect.
    fn waited(&mut self, node: usize, to: Traffic, ms: u64) -> bool {
        let reply = Duration::from_millis(ms) / 2;
        let later = self.now.after(reply);
        let mut refresh = false;
        self.flow(node, to, ms, |flow| {
            self.state.flow_uploaded(flow, self.now);
            refresh = self.state.flow_answered(flow, later, Some(reply)).refresh;
        });
        self.now = later;
        refresh
    }

    fn visit(&mut self, to: Traffic, ms: impl Fn(usize) -> u64) -> usize {
        let node = self.pick(to);
        self.waited(node, to, ms(node));
        node
    }

    fn visits(&mut self, to: Traffic, times: usize, ms: impl Fn(usize) -> u64) -> Vec<usize> {
        (0..times).map(|_| self.visit(to, &ms)).collect()
    }

    /// Sites that `node` serves in `ms` each.
    fn settle(&mut self, node: usize, sites: usize, ms: u64) {
        for site in 0..sites {
            let to = tcp(Some(&format!("known{site}.org")));
            self.pick(to);
            self.waited(node, to, ms);
        }
    }
}

const X: &str = "x.org";
const NEW: Traffic = Traffic {
    network: Network::Tcp,
    site: None,
};

#[test]
fn a_site_leaves_after_two_waits_that_another_member_should_beat_and_then_stays() {
    let mut world = World::new(&[20, 60]);
    let on = world.visits(tcp(Some(X)), 8, |node| [600, 80][node]);
    assert_eq!(on, [A, A, B, B, B, B, B, B]);
    assert_eq!(world.pick(NEW), A, "one site does not speak for the member");
}

#[test]
fn one_slow_wait_between_usual_ones_moves_nothing() {
    let mut world = World::new(&[20, 60]);
    for ms in [40, 900, 40, 900, 40, 900] {
        assert_eq!(world.visit(tcp(Some(X)), |_| ms), A);
    }
}

#[test]
fn a_site_that_is_slow_everywhere_moves_once_and_moves_nothing_else() {
    let mut world = World::new(&[20, 60]);
    world.settle(A, 5, 40);
    let on = world.visits(tcp(Some(X)), 12, |_| 600);
    assert_eq!(on.iter().filter(|&&node| node == A).count(), 2);
    assert!(on.is_sorted());
    assert_eq!(world.pick(NEW), A);
    assert_eq!(world.visit(tcp(Some("known0.org")), |_| 40), A);
}

#[test]
fn trials_that_do_not_help_ask_more_of_the_next_one() {
    let mut world = World::new(&[20, 60]);
    world.settle(A, 9, 40);
    let mut tried = Vec::new();
    for site in ["1.org", "2.org", "3.org", "4.org"] {
        let on = world.visits(tcp(Some(site)), 4, |_| 600);
        tried.push(on.contains(&B));
        world.settle(A, 9, 40);
    }
    assert_eq!(tried, [true, true, false, false]);
    let on = world.visits(tcp(Some("5.org")), 4, |node| [900, 60][node]);
    assert_eq!(on, [A, A, B, B], "a clear gain is still taken");
}

#[test]
fn a_site_returns_to_a_member_it_knows_once_the_other_got_worse() {
    let mut world = World::new(&[20, 60]);
    world.settle(A, 5, 40);
    let x = tcp(Some(X));
    assert_eq!(world.visits(x, 4, |node| [300, 60][node]), [A, A, B, B]);
    let on = world.visits(x, 12, |node| [300, 2900][node]);
    assert_eq!(on, [B, B, A, A, A, A, A, A, A, A, A, A]);
}

#[test]
fn three_slow_sites_speak_for_the_member_and_two_do_not() {
    let mut world = World::new(&[20, 60]);
    for site in ["1.org", "2.org"] {
        world.visit(tcp(Some(site)), |_| 600);
        assert_eq!(world.pick(NEW), A);
    }
    let on = world.pick(tcp(Some("3.org")));
    assert!(
        world.waited(on, tcp(Some("3.org")), 600),
        "the picks are looked at again"
    );
    assert_eq!(world.pick(NEW), B);
}

#[test]
fn a_member_unused_for_an_hour_is_judged_by_its_tests_again() {
    let mut world = World::new(&[20, 60]);
    world.settle(A, 3, 600);
    assert_eq!(world.pick(NEW), B);
    let passed = [(world.members.names().next().unwrap().clone(), true)];
    world.now = at(world.now, SITE_TTL.as_secs() - 10);
    world.state.probe_round(world.now, &passed);
    assert_eq!(world.pick(NEW), B);
    world.now = at(world.now, 10);
    assert_eq!(world.pick(NEW), B, "a test has to pass first");
    assert!(world.state.probe_round(world.now, &passed).refresh);
    assert_eq!(world.pick(NEW), A);
    for site in ["1.org", "2.org", "3.org"] {
        assert_eq!(world.visit(tcp(Some(site)), |_| 600), A);
    }
    assert_eq!(world.pick(NEW), B);
}

#[test]
fn once_the_member_itself_slowed_a_single_slow_wait_moves_a_site() {
    let mut world = World::new(&[20, 60]);
    let sites = ["1.org", "2.org", "3.org", "4.org"].map(|site| tcp(Some(site)));
    for to in sites {
        world.visits(to, 2, |_| 40);
    }
    for to in &sites[..3] {
        assert_eq!(world.visit(*to, |_| 600), A);
    }
    assert_eq!(world.pick(sites[0]), B);
    assert_eq!(world.pick(sites[3]), A, "it has not waited longer yet");
}

#[test]
fn a_steady_member_leaves_the_choice_cached() {
    let mut world = World::new(&[20, 60]);
    world.settle(A, 10, 40);
    world.pick(NEW);
    take_summaries();
    for ms in [40, 42, 38, 41, 39, 43, 37] {
        world.settle(A, 10, ms);
    }
    assert_eq!(take_summaries(), 0);
}

#[test]
fn waits_over_a_full_window_outweigh_a_few_slow_tests() {
    let names = names(&["a", "b"]);
    let members = Members::for_test(&names, &[1.0, 1.0]);
    let url = TestUrl::new("http://probe.test/").unwrap();
    let health = [NodeHealth::default(), NodeHealth::default()];
    for round in 0..10 {
        for (health, delay) in health
            .iter()
            .zip([if round % 3 == 1 { 900 } else { 40 }, 60])
        {
            let result = ProbeResult::Completed {
                delay,
                matched: true,
            };
            health.record(History::Configured, &url, result);
        }
    }
    let view = CandidateView::from_health_within(&members, &health, &url, 0);
    let mut world = World::new(&[40, 60]);
    let pick = |world: &World| world.state.pick(world.now, NEW, &view, None, false).0;
    assert_eq!(pick(&world), B);
    world.settle(A, 9, 45);
    assert_eq!(pick(&world), B);
    world.settle(A, 10, 45);
    assert_eq!(pick(&world), A);
}

#[test]
fn an_expired_level_says_nothing_of_how_waits_compare_with_tests() {
    let now = base();
    let usual = wait::Usual {
        ms: 200.0,
        spread: 0.0,
    };
    let mut levels = [0; 2].map(|_| wait::Level::recalled(usual, now));
    let waited = |levels: &[wait::Level]| {
        let members = levels.iter().map(|level| (level, 100));
        wait::Scale::of(members).waited(100.0)
    };
    assert_eq!(waited(&levels), 200.0);
    assert!(levels[0].expire(at(now, SITE_TTL.as_secs())));
    assert_eq!(waited(&levels), 100.0);
}

#[test]
fn what_connections_waited_moves_no_datagrams() {
    let mut world = World::new(&[20, 60]);
    for site in ["1.org", "2.org", "3.org"] {
        world.visit(tcp(Some(site)), |_| 600);
    }
    assert_eq!(world.pick(NEW), B);
    assert_eq!(world.pick(udp(None)), A);
    assert_eq!(world.pick(udp(Some("other.org"))), A);
}

#[test]
fn a_site_stays_while_no_other_member_should_be_clearly_faster() {
    let mut world = World::new(&[200, 210]);
    let on = world.visits(tcp(Some(X)), 6, |_| 500);
    assert_eq!(on, [A; 6]);
}

#[test]
fn a_silent_datagram_site_leaves_its_member_and_tcp_stays() {
    let mut world = World::new(&[20, 60]);
    let (over_udp, over_tcp) = (udp(Some(X)), tcp(Some(X)));
    assert_eq!(world.visit(over_tcp, |_| 40), A);
    assert_eq!(world.pick(over_udp), A);
    world.flow(A, over_udp, 20, |flow| {
        world.state.flow_uploaded(flow, world.now);
    });
    world.now = world.now.after(NO_RESPONSE);
    let view = world.members.view();
    let actions = world.state.pick(world.now, NEW, &view, None, true).1;
    let token = actions.arbitrate.expect("the silent flow").token;
    world.state.arbitrated(world.now, token, true, true);
    assert_eq!(world.pick(over_udp), B);
    assert_eq!(world.pick(over_tcp), A);
    assert_eq!(penalty(&world.state, "a", world.now), 0.0);
}

#[test]
fn a_member_refusing_datagrams_loses_them_only() {
    let world = World::new(&[20, 60]);
    assert_eq!(world.pick(udp(Some(X))), A);
    let failed = Failed {
        kind: FailKind::Refused,
        elapsed: Duration::from_millis(100),
        cut: Cut::No,
    };
    world
        .state
        .dial_failed(world.now, world.a(), udp(Some(X)), failed, true);
    assert_eq!(world.pick(udp(Some(X))), B);
    assert_eq!(world.pick(udp(Some("other.org"))), B);
    assert_eq!(world.pick(tcp(Some("other.org"))), A);
}

#[test]
fn the_first_datagram_flow_to_a_site_leaves_where_its_connections_do() {
    let world = World::new(&[20, 60]);
    assert_eq!(world.pick(tcp(Some(X))), A);
    let elapsed = Duration::from_millis(40);
    dial_failed(
        &world.state,
        world.now,
        "a",
        Some(X),
        FailKind::TargetRefused,
        elapsed,
        true,
    );
    assert_eq!(world.pick(tcp(Some(X))), B);
    assert_eq!(world.pick(udp(Some(X))), B);
    assert_eq!(world.pick(udp(Some("other.org"))), A);
}

/// An attempt through `a` ran out of its shortened budget.
fn ran_out(world: &World, to: Traffic) {
    let failed = Failed {
        kind: FailKind::Timeout,
        elapsed: Duration::from_millis(240),
        cut: world.state.connect_budget("a", to.site, None).cut,
    };
    world
        .state
        .dial_failed(world.now, world.a(), to, failed, true);
}

fn connected(world: &World, to: Traffic) {
    let id = world.state.flows.fetch_add(1, Ordering::Relaxed);
    let site = to.site.map(|site| (site, id));
    let elapsed = Duration::from_millis(40);
    world
        .state
        .dial_succeeded(world.now, world.a(), site, elapsed);
}

fn short(world: &World, site: Option<&str>, tests: u16) -> f32 {
    let budget = world.state.connect_budget("a", site.map(key), Some(tests));
    assert_eq!(budget.full, RTO_FLOOR);
    (budget.short.unwrap().as_secs_f32() * 1000.0).round()
}

#[test]
fn an_attempt_gets_the_members_usual_time_doubled_by_each_that_ran_out() {
    let mut world = World::new(&[20, 60]);
    for (tests, full) in [(None, 1000), (Some(20), 1000), (Some(500), 1500)] {
        let full = Duration::from_millis(full);
        let unmeasured = Budget {
            full,
            ..Budget::default()
        };
        assert_eq!(world.state.connect_budget("a", None, tests), unmeasured);
    }
    connected(&world, NEW);
    assert_eq!(short(&world, None, 20), 240.0);
    assert_eq!(
        short(&world, None, 150),
        450.0,
        "its tests say it takes longer"
    );
    for doubled in [480.0, 960.0, 1000.0, 1000.0] {
        ran_out(&world, NEW);
        assert_eq!(short(&world, None, 20), doubled);
    }
    connected(&world, NEW);
    assert_eq!(short(&world, None, 20), 240.0);
    let failed = penalty(&world.state, "a", world.now);
    world.state.dial_cut(world.a());
    assert_eq!(short(&world, None, 20), 480.0, "by no fault of its own");
    assert_eq!(penalty(&world.state, "a", world.now), failed);
    connected(&world, NEW);
    world.pick(tcp(Some(X)));
    world.waited(A, tcp(Some(X)), 200);
    assert_eq!(short(&world, Some(X), 20), 600.0, "the site is far");
    assert_eq!(short(&world, Some("other.org"), 20), 240.0);
}

#[test]
fn a_member_that_takes_seconds_to_connect_gets_them() {
    let world = World::new(&[20, 60]);
    let slow = Duration::from_secs(4);
    world.state.dial_succeeded(world.now, world.a(), None, slow);
    let budget = world.state.connect_budget("a", None, None);
    assert_eq!(budget.short, Some(budget.full));
    assert!(budget.full > slow);
}

#[test]
fn a_site_leaves_a_member_only_after_two_shortened_attempts_in_a_row() {
    let world = World::new(&[20, 60]);
    let x = tcp(Some(X));
    connected(&world, NEW);
    assert_eq!(world.pick(x), A);
    ran_out(&world, x);
    assert_eq!(world.pick(x), A);
    connected(&world, x);
    ran_out(&world, x);
    assert_eq!(world.pick(x), A);
    ran_out(&world, x);
    assert_eq!(world.pick(x), B);
}

#[test]
fn the_first_shortened_attempt_to_run_out_does_not_count_toward_an_ejection() {
    let ejected_after = |cuts: &[Cut]| {
        let world = World::new(&[20, 60]);
        world.pick(NEW);
        for &cut in cuts {
            let failed = Failed {
                kind: FailKind::Timeout,
                elapsed: Duration::from_millis(240),
                cut,
            };
            let state = &world.state;
            state.dial_failed(world.now, world.a(), NEW, failed, true);
            assert!(penalty(&world.state, "a", world.now) > 0.0);
        }
        let book = lock(&world.state.book);
        book.tcp.nodes["a"].ejected(world.now)
    };
    assert!(!ejected_after(&[Cut::First; 8]));
    assert!(!ejected_after(&[
        Cut::First,
        Cut::Again,
        Cut::Again,
        Cut::Again,
        Cut::No
    ]));
    assert!(ejected_after(&[Cut::Again; 5]));
}

#[test]
fn another_network_starts_over_and_the_same_one_forgets_only_what_failed() {
    for stays in [false, true] {
        let mut world = World::new(&[20, 60]);
        for site in ["1.org", "2.org", X] {
            world.visits(tcp(Some(site)), 3, |node| [600, 80][node]);
        }
        assert_eq!(world.pick(NEW), B);
        dial_failed(
            &world.state,
            world.now,
            "b",
            None,
            FailKind::Timeout,
            Duration::from_secs(5),
            true,
        );
        assert_eq!(world.pick(NEW), A);
        world.state.reset_network(stays);
        assert_eq!(penalty(&world.state, "b", world.now), 0.0);
        let expected = if stays { B } else { A };
        assert_eq!(world.pick(NEW), expected);
        assert_eq!(world.pick(tcp(Some(X))), expected);
    }
}

#[test]
fn a_member_replaced_by_another_of_its_name_starts_from_its_level_and_ignores_the_old_flows() {
    let mut world = World::new(&[20, 60]);
    world.settle(A, 10, 40);
    let replaced = cands(&names(&["a", "b"]), &[20, 60]);
    let x = tcp(Some(X));
    world.flow(A, x, 900, |late| {
        let view = replaced.view();
        let now = world.now;
        assert_eq!(world.state.pick(now, x, &view, None, true).0, A);
        world.state.flow_uploaded(late, now);
        world
            .state
            .flow_answered(late, now, Some(Duration::from_millis(900)));
    });
    world.members = replaced;
    let waited = |world: &World| {
        let book = lock(&world.state.book);
        book.tcp.sites.get(key(X)).unwrap().has_waited()
    };
    assert!(!waited(&world));
    for site in ["1.org", "2.org", "3.org"] {
        assert_eq!(world.pick(NEW), A);
        world.pick(tcp(Some(site)));
        world.waited(A, tcp(Some(site)), 600);
    }
    assert_eq!(
        world.pick(NEW),
        B,
        "three sites, not most of the ten before"
    );
}

#[test]
fn a_flow_from_before_a_network_change_teaches_and_blames_nothing() {
    let world = World::new(&[20, 60]);
    let x = tcp(Some(X));
    world.pick(x);
    world.flow(A, x, 20, |flow| {
        world.state.reset_network(false);
        world.pick(x);
        world.state.flow_uploaded(flow, world.now);
        let late = world.now.after(NO_RESPONSE);
        let view = world.members.view();
        let actions = world.state.pick(late, NEW, &view, None, true).1;
        assert_eq!(actions.arbitrate, None);
        world.state.flow_answered(flow, late, Some(NO_RESPONSE));
        let book = lock(&world.state.book);
        assert!(!book.tcp.sites.get(key(X)).unwrap().has_waited());
        assert!(book.tcp.nodes.values().all(|node| node.level.is_none()));
    });
}

#[test]
fn a_late_reply_does_not_clear_the_member_that_has_the_name_now() {
    for replaced in [false, true] {
        let world = World::new(&[20, 60]);
        let next = cands(&names(&["a", "b"]), &[20, 60]);
        let x = tcp(Some(X));
        world.pick(x);
        world.flow(A, x, 20, |flow| {
            if replaced {
                world.state.pick(world.now, x, &next.view(), None, true);
            } else {
                world.state.reset_network(false);
                world.pick(x);
            }
            let (kind, elapsed) = (FailKind::Timeout, Duration::from_secs(5));
            dial_failed(&world.state, world.now, "a", None, kind, elapsed, true);
            let before = penalty(&world.state, "a", world.now);
            assert!(before > 0.0);
            world.state.flow_answered(flow, world.now, None);
            assert_eq!(penalty(&world.state, "a", world.now), before);
        });
    }
}

#[test]
fn a_late_dial_result_says_nothing_of_the_member_that_has_the_name_now() {
    let world = World::new(&[20, 60]);
    let old = world.a().clone();
    let next = cands(&names(&["a", "b"]), &[20, 60]);
    world.state.pick(world.now, NEW, &next.view(), None, true);
    let second = Duration::from_secs(1);
    let failed = Failed {
        kind: FailKind::Refused,
        elapsed: second,
        cut: Cut::First,
    };
    let fail = |node: &Arc<str>, sure| {
        let state = &world.state;
        state.dial_failed(world.now, node, NEW, failed, sure)
    };
    fail(&old, true);
    world.state.dial_succeeded(world.now, &old, None, second);
    assert_eq!(penalty(&world.state, "a", world.now), 0.0);
    let budget = world.state.connect_budget("a", None, None);
    assert_eq!(budget, Budget::default());
    let own = next.names().next().unwrap();
    world
        .state
        .dial_succeeded(world.now, own, None, second / 10);
    let budget = world.state.connect_budget("a", None, None);
    world.state.dial_cut(&old);
    assert_eq!(world.state.connect_budget("a", None, None), budget);
    fail(own, true);
    assert!(penalty(&world.state, "a", world.now) > 0.0);
}

#[test]
fn warm_picks_reuse_one_summary_until_a_member_turns_out_slower() {
    let list: Vec<Arc<str>> = (0..3000).map(|i| Arc::from(format!("n{i}"))).collect();
    let mut delays = vec![60; list.len()];
    delays[A] = 20;
    let mut world = World::new(&[20, 60]);
    world.members = cands(&list, &delays);
    take_summaries();
    assert_eq!(world.visit(tcp(Some(X)), |_| 40), A);
    assert_eq!(take_summaries(), 1);
    take_row_allocs();
    take_align_scans();
    take_site_name_lookups();
    world.now = at(world.now, 1);
    for i in 1..=SITE_LIMIT {
        assert_eq!(world.preview(tcp(Some(X))), A);
        assert_eq!(world.visit(tcp(Some(X)), |_| 40), A);
        assert_eq!(world.pick(tcp(Some(&format!("s{i}.org")))), A);
    }
    assert_eq!(take_summaries(), 0);
    assert_eq!(take_row_allocs(), 0);
    assert_eq!(take_align_scans(), 0);
    assert_eq!(take_site_name_lookups(), 0);
    assert_eq!(world.state.book_sites(), SITE_LIMIT);
    for site in ["1.org", "2.org", "3.org"] {
        world.pick(tcp(Some(site)));
        world.waited(A, tcp(Some(site)), 900);
    }
    assert_eq!(world.pick(tcp(Some("fresh.org"))), B);
    assert_eq!(world.pick(tcp(Some("later.org"))), B);
    assert_eq!(take_summaries(), 1);
}

#[test]
fn the_memory_of_a_site_and_of_a_member_is_bounded() {
    let mut world = World::new(&[20, 60]);
    let list: Vec<Arc<str>> = (0..9).map(|i| Arc::from(format!("n{i}"))).collect();
    world.members = cands(&list, &[20; 9]);
    let x = tcp(Some(X));
    world.pick(x);
    for node in 0..list.len() {
        world.waited(node, x, 100);
    }
    let book = lock(&world.state.book);
    let site = book.tcp.sites.get(key(X)).unwrap();
    assert_eq!(site.waits().len(), 4);
    assert!(
        site.wait("n0").is_some(),
        "the member that carries the site"
    );
    let (each, waits) = (size_of::<site::Site>(), size_of::<wait::Wait>());
    let (node, level) = (size_of::<node::NodeState>(), size_of::<wait::Level>());
    assert!(each + 4 * waits <= 320);
    assert!(node + level <= 512);
}
