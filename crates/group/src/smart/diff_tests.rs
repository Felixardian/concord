use std::sync::Arc;
use std::time::Duration;

use concord_common::sync::lock;

use super::flow::FlowRef;
use super::tests::{SALT, TestCands, at, base, cands, eject, names, settings, tcp, timeout, udp};
use super::*;

#[test]
fn lazy_penalty_skips_exp2_for_healthy_unscored_and_ejected_nodes() {
    let total = 3000usize;
    let list: Vec<Arc<str>> = (0..total).map(|i| Arc::from(format!("n{i}"))).collect();
    let mut delays: Vec<Option<u16>> = (0..total).map(|i| Some(100 + (i % 50) as u16)).collect();
    let factors = vec![1.0; total];
    let members = crate::group::Members::for_test(&list, &factors);
    let state = SmartState::new(settings(), SALT);
    let t0 = base();

    let view = CandidateView::from_delays(&members, &delays);
    let _ = state.pick(t0, tcp(None), &view, None, true);
    let _ = take_exp2_calls();

    let t1 = at(t0, 10);
    let _ = state.pick(t1, tcp(Some("example.com")), &view, None, true);
    assert_eq!(take_exp2_calls(), 0);

    for name in &list[..7] {
        timeout(&state, t1, name, true);
    }
    for name in &list[10..60] {
        eject(&state, t1, name);
    }
    for i in 100..200 {
        timeout(&state, t1, &list[i], true);
        delays[i] = None;
    }

    let view = CandidateView::from_delays(&members, &delays);
    let _ = take_exp2_calls();
    let _ = state.pick(t1, tcp(None), &view, None, true);
    assert_eq!(take_exp2_calls(), 0);

    let t2 = at(t1, 15);
    let _ = take_exp2_calls();
    let _ = state.pick(t2, tcp(None), &view, None, true);
    assert_eq!(take_exp2_calls(), 7);
}

/// `SplitMix64`.
struct Draws(u64);

impl Draws {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let x = (self.0 ^ (self.0 >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        let x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        x ^ (x >> 31)
    }

    fn below(&mut self, limit: usize) -> usize {
        (self.next() % limit as u64) as usize
    }

    fn of<T: Copy>(&mut self, list: &[T]) -> T {
        list[self.below(list.len())]
    }
}

/// A side drops its shortcuts whenever a member joins it.
fn forget_shortcuts(side: &mut book::Side) {
    if let Some((name, state)) = side.nodes.pop() {
        *side.node_mut(&name, base()) = state;
    }
}

/// The same events into two states, one of which forgets every shortcut before each pick.
struct Twins {
    warm: Arc<SmartState>,
    cold: Arc<SmartState>,
}

impl Twins {
    fn new(settings: Settings) -> Twins {
        Twins {
            warm: SmartState::new(settings, SALT),
            cold: SmartState::new(settings, SALT),
        }
    }

    fn both<T: PartialEq + std::fmt::Debug>(
        &self,
        what: &str,
        run: impl Fn(&Arc<SmartState>) -> T,
    ) -> T {
        {
            let mut book = lock(&self.cold.book);
            forget_shortcuts(&mut book.tcp);
            forget_shortcuts(&mut book.udp);
        }
        let (warm, cold) = (run(&self.warm), run(&self.cold));
        assert_eq!(warm, cold, "{what}");
        warm
    }

    fn flow(&self, now: Stamp, node: &Arc<str>, to: Traffic, ms: [u64; 2], ends: usize) {
        let Some(site) = to.site else {
            return;
        };
        let [dial, reply] = ms.map(Duration::from_millis);
        self.both("a flow", |state| {
            let id = state.flows.fetch_add(1, Ordering::Relaxed);
            let flow = FlowRef {
                id,
                node,
                site,
                network: to.network,
                handshake: true,
                dial: Some(dial),
                upload_at: Some(now),
            };
            if to.network == Network::Tcp {
                state.dial_succeeded(now, node, Some((site, id)), dial);
            }
            state.flow_uploaded(&flow, now);
            let later = now.after(reply);
            match ends {
                0 => Actions::default(),
                1 => state.flow_ended(
                    &flow,
                    later,
                    false,
                    &FlowEnd {
                        download: 0,
                        remote_first: Some(true),
                        cancelled: false,
                        remote_failed: None,
                    },
                ),
                _ => state.flow_answered(&flow, later, Some(reply)),
            }
        });
    }
}

#[test]
fn a_pick_with_its_shortcuts_matches_one_that_reads_everything_again() {
    let lists = [
        names(&["a", "b", "c", "d", "e", "f"]),
        names(&["f", "b", "a", "c"]),
        names(&["a", "b", "a", "c", "b"]),
    ];
    let hosts: Vec<String> = (0..12).map(|i| format!("s{i}.org")).collect();
    for seed in 1..=6 {
        let mut draws = Draws(seed);
        let twins = Twins::new(Settings {
            tolerance_ms: draws.of(&[0, 20]),
            max_failed: 3,
            ..settings()
        });
        let mut now = base();
        let mut members: Option<TestCands> = None;
        let mut list = &lists[0];
        for step in 0..3000 {
            now = now.after(Duration::from_millis(
                draws.of(&[0, 5, 900, 20_000, 400_000]),
            ));
            if step % 40 == 0 || members.is_none() {
                list = &lists[draws.below(lists.len())];
                let delays: Vec<_> = list
                    .iter()
                    .map(|_| draws.of(&[None, Some(20), Some(21), Some(60), Some(300)]))
                    .collect();
                let factors: Vec<_> = list.iter().map(|_| draws.of(&[1.0, 1.0, 2.0])).collect();
                members = Some(TestCands::from_parts(list, &delays, &factors));
            }
            let view = members.as_ref().unwrap().view();
            let host = draws.of(&[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]);
            let host = hosts.get(host).map(String::as_str);
            let to = if draws.below(4) == 0 {
                udp(host)
            } else {
                tcp(host)
            };
            let pin = (draws.below(20) == 0).then(|| draws.of(&["a", "c", "gone"]));
            let touch = draws.below(5) != 0;
            let (index, actions) =
                twins.both("a pick", |state| state.pick(now, to, &view, pin, touch));
            let node = view.name(index).unwrap().clone();
            if let Some(arbitration) = actions.arbitrate {
                let ok = draws.below(3) != 0;
                twins.both("an arbitration", |state| {
                    state.arbitrated(now, arbitration.token, false, ok)
                });
            }
            let ms = [
                draws.of(&[10, 40, 200, 900]),
                draws.of(&[15, 60, 500, 2500]),
            ];
            twins.flow(now, &node, to, ms, draws.below(8));
            match draws.below(12) {
                0 => {
                    let failed = Failed {
                        kind: draws.of(&[
                            FailKind::Timeout,
                            FailKind::Refused,
                            FailKind::TargetRefused,
                        ]),
                        elapsed: Duration::from_millis(ms[1]),
                        cut: draws.of(&[Cut::No, Cut::First, Cut::Again]),
                    };
                    let sure = draws.below(2) == 0;
                    twins.both("a failure", |state| {
                        state.dial_failed(now, &node, to, failed, sure)
                    });
                }
                1 => {
                    let results: Vec<_> = list
                        .iter()
                        .map(|name| (name.clone(), draws.below(4) != 0))
                        .collect();
                    twins.both("a test round", |state| state.probe_round(now, &results));
                }
                2 => {
                    let tried = [node.clone()];
                    twins.both("a redial", |state| {
                        state.retry_order(now, to.site, &view, &tried)
                    });
                    twins.both("a budget", |state| {
                        state.connect_budget(&node, to.site, Some(20))
                    });
                }
                3 if draws.below(20) == 0 => {
                    let stays = draws.below(2) == 0;
                    twins.both("a network change", |state| state.reset_network(stays));
                }
                _ => {}
            }
        }
    }
}

#[test]
fn a_redial_tries_every_member_not_tried_once_and_the_ejected_last() {
    let list: Vec<Arc<str>> = (0..3000).map(|i| Arc::from(format!("p{i}"))).collect();
    let delays: Vec<_> = (0..list.len())
        .map(|i| (i % 7 != 0).then_some(((i * 37) % 500 + 1) as u16))
        .collect();
    let members = TestCands::from_parts(&list, &delays, &vec![1.0; list.len()]);
    let view = members.view();
    let state = SmartState::new(settings(), SALT);
    let t0 = base();
    let default = state.pick(t0, tcp(None), &view, None, true).0;
    for (index, after) in [(17, 2), (5, 1), (2500, 3)] {
        eject(&state, at(t0, after), &list[index]);
    }
    let order = state.retry_order(at(t0, 4), None, &view, &list[..1]);
    assert_eq!(order.first(), Some(&default));
    assert_eq!(order[order.len() - 3..], [5, 17, 2500]);
    let live = &order[1..order.len() - 3];
    assert!(live.is_sorted_by_key(|&index| delays[index].unwrap_or(u16::MAX)));
    let mut all = order.clone();
    all.sort_unstable();
    assert_eq!(all, (1..list.len()).collect::<Vec<_>>());
}

#[test]
fn a_preview_only_scores_when_it_needs_the_global_choice() {
    let all = cands(&names(&["a", "b", "c"]), &[20, 40, 60]);
    let view = all.view();
    let state = SmartState::new(settings(), SALT);
    let now = base();
    let site = tcp(Some("example.com"));
    assert_eq!(state.pick(now, site, &view, None, true).0, 0);
    timeout(&state, now, "c", true);
    for (seconds, to, pin, picked, scores) in [
        (1, site, Some("b"), 1, 0),
        (2, site, None, 0, 0),
        (3, site, Some("missing"), 0, 0),
        (4, tcp(Some("new.org")), None, 0, 1),
    ] {
        let _ = take_exp2_calls();
        assert_eq!(
            state.pick(at(now, seconds), to, &view, pin, false),
            (picked, Actions::default())
        );
        assert_eq!(take_exp2_calls(), scores);
    }
}
