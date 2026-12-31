use std::time::Duration;

use tokio::time::advance;

use super::tests::{
    A, B, C, SALT, TestCands, at, base, booked, cands, dial_failed, eject, held, key, names, pair,
    penalty, pick, settings, state, tcp, timeout, udp,
};
use super::*;

fn target_refused(state: &SmartState, now: Stamp, node: &str, site: &str) -> Actions {
    dial_failed(
        state,
        now,
        node,
        Some(site),
        FailKind::TargetRefused,
        Duration::from_millis(100),
        true,
    )
}

fn answered(state: &Arc<SmartState>, node: &str, site: &str) {
    let node = held(state, node);
    let tap = state.flow(node, key(site), Network::Tcp, false);
    tap.on_upload();
    tap.on_download();
    tap.finish(FlowEnd {
        download: 1,
        remote_first: None,
        cancelled: false,
        remote_failed: None,
    });
}

#[test]
fn a_site_sticks_to_its_node_and_never_moves_for_a_faster_probe() {
    let state = state();
    let t0 = base();
    let names = names(&["a", "b"]);
    assert_eq!(pick(&state, t0, Some("x"), &cands(&names, &[10, 20])), A);
    assert_eq!(pick(&state, t0, Some("x"), &cands(&names, &[90, 20])), A);
    assert_eq!(pick(&state, t0, Some("y"), &cands(&names, &[90, 20])), B);
    assert_eq!(pick(&state, t0, None, &cands(&names, &[90, 20])), B);
}

/// The members with `a` having failed its last test, so that only a site that is still fresh stays on it.
fn without_a(names: &[Arc<str>]) -> TestCands {
    TestCands::from_parts(names, &[None, Some(20)], &[1.0, 1.0])
}

#[test]
fn a_site_unused_for_an_hour_goes_back_to_its_member_only_if_that_passes_its_tests() {
    let state = state();
    let t0 = base();
    let names = names(&["a", "b"]);
    let faster_b = cands(&names, &[90, 20]);
    pick(&state, t0, Some("x"), &cands(&names, &[10, 20]));
    assert_eq!(pick(&state, at(t0, 3599), Some("x"), &without_a(&names)), A);
    let renewed = at(t0, 3599 + 3599);
    assert_eq!(pick(&state, renewed, Some("x"), &without_a(&names)), A);
    let hour = SITE_TTL.as_secs();
    let later = at(renewed, hour);
    assert_eq!(pick(&state, later, Some("x"), &faster_b), A);
    let last = at(later, hour);
    assert_eq!(pick(&state, last, Some("x"), &without_a(&names)), B);
    assert_eq!(state.book_sites(), 1);
}

#[test]
fn a_site_unused_for_an_hour_forgets_which_members_failed_it() {
    let state = state();
    let t0 = base();
    let names = names(&["a", "b"]);
    let cands = cands(&names, &[10, 20]);
    pick(&state, t0, Some("x"), &cands);
    target_refused(&state, t0, "a", "x");
    assert_eq!(pick(&state, t0, Some("x"), &cands), B);
    let later = at(t0, SITE_TTL.as_secs());
    assert_eq!(pick(&state, later, Some("x"), &cands), B);
    target_refused(&state, later, "b", "x");
    assert_eq!(pick(&state, later, Some("x"), &cands), A);
}

#[test]
fn a_device_sleep_ages_sites_and_a_wall_clock_step_back_does_not() {
    let t0 = base();
    let names = names(&["a", "b"]);

    let slept = state();
    pick(&slept, t0, Some("x"), &cands(&names, &[10, 20]));
    let woke = Stamp {
        mono: t0.mono,
        wall: t0.wall + Duration::from_secs(3601),
    };
    assert_eq!(pick(&slept, woke, Some("x"), &without_a(&names)), B);

    let stepped = state();
    pick(&stepped, t0, Some("x"), &cands(&names, &[10, 20]));
    let back = Stamp {
        mono: t0.mono + Duration::from_secs(10),
        wall: t0.wall - Duration::from_secs(7200),
    };
    assert_eq!(pick(&stepped, back, Some("x"), &without_a(&names)), A);
}

#[test]
fn the_site_table_holds_4096_entries_and_1024_once_they_are_an_hour_old() {
    let state = state();
    let t0 = base();
    let names = names(&["a"]);
    let cands = cands(&names, &[10]);
    for site in 0..SITE_LIMIT + 10 {
        pick(&state, t0, Some(&format!("s{site}")), &cands);
    }
    assert_eq!(state.book_sites(), SITE_LIMIT);
    pick(&state, at(t0, SITE_TTL.as_secs()), None, &cands);
    assert_eq!(state.book_sites(), SITE_KEPT);
}

#[test]
fn a_target_refused_dial_demotes_the_node_for_that_site_only() {
    let state = state();
    let t0 = base();
    let names = names(&["a", "b"]);
    let cands = cands(&names, &[10, 20]);
    pick(&state, t0, Some("x"), &cands);
    pick(&state, t0, Some("y"), &cands);
    target_refused(&state, t0, "a", "x");
    assert_eq!(pick(&state, t0, Some("x"), &cands), B);
    assert_eq!(pick(&state, t0, Some("y"), &cands), A);
    assert_eq!(penalty(&state, "a", t0), 0.0);
}

#[test]
fn a_target_refusal_without_a_site_asks_for_no_test_of_the_member() {
    let asked = |kind| {
        let state = state();
        let t0 = base();
        let members = cands(&names(&["a", "b"]), &[10, 20]);
        pick(&state, t0, None, &members);
        pair(&dial_failed(
            &state,
            t0,
            "a",
            None,
            kind,
            Duration::from_secs(5),
            false,
        ))
    };
    for control in [FailKind::Other, FailKind::Timeout] {
        assert!(asked(control).is_some_and(|(suspect, _)| &*suspect == "a"));
    }
    assert_eq!(asked(FailKind::TargetRefused), None);
}

#[test]
fn a_node_failure_with_a_site_demotes_it_for_the_site_as_well() {
    let state = state();
    let t0 = base();
    let names = names(&["a", "b"]);
    let cands = cands(&names, &[10, 20]);
    pick(&state, t0, Some("x"), &cands);
    dial_failed(
        &state,
        t0,
        "a",
        Some("x"),
        FailKind::Timeout,
        Duration::from_secs(5),
        true,
    );
    assert_eq!(pick(&state, t0, Some("x"), &cands), B);
    assert!(penalty(&state, "a", t0) > 0.0);
}

#[test]
fn a_refused_connect_is_booked_once_without_a_test() {
    let state = state();
    let t0 = base();
    let actions = dial_failed(
        &state,
        t0,
        "a",
        None,
        FailKind::Refused,
        Duration::from_millis(3),
        false,
    );
    assert_eq!(actions, booked());
    assert!(penalty(&state, "a", t0) > 0.0);
}

#[tokio::test(start_paused = true)]
async fn a_tls_flow_the_remote_closed_first_without_a_download_demotes_the_node() {
    let state = state();
    let t0 = base();
    let names = names(&["a", "b"]);
    let cands = cands(&names, &[10, 20]);
    pick(&state, t0, Some("x"), &cands);

    let tap = state.flow(held(&state, "a"), key("x"), Network::Tcp, true);
    tap.on_upload();
    let held = tap.finish(FlowEnd {
        download: 0,
        remote_first: Some(true),
        cancelled: false,
        remote_failed: None,
    });
    assert_eq!(
        pair(&held),
        Some((names[A].clone(), Some(names[B].clone())))
    );
    assert_eq!(pick(&state, t0, Some("x"), &cands), A, "held, not booked");
    state.arbitrated_now(t0, true, true);
    assert_eq!(pick(&state, t0, Some("x"), &cands), B);
}

#[tokio::test(start_paused = true)]
async fn a_cancelled_or_locally_closed_flow_is_not_a_failure() {
    let state = state();
    let t0 = base();
    let names = names(&["a", "b"]);
    let cands = cands(&names, &[10, 20]);
    pick(&state, t0, Some("x"), &cands);
    for (remote_first, cancelled) in [(Some(true), true), (Some(false), false), (None, false)] {
        let tap = state.flow(held(&state, "a"), key("x"), Network::Tcp, true);
        tap.on_upload();
        let actions = tap.finish(FlowEnd {
            download: 0,
            remote_first,
            cancelled,
            remote_failed: None,
        });
        assert_eq!(actions, Actions::default());
    }
    let dropped = state.flow(held(&state, "a"), key("x"), Network::Tcp, true);
    dropped.on_upload();
    drop(dropped);
    state.arbitrated_now(t0, true, true);
    assert_eq!(pick(&state, t0, Some("x"), &cands), A);
}

#[tokio::test(start_paused = true)]
async fn a_tls_flow_without_a_download_for_three_seconds_is_judged_once() {
    let state = state();
    let t0 = base();
    let names = names(&["a", "b"]);
    let cands = cands(&names, &[10, 20]);
    pick(&state, t0, Some("x"), &cands);
    let tap = state.flow(held(&state, "a"), key("x"), Network::Tcp, true);
    tap.on_upload();

    advance(Duration::from_millis(2900)).await;
    let early = state.pick(
        at(t0, 0).after(Duration::from_millis(2900)),
        tcp(Some("y")),
        &cands.view(),
        None,
        true,
    );
    assert_eq!(early.1, Actions::default());

    advance(Duration::from_millis(200)).await;
    let late = state
        .pick(at(t0, 3), tcp(Some("y")), &cands.view(), None, true)
        .1;
    assert_eq!(
        pair(&late),
        Some((names[A].clone(), Some(names[B].clone())))
    );
    state.arbitrated_now(at(t0, 3), true, true);
    assert_eq!(pick(&state, at(t0, 3), Some("x"), &cands), B);

    let again = state
        .pick(at(t0, 4), tcp(Some("y")), &cands.view(), None, true)
        .1;
    assert_eq!(again.arbitrate, None);
    advance(Duration::from_secs(2)).await;
    let ended = tap.finish(FlowEnd {
        download: 0,
        remote_first: Some(true),
        cancelled: false,
        remote_failed: None,
    });
    assert_eq!(ended, Actions::default());
}

#[tokio::test(start_paused = true)]
async fn a_slow_flow_that_ends_after_three_seconds_counts_even_when_cancelled() {
    let state = state();
    let t0 = base();
    let names = names(&["a", "b"]);
    pick(&state, t0, Some("x"), &cands(&names, &[10, 20]));
    let tap = state.flow(held(&state, "a"), key("x"), Network::Tcp, true);
    tap.on_upload();
    advance(Duration::from_secs(4)).await;
    let ended = tap.finish(FlowEnd {
        download: 0,
        remote_first: None,
        cancelled: true,
        remote_failed: None,
    });
    assert!(ended.arbitrate.is_some());
}

#[tokio::test(start_paused = true)]
async fn a_download_total_answers_once_without_a_latency_sample() {
    let state = state();
    let t0 = base();
    let names = names(&["a", "b"]);
    let cands = cands(&names, &[10, 20]);
    pick(&state, t0, Some("x"), &cands);
    timeout(&state, t0, "a", true);
    let node = cands.names().next().unwrap().clone();
    let tap = state.flow(node, key("x"), Network::Tcp, true);
    tap.on_upload();
    advance(Duration::from_secs(1)).await;
    let now = base();
    let before = penalty(&state, "a", now);
    assert_eq!(tap.on_reported_download(), Some(booked()));
    let after = penalty(&state, "a", now);
    assert!(after < before);
    assert_eq!(tap.on_reported_download(), None);
    assert_eq!(tap.on_download(), None);
    {
        let book = lock(&state.book);
        let site = book.tcp.sites.get(key("x")).unwrap();
        assert!(site.flows.is_empty());
        assert!(site.wait("a").is_none());
    }
    assert_eq!(
        tap.finish(FlowEnd {
            download: 7,
            remote_first: None,
            cancelled: true,
            remote_failed: None,
        }),
        Actions::default()
    );
    assert_eq!(penalty(&state, "a", now), after);
}

#[tokio::test(start_paused = true)]
async fn a_download_books_a_success_and_answers_the_flow() {
    let state = state();
    let t0 = base();
    let names = names(&["a", "b"]);
    let cands = cands(&names, &[10, 20]);
    pick(&state, t0, Some("x"), &cands);
    timeout(&state, t0, "a", true);
    let before = penalty(&state, "a", t0);
    answered(&state, "a", "x");
    assert!(penalty(&state, "a", t0) < before);

    let tap = state.flow(held(&state, "a"), key("x"), Network::Tcp, true);
    tap.on_upload();
    tap.on_download();
    advance(Duration::from_secs(10)).await;
    assert_eq!(
        state
            .pick(at(t0, 10), tcp(Some("y")), &cands.view(), None, true)
            .1
            .arbitrate,
        None
    );
}

#[test]
fn failures_on_two_distinct_sites_without_a_success_count_against_the_node() {
    let settings = Settings {
        max_failed: 2,
        ..settings()
    };
    let state = SmartState::new(settings, SALT);
    let t0 = base();
    let names = names(&["a", "b"]);
    let cands = cands(&names, &[10, 20]);
    for site in ["x", "y", "z"] {
        pick(&state, t0, Some(site), &cands);
    }
    assert_eq!(target_refused(&state, t0, "a", "x"), Actions::default());
    assert_eq!(penalty(&state, "a", t0), 0.0);
    assert_eq!(target_refused(&state, t0, "a", "x"), Actions::default());
    assert_eq!(
        penalty(&state, "a", t0),
        0.0,
        "the same site twice is one site"
    );

    assert_eq!(target_refused(&state, t0, "a", "y"), booked());
    assert!(
        penalty(&state, "a", t0) > 0.0,
        "the second site books one failure"
    );

    let ejected = target_refused(&state, t0, "a", "z");
    assert_eq!(
        ejected.probe,
        vec![names[A].clone()],
        "each further site books one more"
    );
}

#[tokio::test(start_paused = true)]
async fn a_success_between_site_failures_resets_the_escalation() {
    let settings = Settings {
        max_failed: 2,
        ..settings()
    };
    let state = SmartState::new(settings, SALT);
    let t0 = base();
    let names = names(&["a", "b"]);
    let cands = cands(&names, &[10, 20]);
    for site in ["x", "y"] {
        pick(&state, t0, Some(site), &cands);
    }
    target_refused(&state, t0, "a", "x");
    answered(&state, "a", "w");
    target_refused(&state, t0, "a", "y");
    assert_eq!(penalty(&state, "a", t0), 0.0);
}

#[tokio::test(start_paused = true)]
async fn a_site_that_demoted_three_nodes_stays_on_the_one_that_answered_fastest() {
    let state = state();
    let t0 = base();
    let names = names(&["a", "b", "c"]);
    let cands = cands(&names, &[10, 20, 30]);
    assert_eq!(pick(&state, t0, Some("x"), &cands), A);
    for (node, millis) in cands.names().zip([200, 100, 300]) {
        let tap = state.flow(node.clone(), key("x"), Network::Tcp, true);
        tap.dial_took(Duration::from_millis(1));
        tap.on_upload();
        advance(Duration::from_millis(millis)).await;
        tap.on_download();
    }
    let now = at(t0, 1);
    target_refused(&state, now, "a", "x");
    assert_eq!(pick(&state, now, Some("x"), &cands), B);
    target_refused(&state, now, "b", "x");
    assert_eq!(pick(&state, now, Some("x"), &cands), C);
    target_refused(&state, now, "c", "x");
    for _ in 0..3 {
        assert_eq!(
            pick(&state, now, Some("x"), &cands),
            B,
            "fixed on the shortest wait"
        );
    }
    assert_eq!(
        pick(&state, now, Some("y"), &cands),
        A,
        "other sites are not affected"
    );
}

#[test]
fn a_site_whose_every_node_is_demoted_keeps_a_node_instead_of_returning_none() {
    let state = state();
    let t0 = base();
    let names = names(&["a", "b"]);
    let cands = cands(&names, &[10, 20]);
    pick(&state, t0, Some("x"), &cands);
    target_refused(&state, t0, "a", "x");
    pick(&state, t0, Some("x"), &cands);
    target_refused(&state, t0, "b", "x");
    let index = pick(&state, t0, Some("x"), &cands);
    assert!(index == A || index == B);
}

#[test]
fn an_unavailable_member_serves_only_when_there_is_no_other() {
    let state = state();
    let t0 = base();
    let names = names(&["a", "b"]);
    let cands = cands(&names, &[10, 20]).without(B);
    assert_eq!(pick(&state, t0, Some("x"), &cands), A);
    target_refused(&state, t0, "a", "x");
    assert_eq!(
        pick(&state, t0, Some("x"), &cands),
        A,
        "demoted for the site"
    );
    let order = state.retry_order(t0, Some(key("x")), &cands.view(), &[]);
    assert_eq!(order, [A, B]);
    eject(&state, t0, "a");
    assert_eq!(pick(&state, t0, Some("x"), &cands), A, "ejected as well");
    let cands = cands.without(A);
    assert!(pick(&state, t0, Some("x"), &cands) <= B);
}

#[test]
fn a_site_on_an_ejected_node_moves_and_comes_back_to_the_default_afterwards() {
    let state = state();
    let t0 = base();
    let names = names(&["a", "b"]);
    let cands = cands(&names, &[10, 20]);
    assert_eq!(pick(&state, t0, Some("x"), &cands), A);
    eject(&state, t0, "a");
    assert_eq!(pick(&state, t0, Some("x"), &cands), B);
    assert_eq!(
        pick(&state, at(t0, 40), Some("x"), &cands),
        B,
        "no move back: the entry stays"
    );
}

#[test]
fn a_datagram_flow_without_a_site_uses_the_default() {
    let state = state();
    let t0 = base();
    let names = names(&["a", "b"]);
    pick(&state, t0, Some("x"), &cands(&names, &[10, 20]));
    let faster_b = cands(&names, &[90, 20]);
    let index = state.pick(t0, udp(None), &faster_b.view(), None, true).0;
    assert_eq!(index, B);
    assert_eq!(pick(&state, t0, Some("x"), &faster_b), A);
}

mod failed_before_the_reply {
    use std::time::Duration;

    use super::super::flow::FlowRef;
    use super::super::tests::{base, cands, held, key, names, pick, state, tcp};
    use super::super::*;

    struct Ended {
        handshake: bool,
        uploaded: Option<Duration>,
        end: FlowEnd,
    }

    fn reset_after(open: Duration) -> FlowEnd {
        FlowEnd {
            download: 0,
            remote_first: None,
            cancelled: false,
            remote_failed: Some(open),
        }
    }

    /// Ends one flow to `x.org` through `a` and returns what the group was asked to do.
    fn end(ended: &Ended, before_end: impl FnOnce(&SmartState, Stamp)) -> Actions {
        let state = state();
        let members = cands(&names(&["a", "b"]), &[20, 60]);
        let t0 = base();
        pick(&state, t0, Some("x.org"), &members);
        let (node, site) = (held(&state, "a"), key("x.org"));
        let id = state.flows.fetch_add(1, Ordering::Relaxed);
        let upload_at = ended.uploaded.map(|_| t0);
        let flow = FlowRef {
            id,
            node: &node,
            site,
            network: Network::Tcp,
            handshake: ended.handshake,
            dial: None,
            upload_at,
        };
        if ended.handshake && upload_at.is_some() {
            state.flow_uploaded(&flow, t0);
        }
        before_end(&state, t0);
        let now = t0.after(ended.uploaded.unwrap_or_default());
        state.flow_ended(&flow, now, false, &ended.end)
    }

    fn suspects(ended: &Ended) -> bool {
        let actions = end(ended, |_, _| {});
        actions
            .arbitrate
            .is_some_and(|arbitration| &*arbitration.suspect == "a")
    }

    const SOON: Duration = Duration::from_millis(50);

    fn case(handshake: bool, uploaded: Option<Duration>, end: FlowEnd) -> Ended {
        Ended {
            handshake,
            uploaded,
            end,
        }
    }

    #[test]
    fn a_first_write_the_proxy_failed_is_arbitrated() {
        assert!(suspects(&case(true, None, reset_after(SOON))));
        assert!(suspects(&case(false, None, reset_after(SOON))));
    }

    #[test]
    fn a_request_the_proxy_failed_before_replying_is_arbitrated() {
        assert!(suspects(&case(true, Some(SOON), reset_after(SOON))));
        assert!(suspects(&case(false, Some(SOON), reset_after(SOON))));
    }

    #[test]
    fn an_end_with_no_proxy_error_is_not_a_failure() {
        let quiet = FlowEnd {
            remote_failed: None,
            ..reset_after(SOON)
        };
        assert!(!suspects(&case(true, None, quiet)));
        assert!(!suspects(&case(true, Some(SOON), quiet)));
        assert!(!suspects(&case(false, Some(SOON), quiet)));
    }

    #[test]
    fn an_idle_connection_reset_later_is_not_a_failure() {
        assert!(!suspects(&case(true, None, reset_after(NO_RESPONSE))));
        assert!(suspects(&case(
            true,
            None,
            reset_after(NO_RESPONSE - Duration::from_millis(1))
        )));
    }

    #[test]
    fn a_plain_request_reset_after_a_long_wait_is_not_a_failure() {
        assert!(!suspects(&case(
            false,
            Some(NO_RESPONSE),
            reset_after(NO_RESPONSE)
        )));
    }

    #[test]
    fn a_request_already_judged_overdue_is_not_reported_again() {
        let members = cands(&names(&["a", "b"]), &[20, 60]);
        let actions = end(
            &case(true, Some(NO_RESPONSE), reset_after(SOON)),
            |state, t0| {
                let judged = state
                    .pick(
                        t0.after(NO_RESPONSE),
                        tcp(None),
                        &members.view(),
                        None,
                        true,
                    )
                    .1;
                let token = judged.arbitrate.expect("the overdue request").token;
                state.arbitrated(t0.after(NO_RESPONSE), token, false, false);
            },
        );
        assert_eq!(actions.arbitrate, None);
    }

    #[test]
    fn a_flow_from_before_the_network_changed_is_not_blamed() {
        let actions = end(&case(false, None, reset_after(SOON)), |state, _| {
            state.reset_network(false);
        });
        assert_eq!(actions.arbitrate, None);
    }

    #[test]
    fn a_booked_reset_demotes_the_member_for_the_site_only() {
        let state = state();
        let members = cands(&names(&["a", "b"]), &[20, 60]);
        let t0 = base();
        assert_eq!(pick(&state, t0, Some("x.org"), &members), 0);
        let (node, site) = (held(&state, "a"), key("x.org"));
        let flow = FlowRef {
            id: state.flows.fetch_add(1, Ordering::Relaxed),
            node: &node,
            site,
            network: Network::Tcp,
            handshake: true,
            dial: None,
            upload_at: None,
        };
        let actions = state.flow_ended(&flow, t0, false, &reset_after(SOON));
        let token = actions.arbitrate.unwrap().token;
        assert_eq!(pick(&state, t0, Some("x.org"), &members), 0);
        state.arbitrated(t0, token, true, true);
        assert_eq!(pick(&state, t0, Some("x.org"), &members), 1);
        assert_eq!(pick(&state, t0, Some("y.org"), &members), 0);
    }
}
