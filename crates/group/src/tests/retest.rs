use tokio_util::sync::CancellationToken;

use super::*;

const NODES: &str = "proxies:
  - {name: a, type: direct}
  - {name: b, type: direct}
  - {name: c, type: direct}
  - {name: d, type: direct}
  - {name: idle, type: direct}
  - {name: balanced, type: direct}
";

fn test_group(name: &str, kind: &str, rest: &str) -> String {
    format!("  - {{name: {name}, type: {kind}, url: '{TEST_URL}', interval: 300, {rest}}}\n")
}

fn connects(rig: &Rig, nodes: &[&str]) -> Vec<usize> {
    let count = |node: &&str| rig.book.get(node).connects.load(Ordering::SeqCst);
    nodes.iter().map(count).collect()
}

fn start(rig: &Rig) {
    let answered = CancellationToken::new();
    answered.cancel();
    rig.out.start_background(CancellationToken::new(), answered);
}

async fn settle() {
    tokio::time::sleep(Duration::from_secs(5)).await;
}

#[tokio::test(start_paused = true)]
async fn a_new_interface_retests_the_groups_in_use() {
    let rig = Rig::new(&[
        NODES,
        "proxy-groups:\n",
        &test_group("fast", "url-test", "proxies: [a, b]"),
        &test_group("first", "fallback", "proxies: [c, d]"),
        &test_group("unused", "url-test", "proxies: [idle]"),
        &test_group("spread", "load-balance", "proxies: [balanced]"),
        &format!("  - {{name: manual, type: url-test, url: '{TEST_URL}', use: [unchecked]}}\n"),
        "proxy-providers:\n  unchecked: {type: inline, payload: [{name: unscheduled, type: direct}]}\n",
    ].concat());
    for (node, delay) in [("a", 20), ("b", 200)] {
        rig.book.get(node).set_delay(delay);
    }
    start(&rig);
    settle().await;
    let used = ["fast", "first", "spread", "manual"].map(|group| rig.leaf(group));
    assert_eq!(used, ["a", "c", "balanced", "unscheduled"]);

    let all = ["a", "b", "c", "d", "idle", "balanced", "unscheduled"];
    rig.out.network_changed(None);
    settle().await;
    assert_eq!(
        connects(&rig, &all),
        [1, 1, 1, 1, 1, 1, 0],
        "only DNS changed"
    );

    for node in ["a", "c"] {
        rig.book.get(node).fail.store(true, Ordering::SeqCst);
    }
    rig.out.reset_network(None);
    settle().await;
    assert_eq!(connects(&rig, &all), [2, 2, 2, 2, 1, 1, 0]);
    assert_eq!([rig.leaf("fast"), rig.leaf("first")], ["b", "d"]);
}

#[tokio::test(start_paused = true)]
async fn groups_that_share_a_provider_retest_it_once() {
    let rig = Rig::new(
        &[
            &format!(
                "proxy-providers:
  p:
    type: inline
    health-check: {{enable: true, url: '{TEST_URL}', interval: 300}}
    payload: [{{name: a, type: direct}}]
proxy-groups:
"
            ),
            &*test_group("fast", "url-test", "use: [p]"),
            &test_group("first", "fallback", "use: [p]"),
            &test_group("learned", "smart", "use: [p]"),
        ]
        .concat(),
    );
    start(&rig);
    settle().await;
    rig.leaf("fast");
    let before = connects(&rig, &["a"])[0];
    rig.out.reset_network(None);
    settle().await;
    assert_eq!(connects(&rig, &["a"]), [before + 1]);
}

/// Changes the network while `a` is under test, and has it answer in 20 ms from then on.
async fn interrupted(change: impl Fn(&Outbounds), times: usize) -> Vec<i32> {
    let group = test_group("fast", "url-test", "proxies: [a]");
    let rig = Rig::new(&[NODES, "proxy-groups:\n", &group].concat());
    rig.book.get("a").set_delay(400);
    start(&rig);
    rig.leaf("fast");
    for left in (0..times).rev() {
        tokio::time::sleep(Duration::from_millis(50)).await;
        if left == 0 {
            rig.book.get("a").set_delay(20);
        }
        change(&rig.out);
    }
    settle().await;
    rig.events.delays().into_iter().map(|(.., ms)| ms).collect()
}

#[tokio::test(start_paused = true)]
async fn a_round_a_dns_change_interrupts_runs_again() {
    assert_eq!(interrupted(|out| out.network_changed(None), 1).await, [20]);
}

#[tokio::test(start_paused = true)]
async fn interface_changes_in_a_row_leave_one_result_from_the_last() {
    assert_eq!(interrupted(|out| out.reset_network(None), 3).await, [20]);
}

#[tokio::test(start_paused = true)]
async fn no_test_starts_on_the_new_network_before_the_old_sessions_are_gone() {
    let group = test_group("fast", "url-test", "proxies: [a]");
    let rig = Rig::new(&[NODES, "proxy-groups:\n", &group].concat());
    let held = Arc::new(Mutex::new(Vec::new()));
    let (out, seen) = (Arc::downgrade(&rig.out), held.clone());
    *lock(&rig.book.get("a").on_reset) = Some(Box::new(move || {
        lock(&seen).push(out.upgrade().unwrap().shared.network.is_held());
    }));
    rig.out.reset_network(None);
    assert_eq!(*lock(&held), [true]);
}
