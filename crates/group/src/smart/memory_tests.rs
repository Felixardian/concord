use concord_common::sync::lock;

use super::tests::{
    A, B, SALT, TestCands, at, base, cands, dial_failed, key, names, pick, state, tcp, udp,
};
use super::*;

fn learn(
    state: &SmartState,
    now: Stamp,
    (members, index): (&TestCands, usize),
    to: Traffic,
    ms: u64,
) {
    let node = members.names().nth(index).unwrap();
    let half = Duration::from_millis(ms) / 2;
    let flow = flow::FlowRef {
        id: state.flows.fetch_add(1, Ordering::Relaxed),
        node,
        site: to.site.unwrap(),
        network: to.network,
        handshake: true,
        dial: Some(half),
        upload_at: Some(now),
    };
    state.flow_uploaded(&flow, now);
    state.flow_answered(&flow, now.after(half), Some(half));
}

/// What a group on `a`, by its tests, files once `x.org` and `z.org` had to leave it for `b`.
fn filed() -> Vec<u8> {
    let state = state();
    let now = base();
    let members = cands(&names(&["a", "b", "c"]), &[20, 60, 90]);
    state.sync_memory(None);
    for site in ["x.org", "z.org"] {
        pick(&state, now, Some(site), &members);
        let kind = FailKind::TargetRefused;
        dial_failed(&state, now, "a", Some(site), kind, Duration::ZERO, true);
        assert_eq!(pick(&state, now, Some(site), &members), B);
        learn(&state, now, (&members, B), tcp(Some(site)), 80);
    }
    for site in ["1.org", "2.org", "3.org"] {
        assert_eq!(pick(&state, now, Some(site), &members), A);
        learn(&state, now, (&members, A), tcp(Some(site)), 40);
    }
    let to = udp(Some("x.org"));
    assert_eq!(state.pick(now, to, &members.view(), None, true).0, B);
    state.sync_memory(None).record
}

fn recalled(file: &[u8]) -> Arc<SmartState> {
    let state = state();
    state.sync_memory(Some(file));
    state
}

#[test]
fn a_new_run_starts_each_site_where_the_last_one_left_it() {
    let record = filed();
    let state = recalled(&record);
    let now = base();
    let members = cands(&names(&["c", "b", "a"]), &[90, 60, 20]);
    let view = members.view();
    let on = |to| {
        members
            .names()
            .nth(state.pick(now, to, &view, None, true).0)
    };
    assert_eq!(on(tcp(Some("x.org"))).map(|name| &**name), Some("b"));
    assert_eq!(on(tcp(Some("1.org"))).map(|name| &**name), Some("a"));
    assert_eq!(on(udp(Some("x.org"))).map(|name| &**name), Some("b"));
    let book = lock(&state.book);
    let site = book.tcp.sites.get(key("x.org")).unwrap();
    assert!(!site.has_waited(), "what was filed is not a wait of now");
    assert!(!site.is_demoted("a"), "nor is a failure filed");
    assert_eq!(site.wait("b").map(|wait| wait.ms()), Some(80.0));
    let level = book.tcp.nodes.get("a").and_then(|node| node.level.as_ref());
    assert_eq!(level.and_then(|level| level.ms()), Some(40.0));
}

#[test]
fn memory_does_not_outweigh_a_test_that_fails_now() {
    let state = recalled(&filed());
    let names = names(&["a", "b", "c"]);
    let members = TestCands::from_parts(&names, &[Some(20), None, Some(90)], &[1.0; 3]);
    assert_eq!(pick(&state, base(), Some("x.org"), &members), A);
}

#[test]
fn members_that_a_provider_brings_later_find_what_was_filed_of_them() {
    let state = recalled(&filed());
    let now = base();
    let all = names(&["a", "b", "c"]);
    for (members, delays) in [(&names(&["d"])[..], &[10][..]), (&all[..1], &[20][..])] {
        let members = cands(members, delays);
        let mut view = members.view();
        view.awaits_provider = true;
        state.pick(now, tcp(None), &view, None, true);
        assert!(!state.sync_memory(None).whole);
    }
    let members = cands(&all, &[20, 60, 90]);
    assert_eq!(pick(&state, now, Some("x.org"), &members), B);
    let learned = state.sync_memory(None);
    assert!(learned.whole);
    let again = recalled(&learned.record);
    assert_eq!(pick(&again, now, Some("z.org"), &members), B);
}

/// `x.org` on `a`, with a wait of 40 ms through it and one of 80 ms through `b`, for TCP and for HTTP/3.
fn filed_through_both(members: &TestCands) -> Vec<u8> {
    let state = state();
    let now = base();
    state.sync_memory(None);
    for to in [tcp(Some("x.org")), udp(Some("x.org"))] {
        assert_eq!(state.pick(now, to, &members.view(), None, true).0, A);
        learn(&state, now, (members, A), to, 40);
        learn(&state, now, (members, B), to, 80);
    }
    state.sync_memory(None).record
}

fn pick_awaiting_others(state: &SmartState, members: &TestCands, to: Option<&str>) {
    let mut view = members.view();
    view.awaits_provider = true;
    state.pick(base(), tcp(to), &view, None, true);
}

/// The waits of `x.org` through `a` and `b`, for TCP and for HTTP/3.
fn waits(state: &SmartState) -> [[Option<f32>; 2]; 2] {
    let book = lock(&state.book);
    [&book.tcp, &book.udp].map(|side| {
        let site = side.sites.get(key("x.org")).unwrap();
        assert_eq!(&*site.node, "a");
        ["a", "b"].map(|name| site.wait(name).map(|wait| wait.ms()))
    })
}

#[test]
fn a_site_gets_its_waits_through_every_member_whichever_comes_first() {
    let all = names(&["a", "b"]);
    let members = cands(&all, &[20, 60]);
    for first in [A, B] {
        let state = recalled(&filed_through_both(&members));
        pick_awaiting_others(&state, &cands(&all[first..=first], &[20]), None);
        pick(&state, base(), None, &members);
        assert!(state.sync_memory(None).whole);
        assert_eq!(waits(&state), [[Some(40.0), Some(80.0)]; 2]);
    }
}

#[test]
fn a_run_that_ends_before_a_member_comes_keeps_what_was_filed_of_it() {
    let all = names(&["a", "b"]);
    let members = cands(&all, &[20, 60]);
    let mut stored = Stored::default();
    stored.put(1, 10, whole(&filed_through_both(&members)));
    let state = recalled(stored.get(1, 10).unwrap());
    let early = cands(&all[..1], &[20]);
    pick_awaiting_others(&state, &early, None);
    learn(&state, base(), (&early, A), tcp(Some("x.org")), 30);
    let learned = state.sync_memory(None);
    assert!(!learned.whole);
    stored.put(1, 10, learned);
    let next = recalled(stored.get(1, 10).unwrap());
    for state in [&next, &state] {
        pick(state, base(), None, &members);
        let expected = [[Some(30.0), Some(80.0)], [Some(40.0), Some(80.0)]];
        assert_eq!(waits(state), expected);
    }
    let book = lock(&state.book);
    let aged = [&book.tcp, &book.udp].map(|side| side.sites.get(key("x.org")).unwrap().aged);
    assert_eq!(aged, [false, true], "a site in use stays so");
}

fn has_site(state: &SmartState, site: &str) -> bool {
    lock(&state.book).tcp.sites.get(key(site)).is_some()
}

/// `count` sites, each used once, of which `s0.org` was the first.
fn use_sites(state: &SmartState, members: &TestCands, count: usize) {
    for site in 0..count {
        pick(state, base(), Some(&format!("s{site}.org")), members);
    }
}

#[test]
fn sites_a_provider_brings_back_later_go_behind_those_used_since() {
    let all = names(&["a", "b"]);
    let members = cands(&all, &[20, 60]);
    let state = state();
    state.sync_memory(None);
    use_sites(&state, &cands(&all[1..], &[60]), SITE_KEPT);
    let state = recalled(&state.sync_memory(None).record);
    pick_awaiting_others(&state, &cands(&all[..1], &[20]), Some("x.org"));
    pick(&state, base(), None, &members);
    let learned = state.sync_memory(None);
    assert!(learned.whole);
    let next = recalled(&learned.record);
    pick(&next, base(), None, &members);
    let last = format!("s{}.org", SITE_KEPT - 1);
    let found = ["x.org", last.as_str(), "s1.org", "s0.org"].map(|site| has_site(&next, site));
    assert_eq!(found, [true, true, true, false]);
}

#[test]
fn a_site_used_while_a_member_is_pinned_counts_as_used_and_a_new_one_is_not_kept() {
    let members = cands(&names(&["a", "b"]), &[20, 60]);
    let first = state();
    first.sync_memory(None);
    use_sites(&first, &members, SITE_KEPT);
    let state = recalled(&first.sync_memory(None).record);
    for site in ["s0.org", "new.org"] {
        state.pick(base(), tcp(Some(site)), &members.view(), Some("b"), true);
    }
    assert!(!has_site(&state, "new.org"));
    pick(&state, base(), Some("x.org"), &members);
    let next = recalled(&state.sync_memory(None).record);
    pick(&next, base(), None, &members);
    let found = ["x.org", "s0.org", "s1.org"].map(|site| has_site(&next, site));
    assert_eq!(found, [true, true, false]);
}

#[test]
fn a_full_memory_takes_no_site_back() {
    let all = names(&["a", "b"]);
    let state = state();
    state.sync_memory(None);
    pick(&state, base(), Some("x.org"), &cands(&all[1..], &[60]));
    let state = recalled(&state.sync_memory(None).record);
    let early = cands(&all[..1], &[20]);
    pick_awaiting_others(&state, &early, None);
    use_sites(&state, &early, SITE_LIMIT);
    pick(&state, base(), None, &cands(&all, &[20, 60]));
    assert_eq!(state.book_sites(), SITE_LIMIT);
    assert_eq!(
        ["s0.org", "x.org"].map(|site| has_site(&state, site)),
        [true, false]
    );
}

#[test]
fn sites_of_members_that_left_take_no_room_in_a_record() {
    let all = names(&["a", "b"]);
    let left = cands(&all[1..], &[60]);
    let state = state();
    state.sync_memory(None);
    pick(&state, base(), Some("x.org"), &left);
    use_sites(&state, &cands(&all[..1], &[20]), SITE_KEPT);
    pick(&state, base(), None, &left);
    let next = recalled(&state.sync_memory(None).record);
    pick(&next, base(), None, &left);
    assert!(has_site(&next, "x.org"));
}

#[test]
fn a_new_wait_takes_the_place_of_a_remembered_one() {
    let names = names(&["a", "b", "c", "d", "e"]);
    let remembered =
        |name: &Arc<str>| wait::Wait::recalled(name.clone(), node::Rtt::first_ms(40.0));
    let waits = names[..4].iter().map(remembered).collect();
    let mut sites = site::SiteBook::default();
    sites.recall(key("x.org"), &names[1], waits, base());
    let site = sites.get_mut(key("x.org")).unwrap();
    for name in [&names[0], &names[4]] {
        site.observe(name, 50.0);
    }
    let held = names.iter().map(|name| site.wait(name).is_some());
    assert_eq!(held.collect::<Vec<_>>(), [true, true, false, true, true]);
}

#[test]
fn older_waits_only_take_the_room_that_a_site_has_left() {
    let mut waits = vec![("d", 1), ("e", 1)];
    let older = vec![("a", 2), ("b", 2), ("c", 2), ("d", 2)];
    site::fill(&mut waits, older, |held, wait| held.0 == wait.0);
    assert_eq!(waits, [("b", 2), ("c", 2), ("d", 1), ("e", 1)]);
}

#[test]
fn a_run_without_datagrams_files_again_all_it_took_over() {
    let first = state();
    first.sync_memory(None);
    let now = base();
    let members = cands(&names(&["a", "b", "c"]), &[20, 60, 90]);
    let quic = udp(Some("x.org"));
    first.pick(now, quic, &members.view(), None, true);
    for index in [A, B] {
        learn(&first, now, (&members, index), quic, 40);
    }
    let filed = [filed(), first.sync_memory(None).record];
    for record in filed {
        let next = recalled(&record);
        pick(&next, now, None, &members);
        let learned = next.sync_memory(None);
        assert!(learned.whole);
        assert_eq!(learned.record, record);
    }
}

#[test]
fn a_group_whose_members_all_have_new_names_files_those_alone() {
    let mut stored = Stored::default();
    let old = filed();
    stored.put(1, 10, whole(&old));
    let state = recalled(&old);
    let now = base();
    let renamed = cands(&names(&["d", "e"]), &[20, 60]);
    assert_eq!(pick(&state, now, Some("x.org"), &renamed), A);
    let kind = FailKind::TargetRefused;
    dial_failed(&state, now, "d", Some("x.org"), kind, Duration::ZERO, true);
    assert_eq!(pick(&state, now, Some("x.org"), &renamed), B);
    learn(&state, now, (&renamed, B), tcp(Some("x.org")), 80);
    stored.put(1, 10, state.sync_memory(None));

    let next = |site, members: &TestCands| {
        let state = recalled(stored.get(1, 10).unwrap());
        pick(&state, now, Some(site), members)
    };
    assert_eq!(next("x.org", &renamed), B);
    let before = cands(&names(&["a", "b"]), &[20, 60]);
    assert_eq!(["x.org", "z.org"].map(|site| next(site, &before)), [A, A]);
}

#[test]
fn a_group_that_learned_nothing_leaves_the_file_as_it_is() {
    let file = file(&[(1, 10, &filed())], &[10]);
    let mut stored = Stored::read(&SALT, &file);
    stored.put(1, 10, state().sync_memory(None));
    stored.put(1, 20, state().sync_memory(None));
    assert_eq!(stored.write(&SALT, &[10, 20]), file);
}

#[test]
fn what_was_learned_before_the_file_was_read_stands_and_is_filed_with_the_rest() {
    let state = state();
    let now = base();
    let members = cands(&names(&["a", "b", "c"]), &[20, 60, 90]);
    for site in ["x.org", "z.org"] {
        assert_eq!(pick(&state, now, Some(site), &members), A);
    }
    learn(&state, now, (&members, A), tcp(Some("x.org")), 40);
    let mut stored = Stored::default();
    stored.put(1, 10, whole(&filed()));
    let learned = state.sync_memory(stored.get(1, 10));
    stored.put(1, 10, learned);
    let next = recalled(stored.get(1, 10).unwrap());
    for state in [&state, &next] {
        assert_eq!(pick(state, now, Some("x.org"), &members), A);
        assert_eq!(pick(state, now, Some("z.org"), &members), B);
        let book = lock(&state.book);
        let level = book.tcp.nodes.get("a").and_then(|node| node.level.as_ref());
        assert_eq!(
            level.and_then(|level| level.ms()),
            Some(40.0),
            "one site is too few"
        );
    }
}

#[test]
fn a_record_cut_short_is_taken_as_far_as_it_goes() {
    let record = filed();
    let members = cands(&names(&["a", "b", "c"]), &[20, 60, 90]);
    for len in 0..record.len() {
        let state = recalled(&record[..len]);
        let index = pick(&state, base(), Some("x.org"), &members);
        assert!(index == A || index == B);
    }
}

#[test]
fn a_record_names_no_site_and_no_member() {
    let state = state();
    let now = base();
    let members = cands(&names(&["member-one"]), &[20]);
    pick(&state, now, Some("private.org"), &members);
    learn(&state, now, (&members, A), tcp(Some("private.org")), 40);
    let record = state.sync_memory(None).record;
    assert!(!record.is_empty());
    for name in ["private", "member"] {
        let found = record.windows(name.len()).any(|at| at == name.as_bytes());
        assert!(!found, "{name}");
    }
}

#[test]
fn a_record_keeps_the_1024_sites_used_last() {
    let state = state();
    let now = base();
    let members = cands(&names(&["a", "b"]), &[20, 60]);
    for site in 0..SITE_KEPT + 10 {
        let site = format!("s{site}.org");
        pick(&state, at(now, 1), Some(&site), &members);
    }
    let again = recalled(&state.sync_memory(None).record);
    pick(&again, now, None, &members);
    assert_eq!(again.book_sites(), SITE_KEPT);
    let book = lock(&again.book);
    assert!(book.tcp.sites.get(key("s9.org")).is_none());
    assert!(book.tcp.sites.get(key("s10.org")).is_some());
}

fn whole(record: &[u8]) -> Learned {
    Learned {
        record: record.to_vec(),
        whole: true,
    }
}

fn file(networks: &[(u64, u64, &[u8])], groups: &[u64]) -> Vec<u8> {
    let mut stored = Stored::default();
    for &(network, group, record) in networks {
        stored.put(network, group, whole(record));
    }
    stored.write(&SALT, groups)
}

#[test]
fn a_file_gives_back_each_group_of_each_network() {
    let whole = file(
        &[(1, 10, b"one"), (2, 10, b"two"), (1, 20, b"three")],
        &[10, 20],
    );
    let stored = Stored::read(&SALT, &whole);
    assert_eq!(stored.get(1, 10), Some(&b"one"[..]));
    assert_eq!(stored.get(2, 10), Some(&b"two"[..]));
    assert_eq!(stored.get(1, 20), Some(&b"three"[..]));
    assert_eq!(stored.get(2, 20), None);
    assert_eq!(stored.write(&SALT, &[10, 20]), whole);
}

#[test]
fn a_group_no_longer_configured_leaves_the_file() {
    let whole = file(
        &[(1, 10, b"one"), (1, 20, b"gone"), (2, 20, b"gone")],
        &[10, 20],
    );
    let left = Stored::read(&SALT, &whole).write(&SALT, &[10]);
    assert_eq!(left, file(&[(1, 10, b"one")], &[10]));
}

#[test]
fn a_damaged_file_or_one_of_another_version_or_salt_is_empty() {
    let whole = file(&[(1, 10, b"one")], &[10]);
    let read = |file: &[u8]| Stored::read(&SALT, file).get(1, 10).is_some();
    assert!(read(&whole));
    for at in 0..whole.len() {
        let mut damaged = whole.clone();
        damaged[at] ^= 1;
        assert!(!read(&damaged), "byte {at}");
        assert!(!read(&whole[..at]), "{at} bytes");
    }
    assert!(!read(&[&whole[..], b"more"].concat()));
}

#[test]
fn a_file_keeps_the_networks_used_last_that_its_limit_has_room_for() {
    let record = vec![0; 300 * 1024];
    let large: Vec<_> = (1..=6).map(|network| (network, 10, &record[..])).collect();
    let whole = file(&large, &[10]);
    assert!(whole.len() <= SmartMemory::LIMIT);
    let stored = Stored::read(&SALT, &whole);
    let kept: Vec<_> = (1..=6)
        .filter(|&network| stored.get(network, 10).is_some())
        .collect();
    assert_eq!(kept, [4, 5, 6]);
}

#[test]
fn a_network_too_large_for_the_file_keeps_the_sites_used_last_of_each_group() {
    let large = state();
    let now = base();
    let members = cands(&names(&["a", "b", "c", "d"]), &[20, 60, 90, 95]);
    for site in 0..SITE_KEPT {
        let host = format!("s{site}.org");
        for to in [tcp(Some(&host)), udp(Some(&host))] {
            large.pick(now, to, &members.view(), None, true);
            for index in 0..4 {
                learn(&large, now, (&members, index), to, 80);
            }
        }
    }
    let (large, small) = (large.sync_memory(None).record, filed());
    let groups: Vec<u64> = (0..16).collect();
    let mut stored = Stored::default();
    for network in [1, 2] {
        for &group in &groups[1..] {
            stored.put(network, group, whole(&large));
        }
    }
    stored.put(2, 0, whole(&small));
    let file = stored.write(&SALT, &groups);
    assert!(file.len() <= SmartMemory::LIMIT);
    let stored = Stored::read(&SALT, &file);
    assert_eq!(stored.get(1, 1), None);
    assert_eq!(recalled_sites(stored.get(2, 0).unwrap(), &members), 5);
    for &group in &groups[1..] {
        let kept = stored.get(2, group).unwrap();
        assert_eq!(recalled_sites(kept, &members), SITE_KEPT / 2);
        let again = recalled(kept);
        pick(&again, now, None, &members);
        let book = lock(&again.book);
        let newest = book.udp.sites.get(key("s1023.org"));
        assert_eq!(newest.map(|site| site.waits().len()), Some(4));
    }
}

#[test]
fn a_network_that_no_trimming_fits_is_left_out_of_the_file() {
    let large = state();
    let now = base();
    let members = cands(&names(&["a", "b", "c", "d"]), &[20, 60, 90, 95]);
    for to in [tcp(Some("x.org")), udp(Some("x.org"))] {
        large.pick(now, to, &members.view(), None, true);
        for index in 0..4 {
            learn(&large, now, (&members, index), to, 80);
        }
    }
    let record = large.sync_memory(None).record;
    let groups: Vec<u64> = (0..=(SmartMemory::LIMIT / record.len()) as u64).collect();
    let mut stored = Stored::default();
    stored.put(1, 0, whole(&record));
    for &group in &groups {
        stored.put(2, group, whole(&record));
    }
    let file = stored.write(&SALT, &groups);
    assert!(file.len() <= SmartMemory::LIMIT);
    let stored = Stored::read(&SALT, &file);
    assert_eq!(stored.get(1, 0), Some(&record[..]));
    assert_eq!(stored.get(2, 0), None);
}

#[test]
fn a_network_left_again_before_a_save_waits_only_once_to_be_filed() {
    let unsaved = Unsaved::default();
    let left = |network, group, record: &[u8]| Left {
        network,
        group,
        learned: whole(record),
    };
    unsaved.leave(vec![left(1, 10, b"old"), left(1, 20, b"kept")]);
    unsaved.leave(vec![left(2, 10, b"other")]);
    unsaved.leave(vec![left(1, 10, b"new")]);
    let mut waiting = Stored::default();
    let left = unsaved.take_left();
    assert_eq!(left.len(), 3);
    for left in left {
        waiting.put(left.network, left.group, left.learned);
    }
    let get = |network, group| waiting.get(network, group).unwrap();
    assert_eq!(
        [get(1, 10), get(1, 20), get(2, 10)],
        [&b"new"[..], b"kept", b"other"]
    );
}

fn recalled_sites(record: &[u8], members: &TestCands) -> usize {
    let state = recalled(record);
    pick(&state, base(), None, members);
    state.book_sites()
}
