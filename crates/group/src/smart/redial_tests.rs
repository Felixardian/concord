use super::*;

const ROOM: Duration = Duration::from_secs(5);

fn ms(ms: u64) -> Duration {
    Duration::from_millis(ms)
}

fn measured() -> Budget {
    Budget {
        short: Some(ms(300)),
        full: ms(1000),
        cut: Cut::First,
    }
}

/// `None` for a member that refuses at once; the others never answer.
type Member = (&'static str, Option<Budget>);
type Given = (&'static str, u64);
type Row<'a> = (&'a [Member], usize, &'a [Given]);

/// What each attempt of a dial is given, in ms. All but the last `ejected` members are live.
fn dial(members: &[Member], ejected: usize) -> Vec<Given> {
    let mut redial = Redial::default();
    let mut room = ROOM;
    let mut attempts = Vec::new();
    let mut tried = 1;
    let mut on = Some(members[0]);
    while let Some((name, budget)) = on {
        let more = tried < members.len() - ejected;
        let given = redial
            .begin(budget.unwrap_or(measured()), more, room)
            .unwrap_or(room);
        if budget.is_some() {
            attempts.push((name, given.as_millis() as u64));
            room -= given;
            redial.ran_out(name.into(), given, ());
        } else {
            redial.failed();
        }
        if room.is_zero() {
            break;
        }
        let next = members.get(tried).filter(|_| redial.has_time(room));
        tried += usize::from(next.is_some());
        on = next.copied().or_else(|| {
            let back = redial.go_back()?;
            members.iter().find(|(name, _)| *name == &*back).copied()
        });
    }
    attempts
}

#[test]
fn a_member_left_early_gets_the_rest_of_its_full_budget_after_the_others() {
    let (m, new) = (Some(measured()), Some(Budget::default()));
    let (a, b, c) = (("a", m), ("b", m), ("c", m));
    let (left_a, left_b) = (("a", 300), ("b", 300));
    let (back_a, back_b) = (("a", 700), ("b", 700));
    let rows: [Row<'_>; 10] = [
        (&[a], 0, &[("a", 5000)]),
        (&[a, b], 0, &[left_a, ("b", 4000), back_a]),
        (&[a, ("n", new)], 0, &[left_a, ("n", 4000), back_a]),
        (
            &[a, b, c],
            0,
            &[left_a, left_b, ("c", 3000), back_a, back_b],
        ),
        (
            &[a, ("n", new), c],
            0,
            &[left_a, ("n", 1000), ("c", 3000), back_a],
        ),
        (
            &[a, b, c, ("d", m)],
            0,
            &[left_a, left_b, ("c", 1000), ("d", 2000), back_a, back_b],
        ),
        (
            &[a, b, c, ("d", m), ("e", m)],
            0,
            &[
                left_a,
                left_b,
                ("c", 1000),
                ("d", 1000),
                ("e", 1000),
                back_a,
                back_b,
            ],
        ),
        (
            &[a, b, ("c", None), ("d", None), ("e", None)],
            0,
            &[left_a, left_b, back_a, ("b", 3700)],
        ),
        (&[a, b, ("x", m)], 1, &[left_a, ("b", 4000), back_a]),
        (
            &[a, ("b", None), ("x", m)],
            1,
            &[left_a, ("x", 4000), back_a],
        ),
    ];
    for (members, ejected, attempts) in rows {
        assert_eq!(dial(members, ejected), attempts);
    }
}

#[test]
fn a_member_without_a_connect_sample_is_limited_once_another_ran_out() {
    let new = Some(Budget::default());
    assert_eq!(dial(&[("n", new), ("b", new)], 0), [("n", 5000)]);
    let first = ("a", Some(measured()));
    assert_eq!(
        dial(&[first, ("n", new), ("c", None)], 0),
        [("a", 300), ("n", 1000), ("a", 700), ("n", 3000)],
        "it goes back last, with all the time left"
    );
}

fn runs_out(redial: &mut Redial<()>, member: &str, budget: Budget) -> Duration {
    let limit = redial.begin(budget, true, ROOM).unwrap();
    redial.ran_out(member.into(), limit, ());
    limit
}

fn members(verdict: &Verdict<()>) -> Vec<(&str, Cut)> {
    let slow = verdict.slow.iter();
    slow.map(|slow| (&*slow.member, slow.cut)).collect()
}

#[test]
fn a_slow_local_network_blames_no_member_but_tells_whom_it_left_early() {
    let mut redial = Redial::default();
    runs_out(&mut redial, "a", measured());
    redial.begin(measured(), false, ms(4700));
    redial.ran_out("b".into(), ms(4000), ());
    redial.go_back().unwrap();
    assert_eq!(redial.begin(measured(), false, ms(700)), None);
    redial.ran_out("a".into(), ms(700), ());
    let verdict = redial.gave_up();
    assert!(verdict.local);
    let shortened = verdict.slow.iter().filter(|slow| slow.shortened);
    let shortened: Vec<_> = shortened.map(|slow| &*slow.member).collect();
    assert_eq!(shortened, ["a"]);
}

#[test]
fn a_member_slow_alone_is_judged_by_its_last_attempt() {
    let slow = |returns: bool| {
        let mut redial = Redial::default();
        runs_out(&mut redial, "a", measured());
        redial.begin(measured(), false, ROOM);
        redial.failed();
        if returns {
            redial.go_back().unwrap();
            assert_eq!(redial.begin(measured(), false, ms(4690)), None);
            redial.ran_out("a".into(), ms(4690), ());
        }
        redial.gave_up()
    };
    for (returns, cut) in [(false, Cut::First), (true, Cut::No)] {
        let verdict = slow(returns);
        assert!(!verdict.local);
        assert_eq!(members(&verdict), [("a", cut)]);
    }
}

#[test]
fn a_connect_blames_the_slow_only_when_it_was_not_slow_itself() {
    let blames = |budget: Budget, elapsed: u64| {
        let mut redial = Redial::default();
        runs_out(&mut redial, "a", measured());
        redial.begin(budget, true, ROOM);
        let verdict = redial.connected(ms(elapsed));
        assert_eq!(members(&verdict), [("a", Cut::First)]);
        !verdict.local
    };
    assert!(blames(measured(), 300));
    assert!(!blames(measured(), 301));
    assert!(blames(Budget::default(), 1000));
    assert!(!blames(Budget::default(), 1001));

    let mut redial = Redial::default();
    runs_out(&mut redial, "a", measured());
    redial.go_back().unwrap();
    redial.begin(measured(), false, ROOM);
    let verdict = redial.connected(ms(40));
    assert!(!verdict.local);
    assert!(verdict.slow.is_empty(), "it is the one that connected");
}

#[test]
fn attempts_that_ran_out_of_full_budgets_are_their_members_failures() {
    let full = Budget {
        short: Some(ms(1000)),
        full: ms(1000),
        cut: Cut::Again,
    };
    let mut redial = Redial::default();
    for member in ["a", "b", "c"] {
        assert_eq!(runs_out(&mut redial, member, full), ms(1000));
    }
    assert_eq!(redial.go_back(), None);
    let verdict = redial.gave_up();
    assert!(!verdict.local);
    assert_eq!(
        members(&verdict),
        [("a", Cut::No), ("b", Cut::No), ("c", Cut::No)]
    );
}
