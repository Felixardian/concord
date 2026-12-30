use super::*;

impl Regexes {
    pub(crate) fn holds(&self, source: &str) -> bool {
        lock(&self.built).contains_key(source)
    }
}

#[test]
fn short_memory_keeps_no_regex_of_any_section() {
    let (pool, pressure) = (RegexPool::default(), Arc::<Pressure>::default());
    let (old, new) = (pool.section(&pressure), pool.section(&pressure));
    let (ad, bad) = (Arc::from("^ad"), Arc::from("("));
    let running = old.get(&ad).unwrap();
    assert!(new.get(&ad).is_some());
    assert!(new.get(&bad).is_none());

    assert!(pressure.set(PRESSURE_NO_BODIES));
    pool.shed();
    assert_eq!(Arc::strong_count(&running), 1);
    assert!(running.is_match("ad").unwrap());
    assert!(!old.holds(&ad) && !new.holds(&ad));
    assert!(
        new.holds(&bad),
        "it would be compiled, and told of, each time"
    );
    for section in [&old, &new, &pool.section(&pressure)] {
        assert!(section.get(&ad).unwrap().is_match("ad").unwrap());
        assert!(!section.holds(&ad));
    }

    pressure.set(0);
    assert!(new.get(&ad).is_some());
    assert!(new.holds(&ad));
}
