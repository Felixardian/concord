use super::*;

impl Literals {
    pub(in crate::rules) fn rules(&self) -> Vec<usize> {
        let mut rules: Vec<usize> = self
            .starts
            .iter()
            .map(|(_, rule)| *rule)
            .chain(self.floating.iter().map(|literal| literal.rule))
            .collect();
        rules.sort_unstable();
        rules.dedup();
        rules
    }

    pub(in crate::rules) fn heap_bytes(&self) -> usize {
        std::mem::size_of_val(self.starts.as_slice())
            + std::mem::size_of_val(self.floating.as_slice())
            + std::mem::size_of_val(self.start_lens.as_slice())
            + std::mem::size_of_val(self.key_lens.as_slice())
    }
}

const LITERALS: [(&str, usize, bool); 18] = [
    ("https://a.test/", 0, true),
    ("https://a.test/", 1, true),
    ("https://a.test/", 2, true),
    ("https://a.test/ads", 3, true),
    ("https://a.test/", 4, false),
    ("a.test/", 5, false),
    ("/ads", 6, false),
    ("/ads", 7, false),
    ("ads/", 8, false),
    ("s", 9, false),
    ("/ads/ban", 10, false),
    ("/ads/banner", 11, false),
    ("/ads/banker", 12, false),
    ("/ads/banner", 13, false),
    ("aaaa", 14, false),
    ("é/広告", 15, false),
    ("広", 16, true),
    ("ads\0", 17, false),
];

const TEXTS: [&str; 12] = [
    "https://a.test/",
    "https://a.test/ads",
    "https://a.test/ads/banner",
    "https://a.test/ads/banker/ads/banner",
    "http://b.test/?to=https://a.test/ads/",
    "x/ads",
    "ads",
    "aaaaaaaaa",
    "広告/é/広告",
    "https://a.tes",
    "s",
    "",
];

fn found(literals: &Literals, text: &str) -> Vec<usize> {
    let mut rules = Vec::new();
    literals.collect(text.as_bytes(), &mut rules);
    rules.sort_unstable();
    rules.dedup();
    rules
}

#[test]
fn a_text_finds_every_rule_whose_literal_it_holds() {
    let mut literals = Literals::default();
    for (literal, rule, at_start) in LITERALS {
        literals.add(literal.as_bytes(), rule, at_start);
    }
    literals.finish();
    for text in TEXTS {
        let held: Vec<usize> = LITERALS
            .iter()
            .filter(|(literal, _, at_start)| {
                if *at_start {
                    text.starts_with(literal)
                } else {
                    text.contains(literal)
                }
            })
            .map(|(_, rule, _)| *rule)
            .collect();
        assert_eq!(found(&literals, text), held, "{text}");
    }
}

#[test]
fn literals_of_one_hash_are_all_candidates() {
    let mut literals = Literals::default();
    literals.add(b"https://a.test/", 0, true);
    literals.add(b"https://b.test/", 1, true);
    literals.add(b"/collect/a", 2, false);
    literals.add(b"/collect/b", 3, false);
    literals.starts[1].0 = literals.starts[0].0;
    literals.floating[1].hash = literals.floating[0].hash;
    literals.finish();
    assert_eq!(found(&literals, "https://a.test/collect/a"), [0, 1, 2, 3]);
    assert!(found(&literals, "https://c.test/collect/c").is_empty());
}
