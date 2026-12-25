//! What a hostile module may cost to read.

use std::collections::BTreeMap;

use super::*;

fn read(text: &str) -> ModuleDef {
    let none = BTreeMap::new();
    let environment = Environment {
        system: "macOS".to_string(),
        language: String::new(),
        system_version: String::new(),
    };
    let input = ModuleInput {
        arguments: &none,
        attachments: &none,
        environment: &environment,
        limit: super::ModuleLimit::default(),
    };
    read_module(text, &input).unwrap()
}

fn held(def: &ModuleDef) -> usize {
    let lists = &def.lists;
    let headers = lists
        .header_rewrite
        .iter()
        .filter_map(|line| line.def.as_ref().ok());
    headers.map(|def| def.pattern.len()).sum::<usize>()
        + def
            .rules
            .iter()
            .map(|line| line.def.rule.len())
            .sum::<usize>()
}

fn past_the_limit(def: &ModuleDef) -> bool {
    def.ignored.iter().any(|line| {
        line.detail
            .as_ref()
            .is_some_and(|detail| detail.contains("expands past"))
    })
}

#[test]
fn a_loon_value_naming_other_arguments_is_not_filled_in_again() {
    let mut text = String::from("[Argument]\n");
    for level in 0..5 {
        let next = format!("{{a{}}}", level + 1).repeat(10);
        text.push_str(&format!("a{level} = input,\"{next}\"\n"));
    }
    text.push_str("a5 = input,x\n[Rule]\nDOMAIN-KEYWORD,{a4},DIRECT\n");
    let def = read(&text);
    assert_eq!(
        def.rules.first().map(|line| line.def.rule.as_str()),
        Some(format!("DOMAIN-KEYWORD,{}", "{a5}".repeat(10)).as_str())
    );
}

#[test]
fn text_a_line_repeats_is_held_to_a_limit() {
    let long = "x".repeat(200_000);
    let adds = vec!["response.header.add(\"A\", \"b\")"; 1000].join(" | ");
    let loon = format!("[Rewrite]\nresponse if ${{url}} ~= /{long}/ then {adds}\n");
    let legacy = format!(
        "[Rewrite]\n^{long} response-header-add{}\n",
        " A b".repeat(1000)
    );
    let surge = format!(
        "#!arguments=a:{long}\n[Rule]\n{}",
        "DOMAIN-KEYWORD,{{{a}}},DIRECT\n".repeat(1000)
    );
    let anchors = format!(
        "[Rewrite]\nrequest if ${{request.header[{}]}} ~= /{}/ then reject(200)\n",
        "A".repeat(50_000),
        "^".repeat(50_000)
    );
    for text in [loon, legacy, surge, anchors] {
        let def = read(&text);
        assert!(past_the_limit(&def));
        assert!(held(&def) <= 65 << 20, "{}", held(&def));
    }
}

#[test]
fn deep_nesting_is_refused() {
    let depth = 200_000;
    let requirement = |expression: String| read(&format!("#!requirement={expression}\n")).off;
    assert_eq!(
        requirement(format!("{}SYSTEM = 'macOS'", "!".repeat(depth))),
        None
    );
    assert_eq!(
        requirement("(".repeat(depth)),
        Some(ModuleOff::RequirementUnreadable)
    );
    let loon = format!("[Rewrite]\nrequest if {}\n", "(".repeat(depth));
    let rule = format!(
        "[Rule]\n{}DOMAIN,a.test{},DIRECT\n",
        "NOT,((".repeat(5000),
        "))".repeat(5000)
    );
    for text in [loon, rule] {
        let def = read(&text);
        assert_eq!(
            def.ignored.first().map(|line| line.reason),
            Some(IgnoreReason::Unreadable)
        );
    }
}

#[test]
fn a_long_line_gives_all_its_hosts() {
    let hosts: Vec<String> = (0..4000)
        .map(|at| format!("host{at}.example.com"))
        .collect();
    let text = format!("http:\n  mitm: [{}]\n", hosts.join(", "));
    let def = read(&text);
    assert!(def.ignored.is_empty());
    let section = def.section(&text);
    assert_eq!(section.hostname.len(), hosts.len());
    let [first, .., last] = section.hostname.as_slice() else {
        panic!("no hosts");
    };
    assert!(std::sync::Arc::ptr_eq(&first.text, &last.text));
}

#[test]
fn what_concord_does_not_read_is_noted_once() {
    let name = "n".repeat(100_000);
    let line = "a\n#!REQUIREMENT SYSTEM='iOS' b\n{{{x}}}\n";
    let surge = format!("#!arguments=x:y\n[{name}]\n{}", line.repeat(10_000));
    let stash = format!("http:\n  ? {name}\n  :\n{}", "    - a\n".repeat(30_000));
    for (text, detail) in [(surge, name.clone()), (stash, format!("http.{name}"))] {
        let def = read(&text);
        let mut named = def.ignored.iter().filter(|line| line.detail.is_some());
        let note = named.next().unwrap();
        assert_eq!((note.line, &note.detail), (2, &Some(detail)));
        assert!(named.next().is_none());
    }
}

#[test]
fn a_long_ruleset_name_gives_one_set() {
    let name = "n".repeat(100_000);
    let text = format!(
        "[Rule]\nRULE-SET,{name},DIRECT\n[Ruleset {name}]\n{}",
        "DOMAIN,a.test\n".repeat(30_000)
    );
    let def = read(&text);
    let [set] = def.rule_sets.as_slice() else {
        panic!("{} sets", def.rule_sets.len());
    };
    assert_eq!(set.name.len(), "mitm-".len() + 12);
    let RuleSetSource::Inline { rules } = &set.source else {
        panic!("{:?}", set.source);
    };
    assert_eq!(rules.len(), 30_000);
}
