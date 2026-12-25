use super::*;

fn parse(text: &str) -> Map {
    parse_document(text).unwrap().root
}

fn marked(templates: &Templates) -> Vec<String> {
    let mut paths = Vec::new();
    for (key, inside) in &templates.0 {
        paths.push(key.clone());
        paths.extend(marked(inside).iter().map(|path| format!("{key}/{path}")));
    }
    paths
}

#[test]
fn plain_scalars_keep_their_spelling_when_ambiguous() {
    let root = parse("a: 443\nb: 0x1BB\nc: 000000\nd: yes\ne: 1.5\nf: ~\ng: true\nh: \"443\"\n");
    assert_eq!(root["a"], Value::from(443));
    assert_eq!(root["b"], Value::from("0x1BB"));
    assert_eq!(root["c"], Value::from("000000"));
    assert_eq!(root["d"], Value::from("yes"));
    assert_eq!(root["e"], Value::from(1.5));
    assert_eq!(root["f"], Value::Null);
    assert_eq!(root["g"], Value::from(true));
    assert_eq!(root["h"], Value::from("443"));
}

#[test]
fn merge_keys_and_anchors_expand() {
    let root = parse(
        "base: &b {type: ss, port: 1, name: base}\nitems:\n  - <<: *b\n    name: one\n  - <<: [*b]\n    port: 2\n",
    );
    let items = root["items"].as_array().unwrap();
    assert_eq!(items[0]["name"], "one");
    assert_eq!(items[0]["type"], "ss");
    assert_eq!(items[0]["port"], 1);
    assert_eq!(items[1]["name"], "base");
    assert_eq!(items[1]["port"], 2);
}

#[test]
fn explicit_merge_keys_follow_the_yaml_tag() {
    for key in [
        "!!merge '<<'",
        "!<!!merge> '<<'",
        "!<tag:yaml.org,2002:merge> '<<'",
    ] {
        let root = parse(&format!(
            "base: &b {{a: 1, b: 2}}\nitem: {{{key}: *b, a: 3}}\n"
        ));
        assert_eq!(root["item"], serde_json::json!({"a": 3, "b": 2}));
    }
    let root = parse("item: {'<<': 7}\n");
    assert_eq!(root["item"]["<<"], 7);
    let root = parse("key: &key '<<'\nitem: {*key : 7, <<: {a: 1}}\n");
    assert_eq!(root["item"], serde_json::json!({"<<": 7, "a": 1}));
}

#[test]
fn merge_tag_directive_uses_the_resolved_prefix() {
    let input =
        "%TAG !m! !!\n---\nproxy-providers:\n  p: {!m!merge '<<': {type: file, path: p.yaml}}\n";
    let config = crate::load_str(input, &crate::LoadOptions::default()).unwrap();
    assert!(
        config
            .proxy_providers
            .iter()
            .any(|provider| provider.name == "p")
    );

    let literal = input.replace("!m! !!", "!m! tag:example.test,2026:");
    let root = parse(&literal);
    assert_eq!(root["proxy-providers"]["p"]["<<"]["type"], "file");
}

#[test]
fn invalid_explicit_merge_source_stays_a_literal_key_in_extra() {
    let input = "rules:\n  - MATCH,DIRECT\nx-note: {!!merge '<<': 7}\n";
    crate::load_str(input, &crate::LoadOptions::default()).unwrap();
    let config = crate::raw::parse_raw_str(input).unwrap();
    assert_eq!(config.extra["x-note"], serde_json::json!({"<<": 7}));
    let invalid_implicit = input.replace("!!merge '<<'", "<<");
    assert!(crate::raw::parse_raw_str(&invalid_implicit).is_err());
}

#[test]
fn ordinary_merge_sources_keep_their_existing_acceptance_and_order() {
    let root = parse("x-note: {<<: {a: 1}, <<: {a: 2, b: 3}}\ns: &s [{c: 4}]\nitem: {<<: *s}\n");
    assert_eq!(root["x-note"], serde_json::json!({"a": 1, "b": 3}));
    assert_eq!(root["item"], serde_json::json!({"c": 4}));
}

#[test]
fn aliasing_is_held_to_go_yaml_ratio() {
    let list = format!("[{}]", vec!["x"; 1000].join(", "));
    let refs = |count: usize| vec!["*a"; count].join(", ");
    let few = format!("a: &a {list}\nb: [{}]\n", refs(50));
    assert!(parse_document(&few).is_ok());
    let many = format!("a: &a {list}\nb: [{}]\n", refs(150));
    let err = parse_document(&many).unwrap_err().to_string();
    assert!(err.contains("excessive aliasing"), "{err}");
}

#[test]
fn anchors_around_anchors_are_held_to_the_alias_ratio() {
    let list = vec!["x"; 2000].join(", ");
    let nested = |levels: usize| {
        let open: String = (0..levels).map(|at| format!("&a{at} [")).collect();
        format!("a: {open}{list}{}\n", "]".repeat(levels))
    };
    assert!(parse_document(&nested(20)).is_ok());
    let err = parse_document(&nested(200)).unwrap_err().to_string();
    assert!(err.contains("excessive aliasing"), "{err}");
}

#[test]
fn aliases_nest_no_deeper_than_the_text_may() {
    let chain = |links: usize| {
        let mut text = String::from("a0: &a0 [x]\n");
        for at in 1..=links {
            let inner = format!("{}*a{}{}", "[".repeat(50), at - 1, "]".repeat(50));
            text.push_str(&format!("a{at}: &a{at} {inner}\n"));
        }
        text
    };
    assert!(parse_document(&chain(5)).is_ok());
    let err = parse_document(&chain(300)).unwrap_err();
    assert_eq!(err.line, Some(7));
    assert!(err.to_string().contains("too deep"), "{err}");
}

#[test]
fn duplicate_keys_are_rejected() {
    let err = parse_document("hunter2: 1\nhunter2: 2\n").unwrap_err();
    assert!(err.message().contains("already defined"), "{err}");
    assert!(!err.to_string().contains("hunter2"), "{err}");
    assert_eq!(err.line, Some(2));
}

#[test]
fn aliases_of_scalar_keys_and_values_can_be_used_as_keys() {
    let root = parse("key: &first field\n*first : val\n&second other: 1\ncopy: *second\n");
    assert_eq!(root["field"], "val");
    assert_eq!(root["other"], 1);
    assert_eq!(root["copy"], "other");
    let root =
        parse("a: &a TRUE\n*a : value\nnumber: &number 1.5\ncopy: *number\n*number : other\n");
    assert_eq!(root["a"], true);
    assert_eq!(root["TRUE"], "value");
    assert_eq!(root["copy"], 1.5);
    assert_eq!(root["1.5"], "other");
}

#[test]
fn alias_keys_charge_their_text_before_expanding() {
    let key = "k".repeat(16 * 1024);
    let entries = "  - {*key : value}\n".repeat(16);
    let profile = format!("shared: &key \"{key}\"\nitems:\n{entries}");
    let error = parse_document(&profile).unwrap_err();
    assert!(error.message().contains("excessive aliasing"), "{error}");
}

#[test]
fn compact_rules_take_precedence_over_merge_and_still_reject_duplicate_keys() {
    let text = "base: &base {rules: ['MATCH,REJECT']}\n<<: *base\nrules:\n  - MATCH,DIRECT\n";
    let parsed = parse_document(text).unwrap();
    assert_eq!(parsed.rules.unwrap(), ["MATCH,DIRECT"]);
    assert!(!parsed.root.contains_key("rules"));
    for text in [
        "rules: ['MATCH,DIRECT']\nrules:\n  - MATCH,REJECT\n",
        "rules:\n  - MATCH,DIRECT\nrules: ['MATCH,REJECT']\n",
    ] {
        assert!(
            parse_document(text)
                .unwrap_err()
                .message()
                .contains("already defined")
        );
    }
}

#[test]
fn ordinary_root_rules_keep_their_position_and_override_merges() {
    let text =
        "first: &base {rules: ['MATCH,REJECT']}\n<<: *base\nrules: ['MATCH,DIRECT']\nlast: true\n";
    for parse in [parse_document, parse_document_plain, parse_override] {
        let parsed = parse(text).unwrap();
        assert!(parsed.rules.is_none());
        assert_eq!(
            parsed.root.keys().map(String::as_str).collect::<Vec<_>>(),
            ["first", "rules", "last"]
        );
        assert_eq!(parsed.root["rules"][0], "MATCH,DIRECT");
        assert_eq!(parsed.root["first"]["rules"][0], "MATCH,REJECT");
    }
}

#[test]
fn composite_mapping_keys_are_rejected() {
    for text in [
        "? [left, right]\n: value\nnext: 1\n",
        "? {left: right}\n: value\nnext: 1\n",
        "key: &key [name]\n*key : value\nnext: 1\n",
    ] {
        let error = parse_document(text).unwrap_err();
        assert!(error.message().contains("invalid map key"), "{error}");
    }
}

#[test]
fn a_continuation_of_a_quoted_scalar_does_not_supply_rules() {
    let text = "note: \"starting\n  rules:\n  - MATCH,DIRECT\n  ending\"\n";
    let plain = parse_document_plain(text).unwrap();
    let parsed = parse_document(text).unwrap();
    assert_eq!(parsed.root, plain.root);
    assert!(parsed.rules.is_none());

    let invalid = text.replace("\n  rules:", "\nrules:");
    let plain = parse_document_plain(&invalid).unwrap_err();
    let parsed = parse_document(&invalid).unwrap_err();
    assert_eq!(parsed.message(), plain.message());
}

#[test]
fn only_the_first_document_supplies_rules() {
    let parsed = parse_document("mode: rule\n---\nrules:\n  - MATCH,DIRECT\n").unwrap();
    assert_eq!(parsed.root["mode"], "rule");
    assert!(parsed.rules.is_none());
    assert!(!parsed.root.contains_key("rules"));
}

#[test]
fn rules_text_in_a_quoted_flow_mapping_value_stays_in_the_value() {
    let text = "{note: \"starting\nrules:\n- MATCH,DIRECT\nending\"}\n";
    let parsed = parse_document(text).unwrap();
    assert_eq!(parsed.root["note"], "starting rules: - MATCH,DIRECT ending");
    assert_eq!(parsed.root, parse_document_plain(text).unwrap().root);
    assert!(parsed.rules.is_none());
    assert!(parsed.lines.rules.is_empty());
}

#[test]
fn only_the_first_document_needs_valid_directives() {
    let text = "rules:\n- MATCH,DIRECT\n...\n%YAML 1.2\n%YAML 1.2\n---\nmode: direct\n";
    let parsed = parse_document(text).unwrap();
    assert_eq!(
        parsed.rules.unwrap().iter().collect::<Vec<_>>(),
        ["MATCH,DIRECT"]
    );
    assert_eq!(parsed.lines.rules, [2]);
    assert!(!parsed.root.contains_key("mode"));
}

#[test]
fn short_ids_stay_text_in_every_position() {
    let root = parse(
        "proxies:\n  - {name: o, reality-opts: {public-key: k, short-id: 0123}}\n  - name: z\n    reality-opts:\n      short-id: 00\n  - name: e\n    reality-opts:\n      short-id: 1e5\n  - name: q\n    reality-opts:\n      short-id: \"0189\"\nlisteners:\n  - reality-config:\n      short-id: [01234567, \"\"]\n",
    );
    let proxies = root["proxies"].as_array().unwrap();
    assert_eq!(proxies[0]["reality-opts"]["short-id"], "0123");
    assert_eq!(proxies[1]["reality-opts"]["short-id"], "00");
    assert_eq!(proxies[2]["reality-opts"]["short-id"], "1e5");
    assert_eq!(proxies[3]["reality-opts"]["short-id"], "0189");
    let ids = root["listeners"][0]["reality-config"]["short-id"]
        .as_array()
        .unwrap();
    assert_eq!(ids[0], "01234567");
    assert_eq!(ids[1], "");
}

#[test]
fn compact_rules_match_the_plain_parse() {
    let text = "mixed-port: 7890\nrules:\n  - DOMAIN,a.com,DIRECT # note\n  # comment\n\n  - IP-CIDR,10.0.0.0/8,DIRECT,no-resolve\n  - MATCH,PROXY\n  - \"DOMAIN,b.com,DIRECT\"\n  - 'null'\n  - \"\"\nmode: rule\n";
    let compact = parse_document(text).unwrap();
    let plain = parse_document_plain(text).unwrap();
    assert!(!compact.root.contains_key("rules"));
    let compact_rules: Vec<&str> = compact.rules.as_ref().unwrap().iter().collect();
    assert_eq!(serde_json::json!(compact_rules), plain.root["rules"]);
    assert_eq!(compact.root["mode"], plain.root["mode"]);
    assert_eq!(compact.lines.rules, vec![3, 6, 7, 8, 9, 10]);
}

#[test]
fn compact_rules_fall_back_on_flow_anchors_and_non_strings() {
    for text in [
        "rules:\n  - \"DOMAIN,a.com,DIRECT\"\n  - 1\n",
        "rules: [MATCH,P]\n",
        "rules:\n  - &x MATCH,P\n",
        "rules:\n  - a: b\n",
        "rules:\n  - !!str MATCH,P\n",
    ] {
        let parsed = parse_document(text).unwrap();
        assert!(parsed.rules.is_none(), "{text}");
    }
}

#[test]
fn indentless_rule_lists_are_scanned() {
    let doc = parse_document("rules:\n- MATCH,P\nmode: global\n").unwrap();
    assert_eq!(doc.rules.unwrap(), ["MATCH,P"]);
    assert_eq!(doc.root["mode"], "global");
}

#[test]
fn written_yaml_parses_back_to_the_same_tree() {
    let value = serde_json::json!({
        "proxies": [
            {"name": "a b", "port": 443, "short-id": "0123", "alpn": ["h2", "http/1.1"], "empty": [], "nested": {"x": null, "y": true, "z": "yes"}},
            {"name": "- dash", "pass": "p: w # x", "text": "line\nbreak"}
        ],
        "dns": {"nameserver": ["https://doh.pub/dns-query", "tls://223.5.5.5:853"]},
        "rule": ["DOMAIN,a,b"],
        "hosts": {},
        "list": [[1, 2], [3], [], {}]
    });
    let text = to_yaml(&value);
    assert!(text.contains("- []\n  - {}\n"), "{text}");
    let parsed = parse_document_plain(&text).unwrap();
    assert_eq!(Value::Object(parsed.root), value, "{text}");
}

#[test]
fn emitted_yaml_uses_the_same_layout_in_each_container() {
    let items = [
        Map::new(),
        serde_json::from_value(serde_json::json!({"nested":[[1], {}, []]})).unwrap(),
    ];
    assert_eq!(
        to_yaml(&serde_json::json!({"items": items})),
        "items:\n  - {}\n  - nested:\n      - - 1\n      - {}\n      - []\n"
    );
    assert_eq!(to_yaml(&serde_json::json!({})), "");
    assert_eq!(to_yaml(&serde_json::json!([[], [{}]])), "- []\n- - {}\n");
    assert_eq!(to_yaml(&Value::Null), "null\n");

    for lines in [vec![], vec!["MATCH,DIRECT", "quoted:\ntext"]] {
        let mut compact = String::new();
        write_rules(&mut compact, "rules", &lines.iter().copied().collect());
        assert_eq!(compact, to_yaml(&serde_json::json!({"rules": lines})));
    }
}

#[test]
fn a_scalar_document_is_not_a_config() {
    assert!(parse_document("just text").is_err());
    assert!(parse_document("").unwrap().root.is_empty());
}

#[test]
fn keys_whose_value_defines_an_anchor_are_marked_by_path() {
    let parsed = parse_document(
        "a: &a {x: 1}\nb:\n  c: {d: &d [1]}\n  e: *a\nf: [&f 1]\ng: *a\nh: {<<: *a}\nrules:\n  - MATCH,DIRECT\n",
    )
    .unwrap();
    assert_eq!(
        marked(&parsed.anchored),
        ["a", "b", "b/c", "b/c/d", "f", "f/0"]
    );
}

#[test]
fn aliases_and_merges_carry_the_templates_inside_what_they_copy() {
    let parsed = parse_document(
        "x: &x {t: &t 1, u: 2}
l: [*x]
m: {<<: *x, t: 3}
n: {<<: [{}, *x]}
",
    )
    .unwrap();
    assert_eq!(
        marked(&parsed.anchored),
        ["l", "l/0", "l/0/t", "m", "n", "n/t", "x", "x/t"]
    );
}

#[test]
fn yaml_emission_round_trips_control_chars_del_and_long_keys() {
    let long_key = "k".repeat(1030);
    let seq_long_key = "s".repeat(1030);
    let special = "a\0\x07\x08\t\n\x0b\x0c\r\x1b\x1f\x7f\u{0085}\u{009f}\u{00a0}\u{2028}\u{2029}\u{fffe}\u{ffff}z";
    let mut root = Map::new();
    root.insert("special".into(), Value::String(special.into()));
    root.insert(long_key.clone(), Value::String("top-val".into()));
    root.insert("a\nb".into(), Value::String("lf".into()));
    root.insert("c\rd".into(), Value::String("cr".into()));
    let mut item = Map::new();
    item.insert(seq_long_key.clone(), Value::String("seq-val".into()));
    root.insert("list".into(), Value::Array(vec![Value::Object(item)]));
    let text = to_yaml(&Value::Object(root.clone()));
    assert!(!text.contains('\x7f'), "raw DEL must be escaped: {text:?}");
    assert!(text.contains("? \"a\\nb\"\n:"), "{text}");
    assert!(text.contains("? \"c\\rd\"\n:"), "{text}");
    let parsed = parse_document_plain(&text).unwrap();
    assert_eq!(parsed.root, root, "{text}");
}

#[test]
fn an_override_keeps_each_key_once() {
    let top = "t".repeat(1_000);
    let keys: String = (0..100).map(|at| format!("  k{at}: [a, b]\n")).collect();
    let text = format!("{top}:\n{keys}");
    let lines = parse_override(&text).unwrap().lines;
    let top = &lines.keys[&top];
    assert_eq!((top.line, top.keys.len()), (1, 100));
    let last = &top.keys["k99"];
    assert_eq!((last.line, last.items.as_slice()), (101, &[101, 101][..]));
    let kept: usize = top.keys.keys().map(String::len).sum();
    assert!(kept < 400, "{kept}");
}
