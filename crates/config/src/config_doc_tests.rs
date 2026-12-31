//! Holds `docs/config.yaml` to the code. A line there is prose after `# `, an example to uncomment after a `#` with no
//! space, and otherwise a default. In a list the first entry and those with a capital in front show the shared keys.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};

use indexmap::IndexMap;
use serde_json::Value;

use crate::group::GroupKind;
use crate::mitm::{MitmLimits, MitmSection, modules::ModuleSpec};
use crate::provider::{read_proxy_provider, take_rule_providers};
use crate::proxy::{T0_PROXY_TYPES, T1_PROXY_TYPES};
use crate::{Capabilities, LoadOptions, LoadReport, Map, Platform, Profile, keys, listener};

const DOC: &str = include_str!("../../../docs/config.yaml");
/// The sections that are examples, as a profile has none by default.
const LISTS: &str =
    "proxies proxy-providers proxy-groups rule-providers rules sub-rules listeners tunnels";
/// Keys read only to refuse them or to say they have no effect, ones prose names, as those a download connection or a
/// Snell plugin shares with the upload or an ss plugin, and ones whose reader names no parent.
const NOT_SHOWN: &str = "restls-opts tlsmirror-opts mekya-opts mkcp-opts ws-path ws-headers statistic reduce-rtt workers
    content-padding-addition rekey-after-time rekey-timeout reject-after-time keepalive-timeout max-handshake-attempts
    disable-cookies path-in-bundle kcp-tun mekya-config mkcp-config res-tls tlsmirror-config proxies.shadowquic.zero-rtt
    proxies.socks5.sni proxies.wireguard.allowed-ips proxies.snell.obfs-opts proxies.vless.xhttp-opts.download-settings
    listeners.hysteria2-realm.alpn listeners.shadowsocks.users.name listeners.vless.xhttp-config.uplink-chunk-size
    listeners.vless.xhttp-config.uplink-http-method override-expr proxies.wireguard.ip-stack.mode
    proxies.masque.ip-stack.mode proxies.openvpn.ip-stack.mode";
/// Keys read only without a certificate or only with the whole profile, and a user's name where another list of users
/// is read by the same path.
const NOT_READ: [&str; 4] = ["type", "allow-insecure", "standalone", "users.alice"];

thread_local! {
    static READ: RefCell<BTreeSet<String>> = RefCell::default();
}

pub(crate) fn note_read(path: &str, key: &str) {
    let path: String = path.split(['[', ']']).step_by(2).collect();
    READ.with_borrow_mut(|read| read.insert(under(&path, key)));
}

fn under(path: &str, key: &str) -> String {
    format!("{path}.{key}").trim_start_matches('.').to_string()
}

fn parse(text: &str) -> Value {
    let document = crate::yaml::parse_document_plain(text);
    Value::Object(document.unwrap_or_else(|err| panic!("{err}\n{text}")).root)
}

fn load(text: &str) -> crate::Result<Profile> {
    let mut options = LoadOptions::default();
    options.capabilities.platform = Platform::Linux;
    crate::load_str(text, &options)
}

/// Each commented example under the keys it belongs to, with its line.
fn examples() -> Vec<(usize, Value)> {
    let indent = |line: &str| line.len() - line.trim_start().len();
    let lines: Vec<&str> = DOC.lines().collect();
    let mut found = Vec::new();
    let mut at = 0;
    while at < lines.len() {
        let first = at;
        let mut text = Vec::new();
        while let Some(body) = lines.get(at).and_then(|l| l.trim_start().strip_prefix('#'))
            && !body.is_empty()
            && (!body.starts_with(' ') || (body.starts_with("  ") && !text.is_empty()))
        {
            text.push(lines[at].replacen('#', "", 1));
            at += 1;
        }
        at += 1;
        let Some(mut depth) = text.first().map(|line| indent(line)) else {
            continue;
        };
        for line in lines[..first].iter().rev() {
            if !line.trim_start().starts_with('#') && !line.is_empty() && indent(line) < depth {
                depth = indent(line);
                text.insert(0, (*line).to_string());
            }
        }
        found.push((first + 1, parse(&text.join("\n"))));
    }
    found
}

/// Uncomments an example: its keys replace those there, and a named entry of a list adds to its namesake.
fn merge(base: &mut Value, over: Value) {
    match (base, over) {
        (Value::Object(base), Value::Object(over)) => {
            for (key, value) in over {
                merge(base.entry(key).or_insert(Value::Null), value);
            }
        }
        (Value::Array(base), Value::Array(over)) if over.iter().all(|e| e["name"].is_string()) => {
            for entry in over {
                match base.iter_mut().find(|known| known["name"] == entry["name"]) {
                    Some(known) => merge(known, entry),
                    None => base.push(entry),
                }
            }
        }
        (base, over) => *base = over,
    }
}

/// The file as it stands, then with each example uncommented.
fn versions() -> Vec<(usize, Value)> {
    let mut versions = vec![(0, parse(DOC))];
    for (line, example) in examples() {
        let mut version = versions[0].1.clone();
        merge(&mut version, example);
        versions.push((line, version));
    }
    versions
}

/// The keys of `value`, and those of what it holds where `open` says its keys are not the user's own.
fn shown(value: &Value, path: &str, open: &dyn Fn(&str) -> bool, out: &mut BTreeSet<String>) {
    match value {
        Value::Object(map) if open(path) => {
            for (key, value) in map {
                let path = under(path, key);
                shown(value, &path, open, out);
                out.insert(path);
            }
        }
        Value::Array(items) => items.iter().for_each(|item| shown(item, path, open, out)),
        _ => {}
    }
}

fn entries<'a>(version: &'a Value, section: &str) -> Vec<&'a Map> {
    let items: Vec<&Value> = match &version[section] {
        Value::Object(map) => map.values().collect(),
        list => list.as_array().unwrap().iter().collect(),
    };
    items.into_iter().filter_map(Value::as_object).collect()
}

fn text<'a>(map: &'a Map, key: &str) -> &'a str {
    map.get(key).and_then(Value::as_str).unwrap_or_default()
}

#[test]
fn the_file_and_each_example_load_without_a_notice() {
    assert_eq!(load(DOC).unwrap().warnings(), []);
    let mut problems = Vec::new();
    for (line, version) in versions() {
        match load(&version.to_string()).map(|profile| profile.warnings()) {
            Ok(warnings) if warnings.is_empty() => {}
            other => problems.push(format!("line {line}: {other:?}")),
        }
    }
    for (line, example) in examples() {
        let mitm = &example["mitm"];
        let alone = example.as_object().unwrap().len() > 1;
        if alone && !mitm["script"].is_null() && mitm["enable"] != true {
            problems.push(format!("line {line}: its script does not run"));
        }
    }
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

#[test]
fn a_key_written_plainly_shows_its_default() {
    let mut whole = parse(DOC);
    let map = whole.as_object_mut().unwrap();
    map.retain(|key, _| !LISTS.split(' ').any(|list| list == key));
    let mut mitm = MitmSection::read(map.remove("mitm").unwrap().as_object().unwrap()).unwrap();
    assert_eq!(mitm.auto_quic_block.take(), Some(true));
    assert_eq!(mitm.decrypt_tls.take(), Some(true));
    assert_eq!(mitm, MitmSection::default());
    let [shown, unset] =
        [whole.to_string().as_str(), "{}"].map(|text| format!("{:#?}", load(text).unwrap()));
    let mut lines = shown.lines().zip(unset.lines());
    assert_eq!(lines.find(|(shown, unset)| shown != unset), None);
    assert_eq!(shown.len(), unset.len());
    for (section, tiers) in keys::SECTIONS {
        let path: Vec<&str> = section.split('.').filter(|key| !key.is_empty()).collect();
        let values = path.iter().fold(&whole, |value, key| &value[*key]);
        for key in tiers.t0.iter().chain(tiers.t1) {
            let default = keys::default_at(path.iter().copied().chain([*key]));
            let default = default.filter(|default| !default.is_null() && !default.is_object());
            if let (Some(value), Some(default)) = (values.get(key), default) {
                assert_eq!(value.to_string(), default.to_string(), "{section}.{key}");
            }
        }
    }
}

#[test]
fn every_key_of_a_section_is_shown_and_no_other() {
    let mut all = BTreeSet::new();
    for (_, version) in versions() {
        shown(&version, "", &|_| true, &mut all);
    }
    let fields = [
        ("mitm", keys::struct_fields::<MitmSection>()),
        ("mitm.limits", keys::struct_fields::<MitmLimits>()),
        ("mitm.modules", keys::struct_fields::<ModuleSpec>()),
        ("experimental", &["dialer-ip4p-convert"]),
    ];
    let mut sections = Vec::from(fields.map(|(name, keys)| (name, keys.to_vec(), vec![])));
    let groups = [("proxy-groups", &keys::GROUP)];
    for (name, of) in keys::SECTIONS.into_iter().chain(groups) {
        sections.push((name, [of.t0, of.t1].concat(), [of.t2, of.inert].concat()));
    }
    for (section, applied, idle) in sections {
        let has = |key: &&str| all.contains(&under(section, key));
        let missing: Vec<_> = applied.into_iter().filter(|key| !has(key)).collect();
        let idle: Vec<_> = idle.into_iter().filter(has).collect();
        assert_eq!(missing, idle, "{section}: not shown | no effect");
    }
}

#[test]
fn every_type_has_an_example() {
    let versions = versions();
    let mut listeners = listener::LISTENER_TYPES.to_vec();
    listeners.retain(|name| !["tun", "sudoku"].contains(name));
    let groups = GroupKind::ALL.map(GroupKind::as_str);
    for (section, types) in [
        ("proxies", [T0_PROXY_TYPES, T1_PROXY_TYPES].concat()),
        ("proxy-groups", groups.to_vec()),
        ("listeners", listeners),
    ] {
        let entries = entries(&versions[0].1, section).into_iter();
        let found: BTreeSet<_> = entries.map(|map| text(map, "type")).collect();
        assert_eq!(found, types.into_iter().collect(), "{section}");
    }
    let mut rules = BTreeSet::new();
    for (_, version) in &versions {
        let lines = version["rules"].as_array().unwrap().iter();
        rules.extend(lines.filter_map(|rule| rule.as_str()?.split(',').next()));
    }
    assert_eq!(rules, crate::rule::rule_type_names().collect());
}

/// Runs an entry's parser for the keys it asks for; the entry was found valid with the whole file.
fn read(section: &str, map: &Map) -> BTreeSet<String> {
    let mut report = LoadReport::default();
    let mut maps = IndexMap::from([(String::new(), map.clone())]);
    let (one, on) = (std::slice::from_ref(map), Platform::Linux);
    READ.take();
    match section {
        "proxies" => drop(crate::parse_proxy(map, &Capabilities::full())),
        "proxy-providers" => drop(read_proxy_provider("", map.clone(), &mut report)),
        "rule-providers" => drop(take_rule_providers(&mut maps, &mut report)),
        _ => drop(listener::read(one, &[], "", "", on, &mut report)),
    }
    READ.take()
}

#[test]
fn the_entries_show_the_keys_their_parsers_read() {
    let versions = versions();
    let mut problems = Vec::new();
    let below = |key: &str, path: &str| key.starts_with(&format!("{path}."));
    for section in "proxies proxy-providers rule-providers listeners".split(' ') {
        let mut types: BTreeMap<&str, [BTreeSet<String>; 2]> = BTreeMap::new();
        let mut shared = BTreeSet::new();
        for (_, version) in &versions {
            for (at, map) in entries(version, section).into_iter().enumerate() {
                let asked = read(section, map);
                let open = |path: &str| path.is_empty() || asked.iter().any(|key| below(key, path));
                let mut keys = BTreeSet::new();
                shown(&Value::Object(map.clone()), "", &open, &mut keys);
                let keys: Vec<_> = keys.iter().map(|key| key.to_ascii_lowercase()).collect();
                if at == 0 || text(map, "name").contains(char::is_uppercase) {
                    shared.extend(keys.iter().cloned());
                }
                let [known, used] = types.entry(text(map, "type")).or_default();
                used.extend(keys);
                known.extend(asked);
            }
        }
        for (kind, [known, used]) in types {
            let unread = used.iter().filter(|key| {
                let known = known.iter().any(|read| read == *key || below(read, key));
                !known && !NOT_READ.contains(&key.as_str())
            });
            problems.extend(unread.map(|key| format!("{section} {kind}: {key} is not read")));
            let absent = known.iter().filter(|key| {
                let full = format!("{section}.{kind}.{key}.");
                let mut skipped = NOT_SHOWN.split_whitespace();
                let skipped =
                    skipped.any(|k| below(&full, k) || key.split('.').any(|part| part == k));
                !skipped && !used.contains(*key) && !shared.contains(*key)
            });
            problems.extend(absent.map(|key| format!("{section} {kind}: {key} is not shown")));
        }
    }
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}
