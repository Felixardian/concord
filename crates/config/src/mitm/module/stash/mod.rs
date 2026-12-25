//! A Stash override (its wiki's override, HTTP engine and script pages): YAML whose `http`,
//! `cron`, `rules`, `rule-providers`, `script-providers`, `dns` and `hosts` a module
//! carries. Every value but the shown ones has its `${args.name}` filled in first.

mod http;

use std::collections::HashSet;

use serde_json::{Map, Value};

use super::arguments::{ArgumentDef, ArgumentKind, Arguments};
use super::network::{Refused, dns_server};
use super::rule::{Refusal, RuleReader};
use super::source::{ListMark, numbered, section_name, unquote};
use super::surge::Reader;
use super::{
    IgnoreReason, IgnoredLine, ModuleDef, ModuleFormat, ModuleInput, ModuleMeta, Unreadable,
};
use crate::mitm::module::{DomainEntry, InlineRule, ListEdit, ProviderKind, RuleSetSource};
use crate::yaml::{KeyLines, parse_override};

/// Keys at the top of an override that no Surge module or Quantumult X snippet read as YAML has.
const KEYS: [&str; 7] = [
    "http",
    "script-providers",
    "cron",
    "rules",
    "tiles",
    "dns",
    "hosts",
];
/// Keys shown as written, which Stash fills no argument into.
const SHOWN: [&str; 10] = [
    "name", "desc", "icon", "category", "author", "homepage", "openUrl", "manual", "date",
    "version",
];

/// Whether `text` is an override: a top-level key only one has stands ahead of any `[Section]`.
pub(super) fn is_override(text: &str) -> bool {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    numbered(text)
        .find_map(|(_, line)| {
            if section_name(line.trim_end()).is_some() {
                return Some(false);
            }
            let (key, value) = line.split_once(':')?;
            let is_key = value.is_empty() || value.starts_with([' ', '\t']);
            (is_key && KEYS.contains(&unquote(key.trim_end()))).then_some(true)
        })
        .unwrap_or(false)
}

pub(super) fn read(text: &str, source: &[&str], input: &ModuleInput<'_>) -> ModuleDef {
    let mut def = ModuleDef {
        format: ModuleFormat::Stash,
        ..ModuleDef::default()
    };
    let document = match parse_override(text) {
        Ok(document) => document,
        Err(err) => {
            def.ignored.push(IgnoredLine {
                line: err.line.unwrap_or(1),
                reason: IgnoreReason::Unreadable,
                detail: Some(err.to_string()),
            });
            return def;
        }
    };
    let lines = &document.lines;
    def.meta = meta(&document.root);
    let mut refused = Vec::new();
    let declared = match document.root.get("arguments") {
        Some(Value::Object(arguments)) => {
            read_arguments(arguments, lines.keys.get("arguments"), &mut refused)
        }
        Some(Value::Null) | None => Vec::new(),
        Some(_) => {
            refused.push((line_of(lines.keys.get("arguments")), not_a_map("arguments")));
            Vec::new()
        }
    };
    let arguments = Arguments::new(&declared, input.arguments, input.limit);
    let mut reader = Reader::new(input, source, arguments, HashSet::new(), def);
    for (line, detail) in refused {
        reader.ignore(line, IgnoreReason::Unreadable, Some(detail));
    }
    let mut filled = Map::new();
    for (key, value) in &document.root {
        if SHOWN.contains(&key.as_str()) {
            continue;
        }
        match fill(value, &reader.arguments) {
            Ok(value) => {
                filled.insert(key.clone(), value);
            }
            Err((reason, detail)) => {
                reader.ignore(line_of(lines.keys.get(key)), reason, detail);
            }
        }
    }
    let none = Map::new();
    let mut providers = |key: &str| match filled.get(key) {
        Some(Value::Object(providers)) => providers,
        Some(Value::Null) | None => &none,
        Some(_) => {
            let detail = Some(not_a_map(key));
            let line = line_of(lines.keys.get(key));
            reader.ignore(line, IgnoreReason::Unreadable, detail);
            &none
        }
    };
    let (rule_sets, scripts) = (providers("rule-providers"), providers("script-providers"));
    rule_providers(&mut reader, rule_sets, lines.keys.get("rule-providers"));
    let mut dns = None;
    for (key, value) in &filled {
        let at = lines.keys.get(key);
        let line = line_of(at);
        match (key.as_str(), value) {
            ("http", Value::Object(map)) => http::read(&mut reader, map, scripts, at),
            ("cron", Value::Object(map)) => http::cron(&mut reader, map, scripts, at),
            ("rules", Value::Array(rules)) => {
                for (at, rule) in rules.iter().enumerate() {
                    let read = reader.rules.read(&text_of(rule));
                    reader.read_rule(read, item_line(&lines.rules, at, line));
                }
            }
            ("dns", Value::Object(map)) => dns = Some(read_dns(&mut reader, map, at, source)),
            ("hosts", Value::Object(map)) => read_hosts(&mut reader, map, at),
            ("proxies" | "proxy-groups" | "proxy-providers", _) => {
                reader.ignore(line, IgnoreReason::Proxies, None)
            }
            ("tiles", _) => reader.ignore(line, IgnoreReason::AppOnly, None),
            ("arguments" | "arguments-version" | "rule-providers" | "script-providers", _) => {}
            _ => reader.ignore(line, IgnoreReason::Section, Some(key.clone())),
        }
    }
    let mut def = reader.finish();
    def.arguments = declared;
    def.declared_scripts.sort_unstable();
    if let Some(dns) = dns {
        dns.apply(&mut def);
    }
    def
}

/// A key an alias or a merge brought in has no line of its own.
fn line_of(key: Option<&KeyLines>) -> u32 {
    key.map_or(1, |key| key.line)
}

fn child<'k>(top: Option<&'k KeyLines>, key: &str) -> Option<&'k KeyLines> {
    top?.keys.get(key)
}

fn not_a_map(key: &str) -> String {
    format!("{key} is not a map")
}

fn meta(root: &Map<String, Value>) -> ModuleMeta {
    let shown = |key: &str| {
        root.get(key)
            .map(text_of)
            .map(|text| text.trim().to_string())
            .filter(|text| !text.is_empty())
    };
    ModuleMeta {
        name: shown("name"),
        desc: shown("desc"),
        author: shown("author"),
        icon: shown("icon"),
        homepage: shown("homepage"),
        category: shown("category"),
        ..ModuleMeta::default()
    }
}

/// A scalar as text, a list or map as JSON.
pub(super) fn text_of(value: &Value) -> String {
    match value {
        Value::Null => String::new(),
        Value::String(text) => text.clone(),
        other => other.to_string(),
    }
}

/// The line of a list's item; `fallback`, the list's own, when the reader kept none.
pub(super) fn item_line(lines: &[u32], at: usize, fallback: u32) -> u32 {
    lines.get(at).copied().unwrap_or(fallback)
}

/// `arguments`: `type` input, select or switch, `title`, `description`, `default`,
/// `options` of `value` and `label`, and `value-type: integer`.
fn read_arguments(
    arguments: &Map<String, Value>,
    lines: Option<&KeyLines>,
    refused: &mut Vec<(u32, String)>,
) -> Vec<ArgumentDef> {
    arguments
        .iter()
        .filter_map(|(name, value)| {
            let line = line_of(child(lines, name));
            let Value::Object(spec) = value else {
                refused.push((line, not_a_map(name)));
                return None;
            };
            let field = |key: &str| spec.get(key).map(text_of).filter(|text| !text.is_empty());
            let choices: Vec<&Value> = match spec.get("options") {
                Some(Value::Array(options)) => options
                    .iter()
                    .map(|option| option.get("value").unwrap_or(option))
                    .collect(),
                _ => Vec::new(),
            };
            let kind = match field("type").as_deref() {
                Some("switch") => ArgumentKind::Switch,
                Some("select") => ArgumentKind::Select {
                    options: choices.iter().map(|choice| text_of(choice)).collect(),
                },
                _ => ArgumentKind::Text,
            };
            let number = field("value-type").as_deref() == Some("integer")
                || !choices.is_empty() && choices.iter().all(|choice| choice.is_i64());
            let default = match (spec.get("default"), &kind) {
                (Some(value), _) if !value.is_null() => text_of(value),
                (_, ArgumentKind::Switch) => "false".to_string(),
                _ => String::new(),
            };
            Some(ArgumentDef {
                name: name.clone(),
                kind,
                number,
                default,
                label: field("title"),
                desc: field("description"),
                line,
            })
        })
        .collect()
}

/// `value` with each `${args.name}` filled in: a string that is one reference alone takes
/// the argument's type, `|json` writes the value as JSON, and `$${args.name}` is the text.
fn fill(value: &Value, arguments: &Arguments<'_>) -> Result<Value, Refusal> {
    Ok(match value {
        Value::String(text) if text.contains("${args.") => {
            let lone = text
                .strip_prefix("${args.")
                .and_then(|rest| rest.strip_suffix('}'))
                .and_then(|name| arguments.declared(name));
            match lone {
                Some(argument) => typed_or_text(argument, arguments)?,
                None => Value::String(fill_text(text, arguments)?),
            }
        }
        Value::Array(items) => Value::Array(
            items
                .iter()
                .map(|item| fill(item, arguments))
                .collect::<Result<_, _>>()?,
        ),
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(key, value)| Ok((key.clone(), fill(value, arguments)?)))
                .collect::<Result<_, Refusal>>()?,
        ),
        other => other.clone(),
    })
}

fn typed_or_text(argument: &ArgumentDef, arguments: &Arguments<'_>) -> Result<Value, Refusal> {
    Ok(match arguments.typed(argument)? {
        Some(value) => value,
        None => Value::String(arguments.text(argument)?.to_string()),
    })
}

fn fill_text(text: &str, arguments: &Arguments<'_>) -> Result<String, Refusal> {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find("${args.") {
        let escaped = rest
            .get(..start)
            .is_some_and(|before| before.ends_with('$'));
        let Some(end) = rest.get(start..).and_then(|tail| tail.find('}')) else {
            break;
        };
        let reference = rest.get(start + 7..start + end).unwrap_or_default();
        let (name, json) = match reference.strip_suffix("|json") {
            Some(name) => (name, true),
            None => (reference, false),
        };
        let argument = arguments.declared(name);
        let before = rest.get(..start).unwrap_or_default();
        let whole = rest.get(start..=start + end).unwrap_or_default();
        match argument {
            _ if escaped => {
                out.push_str(before.strip_suffix('$').unwrap_or(before));
                out.push_str(whole);
            }
            Some(argument) if json => {
                out.push_str(before);
                out.push_str(&typed_or_text(argument, arguments)?.to_string());
            }
            Some(argument) => {
                out.push_str(before);
                out.push_str(arguments.text(argument)?);
            }
            None => {
                out.push_str(before);
                out.push_str(whole);
            }
        }
        rest = rest.get(start + end + 1..).unwrap_or_default();
    }
    out.push_str(rest);
    Ok(out)
}

/// `rule-providers`: fetched or inline, with mihomo's behaviors and formats, YAML when none is
/// given as Stash reads it. A local `file` is the device's own and is left out.
fn rule_providers(
    reader: &mut Reader<'_>,
    providers: &Map<String, Value>,
    lines: Option<&KeyLines>,
) {
    for (name, provider) in providers {
        let line = line_of(child(lines, name));
        let field = |key: &str| provider.get(key).map(text_of).unwrap_or_default();
        let kind = ProviderKind {
            behavior: field("behavior"),
            format: Some(field("format"))
                .filter(|format| !format.is_empty())
                .unwrap_or_else(|| "yaml".to_string()),
        };
        let classical = kind.behavior == "classical";
        let source = match field("type").as_str() {
            _ if !["domain", "ipcidr", "classical"].contains(&kind.behavior.as_str()) => {
                Err(Unreadable(format!("behavior {}", kind.behavior)))
            }
            _ if !["yaml", "text", "mrs"].contains(&kind.format.as_str())
                || classical && kind.format == "mrs" =>
            {
                Err(Unreadable(format!("format {}", kind.format)))
            }
            "inline" => inline_provider(provider.get("payload"), line, &kind.behavior),
            "http" | "" if !field("url").is_empty() => {
                let interval = field("interval");
                let seconds = interval.trim().parse().ok();
                if seconds.is_none() && !interval.is_empty() {
                    let detail = Some(format!("interval {interval}"));
                    reader.ignore(line, IgnoreReason::Setting, detail);
                }
                Ok(RuleSetSource::Url {
                    url: field("url"),
                    interval: seconds,
                })
            }
            "http" | "" => Err("an http provider needs a url".into()),
            other => Err(Unreadable(format!("type {other}"))),
        };
        match source {
            Ok(source) => reader.rules.provider(name, source, kind),
            Err(Unreadable(detail)) => reader.ignore(line, IgnoreReason::RuleType, Some(detail)),
        }
    }
}

/// A classical payload's rules are read as a `[Ruleset]` section's; a domain or CIDR payload's
/// entries are taken as they are, each CIDR checked.
fn inline_provider(
    payload: Option<&Value>,
    line: u32,
    behavior: &str,
) -> Result<RuleSetSource, Unreadable> {
    let Some(Value::Array(items)) = payload else {
        return Err("an inline provider needs a payload".into());
    };
    let rules = items
        .iter()
        .map(|item| match behavior {
            "domain" => Ok(InlineRule {
                line,
                rule: text_of(item),
            }),
            "ipcidr" => match text_of(item).parse::<ipnetwork::IpNetwork>() {
                Ok(_) => Ok(InlineRule {
                    line,
                    rule: text_of(item),
                }),
                Err(_) => Err(Unreadable(format!("CIDR {}", text_of(item)))),
            },
            _ => RuleReader::inline_rule(&text_of(item))
                .map(|rule| InlineRule { line, rule })
                .map_err(|(_, detail)| Unreadable(detail.unwrap_or_else(|| text_of(item)))),
        })
        .collect::<Result<Vec<_>, Unreadable>>()?;
    Ok(RuleSetSource::Inline { rules })
}

fn read_hosts(reader: &mut Reader<'_>, hosts: &Map<String, Value>, lines: Option<&KeyLines>) {
    for (host, value) in hosts {
        let line = line_of(child(lines, host));
        let targets = match value {
            Value::Array(items) => items.iter().map(text_of).collect::<Vec<_>>().join(", "),
            other => text_of(other),
        };
        match reader
            .network
            .read_host(&format!("{host} = {targets}"), line)
        {
            Ok(()) => {}
            Err(Refused::Setting) => reader.ignore(line, IgnoreReason::Setting, None),
            Err(Refused::Unreadable(detail)) => {
                reader.ignore(line, IgnoreReason::Unreadable, Some(detail))
            }
        }
    }
}

/// The DNS lists an override sets, each going before the profile's, after it with
/// `#!append`, or in its place with `#!replace`.
#[derive(Default)]
struct Dns {
    nameserver: Option<ListEdit>,
    default_nameserver: Option<ListEdit>,
    fake_ip_filter: Option<ListEdit>,
    policy: Vec<DomainEntry>,
    lines: Vec<u32>,
}

impl Dns {
    fn apply(self, def: &mut ModuleDef) {
        let network = &mut def.network;
        network.nameserver = self.nameserver;
        network.default_nameserver = self.default_nameserver;
        network.fake_ip_filter = self.fake_ip_filter;
        network.nameserver_policy.extend(self.policy);
        network.lines.extend(self.lines);
        network.lines.sort_unstable();
    }
}

fn read_dns(
    reader: &mut Reader<'_>,
    dns: &Map<String, Value>,
    lines: Option<&KeyLines>,
    source: &[&str],
) -> Dns {
    let mut out = Dns::default();
    for (key, value) in dns {
        let line = line_of(child(lines, key));
        let written = source
            .get(line.saturating_sub(1) as usize)
            .copied()
            .unwrap_or_default();
        let items: Vec<String> = match value {
            Value::Array(items) => items.iter().map(text_of).collect(),
            Value::Null | Value::Object(_) => Vec::new(),
            other => vec![text_of(other)],
        };
        let edit = |values| {
            let mark = if written.contains("#!replace") {
                ListMark::Plain
            } else if written.contains("#!append") {
                ListMark::Append
            } else {
                ListMark::Insert
            };
            ListEdit::of(mark, false, values)
        };
        let servers = |items: &[String]| -> Result<Vec<String>, Unreadable> {
            if items.is_empty() {
                return Err(Unreadable(format!("{key} lists no server")));
            }
            items
                .iter()
                .map(|item| dns_server(item.trim()).ok_or_else(|| Unreadable(item.clone())))
                .collect()
        };
        let read = match (key.as_str(), value) {
            ("nameserver", _) => servers(&items).map(|list| out.nameserver = Some(edit(list))),
            ("default-nameserver", _) => {
                servers(&items).map(|list| out.default_nameserver = Some(edit(list)))
            }
            ("fake-ip-filter", Value::Null | Value::Object(_)) => {
                Err(Unreadable("fake-ip-filter is not a list".to_string()))
            }
            ("fake-ip-filter", _) => {
                out.fake_ip_filter = Some(edit(items));
                Ok(())
            }
            ("nameserver-policy", Value::Object(policy)) => {
                policy.iter().try_for_each(|(domain, value)| {
                    let listed = match value {
                        Value::Array(items) => items.iter().map(text_of).collect(),
                        other => vec![text_of(other)],
                    };
                    let values = servers(&listed)?;
                    out.policy.push(DomainEntry {
                        domain: domain.clone(),
                        values,
                        line,
                    });
                    Ok(())
                })
            }
            _ => {
                reader.ignore(line, IgnoreReason::Setting, Some(format!("dns.{key}")));
                continue;
            }
        };
        match read {
            Ok(()) => out.lines.push(line),
            Err(Unreadable(detail)) => reader.ignore(line, IgnoreReason::Unreadable, Some(detail)),
        }
    }
    out
}
