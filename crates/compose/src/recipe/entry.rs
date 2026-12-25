use std::borrow::Cow;

use serde::{Deserialize, Deserializer};
use serde_json::Value;

use concord_config::ConfigError;
use concord_config::yaml::ParsedDocument;

use super::pointer::Pointer;

/// What an entry does at its path.
#[derive(Clone, Debug, PartialEq)]
pub enum Edit {
    Replace(Value),
    Merge(Value),
    Delete,
    Fill,
    Prepend(Vec<Value>),
    Append(Vec<Value>),
}

/// One step of a patch, taken only while its condition holds.
#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(try_from = "WireEntry")]
pub struct PatchEntry {
    pub path: Pointer,
    pub edit: Edit,
    pub condition: Option<Condition>,
}

/// The value at a path is, or is not, a given value; a missing value is `null`.
#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(try_from = "WireCondition")]
pub struct Condition {
    pub path: Pointer,
    pub value: Value,
    pub equal: bool,
}

/// Absent is told apart from `null`, which is a value.
fn present<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<Value>, D::Error> {
    Value::deserialize(deserializer).map(Some)
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum Op {
    Replace,
    Merge,
    Delete,
    Fill,
    Prepend,
    Append,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
struct WireEntry {
    op: Op,
    path: Pointer,
    #[serde(default, deserialize_with = "present")]
    value: Option<Value>,
    #[serde(rename = "if")]
    condition: Option<Condition>,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
struct WireCondition {
    path: Pointer,
    #[serde(default, deserialize_with = "present")]
    is: Option<Value>,
    #[serde(default, deserialize_with = "present")]
    is_not: Option<Value>,
}

fn items(value: Value, op: &str) -> Result<Vec<Value>, ConfigError> {
    match value {
        Value::Array(items) => Ok(items),
        _ => Err(ConfigError::new(format!("{op} takes a list of items"))),
    }
}

impl TryFrom<WireEntry> for PatchEntry {
    type Error = ConfigError;

    fn try_from(wire: WireEntry) -> Result<Self, ConfigError> {
        let edit = match (wire.op, wire.value) {
            (Op::Fill, None) => Edit::Fill,
            (Op::Fill, Some(_)) => return Err(ConfigError::new("fill takes no value")),
            (Op::Delete, None) => Edit::Delete,
            (Op::Delete, Some(_)) => return Err(ConfigError::new("delete takes no value")),
            (_, None) => return Err(ConfigError::new("the entry needs its value")),
            (Op::Replace, Some(value)) => Edit::Replace(value),
            (Op::Merge, Some(value)) => Edit::Merge(value),
            (Op::Prepend, Some(value)) => Edit::Prepend(items(value, "prepend")?),
            (Op::Append, Some(value)) => Edit::Append(items(value, "append")?),
        };
        Ok(PatchEntry {
            path: wire.path,
            edit,
            condition: wire.condition,
        })
    }
}

impl TryFrom<WireCondition> for Condition {
    type Error = ConfigError;

    fn try_from(wire: WireCondition) -> Result<Self, ConfigError> {
        let (value, equal) = match (wire.is, wire.is_not) {
            (Some(value), None) => (value, true),
            (None, Some(value)) => (value, false),
            _ => return Err(ConfigError::new("a condition takes one of is and is-not")),
        };
        Ok(Condition {
            path: wire.path,
            value,
            equal,
        })
    }
}

impl Condition {
    /// Read against the document as the entries before this one left it.
    pub fn holds(&self, document: &ParsedDocument) -> bool {
        let actual = value_at(document, self.path.segments());
        (actual == self.value) == self.equal
    }
}

fn value_at(document: &ParsedDocument, segments: &[String]) -> Value {
    let Some((first, rest)) = segments.split_first() else {
        let rules = document.rules.is_some().then_some("rules");
        let keys = document.root.keys().map(String::as_str).chain(rules);
        let whole =
            keys.filter_map(|key| Some((key.to_string(), key_of(document, key)?.into_owned())));
        return Value::Object(whole.collect());
    };
    key_of(document, first)
        .and_then(|node| descend(&node, rest).cloned())
        .unwrap_or(Value::Null)
}

/// A top-level key, compact rule lines read as the list they stand for.
fn key_of<'d>(document: &'d ParsedDocument, key: &str) -> Option<Cow<'d, Value>> {
    match (&document.rules, key) {
        (Some(lines), "rules") => Some(Cow::Owned(Value::Array(
            lines
                .iter()
                .map(|line| Value::String(line.to_string()))
                .collect(),
        ))),
        _ => document.root.get(key).map(Cow::Borrowed),
    }
}

fn descend<'v>(mut node: &'v Value, segments: &[String]) -> Option<&'v Value> {
    for segment in segments {
        node = match node {
            Value::Object(map) => map.get(segment)?,
            Value::Array(items) => {
                items.get(super::pointer::index_in(segment, items.len()).ok()?)?
            }
            _ => return None,
        };
    }
    Some(node)
}
