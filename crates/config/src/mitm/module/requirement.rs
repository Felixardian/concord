//! Surge's requirement expressions (manual.nssurge.com/profile/requirement.html).

use std::cmp::Ordering;

use crate::domain::wildcard_match;
use crate::rule::MAX_RULE_NESTING;

/// The values requirement expressions read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Environment {
    /// As Surge names it (`macOS`, `iOS`, `tvOS`); empty on a system Surge does not run on.
    pub system: String,
    /// As `zh-Hans`; empty when the host gives none.
    pub language: String,
    /// As `Version 17.4.1 (Build 21E236)`; empty when it is not known.
    pub system_version: String,
}

impl Environment {
    /// The system Concord was built for, and the rest as the host gives it.
    pub fn current(language: String, system_version: String) -> Environment {
        let system = if cfg!(target_os = "macos") {
            "macOS"
        } else if cfg!(target_os = "ios") {
            "iOS"
        } else if cfg!(target_os = "tvos") {
            "tvOS"
        } else {
            ""
        };
        Environment {
            system: system.to_string(),
            language,
            system_version,
        }
    }

    /// The value of `name`, or `name` itself when it is not known; `None` for no such variable.
    fn value_of<'a>(&'a self, name: &'a str) -> Option<Result<Value<'a>, &'a str>> {
        Some(Ok(match name {
            // Surge Mac 6.10.0 (`major * 1000000 + minor * 1000 + patch`), the newest the
            // manual's Core Version list names: Concord reads every feature a check guards.
            "CORE_VERSION" => Value::Number(6_010_000.0, "6010000"),
            "SYSTEM" => Value::Text(&self.system),
            "LANGUAGE" => Value::Text(&self.language),
            "SYSTEM_VERSION" if !self.system_version.is_empty() => {
                Value::Version(&self.system_version)
            }
            "SYSTEM_VERSION" | "DEVICE_MODEL" | "DEVICE_NAME" => return Some(Err(name)),
            _ => return None,
        }))
    }
}

#[derive(Clone, Copy, Debug)]
enum Value<'a> {
    Number(f64, &'a str),
    Text(&'a str),
    Version(&'a str),
}

impl<'a> Value<'a> {
    fn text(self) -> &'a str {
        match self {
            Value::Number(_, text) | Value::Text(text) | Value::Version(text) => text,
        }
    }
}

/// Whether a test holds, or the variable without a value that decides it.
type Holds<'a> = Result<bool, &'a str>;

/// Whether `expression` holds; `None` when it cannot be read.
pub(super) fn evaluate<'a>(expression: &'a str, environment: &'a Environment) -> Option<Holds<'a>> {
    let tokens = lex(expression.trim())?;
    if tokens.is_empty() {
        return None;
    }
    let mut reader = Reader {
        tokens,
        at: 0,
        environment,
    };
    let value = reader.or(MAX_RULE_NESTING)?;
    (reader.at == reader.tokens.len()).then_some(value)
}

const SYMBOLS: [&str; 15] = [
    "&&", "||", "==", "=>", ">=", "=<", "<=", "!=", "<>", "(", ")", "=", ">", "<", "!",
];

fn lex(text: &str) -> Option<Vec<&str>> {
    let mut tokens = Vec::new();
    let mut rest = text.trim_start();
    while !rest.is_empty() {
        let end = if let Some(symbol) = SYMBOLS.iter().find(|symbol| rest.starts_with(**symbol)) {
            symbol.len()
        } else if rest.starts_with(['\'', '"']) {
            let mark = rest.chars().next()?;
            rest.get(1..)?.find(mark)? + 2
        } else if rest.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_') {
            rest.find(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .unwrap_or(rest.len())
        } else if rest.starts_with(|c: char| c.is_ascii_digit() || c == '-') {
            let digits = rest.get(1..)?;
            1 + digits
                .find(|c: char| !c.is_ascii_digit() && c != '.')
                .unwrap_or(digits.len())
        } else {
            return None;
        };
        let (token, tail) = rest.split_at_checked(end)?;
        tokens.push(token);
        rest = tail.trim_start();
    }
    Some(tokens)
}

const COMPARISONS: [&str; 15] = [
    "=",
    "==",
    ">=",
    "=>",
    "<=",
    "=<",
    ">",
    "<",
    "!=",
    "<>",
    "BEGINSWITH",
    "CONTAINS",
    "ENDSWITH",
    "LIKE",
    "MATCHES",
];

struct Reader<'a> {
    tokens: Vec<&'a str>,
    at: usize,
    environment: &'a Environment,
}

impl<'a> Reader<'a> {
    fn take(&mut self, words: &[&str]) -> bool {
        let found = self
            .tokens
            .get(self.at)
            .is_some_and(|token| words.iter().any(|word| token.eq_ignore_ascii_case(word)));
        if found {
            self.at += 1;
        }
        found
    }

    fn next(&mut self) -> Option<&'a str> {
        let token = self.tokens.get(self.at).copied()?;
        self.at += 1;
        Some(token)
    }

    /// Both sides are read whatever the first gives, so that an unreadable one is found.
    fn or(&mut self, nesting: usize) -> Option<Holds<'a>> {
        let mut value = self.and(nesting)?;
        while self.take(&["||", "OR"]) {
            value = joined(value, self.and(nesting)?, true);
        }
        Some(value)
    }

    fn and(&mut self, nesting: usize) -> Option<Holds<'a>> {
        let mut value = self.not(nesting)?;
        while self.take(&["&&", "AND"]) {
            value = joined(value, self.not(nesting)?, false);
        }
        Some(value)
    }

    fn not(&mut self, nesting: usize) -> Option<Holds<'a>> {
        let mut negated = false;
        while self.take(&["!", "NOT"]) {
            negated = !negated;
        }
        let holds = self.test(nesting)?;
        Some(holds.map(|value| value != negated))
    }

    fn test(&mut self, nesting: usize) -> Option<Holds<'a>> {
        if self.take(&["("]) {
            let value = self.or(nesting.checked_sub(1)?)?;
            return self.take(&[")"]).then_some(value);
        }
        let left = self.operand()?;
        let operator = self.next()?.to_ascii_uppercase();
        if !COMPARISONS.contains(&operator.as_str()) {
            return None;
        }
        let right = self.operand()?;
        match (left, right) {
            (Ok(left), Ok(right)) => compare(left, &operator, right).map(Ok),
            (Err(name), _) | (_, Err(name)) => Some(Err(name)),
        }
    }

    fn operand(&mut self) -> Option<Result<Value<'a>, &'a str>> {
        let token = self.next()?;
        for mark in ['\'', '"'] {
            if token.len() >= 2
                && let Some(text) = token.strip_prefix(mark).and_then(|t| t.strip_suffix(mark))
            {
                return Some(Ok(Value::Text(text)));
            }
        }
        if let Ok(number) = token.parse::<f64>() {
            return Some(Ok(Value::Number(number, token)));
        }
        self.environment.value_of(token)
    }
}

fn joined<'a>(left: Holds<'a>, right: Holds<'a>, decides: bool) -> Holds<'a> {
    if left == Ok(decides) || right == Ok(decides) {
        return Ok(decides);
    }
    left.and(right)
}

fn compare(left: Value<'_>, operator: &str, right: Value<'_>) -> Option<bool> {
    let (a, b) = (left.text(), right.text());
    Some(match operator {
        "=" | "==" => order(left, right, false)?.is_eq(),
        "!=" | "<>" => order(left, right, false)?.is_ne(),
        ">=" | "=>" => order(left, right, true)?.is_ge(),
        "<=" | "=<" => order(left, right, true)?.is_le(),
        ">" => order(left, right, true)?.is_gt(),
        "<" => order(left, right, true)?.is_lt(),
        _ if matches!((left, right), (Value::Number(..), Value::Number(..))) => return None,
        "BEGINSWITH" => a.starts_with(b),
        "CONTAINS" => a.contains(b),
        "ENDSWITH" => a.ends_with(b),
        "LIKE" => wildcard_match(b.as_bytes(), a.as_bytes(), false),
        _ => regex::Regex::new(&format!("^(?:{b})$")).ok()?.is_match(a),
    })
}

/// A system version goes by its numbers when `ranked` or when the other side is only a version:
/// the manual names no rule, and as text `9` comes after `18`.
fn order(left: Value<'_>, right: Value<'_>, ranked: bool) -> Option<Ordering> {
    let (a, b) = (left.text(), right.text());
    match (left, right) {
        (Value::Number(a, _), Value::Number(b, _)) => a.partial_cmp(&b),
        (Value::Version(_), other) | (other, Value::Version(_))
            if ranked || is_version(other.text()) =>
        {
            Some(version(a)?.cmp(&version(b)?))
        }
        _ => Some(a.cmp(b)),
    }
}

fn is_version(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit() || b == b'.')
}

/// The numbers of the first version in `text`, without the zeros that end it.
fn version(text: &str) -> Option<Vec<u64>> {
    let text = text.get(text.find(|c: char| c.is_ascii_digit())?..)?;
    let end = text.find(|c: char| !c.is_ascii_digit() && c != '.');
    let mut parts = text
        .get(..end.unwrap_or(text.len()))?
        .split('.')
        .filter(|part| !part.is_empty())
        .map(|part| part.parse().ok())
        .collect::<Option<Vec<u64>>>()?;
    while parts.last() == Some(&0) {
        parts.pop();
    }
    Some(parts)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env(system: &str) -> Environment {
        Environment {
            system: system.to_string(),
            language: "zh-Hans".to_string(),
            system_version: String::new(),
        }
    }

    #[test]
    fn expressions_read_as_surge_writes_them() {
        let mac = env("macOS");
        for (expression, want) in [
            ("CORE_VERSION>=20", Some(Ok(true))),
            ("CORE_VERSION < 20", Some(Ok(false))),
            ("SYSTEM == 'macOS'", Some(Ok(true))),
            ("SYSTEM = \"iOS\" || SYSTEM = 'macOS'", Some(Ok(true))),
            ("NOT (SYSTEM == 'iOS') AND CORE_VERSION > 5", Some(Ok(true))),
            ("!(LANGUAGE BEGINSWITH 'zh')", Some(Ok(false))),
            ("LANGUAGE LIKE 'zh-*'", Some(Ok(true))),
            ("LANGUAGE MATCHES 'zh-H.ns'", Some(Ok(true))),
            ("UNKNOWN == 1", None),
            ("SYSTEM ==", None),
            ("(SYSTEM == 'macOS'", None),
            ("", None),
        ] {
            assert_eq!(evaluate(expression, &mac), want, "{expression}");
        }
        assert_eq!(evaluate("SYSTEM == 'macOS'", &env("")), Some(Ok(false)));
    }
    #[test]
    fn a_system_version_goes_by_its_numbers() {
        let holds = |version: &str, expression: &str| {
            let environment = Environment {
                system_version: format!("Version {version} (Build 21E236)"),
                ..env("iOS")
            };
            evaluate(expression, &environment).map(|holds| holds.map_err(str::to_string))
        };
        for (version, expression, want) in [
            ("9.3.5", "SYSTEM_VERSION < 18", true),
            ("18.1", "SYSTEM_VERSION < '9'", false),
            ("18.1", "SYSTEM_VERSION > 18", true),
            ("18.1", "SYSTEM_VERSION >= 'Version 18.1'", true),
            ("18.1", "'18.1.1' > SYSTEM_VERSION", true),
            ("10.10", "SYSTEM_VERSION > 10.9", true),
            ("18.0", "SYSTEM_VERSION = 18", true),
            ("18.1", "SYSTEM_VERSION != '18'", true),
            (
                "18.1",
                "SYSTEM_VERSION = 'Version 18.1 (Build 21E236)'",
                true,
            ),
            (
                "18.1",
                "SYSTEM_VERSION = 'Version 18.1 (Build 22B83)'",
                false,
            ),
            ("18.1", "SYSTEM_VERSION BEGINSWITH 'Version 18.'", true),
            ("18.1", "SYSTEM_VERSION CONTAINS '21E236'", true),
        ] {
            assert_eq!(
                holds(version, expression),
                Some(Ok(want)),
                "{version}: {expression}"
            );
        }
        assert_eq!(holds("18.1", "SYSTEM_VERSION > 'new'"), None);
    }

    #[test]
    fn a_variable_without_a_value_leaves_undecided_only_what_it_decides() {
        let mac = env("macOS");
        for (expression, want) in [
            ("SYSTEM_VERSION >= 15", Err("SYSTEM_VERSION")),
            ("NOT DEVICE_MODEL = 'x'", Err("DEVICE_MODEL")),
            ("DEVICE_NAME != ''", Err("DEVICE_NAME")),
            ("SYSTEM = 'iOS' && SYSTEM_VERSION >= 15", Ok(false)),
            ("SYSTEM_VERSION >= 15 && SYSTEM = 'iOS'", Ok(false)),
            ("SYSTEM = 'macOS' || SYSTEM_VERSION >= 15", Ok(true)),
            ("SYSTEM_VERSION >= 15 || SYSTEM = 'macOS'", Ok(true)),
            (
                "SYSTEM = 'macOS' && SYSTEM_VERSION >= 15",
                Err("SYSTEM_VERSION"),
            ),
            (
                "SYSTEM_VERSION >= 15 || SYSTEM = 'iOS'",
                Err("SYSTEM_VERSION"),
            ),
        ] {
            assert_eq!(evaluate(expression, &mac), Some(want), "{expression}");
        }
        assert_eq!(evaluate("SYSTEM_VERSION >= 15 && (", &mac), None);
    }
}
