use std::borrow::Cow;
use std::net::IpAddr;

use concord_common::http_text::percent_decode;
use ipnetwork::IpNetwork;
use url::form_urlencoded;

use crate::BuildError;

pub(crate) const DEFAULT_PATH: &str = "/.well-known/masque/ip/{target}/{ipproto}/";
const TARGET: &str = "target";
const IPPROTO: &str = "ipproto";

/// The `path` of a client or a server, a URI template (RFC 9484 §3) of the shapes sing-box takes
/// (`transport/masque/template.go`).
#[derive(Clone, Debug)]
pub(crate) struct Template {
    parts: Vec<(String, Expression)>,
    tail: String,
    /// The text before each path variable, the variable, and the text after the last.
    path: Vec<(String, String)>,
    path_tail: String,
    /// Each query key and the variable it holds.
    query: Vec<(String, String)>,
}

#[derive(Clone, Debug)]
struct Expression {
    operator: Option<char>,
    variables: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Target {
    Any,
    Prefix(IpNetwork),
    Domain(String),
}

/// What a request asks to reach. The `protocol` 0 is every protocol.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Scope {
    pub(crate) target: Target,
    pub(crate) protocol: u8,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub(crate) enum ScopeError {
    #[error("a path variable is not percent-encoded text")]
    Encoding,
    #[error("the target is empty")]
    EmptyTarget,
    #[error("the target is no address, prefix or name")]
    Target,
    #[error("the IP protocol is no number up to 255")]
    Protocol,
}

impl Template {
    pub(crate) fn parse(path: &str) -> Result<Self, BuildError> {
        let path = if path.is_empty() { DEFAULT_PATH } else { path };
        let refuse = |why: &str| Err(BuildError::invalid(format!("masque path {path:?}: {why}")));
        if !path.starts_with('/') {
            return refuse("it does not start with a slash");
        }
        if !path.bytes().all(|byte| (0x21..=0x7e).contains(&byte)) {
            return refuse("it has a character that a URL cannot");
        }
        let mut found = Template {
            parts: Vec::new(),
            tail: String::new(),
            path: Vec::new(),
            path_tail: String::new(),
            query: Vec::new(),
        };
        let mut in_query = false;
        let mut rest = path;
        while let Some((literal, after)) = rest.split_once('{') {
            let Some((body, after)) = after.split_once('}') else {
                return refuse("an expression is not closed");
            };
            rest = after;
            let operator = body.chars().next().filter(|c| "?&+#./;".contains(*c));
            if operator.is_some_and(|c| !matches!(c, '?' | '&')) {
                return refuse("an expression has an operator other than ? and &");
            }
            let names = operator.map_or(body, |_| body.get(1..).unwrap_or_default());
            let variables: Vec<String> = names.split(',').map(str::to_owned).collect();
            if (variables.iter()).any(|name| name.is_empty() || name.contains([':', '*'])) {
                return refuse("an expression is empty or has a modifier");
            }
            if !in_query {
                let (before, query) = literal
                    .split_once('?')
                    .map_or((literal, false), |(before, _)| (before, true));
                in_query = query || operator.is_some();
                if in_query {
                    found.path_tail = before.to_owned();
                } else if let [name] = variables.as_slice() {
                    found.path.push((before.to_owned(), name.clone()));
                } else {
                    return refuse("a path expression has more than one variable");
                }
            }
            if in_query && operator.is_none() {
                let key = literal.rsplit(['?', '&']).next().unwrap_or_default();
                match (key.strip_suffix('='), variables.as_slice()) {
                    (Some(key), [name]) if !key.is_empty() => {
                        found.query.push((key.to_owned(), name.clone()));
                    }
                    _ => return refuse("a query variable is not the value of a key"),
                }
            }
            let expression = Expression {
                operator,
                variables,
            };
            found.parts.push((literal.to_owned(), expression));
        }
        if !in_query {
            let end = rest.split('?').next().unwrap_or_default();
            found.path_tail = end.to_owned();
        }
        found.tail = rest.to_owned();
        Ok(found)
    }

    /// The path of a request for every address and protocol.
    pub(crate) fn expand(&self) -> String {
        let mut out = String::new();
        for (literal, expression) in &self.parts {
            out.push_str(literal);
            let mut separator = expression.operator;
            for name in &expression.variables {
                if name != TARGET && name != IPPROTO {
                    continue;
                }
                if let Some(mark) = separator {
                    out.push(mark);
                    out.push_str(name);
                    out.push('=');
                    separator = Some('&');
                }
                out.push('*');
            }
        }
        out.push_str(&self.tail);
        out
    }

    /// `None` for a request that is not for this template. `path` and `query` are as sent.
    pub(crate) fn matches(
        &self,
        path: &str,
        query: Option<&str>,
    ) -> Option<Result<Scope, ScopeError>> {
        let values = self.path_values(path)?;
        Some(self.scope(&values, query.unwrap_or_default()))
    }

    fn scope(&self, values: &[&str], query: &str) -> Result<Scope, ScopeError> {
        let pairs: Vec<_> = form_urlencoded::parse(query.as_bytes()).collect();
        let value = |key: &str| {
            let pair = pairs.iter().find(|(name, _)| name == key);
            pair.map(|(_, value)| value.clone())
        };
        let (mut target, mut protocol) = (Cow::Borrowed("*"), Cow::Borrowed("*"));
        let mut set = |name: &str, value: Cow<'_, str>| match name {
            TARGET => target = Cow::Owned(value.into_owned()),
            IPPROTO => protocol = Cow::Owned(value.into_owned()),
            _ => {}
        };
        let asked = self.parts.iter().filter(|(_, e)| e.operator.is_some());
        for name in asked.flat_map(|(_, expression)| &expression.variables) {
            if let Some(value) = value(name) {
                set(name, value);
            }
        }
        for (key, name) in &self.query {
            if let Some(value) = value(key) {
                set(name, value);
            }
        }
        for ((_, name), value) in self.path.iter().zip(values) {
            let decoded = percent_decode(value.as_bytes()).ok_or(ScopeError::Encoding)?;
            let decoded = String::from_utf8(decoded).map_err(|_| ScopeError::Encoding)?;
            set(name, Cow::Owned(decoded));
        }
        Ok(Scope {
            target: parse_target(&target)?,
            protocol: match &*protocol {
                "*" => 0,
                number if number.bytes().all(|byte| byte.is_ascii_digit()) => {
                    number.parse().map_err(|_| ScopeError::Protocol)?
                }
                _ => return Err(ScopeError::Protocol),
            },
        })
    }

    /// What `path` holds for each path variable. Where the text between two of them occurs more
    /// than once, the earlier variable takes the most it can, as in sing-box's expression.
    fn path_values<'a>(&self, path: &'a str) -> Option<Vec<&'a str>> {
        let Some(((first, _), later)) = self.path.split_first() else {
            return (path == self.path_tail).then(Vec::new);
        };
        let held = path.strip_prefix(first.as_str())?;
        let mut held = held.strip_suffix(self.path_tail.as_str())?;
        let mut values = Vec::with_capacity(self.path.len());
        for (before, _) in later.iter().rev() {
            let (earlier, value) = held.rsplit_once(before.as_str())?;
            values.push(value);
            held = earlier;
        }
        values.push(held);
        values.reverse();
        let whole = values.iter().all(|value| !value.contains('/'));
        whole.then_some(values)
    }
}

fn parse_target(target: &str) -> Result<Target, ScopeError> {
    if target.is_empty() {
        return Err(ScopeError::EmptyTarget);
    }
    if target == "*" {
        return Ok(Target::Any);
    }
    let prefix = match target.split_once('/') {
        Some((addr, bits)) => {
            let canonical = |number: &u8| number.to_string() == bits;
            let bits = bits.parse::<u8>().ok().filter(canonical);
            addr.parse::<IpAddr>().ok().zip(bits)
        }
        None => target.parse::<IpAddr>().ok().map(|addr| {
            let bits = if addr.is_ipv4() { 32 } else { 128 };
            (addr, bits)
        }),
    };
    let prefix = prefix
        .and_then(|(addr, bits)| IpNetwork::new(addr, bits).ok())
        .filter(|prefix| prefix.network() == prefix.ip());
    match prefix {
        Some(prefix) => Ok(Target::Prefix(prefix)),
        None if target.contains([':', '/']) => Err(ScopeError::Target),
        None => Ok(Target::Domain(target.to_owned())),
    }
}
