//! The CBOR of Tailnet Lock. Everything is hashed as re-encoded, so a form Go accepts must
//! decode here to the value Go decodes it to, canonical or not.

use std::collections::{BTreeMap, BTreeSet};

use super::Untrusted;

pub(super) type Texts = BTreeMap<String, String>;

const MAX_DEPTH: u32 = 16;
const MAX_ARRAY: u64 = 4096;
const MAX_PAIRS: u64 = 1024;

#[derive(Debug)]
pub(super) enum Value<'a> {
    Uint(u64),
    /// Minus one, minus the argument.
    Negative(u64),
    Bytes(&'a [u8]),
    Text(&'a [u8]),
    Array(Vec<Value<'a>>),
    Map(Vec<(Value<'a>, Value<'a>)>),
    /// `null` or `undefined`, which leave a field as it was.
    Null,
    /// A simple value without a meaning of its own, which reads as an integer.
    Simple(u8),
    /// A boolean or a float, as encoded. No field takes one.
    Other(&'a [u8]),
}

fn malformed<T>(why: &str) -> Result<T, Untrusted> {
    Err(Untrusted::new(format!("cbor: {why}")))
}

/// One item and nothing after it.
pub(super) fn parse(data: &[u8]) -> Result<Value<'_>, Untrusted> {
    let mut parser = Parser { rest: data };
    let value = parser.item(0)?;
    if !parser.rest.is_empty() {
        return malformed("bytes after the item");
    }
    Ok(value)
}

/// The first item, whatever follows it, as Go's streaming decoder reads a file.
pub(super) fn parse_first(data: &[u8]) -> Result<Value<'_>, Untrusted> {
    Parser { rest: data }.item(0)
}

struct Parser<'a> {
    rest: &'a [u8],
}

impl<'a> Parser<'a> {
    fn take(&mut self, length: u64) -> Result<&'a [u8], Untrusted> {
        let split = usize::try_from(length)
            .ok()
            .and_then(|length| self.rest.split_at_checked(length));
        let Some((taken, rest)) = split else {
            return malformed("truncated");
        };
        self.rest = rest;
        Ok(taken)
    }

    fn item(&mut self, depth: u32) -> Result<Value<'a>, Untrusted> {
        let start = self.rest;
        let first = self.take(1)?.iter().fold(0, |_, byte| *byte);
        let (major, info) = (first >> 5, first & 0x1f);
        let argument = match info {
            0..=23 => u64::from(info),
            24..=27 => self
                .take(1 << (info - 24))?
                .iter()
                .fold(0u64, |n, byte| n << 8 | u64::from(*byte)),
            _ => return malformed("indefinite length or reserved head"),
        };
        Ok(match major {
            0 => Value::Uint(argument),
            1 => Value::Negative(argument),
            2 => Value::Bytes(self.take(argument)?),
            3 => Value::Text(self.take(argument)?),
            4 => {
                let depth = self.nest(depth, argument, MAX_ARRAY)?;
                let mut items = Vec::new();
                for _ in 0..argument {
                    items.push(self.item(depth)?);
                }
                Value::Array(items)
            }
            5 => {
                let depth = self.nest(depth, argument, MAX_PAIRS)?;
                let mut pairs = Vec::new();
                for _ in 0..argument {
                    pairs.push((self.item(depth)?, self.item(depth)?));
                }
                Value::Map(pairs)
            }
            6 => return malformed("tags are not allowed"),
            _ => match info {
                22 | 23 => Value::Null,
                0..=19 => Value::Simple(info),
                24 => match u8::try_from(argument) {
                    Ok(simple) if simple >= 32 => Value::Simple(simple),
                    _ => return malformed("invalid simple value"),
                },
                _ => Value::Other(start.get(..start.len() - self.rest.len()).unwrap_or(start)),
            },
        })
    }

    fn nest(&self, depth: u32, length: u64, limit: u64) -> Result<u32, Untrusted> {
        if depth >= MAX_DEPTH {
            return malformed("nested too deeply");
        }
        if length > limit {
            return malformed("too many elements");
        }
        Ok(depth + 1)
    }
}

impl<'a> Value<'a> {
    pub(super) fn uint(&self) -> Result<u64, Untrusted> {
        match self {
            Value::Uint(n) => Ok(*n),
            Value::Simple(n) => Ok(u64::from(*n)),
            Value::Null => Ok(0),
            _ => malformed("not an unsigned integer"),
        }
    }

    pub(super) fn small(&self) -> Result<u8, Untrusted> {
        u8::try_from(self.uint()?).or_else(|_| malformed("integer out of range"))
    }

    pub(super) fn int(&self) -> Result<i64, Untrusted> {
        let n = match self {
            Value::Negative(n) => i64::try_from(*n).map(|n| -1 - n),
            _ => i64::try_from(self.uint()?),
        };
        n.or_else(|_| malformed("integer out of range"))
    }

    /// A byte slice may also be written as an array of integers.
    pub(super) fn bytes(&self) -> Result<Option<Vec<u8>>, Untrusted> {
        match self {
            Value::Bytes(bytes) => Ok(Some(bytes.to_vec())),
            Value::Array(items) => items
                .iter()
                .map(Value::small)
                .collect::<Result<_, _>>()
                .map(Some),
            Value::Null => Ok(None),
            _ => malformed("not a byte string"),
        }
    }

    pub(super) fn array(&self) -> Result<Option<&[Value<'a>]>, Untrusted> {
        match self {
            Value::Array(items) => Ok(Some(items)),
            Value::Null => Ok(None),
            _ => malformed("not an array"),
        }
    }

    /// A map of text to text. Go decodes every key into one variable and every value into
    /// another, so a `null` repeats whatever came before it.
    pub(super) fn text_map(&self) -> Result<Option<Texts>, Untrusted> {
        let pairs = match self {
            Value::Map(pairs) => pairs,
            Value::Null => return Ok(None),
            _ => return malformed("not a map"),
        };
        let (mut key, mut value) = (String::new(), String::new());
        let mut map = BTreeMap::new();
        for (next_key, next_value) in pairs {
            next_key.text_into(&mut key)?;
            next_value.text_into(&mut value)?;
            if map.insert(key.clone(), value.clone()).is_some() {
                return malformed("duplicate map key");
            }
        }
        Ok(Some(map))
    }

    fn text_into(&self, held: &mut String) -> Result<(), Untrusted> {
        match self {
            Value::Text(bytes) => match std::str::from_utf8(bytes) {
                Ok(text) => text.clone_into(held),
                Err(_) => return malformed("text is not UTF-8"),
            },
            Value::Null => {}
            _ => return malformed("not text"),
        }
        Ok(())
    }

    /// The fields of a structure keyed by integers; `null` is the structure with none. Unknown
    /// keys are ignored, but no key may be repeated, and only integers and text are keys.
    pub(super) fn fields(&self) -> Result<Fields<'_, 'a>, Untrusted> {
        let mut fields = BTreeMap::new();
        let pairs = match self {
            Value::Map(pairs) => pairs.as_slice(),
            Value::Null => &[],
            _ => return malformed("not a map"),
        };
        let mut names = BTreeSet::new();
        for (key, value) in pairs {
            let fresh = match key {
                Value::Uint(_) | Value::Negative(_) => fields.insert(key.int()?, value).is_none(),
                Value::Text(name) => {
                    std::str::from_utf8(name).or_else(|_| malformed("text is not UTF-8"))?;
                    names.insert(*name)
                }
                _ => return malformed("map key is neither an integer nor text"),
            };
            if !fresh {
                return malformed("duplicate map key");
            }
        }
        Ok(Fields(fields))
    }
}

pub(super) struct Fields<'v, 'a>(BTreeMap<i64, &'v Value<'a>>);

impl<'v, 'a> Fields<'v, 'a> {
    /// `None` also for a field written as `null`.
    pub(super) fn get(&self, key: i64) -> Option<&'v Value<'a>> {
        self.0
            .get(&key)
            .copied()
            .filter(|value| !matches!(value, Value::Null))
    }

    pub(super) fn uint(&self, key: i64) -> Result<u64, Untrusted> {
        self.get(key).map_or(Ok(0), Value::uint)
    }

    pub(super) fn small(&self, key: i64) -> Result<u8, Untrusted> {
        self.get(key).map_or(Ok(0), Value::small)
    }

    pub(super) fn bytes(&self, key: i64) -> Result<Option<Vec<u8>>, Untrusted> {
        self.get(key).map_or(Ok(None), Value::bytes)
    }
}

pub(super) fn head(out: &mut Vec<u8>, major: u8, argument: u64) {
    let [a, b, c, d, e, f, g, h] = argument.to_be_bytes();
    let major = major << 5;
    match argument {
        0..=23 => out.push(major | h),
        24..=0xff => out.extend([major | 24, h]),
        0x100..=0xffff => out.extend([major | 25, g, h]),
        0x1_0000..=0xffff_ffff => out.extend([major | 26, e, f, g, h]),
        _ => out.extend([major | 27, a, b, c, d, e, f, g, h]),
    }
}

fn length(out: &mut Vec<u8>, major: u8, len: usize) {
    head(out, major, u64::try_from(len).unwrap_or(u64::MAX));
}

pub(super) fn uint(out: &mut Vec<u8>, n: u64) {
    head(out, 0, n);
}

pub(super) fn int(out: &mut Vec<u8>, n: i64) {
    head(
        out,
        u8::from(n < 0),
        if n < 0 { !n } else { n }.unsigned_abs(),
    );
}

pub(super) fn null(out: &mut Vec<u8>) {
    out.push(0xf6);
}

/// A nil slice is `null` to Go, and not the empty one.
pub(super) fn bytes(out: &mut Vec<u8>, bytes: Option<&[u8]>) {
    let Some(bytes) = bytes else {
        return null(out);
    };
    length(out, 2, bytes.len());
    out.extend_from_slice(bytes);
}

pub(super) fn text(out: &mut Vec<u8>, text: &str) {
    length(out, 3, text.len());
    out.extend_from_slice(text.as_bytes());
}

pub(super) fn array<T>(
    out: &mut Vec<u8>,
    items: Option<&[T]>,
    mut each: impl FnMut(&mut Vec<u8>, &T),
) {
    let Some(items) = items else {
        return null(out);
    };
    length(out, 4, items.len());
    for item in items {
        each(out, item);
    }
}

/// Keys in the canonical order, which is shortest first and then bytewise.
pub(super) fn text_map(out: &mut Vec<u8>, map: &Texts) {
    let mut pairs: Vec<_> = map.iter().collect();
    pairs.sort_by_key(|(key, _)| (key.len(), key.as_str()));
    length(out, 5, pairs.len());
    for (key, value) in pairs {
        text(out, key);
        text(out, value);
    }
}

/// A structure being written: its fields in ascending key order.
#[derive(Default)]
pub(super) struct Writer {
    count: u64,
    body: Vec<u8>,
}

impl Writer {
    pub(super) fn field(&mut self, key: u64) -> &mut Vec<u8> {
        self.count += 1;
        uint(&mut self.body, key);
        &mut self.body
    }

    pub(super) fn finish(self, out: &mut Vec<u8>) {
        head(out, 5, self.count);
        out.extend(self.body);
    }
}

/// What was parsed, for the fields of a file this version does not know.
pub(super) fn value(out: &mut Vec<u8>, parsed: &Value<'_>) {
    match parsed {
        Value::Uint(n) => head(out, 0, *n),
        Value::Negative(n) => head(out, 1, *n),
        Value::Bytes(held) => bytes(out, Some(held)),
        Value::Text(held) => {
            length(out, 3, held.len());
            out.extend_from_slice(held);
        }
        Value::Array(items) => array(out, Some(items.as_slice()), value),
        Value::Map(pairs) => {
            length(out, 5, pairs.len());
            for (key, held) in pairs {
                value(out, key);
                value(out, held);
            }
        }
        Value::Null => null(out),
        Value::Simple(n) => head(out, 7, u64::from(*n)),
        Value::Other(encoded) => out.extend_from_slice(encoded),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_go_refuses_is_refused() {
        let mut deep = vec![0x81; 17];
        deep.push(0);
        for bad in [
            &[][..],
            &[0x9f, 0xff],
            &[0x5f, 0xff],
            &[0xbf, 0xff],
            &[0xff],
            &[0xc0, 0x00],
            &[0x1c],
            &[0xf8, 0x18],
            &[0x00, 0x00],
            &[0x42, 0x00],
            &[0x9a, 0x00, 0x00, 0x10, 0x01],
            &[0xb9, 0x04, 0x01],
            &[0x5b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
            &deep,
        ] {
            assert!(parse(bad).is_err(), "{bad:02x?}");
        }
        assert!(parse(deep.get(1..).unwrap()).is_ok());
        assert!(parse_first(&[0x00, 0x00]).is_ok());
    }

    #[test]
    fn keys_are_integers_or_text_and_never_repeat() {
        for bad in [
            &[0xa2, 0x01, 0x00, 0x18, 0x01, 0x00][..],
            &[0xa2, 0x09, 0x00, 0x09, 0x00],
            &[0xa2, 0x61, b'a', 0x00, 0x61, b'a', 0x00],
            &[0xa1, 0x41, 0x01, 0x00],
            &[0xa1, 0xf6, 0x00],
            &[0xa1, 0x61, 0xff, 0x00],
            &[0x80],
        ] {
            assert!(parse(bad).unwrap().fields().is_err(), "{bad:02x?}");
        }
        assert!(parse(&[0xf6]).unwrap().fields().unwrap().get(1).is_none());
    }

    #[test]
    fn a_null_in_a_text_map_repeats_the_last_one() {
        let map = parse(&[0xa2, 0x61, b'a', 0x61, b'x', 0x61, b'b', 0xf6]).unwrap();
        let held = map.text_map().unwrap().unwrap();
        assert_eq!(held.get("b").map(String::as_str), Some("x"));
        let repeated = parse(&[0xa2, 0x61, b'a', 0x60, 0xf6, 0x60]).unwrap();
        assert!(repeated.text_map().is_err());
    }

    #[test]
    fn a_text_map_is_written_shortest_key_first() {
        let map = [("aa", "1"), ("b", "2")]
            .map(|(key, value)| (key.to_owned(), value.to_owned()))
            .into();
        let mut out = Vec::new();
        text_map(&mut out, &map);
        assert_eq!(
            out,
            [0xa2, 0x61, b'b', 0x61, b'2', 0x62, b'a', b'a', 0x61, b'1']
        );
    }
}
