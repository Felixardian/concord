use base64::Engine;
use base64::engine::general_purpose::STANDARD;

use crate::{ConfigError, Result};

const MAX_PADDING: i32 = 255;
const MAX_NONCE_LEN: usize = 12;

/// A mieru `traffic-pattern` as written: base64 of the protobuf `TrafficPattern`.
#[derive(Default)]
pub struct TrafficPattern {
    pub seed: Option<i32>,
    pub unlock_all: bool,
    pub fragment_enable: Option<bool>,
    pub fragment_sleep: Option<i32>,
    pub nonce_kind: Option<i32>,
    pub nonce_every_udp: Option<bool>,
    pub nonce_min: Option<i32>,
    pub nonce_max: Option<i32>,
    pub nonce_hex: Vec<String>,
    pub pad_middle: Option<i32>,
    pub pad_end: Option<i32>,
    pub low_mode: Option<i32>,
    pub low_rotation: Option<i32>,
}

enum Value<'a> {
    Varint(u64),
    Bytes(&'a [u8]),
}

struct Fields<'a>(&'a [u8]);

fn bad(message: &str) -> ConfigError {
    ConfigError::new(format!("TrafficPattern is invalid: {message}"))
}

impl<'a> Fields<'a> {
    fn varint(&mut self) -> Option<u64> {
        let mut value = 0u64;
        for shift in (0..70).step_by(7) {
            let (&byte, rest) = self.0.split_first()?;
            self.0 = rest;
            value |= u64::from(byte & 0x7f).checked_shl(shift).unwrap_or(0);
            if byte & 0x80 == 0 {
                return Some(value);
            }
        }
        None
    }

    fn next(&mut self) -> Result<Option<(u64, Value<'a>)>> {
        if self.0.is_empty() {
            return Ok(None);
        }
        let truncated = || bad("truncated protobuf");
        let tag = self.varint().ok_or_else(truncated)?;
        let value = match tag & 7 {
            0 => Value::Varint(self.varint().ok_or_else(truncated)?),
            1 => {
                self.take(8).ok_or_else(truncated)?;
                Value::Varint(0)
            }
            2 => {
                let len = usize::try_from(self.varint().ok_or_else(truncated)?)
                    .map_err(|_| truncated())?;
                Value::Bytes(self.take(len).ok_or_else(truncated)?)
            }
            5 => {
                self.take(4).ok_or_else(truncated)?;
                Value::Varint(0)
            }
            _ => return Err(bad("unsupported protobuf wire type")),
        };
        Ok(Some((tag >> 3, value)))
    }

    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let (head, rest) = self.0.split_at_checked(len)?;
        self.0 = rest;
        Some(head)
    }
}

fn int(value: &Value<'_>) -> Option<i32> {
    match value {
        Value::Varint(v) => Some(*v as i32),
        Value::Bytes(_) => None,
    }
}

fn read(bytes: &[u8]) -> Result<TrafficPattern> {
    let mut raw = TrafficPattern::default();
    let mut fields = Fields(bytes);
    while let Some((number, value)) = fields.next()? {
        match (number, &value) {
            (1, _) => raw.seed = int(&value),
            (2, Value::Varint(v)) => raw.unlock_all = *v != 0,
            (3, Value::Bytes(inner)) => {
                let mut inner = Fields(inner);
                while let Some((number, value)) = inner.next()? {
                    match number {
                        1 => raw.fragment_enable = int(&value).map(|v| v != 0),
                        2 => raw.fragment_sleep = int(&value),
                        _ => {}
                    }
                }
            }
            (4, Value::Bytes(inner)) => {
                let mut inner = Fields(inner);
                while let Some((number, value)) = inner.next()? {
                    match (number, &value) {
                        (1, _) => raw.nonce_kind = int(&value),
                        (2, _) => raw.nonce_every_udp = int(&value).map(|v| v != 0),
                        (3, _) => raw.nonce_min = int(&value),
                        (4, _) => raw.nonce_max = int(&value),
                        (5, Value::Bytes(text)) => raw
                            .nonce_hex
                            .push(String::from_utf8_lossy(text).into_owned()),
                        _ => {}
                    }
                }
            }
            (5, Value::Bytes(inner)) => {
                let mut inner = Fields(inner);
                while let Some((number, value)) = inner.next()? {
                    match number {
                        1 => raw.pad_middle = int(&value),
                        2 => raw.pad_end = int(&value),
                        _ => {}
                    }
                }
            }
            (6, Value::Bytes(inner)) => {
                let mut inner = Fields(inner);
                while let Some((number, value)) = inner.next()? {
                    match number {
                        1 => raw.low_mode = int(&value),
                        2 => raw.low_rotation = int(&value),
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
    Ok(raw)
}

fn valid_rotation(value: i32) -> bool {
    (0..=15).contains(&value) || (value % 16 == 0 && (16..=240).contains(&value))
}

fn validate(raw: &TrafficPattern) -> Result<()> {
    if let Some(sleep) = raw.fragment_sleep
        && !(0..=100).contains(&sleep)
    {
        return Err(bad(&format!(
            "TCPFragment maxSleepMs {sleep} is out of range"
        )));
    }
    for (label, value) in [("minLen", raw.nonce_min), ("maxLen", raw.nonce_max)] {
        if let Some(v) = value
            && !(0..=MAX_NONCE_LEN as i32).contains(&v)
        {
            return Err(bad(&format!("NoncePattern {label} {v} is out of range")));
        }
    }
    if let (Some(min), Some(max)) = (raw.nonce_min, raw.nonce_max)
        && min > max
    {
        return Err(bad(&format!(
            "NoncePattern minLen {min} is greater than maxLen {max}"
        )));
    }
    for text in &raw.nonce_hex {
        let decoded = hex::decode(text)
            .map_err(|_| bad("NoncePattern customHexStrings is not a valid hex string"))?;
        if decoded.len() > MAX_NONCE_LEN {
            return Err(bad("NoncePattern customHexStrings is longer than 12 bytes"));
        }
    }
    for (label, value) in [
        ("maxMiddlePaddingLen", raw.pad_middle),
        ("maxEndPaddingLen", raw.pad_end),
    ] {
        if let Some(v) = value
            && !(0..=MAX_PADDING).contains(&v)
        {
            return Err(bad(&format!("PaddingPattern {label} {v} is out of range")));
        }
    }
    if let Some(mode) = raw.low_mode
        && !(0..=4).contains(&mode)
    {
        return Err(bad(&format!("LowEntropyPattern mode {mode} is invalid")));
    }
    if let Some(rotation) = raw.low_rotation
        && !valid_rotation(rotation)
    {
        return Err(bad(&format!(
            "LowEntropyPattern maskRotation {rotation} is invalid"
        )));
    }
    Ok(())
}

impl TrafficPattern {
    pub fn parse(encoded: &str) -> Result<TrafficPattern> {
        let bytes = STANDARD
            .decode(encoded)
            .map_err(|err| ConfigError::new(format!("decode base64 string failed: {err}")))?;
        let raw = read(&bytes)?;
        validate(&raw)?;
        Ok(raw)
    }
}
