//! Go's text form of public keys. A key that was never set is all zeros there, and `None` here.

use std::fmt::Display;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serializer};
use ts_keys::{DiscoPublicKey, MachinePublicKey, NodePublicKey};

pub(crate) trait PublicKey: Copy + PartialEq + Display + FromStr<Err: Display> {
    fn from_raw(bytes: [u8; 32]) -> Self;
}

macro_rules! public_keys {
    ($($key:ty),+) => {$(
        impl PublicKey for $key {
            fn from_raw(bytes: [u8; 32]) -> Self {
                Self::from_bytes(bytes)
            }
        }
    )+};
}

public_keys!(DiscoPublicKey, MachinePublicKey, NodePublicKey);

fn parse<K: PublicKey, E: serde::de::Error>(text: &str) -> Result<Option<K>, E> {
    if text.is_empty() {
        return Ok(None);
    }
    // `ts_keys` slices the hex by byte offset and panics inside a multi-byte character.
    if !text.is_ascii() {
        return Err(E::custom("key is not ASCII"));
    }
    let key: K = text.parse().map_err(E::custom)?;
    Ok((key != K::from_raw([0; 32])).then_some(key))
}

pub(crate) fn text<K: PublicKey, S: Serializer>(key: &K, out: S) -> Result<S::Ok, S::Error> {
    out.collect_str(key)
}

pub(crate) fn patch<'de, K, D>(input: D) -> Result<Option<Option<K>>, D::Error>
where
    K: PublicKey,
    D: Deserializer<'de>,
{
    Option::<String>::deserialize(input)?
        .map(|text| parse::<K, D::Error>(&text))
        .transpose()
}

pub(crate) mod optional {
    use super::{Deserializer, PublicKey, Serializer};

    pub(crate) fn serialize<K: PublicKey, S: Serializer>(
        key: &Option<K>,
        out: S,
    ) -> Result<S::Ok, S::Error> {
        out.collect_str(&key.unwrap_or_else(|| K::from_raw([0; 32])))
    }

    pub(crate) fn deserialize<'de, K, D>(input: D) -> Result<Option<K>, D::Error>
    where
        K: PublicKey,
        D: Deserializer<'de>,
    {
        super::patch(input).map(Option::flatten)
    }
}
