//! Go's nil and zero values on the wire. Go reads an absent field and a `null` one alike; only
//! an entry of a map tells them apart.

use std::collections::BTreeMap;
use std::net::IpAddr;

use serde::de::Error as _;
use serde::{Deserialize, Deserializer};

pub(crate) fn or_default<'de, D, T>(input: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Ok(Option::<T>::deserialize(input)?.unwrap_or_default())
}

pub(crate) fn lists<'de, D, T>(input: D) -> Result<BTreeMap<String, Vec<T>>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    lists_patch(input).map(Option::unwrap_or_default)
}

/// [`lists`] for a delta, where a `null` map changes nothing and an empty one empties.
pub(crate) fn lists_patch<'de, D, T>(input: D) -> Result<Option<BTreeMap<String, Vec<T>>>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    let map = Option::<BTreeMap<String, Option<Vec<T>>>>::deserialize(input)?;
    Ok(map.map(|map| {
        map.into_iter()
            .map(|(name, list)| (name, list.unwrap_or_default()))
            .collect()
    }))
}

pub(crate) fn addr<'de, D: Deserializer<'de>>(input: D) -> Result<Option<IpAddr>, D::Error> {
    match Option::<String>::deserialize(input)? {
        Some(text) if !text.is_empty() => text.parse().map(Some).map_err(D::Error::custom),
        _ => Ok(None),
    }
}

pub(crate) mod go_bytes {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    use serde::de::Error as _;
    use serde::{Deserialize, Deserializer, Serializer};

    pub(crate) fn serialize<S: Serializer>(bytes: &[u8], out: S) -> Result<S::Ok, S::Error> {
        if bytes.is_empty() {
            out.serialize_none()
        } else {
            out.serialize_str(&STANDARD.encode(bytes))
        }
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(input: D) -> Result<Vec<u8>, D::Error> {
        patch(input).map(Option::unwrap_or_default)
    }

    pub(crate) fn patch<'de, D>(input: D) -> Result<Option<Vec<u8>>, D::Error>
    where
        D: Deserializer<'de>,
    {
        Option::<String>::deserialize(input)?
            .map(|text| STANDARD.decode(text).map_err(D::Error::custom))
            .transpose()
    }
}

pub(crate) mod timestamp {
    use serde::de::Error as _;
    use serde::ser::Error as _;
    use serde::{Deserialize, Deserializer, Serializer};
    use time::OffsetDateTime;
    use time::format_description::well_known::Rfc3339;

    const ZERO: &str = "0001-01-01T00:00:00Z";
    const ZERO_UNIX: i64 = -62_135_596_800;

    pub(crate) fn serialize<S: Serializer>(
        at: &Option<OffsetDateTime>,
        out: S,
    ) -> Result<S::Ok, S::Error> {
        match at {
            Some(at) => out.serialize_str(&at.format(&Rfc3339).map_err(S::Error::custom)?),
            None => out.serialize_str(ZERO),
        }
    }

    pub(crate) fn deserialize<'de, D>(input: D) -> Result<Option<OffsetDateTime>, D::Error>
    where
        D: Deserializer<'de>,
    {
        patch(input).map(Option::flatten)
    }

    /// For a field of a delta: absent and `null` leave the time alone, the zero time clears it.
    pub(crate) fn patch<'de, D>(input: D) -> Result<Option<Option<OffsetDateTime>>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let Some(text) = Option::<String>::deserialize(input)? else {
            return Ok(None);
        };
        let at = OffsetDateTime::parse(&text, &Rfc3339).map_err(D::Error::custom)?;
        let set = at.unix_timestamp() != ZERO_UNIX || at.nanosecond() != 0;
        Ok(Some(set.then_some(at)))
    }
}
