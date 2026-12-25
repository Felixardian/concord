use std::io;
use std::ops::RangeInclusive;

use http::HeaderMap;
use http::header::{HeaderName, HeaderValue};

use super::{PADDING, PADDING_TYPE_REPLY, PADDING_TYPE_REQUEST, padding_of};
use crate::naive::padding::PaddingType;

const NON_INDEX: &[u8; 17] = b"!#$()+<>?@[]^`{}~";
const LENGTHS: RangeInclusive<usize> = 30..=61;

pub(crate) struct Agreed {
    pub(crate) padding: PaddingType,
    /// Whether the client named the types it takes and so waits for the one chosen.
    replies: bool,
}

/// Only the first type named counts: this server takes every type naiveproxy knows.
pub(crate) fn negotiate(headers: &HeaderMap) -> Option<Agreed> {
    let Some(offered) = headers.get(PADDING_TYPE_REQUEST) else {
        let padding = if headers.contains_key(PADDING) {
            PaddingType::Variant1
        } else {
            PaddingType::None
        };
        return Some(Agreed {
            padding,
            replies: false,
        });
    };
    let first = offered.to_str().ok()?.split(',').next()?;
    Some(Agreed {
        padding: PaddingType::parse(first.trim())?,
        replies: true,
    })
}

impl Agreed {
    pub(crate) fn headers(&self) -> io::Result<HeaderMap> {
        let mut headers = HeaderMap::new();
        let padding = padding_of(NON_INDEX, LENGTHS);
        let padding = HeaderValue::try_from(padding).map_err(io::Error::other)?;
        headers.insert(HeaderName::from_static(PADDING), padding);
        if self.replies {
            let chosen = HeaderValue::from_static(self.padding.name());
            headers.insert(HeaderName::from_static(PADDING_TYPE_REPLY), chosen);
        }
        Ok(headers)
    }
}
