use std::io;

pub(crate) use concord_common::xhttp::Range;
use concord_common::xhttp::{
    DataPlacement, IdPlacement, NonZeroRange, SC_MAX_EACH_POST_BYTES, X_PADDING_BYTES, XhttpMode,
};
pub use concord_common::xhttp::{XhttpClientOptions, XhttpReuse};
use rand::RngExt;

use crate::http1::invalid;

#[derive(Clone, Debug, Default)]
pub struct XhttpSide {
    /// The `Host` of every request: `host`, else the SNI, else the server, with
    /// IPv6 literals in brackets.
    pub host: String,
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub reuse: Option<XhttpReuse>,
    pub stream_window: u32,
    /// `alpn` is exactly `[http/1.1]`.
    pub http1: bool,
}

#[derive(Clone, Debug, Default)]
pub struct XhttpOptions {
    pub side: XhttpSide,
    pub request: XhttpClientOptions,
    /// The TLS layer is REALITY, which makes `auto` pick a streaming mode.
    pub has_reality: bool,
}

/// A value drawn from a [`Range`].
pub(crate) trait Draw {
    fn rand(self) -> usize;
}

impl Draw for Range {
    fn rand(self) -> usize {
        if self.min() == self.max() {
            return self.min();
        }
        rand::rng().random_range(self.min()..=self.max())
    }
}

/// Xray's defaults (`infra/conf/transport_method.go`).
pub(crate) fn padding_names(key: &str, header: &str) -> (String, String) {
    let or = |set: &str, default: &str| if set.is_empty() { default } else { set }.to_string();
    (or(key, "x_padding"), or(header, "X-Padding"))
}

pub(crate) fn id_key(explicit: &str, placement: IdPlacement, name: &str) -> String {
    match placement {
        _ if !explicit.is_empty() => explicit.to_string(),
        IdPlacement::Path => String::new(),
        IdPlacement::Header => format!("X-{name}"),
        IdPlacement::Query | IdPlacement::Cookie => format!("x_{}", name.to_lowercase()),
    }
}

pub(crate) fn normalize_path(raw: &str, session: IdPlacement, seq: IdPlacement) -> String {
    let mut path = raw.to_string();
    if !path.starts_with('/') {
        path.insert(0, '/');
    }
    if (session == IdPlacement::Path || seq == IdPlacement::Path) && !path.ends_with('/') {
        path.push('/');
    }
    path
}

/// `xhttp.Config` after its `GetNormalized*` helpers.
#[derive(Clone, Debug)]
pub(crate) struct Settings {
    pub x_padding_bytes: Range,
    pub x_padding_key: String,
    pub x_padding_header: String,
    pub sc_max_each_post_bytes: Range,
    pub sc_min_posts_interval_ms: Range,
    pub uplink_chunk_size: Range,
    pub session_key: String,
    pub seq_key: String,
    pub method: String,
}

impl Settings {
    pub fn resolve(opts: &XhttpOptions) -> io::Result<Settings> {
        let x_padding_bytes = Range::parse(&opts.request.x_padding_bytes, X_PADDING_BYTES)
            .map_err(|e| invalid(format!("invalid x-padding-bytes: {e}")))?;
        let limit = |text: &str, fallback, name: &str| {
            NonZeroRange::parse(text, fallback)
                .map(|range| *range)
                .map_err(|e| invalid(format!("invalid {name}: {e}")))
        };
        let sc_max_each_post_bytes = limit(
            &opts.request.sc_max_each_post_bytes,
            SC_MAX_EACH_POST_BYTES,
            "sc-max-each-post-bytes",
        )?;
        // An upload with room for nothing never starts.
        let sc_max_each_post_bytes = Range::new(
            sc_max_each_post_bytes.min().max(1),
            sc_max_each_post_bytes.max(),
        );
        let sc_min_posts_interval_ms = limit(
            &opts.request.sc_min_posts_interval_ms,
            Range::fixed(30),
            "sc-min-posts-interval-ms",
        )?;
        let (x_padding_key, x_padding_header) =
            padding_names(&opts.request.x_padding_key, &opts.request.x_padding_header);
        let session_key = id_key(
            &opts.request.session_key,
            opts.request.session_placement,
            "Session",
        );
        let seq_key = id_key(&opts.request.seq_key, opts.request.seq_placement, "Seq");
        let uplink_chunk_size = {
            let range = Range::parse(&opts.request.uplink_chunk_size, Range::fixed(0))
                .map_err(|e| invalid(format!("invalid uplink-chunk-size: {e}")))?;
            if range.max() == 0 {
                match opts.request.uplink_data_placement {
                    DataPlacement::Cookie => Range::new(2 * 1024, 3 * 1024),
                    DataPlacement::Header => Range::new(3 * 1024, 4 * 1024),
                    DataPlacement::Body | DataPlacement::Auto => sc_max_each_post_bytes,
                }
            } else if range.min() < 64 {
                Range::new(64, range.max())
            } else {
                range
            }
        };
        let method = match opts.request.uplink_http_method.as_str() {
            "" => "POST",
            method => method,
        }
        .to_string();
        Ok(Settings {
            x_padding_bytes,
            x_padding_key,
            x_padding_header,
            sc_max_each_post_bytes,
            sc_min_posts_interval_ms,
            uplink_chunk_size,
            session_key,
            seq_key,
            method,
        })
    }
}

/// The mode a client dials in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Mode {
    StreamOne,
    StreamUp,
    PacketUp,
}

/// `auto` picks a streaming mode under REALITY.
pub(crate) fn effective_mode(opts: &XhttpOptions, has_download: bool) -> io::Result<Mode> {
    let mode = XhttpMode::parse(&opts.request.mode).ok_or_else(|| {
        invalid(format!(
            "xhttp mode {} is not implemented yet",
            opts.request.mode
        ))
    })?;
    Ok(match mode {
        XhttpMode::Auto if !opts.has_reality => Mode::PacketUp,
        XhttpMode::Auto if has_download => Mode::StreamUp,
        XhttpMode::Auto | XhttpMode::StreamOne => Mode::StreamOne,
        XhttpMode::StreamUp => Mode::StreamUp,
        XhttpMode::PacketUp => Mode::PacketUp,
    })
}

pub(crate) fn normalized_path(opts: &XhttpOptions) -> String {
    normalize_path(
        &opts.side.path,
        opts.request.session_placement,
        opts.request.seq_placement,
    )
}

const PREDEFINED_TABLES: [(&str, &str); 9] = [
    ("ALPHABET", "ABCDEFGHIJKLMNOPQRSTUVWXYZ"),
    (
        "Alphabet",
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
    ),
    ("BASE36", "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"),
    (
        "Base62",
        "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
    ),
    ("HEX", "0123456789ABCDEF"),
    ("alphabet", "abcdefghijklmnopqrstuvwxyz"),
    ("base36", "0123456789abcdefghijklmnopqrstuvwxyz"),
    ("hex", "0123456789abcdef"),
    ("number", "0123456789"),
];

/// The longest `http::Uri`; an ID in the path or query cannot be longer.
const MAX_SESSION_LENGTH: usize = 65534;

/// Builds `GetGenerateSessionID`: 32 hex characters, a UUID, or characters drawn
/// from a table.
pub(crate) fn session_id_generator(opts: &XhttpOptions) -> io::Result<SessionIds> {
    match opts.request.session_table.as_str() {
        "" => Ok(SessionIds::Hex),
        "uuid" => Ok(SessionIds::Uuid),
        table => {
            let table = PREDEFINED_TABLES
                .iter()
                .find(|(name, _)| *name == table)
                .map_or(table, |(_, chars)| chars);
            let length = Range::parse(&opts.request.session_length, Range::new(16, 32))
                .map_err(|e| invalid(format!("invalid session-length: {e}")))?;
            if length.max() > MAX_SESSION_LENGTH {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    format!("session-length must be at most {MAX_SESSION_LENGTH}"),
                ));
            }
            let base = table.len() as u128;
            let mut room: u128 = 0;
            for k in length.min()..=length.max() {
                room = room.saturating_add(base.saturating_pow(k.min(64) as u32));
            }
            if room < (2u128 << 30) {
                return Err(invalid("session-table or session-length is too small"));
            }
            if length.min() == 0 {
                return Err(invalid("session-length must be greater than 0"));
            }
            if !table.is_ascii() {
                return Err(invalid("session-table must contain only ASCII characters"));
            }
            Ok(SessionIds::Table {
                table: table.as_bytes().to_vec(),
                length,
            })
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) enum SessionIds {
    Hex,
    Uuid,
    Table { table: Vec<u8>, length: Range },
}

impl SessionIds {
    pub fn generate(&self) -> String {
        let mut rng = rand::rng();
        match self {
            SessionIds::Hex => {
                let bytes: [u8; 16] = rng.random();
                bytes.iter().map(|b| format!("{b:02x}")).collect()
            }
            SessionIds::Uuid => {
                let mut bytes: [u8; 16] = rng.random();
                if let Some(b) = bytes.get_mut(6) {
                    *b = (*b & 0x0F) | 0x40;
                }
                if let Some(b) = bytes.get_mut(8) {
                    *b = (*b & 0x3F) | 0x80;
                }
                let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
                format!(
                    "{}-{}-{}-{}-{}",
                    hex.get(0..8).unwrap_or_default(),
                    hex.get(8..12).unwrap_or_default(),
                    hex.get(12..16).unwrap_or_default(),
                    hex.get(16..20).unwrap_or_default(),
                    hex.get(20..32).unwrap_or_default()
                )
            }
            SessionIds::Table { table, length } => (0..length.rand())
                .filter_map(|_| table.get(rng.random_range(0..table.len())))
                .map(|b| char::from(*b))
                .collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_and_keys_follow_the_client() {
        let settings = Settings::resolve(&XhttpOptions::default()).unwrap();
        assert_eq!(
            settings.sc_max_each_post_bytes,
            Range::new(1_000_000, 1_000_000)
        );
        assert_eq!(settings.sc_min_posts_interval_ms, Range::new(30, 30));
        assert_eq!(settings.session_key, "");
        assert_eq!(settings.method, "POST");

        let opts = XhttpOptions {
            request: XhttpClientOptions {
                session_placement: IdPlacement::Header,
                seq_placement: IdPlacement::Cookie,
                uplink_data_placement: DataPlacement::Header,
                ..XhttpClientOptions::default()
            },
            ..XhttpOptions::default()
        };
        let settings = Settings::resolve(&opts).unwrap();
        assert_eq!(settings.session_key, "X-Session");
        assert_eq!(settings.seq_key, "x_seq");
        assert_eq!(settings.uplink_chunk_size, Range::new(3072, 4096));
    }

    #[test]
    fn an_upload_always_has_room_for_a_byte() {
        let resolve = |sizes: &str| {
            Settings::resolve(&XhttpOptions {
                request: XhttpClientOptions {
                    sc_max_each_post_bytes: sizes.into(),
                    ..XhttpClientOptions::default()
                },
                ..XhttpOptions::default()
            })
        };
        for (sizes, drawn) in [("0-1", Range::fixed(1)), ("0-4096", Range::new(1, 4096))] {
            assert_eq!(resolve(sizes).unwrap().sc_max_each_post_bytes, drawn);
        }
        assert!(resolve("0").is_err());
    }

    #[test]
    fn path_gets_a_trailing_slash_only_when_the_path_carries_ids() {
        let opts = XhttpOptions {
            side: XhttpSide {
                path: "xh".into(),
                ..XhttpSide::default()
            },
            ..XhttpOptions::default()
        };
        assert_eq!(normalized_path(&opts), "/xh/");
        let opts = XhttpOptions {
            side: XhttpSide {
                path: "/xh".into(),
                ..XhttpSide::default()
            },
            request: XhttpClientOptions {
                session_placement: IdPlacement::Query,
                seq_placement: IdPlacement::Header,
                ..XhttpClientOptions::default()
            },
            ..XhttpOptions::default()
        };
        assert_eq!(normalized_path(&opts), "/xh");
    }

    #[test]
    fn auto_mode_depends_on_reality_and_download_settings() {
        let mut opts = XhttpOptions::default();
        assert_eq!(effective_mode(&opts, false).unwrap(), Mode::PacketUp);
        opts.has_reality = true;
        assert_eq!(effective_mode(&opts, false).unwrap(), Mode::StreamOne);
        assert_eq!(effective_mode(&opts, true).unwrap(), Mode::StreamUp);
        opts.request.mode = "packet-up".into();
        assert_eq!(effective_mode(&opts, true).unwrap(), Mode::PacketUp);
    }

    #[test]
    fn session_ids() {
        let hex = SessionIds::Hex.generate();
        assert_eq!(hex.len(), 32);
        let uuid = SessionIds::Uuid.generate();
        assert_eq!(uuid.len(), 36);
        assert_eq!(uuid.as_bytes().get(14), Some(&b'4'));
        let opts = XhttpOptions {
            request: XhttpClientOptions {
                session_table: "number".into(),
                session_length: "12".into(),
                ..XhttpClientOptions::default()
            },
            ..XhttpOptions::default()
        };
        let id = session_id_generator(&opts).unwrap().generate();
        assert_eq!(id.len(), 12);
        assert!(id.bytes().all(|b| b.is_ascii_digit()));
        let small = XhttpOptions {
            request: XhttpClientOptions {
                session_table: "number".into(),
                session_length: "2".into(),
                ..XhttpClientOptions::default()
            },
            ..XhttpOptions::default()
        };
        assert!(session_id_generator(&small).is_err());
    }

    #[test]
    fn a_session_length_past_the_longest_url_is_refused() {
        let ids = |length: &str| {
            session_id_generator(&XhttpOptions {
                request: XhttpClientOptions {
                    session_table: "number".into(),
                    session_length: length.into(),
                    ..XhttpClientOptions::default()
                },
                ..XhttpOptions::default()
            })
        };
        assert_eq!(ids("65534").unwrap().generate().len(), 65534);
        for length in ["65535", "16-65535", "16-2000000000"] {
            let refused = ids(length).err().unwrap().to_string();
            assert!(refused.contains("at most 65534"), "{length}: {refused}");
        }
    }
}
