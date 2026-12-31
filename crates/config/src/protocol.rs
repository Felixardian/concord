//! Protocol validation shared by listener and outbound builders.

mod mieru;

pub use mieru::TrafficPattern;

/// mieru's `MaxUserNameLen`, which also bounds a password (`enfein/mieru/v3 v3.38.1`
/// `apis/constant/user.go:19`, `pkg/appctl/appctlcommon/server.go:56-60`, `client.go:64-68`).
const MAX_CREDENTIAL: usize = 64;

pub fn mieru_credentials(username: &str, password: &str) -> Result<(), &'static str> {
    if username.is_empty() {
        return Err("username is empty");
    }
    if password.is_empty() {
        return Err("password is empty");
    }
    if username.len() > MAX_CREDENTIAL {
        return Err("user name exceeds 64 bytes");
    }
    if password.len() > MAX_CREDENTIAL {
        return Err("user password exceeds 64 bytes");
    }
    Ok(())
}

/// Whether `quic-versions` admits version 1, the only one served; an empty list does. A name that
/// is no QUIC version comes back as the error.
pub fn admits_quic_v1(versions: &[String]) -> Result<bool, &str> {
    let mut v1 = versions.is_empty();
    for name in versions {
        match name.trim().to_ascii_lowercase().replace('_', "-").as_str() {
            "v1" | "1" | "rfc9000" | "rfc-9000" => v1 = true,
            "v2" | "2" | "rfc9369" | "rfc-9369" => {}
            _ => return Err(name),
        }
    }
    Ok(v1)
}

const SNELL_V6_PSK: std::ops::RangeInclusive<usize> = 12..=255;

/// What a Snell v6 listener or outbound must be given, however it was made.
pub fn snell_v6(psk: &str, mode: &str) -> Result<SnellV6Mode, SnellV6Error> {
    if !SNELL_V6_PSK.contains(&psk.len()) {
        return Err(SnellV6Error::PskLength);
    }
    SnellV6Mode::parse(mode).ok_or_else(|| SnellV6Error::Mode(mode.into()))
}

#[derive(Debug)]
pub enum SnellV6Error {
    PskLength,
    Mode(String),
}

impl std::fmt::Display for SnellV6Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PskLength => f.write_str("snell v6 psk length must be between 12 and 255 bytes"),
            Self::Mode(mode) => write!(f, "snell v6 unknown mode: {mode}"),
        }
    }
}

/// The record shaping a Snell v6 `mode` names (mihomo `transport/snell/v6.go`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SnellV6Mode {
    Default,
    Unshaped,
    UnsafeRaw,
}

impl SnellV6Mode {
    fn parse(name: &str) -> Option<Self> {
        match name {
            "" | "default" => Some(Self::Default),
            "unshaped" => Some(Self::Unshaped),
            "unsafe-raw" => Some(Self::UnsafeRaw),
            _ => None,
        }
    }
}

/// A CNS `key` (and each handshake header name) is an HTTP token.
pub fn cns_key(value: &str) -> bool {
    !value.is_empty()
        && value.bytes().all(|b| {
            b > 32
                && b < 127
                && !matches!(
                    b,
                    b'(' | b')'
                        | b'<'
                        | b'>'
                        | b'@'
                        | b','
                        | b';'
                        | b':'
                        | b'\\'
                        | b'"'
                        | b'/'
                        | b'['
                        | b']'
                        | b'?'
                        | b'='
                        | b'{'
                        | b'}'
                )
        })
}
