//! `Basic` credentials (RFC 7617), read as Go's `net/http` reads them.

use base64::Engine as _;
use base64::alphabet;
use base64::engine::general_purpose::STANDARD;
use base64::engine::{GeneralPurpose, GeneralPurposeConfig};

const LENIENT: GeneralPurpose = GeneralPurpose::new(
    &alphabet::STANDARD,
    GeneralPurposeConfig::new().with_decode_allow_trailing_bits(true),
);

/// The header value for `pair`, a name and a password joined by a colon.
pub fn encode(pair: impl AsRef<[u8]>) -> String {
    format!("Basic {}", STANDARD.encode(pair))
}

pub fn token(value: &[u8]) -> Option<&[u8]> {
    let (scheme, token) = value.split_at_checked(6)?;
    (scheme.eq_ignore_ascii_case(b"Basic ") && !token.is_empty()).then_some(token)
}

pub fn decode(token: &[u8]) -> Option<Vec<u8>> {
    LENIENT.decode(token).ok()
}

pub fn split(plain: &[u8]) -> Option<(&[u8], &[u8])> {
    let mut parts = plain.splitn(2, |&b| b == b':');
    parts.next().zip(parts.next())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_a_name_and_a_password_that_may_hold_colons() {
        let plain = decode(token(b"bAsIc dTpwOnE=").unwrap()).unwrap();
        assert_eq!(split(&plain), Some((&b"u"[..], &b"p:q"[..])));
        assert_eq!(split(b"nocolon"), None);
    }

    #[test]
    fn other_schemes_and_malformed_tokens_are_refused() {
        for value in [&b"Bearer dTpw"[..], b"Basic", b"Basic ", b""] {
            assert_eq!(token(value), None);
        }
        assert_eq!(decode(b" dTpw"), None);
        assert_eq!(decode(b"dTp*"), None);
    }
}
