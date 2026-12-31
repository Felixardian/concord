use concord_config::ConfigError;
use concord_config::protocol::TrafficPattern;
use rand::RngExt;
use sha2::{Digest, Sha256};

const MAX_PADDING: i64 = 255;
const ROTATION_COUNT: i64 = 31;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NonceKind {
    Random,
    Printable,
    PrintableSubset,
    Fixed,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct NoncePattern {
    pub(crate) kind: NonceKind,
    pub(crate) min_len: usize,
    pub(crate) max_len: usize,
    pub(crate) fixed: Vec<Vec<u8>>,
    pub(crate) every_udp_packet: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Fragment {
    pub(crate) enable: bool,
    pub(crate) max_sleep_ms: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct LowEntropy {
    pub(crate) mode: u8,
    pub(crate) rotation: u8,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Pattern {
    pub(crate) fragment: Fragment,
    pub(crate) nonce: NoncePattern,
    pub(crate) max_middle: usize,
    pub(crate) max_end: usize,
    pub(crate) low_entropy: Option<LowEntropy>,
}

fn fixed_int(n: i64, hint: &str) -> i64 {
    if n <= 0 {
        return 0;
    }
    let digest = Sha256::digest(hint.as_bytes());
    let mut head = [0u8; 4];
    head.copy_from_slice(digest.get(..4).unwrap_or_default());
    head[0] &= 0x7f;
    i64::from(u32::from_be_bytes(head)) % n
}

impl Pattern {
    pub(crate) fn parse(encoded: &str) -> Result<Pattern, ConfigError> {
        TrafficPattern::parse(encoded).map(|raw| Pattern::effective(&raw))
    }

    fn effective(raw: &TrafficPattern) -> Pattern {
        let seed = i64::from(
            raw.seed
                .unwrap_or_else(|| rand::rng().random_range(0..i32::MAX)),
        );
        let unlock = raw.unlock_all;
        let hint = |label: &str| format!("{seed}:{label}");

        let fragment = Fragment {
            enable: raw
                .fragment_enable
                .unwrap_or_else(|| unlock && fixed_int(2, &hint("tcpFragment.enable")) == 1),
            max_sleep_ms: match raw.fragment_sleep {
                Some(v) => u32::try_from(v).unwrap_or(0),
                None if unlock => {
                    u32::try_from(fixed_int(100, &hint("tcpFragment.maxSleepMs")) + 1).unwrap_or(1)
                }
                None => 0,
            },
        };

        let kind = match raw.nonce_kind {
            Some(1) => NonceKind::Printable,
            Some(2) => NonceKind::PrintableSubset,
            Some(3) => NonceKind::Fixed,
            Some(_) => NonceKind::Random,
            None if unlock => match fixed_int(3, &hint("nonce.type")) {
                1 => NonceKind::Printable,
                2 => NonceKind::PrintableSubset,
                _ => NonceKind::Random,
            },
            None => {
                if fixed_int(2, &hint("nonce.type")) + 1 == 1 {
                    NonceKind::Printable
                } else {
                    NonceKind::PrintableSubset
                }
            }
        };
        let min_len = match raw.nonce_min {
            Some(v) => i64::from(v),
            None if unlock => fixed_int(13, &hint("nonce.minLen")),
            None => fixed_int(7, &hint("nonce.minLen")) + 6,
        };
        let max_len = match raw.nonce_max {
            Some(v) => i64::from(v),
            None => min_len + fixed_int(13 - min_len, &hint("nonce.maxLen")),
        };
        let nonce = NoncePattern {
            kind,
            min_len: usize::try_from(min_len).unwrap_or(0),
            max_len: usize::try_from(max_len).unwrap_or(0),
            fixed: raw
                .nonce_hex
                .iter()
                .filter_map(|text| hex::decode(text).ok())
                .collect(),
            every_udp_packet: raw
                .nonce_every_udp
                .unwrap_or_else(|| fixed_int(2, &hint("nonce.applyToAllUDPPacket")) == 1),
        };

        let max_middle = match raw.pad_middle {
            Some(v) => i64::from(v),
            None => (fixed_int(MAX_PADDING + 1, &hint("padding.maxMiddlePaddingLen")) - 128).max(0),
        };
        let max_end = match raw.pad_end {
            Some(v) => i64::from(v),
            None if unlock => fixed_int(MAX_PADDING + 1, &hint("padding.maxEndPaddingLen")),
            None => MAX_PADDING,
        };

        let mode = match raw.low_mode {
            Some(v) => v,
            None if unlock => fixed_int(5, &hint("lowEntropy.mode")) as i32,
            None => 0,
        };
        let rotation = match raw.low_rotation {
            Some(v) => v,
            None => {
                let index = fixed_int(ROTATION_COUNT, &hint("lowEntropy.maskRotation"));
                if index <= 15 {
                    index as i32
                } else {
                    (index as i32 - 15) * 16
                }
            }
        };
        Pattern {
            fragment,
            nonce,
            max_middle: usize::try_from(max_middle).unwrap_or(0),
            max_end: usize::try_from(max_end).unwrap_or(0),
            low_entropy: u8::try_from(mode)
                .ok()
                .filter(|mode| *mode != 0)
                .map(|mode| LowEntropy {
                    mode,
                    rotation: u8::try_from(rotation).unwrap_or(0),
                }),
        }
    }
}
