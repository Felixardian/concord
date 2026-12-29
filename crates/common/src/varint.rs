//! QUIC's variable-length integers (RFC 9000 §16).

/// The integer `input` starts with and the bytes it takes, or `None` when `input` ends inside it.
#[inline]
pub fn get_varint(input: &[u8]) -> Option<(u64, usize)> {
    let first = *input.first()?;
    let len = 1usize << (first >> 6);
    let bytes = input.get(..len)?;
    let mut value = u64::from(first & 0x3f);
    for byte in bytes.iter().skip(1) {
        value = (value << 8) | u64::from(*byte);
    }
    Some((value, len))
}
