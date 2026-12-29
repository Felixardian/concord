use std::io;

use bytes::BytesMut;

use super::codec::Decode;

/// The next whole frame's payload length, its payload added to `plain`; 0 at the zero chunk.
pub(crate) fn open_frame<D: Decode>(
    opener: &mut D,
    input: &mut BytesMut,
    plain: &mut BytesMut,
) -> io::Result<Option<usize>> {
    let len = opener.frame(input)?;
    if let Some(len) = len.filter(|len| *len > 0) {
        let mut body = vec![0; len];
        opener.open_body(input, &mut body)?;
        plain.extend_from_slice(&body);
    }
    Ok(len)
}
