use std::io;

use bytes::Bytes;
use concord_common::stream_buffer::StreamBuffer;

pub(super) fn copied(head: &[u8], body: &[u8]) -> StreamBuffer {
    Bytes::from([head, body].concat()).into()
}

/// Copies when less than half full, so that a queued frame holds at most twice its size.
pub(super) fn from_buffer(
    buffer: &mut StreamBuffer,
    head: &[u8],
    take: usize,
) -> io::Result<StreamBuffer> {
    if take == buffer.len() && buffer.half_full() && buffer.headroom() >= head.len() {
        buffer.prepend(head.len())?.copy_from_slice(head);
        return Ok(buffer.take_owned());
    }
    let frame = copied(head, buffer.as_slice().get(..take).unwrap_or_default());
    buffer.consume(take)?;
    Ok(frame)
}
