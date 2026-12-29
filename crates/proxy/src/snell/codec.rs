use std::io;

use bytes::BytesMut;
use concord_common::stream_buffer::BufferRequirements;

pub(crate) trait Encode: Send + Unpin + 'static {
    fn seal_stream(&mut self, out: &mut Vec<u8>, data: &[u8]) -> io::Result<()>;
    fn seal_chunk(&mut self, out: &mut Vec<u8>, data: &[u8]) -> io::Result<()>;
    fn seal_zero(&mut self, out: &mut Vec<u8>) -> io::Result<()>;
    fn write_requirements(&self) -> BufferRequirements;
}

pub(crate) trait Decode: Send + Unpin + 'static {
    /// The payload length once `input` holds a whole frame, for `open_body`; 0 at the zero chunk.
    fn frame(&mut self, input: &mut BytesMut) -> io::Result<Option<usize>>;
    fn open_body(&mut self, input: &mut BytesMut, plain: &mut [u8]) -> io::Result<()>;

    fn at_chunk_boundary(&self) -> bool;
    #[cfg(feature = "server")]
    fn salt(&self) -> Option<[u8; 16]>;
    /// Exact bytes still needed from the wire to complete the current step (salt, frame
    /// header, or frame body) without over-reading past an unauthenticated first frame.
    #[cfg(feature = "server")]
    fn wanted(&self, buffered: usize) -> usize;
}
