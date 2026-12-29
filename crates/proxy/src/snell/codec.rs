use std::io;

use bytes::BytesMut;
use concord_common::stream_buffer::BufferRequirements;

use super::frame::{Chunk, Opener, Sealer};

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

    fn open(&mut self, input: &mut BytesMut, plain: &mut BytesMut) -> io::Result<Option<Chunk>> {
        let Some(len) = self.frame(input)? else {
            return Ok(None);
        };
        if len == 0 {
            return Ok(Some(Chunk::Zero));
        }
        let start = plain.len();
        plain.resize(start + len, 0);
        let opened = self.open_body(input, plain.get_mut(start..).unwrap_or_default());
        if opened.is_err() {
            plain.truncate(start);
        }
        opened.map(|()| Some(Chunk::Data))
    }

    fn at_chunk_boundary(&self) -> bool;
    #[cfg(feature = "server")]
    fn salt(&self) -> Option<[u8; 16]>;
    /// Exact bytes still needed from the wire to complete the current step (salt, frame
    /// header, or frame body) without over-reading past an unauthenticated first frame.
    #[cfg(feature = "server")]
    fn wanted(&self, buffered: usize) -> usize;
}

impl Encode for Sealer {
    fn seal_stream(&mut self, out: &mut Vec<u8>, data: &[u8]) -> io::Result<()> {
        self.seal_stream(out, data)
    }
    fn seal_chunk(&mut self, out: &mut Vec<u8>, data: &[u8]) -> io::Result<()> {
        self.seal_chunk(out, data)
    }
    fn seal_zero(&mut self, out: &mut Vec<u8>) -> io::Result<()> {
        self.seal_zero(out)
    }
    fn write_requirements(&self) -> BufferRequirements {
        self.write_requirements()
    }
}

impl Decode for Opener {
    fn frame(&mut self, input: &mut BytesMut) -> io::Result<Option<usize>> {
        self.frame(input)
    }
    fn open_body(&mut self, input: &mut BytesMut, plain: &mut [u8]) -> io::Result<()> {
        self.open_body(input, plain)
    }
    fn at_chunk_boundary(&self) -> bool {
        self.at_chunk_boundary()
    }
    #[cfg(feature = "server")]
    fn salt(&self) -> Option<[u8; 16]> {
        self.salt()
    }
    #[cfg(feature = "server")]
    fn wanted(&self, buffered: usize) -> usize {
        self.wanted(buffered)
    }
}
