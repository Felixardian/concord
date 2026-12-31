use std::io;
use std::task::{Context, Poll, ready};

pub(super) use concord_common::tls_wire::{
    MAX_TLS_PLAINTEXT as MAX_PLAINTEXT, RECORD_HEADER_LEN as HEADER,
    RECORD_TYPE_HANDSHAKE as HANDSHAKE,
};
use tokio::io::AsyncRead;

use crate::http1::invalid;
use crate::read_byte::poll_fill;

pub(super) const CHANGE_CIPHER_SPEC: u8 = 20;
pub(super) const ALERT: u8 = 21;
pub(super) const APPLICATION_DATA: u8 = 23;

pub(super) struct FrameReader {
    buf: Vec<u8>,
    have: usize,
    sized: bool,
}

impl FrameReader {
    pub fn new() -> Self {
        FrameReader {
            buf: vec![0; HEADER],
            have: 0,
            sized: false,
        }
    }

    /// `None` is a clean end of stream between two records.
    pub fn poll_frame<S: AsyncRead + Unpin + ?Sized>(
        &mut self,
        inner: &mut S,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<Option<Vec<u8>>>> {
        loop {
            if !ready!(poll_fill(inner, cx, &mut self.buf, &mut self.have))? {
                return Poll::Ready(Ok(None));
            }
            if self.sized {
                let frame = std::mem::replace(&mut self.buf, vec![0; HEADER]);
                self.have = 0;
                self.sized = false;
                return Poll::Ready(Ok(Some(frame)));
            }
            let len = match (self.buf.get(3), self.buf.get(4)) {
                (Some(hi), Some(lo)) => usize::from(u16::from_be_bytes([*hi, *lo])),
                _ => return Poll::Ready(Err(invalid("short TLS record header"))),
            };
            self.sized = true;
            self.buf.resize(HEADER + len, 0);
        }
    }
}
