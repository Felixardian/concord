use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use concord_common::{BoxRead, BoxWrite};
use concord_transport::Outgoing;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::crypto::Ctr;

pub(super) struct HeaderMask {
    ctr: Ctr,
    skip: usize,
    head: [u8; 5],
    have: usize,
}

impl HeaderMask {
    pub(super) fn new(key: &[u8], iv: [u8; 16], skip: usize) -> Self {
        Self {
            ctr: Ctr::new(key, iv),
            skip,
            head: [0; 5],
            have: 0,
        }
    }

    pub(super) fn apply(&mut self, mut data: &mut [u8], decrypt: bool) {
        while !data.is_empty() {
            let skip = self.skip.min(data.len());
            self.skip -= skip;
            data = data.split_at_mut(skip).1;
            if data.is_empty() {
                break;
            }
            let take = data.len().min(5 - self.have);
            let (header, rest) = data.split_at_mut(take);
            if decrypt {
                self.ctr.apply(header);
            }
            self.head
                .split_at_mut(self.have)
                .1
                .split_at_mut(take)
                .0
                .copy_from_slice(header);
            if !decrypt {
                self.ctr.apply(header);
            }
            self.have += take;
            if self.have == 5 {
                self.skip = if self.head[..3] == [23, 3, 3] {
                    usize::from(u16::from_be_bytes([self.head[3], self.head[4]]))
                } else {
                    0
                };
                self.have = 0;
            }
            data = rest;
        }
    }
}

pub(super) struct MaskedRead {
    pub(super) inner: BoxRead,
    pub(super) mask: Option<HeaderMask>,
}

impl AsyncRead for MaskedRead {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = out.filled().len();
        ready!(Pin::new(&mut this.inner).poll_read(cx, out))?;
        if let Some(mask) = &mut this.mask {
            mask.apply(out.filled_mut().split_at_mut(before).1, true);
        }
        Poll::Ready(Ok(()))
    }
}

pub(super) struct MaskedWrite {
    inner: BoxWrite,
    mask: Option<HeaderMask>,
    out: Outgoing,
}

impl MaskedWrite {
    pub(super) fn new(inner: BoxWrite, mask: Option<HeaderMask>) -> Self {
        Self {
            inner,
            mask,
            out: Outgoing::new(),
        }
    }

    /// Writes what `seal` makes of up to `max` bytes of `data`, masked where it was sealed.
    pub(super) fn poll_write_sealed(
        &mut self,
        cx: &mut Context<'_>,
        data: &[u8],
        max: usize,
        seal: impl FnOnce(&mut Vec<u8>, &[u8]) -> io::Result<()>,
    ) -> Poll<io::Result<usize>> {
        let mask = &mut self.mask;
        self.out
            .poll_write_record_try(&mut self.inner, cx, data, max, |out, chunk| {
                let start = out.len();
                seal(out, chunk)?;
                if let Some(mask) = mask {
                    mask.apply(out.split_at_mut(start).1, false);
                }
                Ok(())
            })
    }
}

impl AsyncWrite for MaskedWrite {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let Some(mask) = &mut this.mask else {
            return this.out.poll_write_passthrough(&mut this.inner, cx, data);
        };
        this.out
            .poll_write_record(&mut this.inner, cx, data, usize::MAX, |out, chunk| {
                let start = out.len();
                out.extend_from_slice(chunk);
                mask.apply(out.split_at_mut(start).1, false);
            })
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.out.poll_flush(&mut this.inner, cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.out.poll_drain(&mut this.inner, cx))?;
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use concord_common::sync::lock;

    use super::*;
    use crate::testing::{
        Gate, assert_flush_frees, assert_shutdown_resumes, pattern, poll_write as write,
    };

    #[test]
    fn header_mask_survives_every_fragment_boundary_and_skips_bodies() {
        let mut wire = vec![9; 23];
        for n in [17u16, 8192, 47] {
            wire.extend_from_slice(&[23, 3, 3]);
            wire.extend_from_slice(&n.to_be_bytes());
            wire.extend(std::iter::repeat_n(42, usize::from(n)));
        }
        let mut encoded = wire.clone();
        let mut mask = HeaderMask::new(b"key", [7; 16], 23);
        for bytes in encoded.chunks_mut(3) {
            mask.apply(bytes, false);
        }
        assert_eq!(&encoded[..23], &wire[..23]);
        assert_eq!(&encoded[28..45], &wire[28..45]);
        assert_ne!(&encoded[23..28], &wire[23..28]);
        for size in [1, 2, 4, 5, 16, 111, 8192, 17000] {
            let mut decoded = encoded.clone();
            let mut mask = HeaderMask::new(b"key", [7; 16], 23);
            for bytes in decoded.chunks_mut(size) {
                mask.apply(bytes, true);
            }
            assert_eq!(decoded, wire);
        }
    }

    #[test]
    fn an_idle_writer_holds_no_masked_bytes_and_loses_none() {
        let gate = Gate::new();
        let mask = HeaderMask::new(b"key", [7; 16], 0);
        let mut writer = MaskedWrite::new(Box::new(gate.clone()), Some(mask));
        let data = pattern(4000);
        for flushed in [true, false] {
            gate.set(100, true);
            assert!(matches!(write(&mut writer, &data), Poll::Ready(Ok(4000))));
            if flushed {
                assert_flush_frees(&gate, &mut writer, data.len());
            } else {
                assert_shutdown_resumes(&gate, &mut writer, data.len());
            }
        }
        let mut decoded = gate.written();
        HeaderMask::new(b"key", [7; 16], 0).apply(&mut decoded, true);
        assert!(decoded == [&data[..], &data].concat());
    }

    #[derive(Default)]
    struct Wire {
        waits: bool,
        places: Vec<usize>,
        written: Vec<u8>,
    }

    struct Placed(Arc<Mutex<Wire>>);

    impl AsyncWrite for Placed {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            data: &[u8],
        ) -> Poll<io::Result<usize>> {
            let mut wire = lock(&self.0);
            if wire.waits {
                return Poll::Pending;
            }
            wire.places.push(data.as_ptr() as usize);
            wire.written.extend_from_slice(data);
            Poll::Ready(Ok(data.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[test]
    fn a_record_is_masked_where_it_was_sealed_and_a_raw_write_after_it_is_masked_too() {
        let wire = Arc::new(Mutex::new(Wire {
            waits: true,
            ..Wire::default()
        }));
        let mask = || HeaderMask::new(b"key", [7; 16], 0);
        let mut writer = MaskedWrite::new(Box::new(Placed(wire.clone())), Some(mask()));
        let mut sealed_at = 0;
        let mut cx = Context::from_waker(std::task::Waker::noop());
        let sent = writer.poll_write_sealed(&mut cx, b"sealed", 100, |out, chunk| {
            out.extend_from_slice(&[23, 3, 3, 0, 6]);
            out.extend_from_slice(chunk);
            sealed_at = out.as_ptr() as usize;
            Ok(())
        });
        assert!(matches!(sent, Poll::Ready(Ok(6))));
        let raw = [23, 3, 3, 0, 3, b'r', b'a', b'w'];
        assert!(write(&mut writer, &raw).is_pending());
        lock(&wire).waits = false;
        assert!(write(&mut writer, &raw).is_ready());

        let wire = lock(&wire);
        assert_eq!(wire.places.first(), Some(&sealed_at), "copied");
        let want = [&[23, 3, 3, 0, 6][..], b"sealed", &raw].concat();
        assert_ne!(wire.written[..5], want[..5]);
        assert_ne!(wire.written[11..16], want[11..16]);
        let mut got = wire.written.clone();
        mask().apply(&mut got, true);
        assert_eq!(got, want);
    }
}

#[cfg(test)]
mod invalid_prefix_tests {
    use super::*;

    #[test]
    fn non_tls_header_does_not_skip_its_claimed_body_length() {
        let input = [22, 3, 3, 255, 255, 23, 3, 3, 0, 17];
        let mut expected = input;
        Ctr::new(b"key", [7; 16]).apply(&mut expected);
        let mut actual = input;
        let mut mask = HeaderMask::new(b"key", [7; 16], 0);
        mask.apply(&mut actual, false);
        assert_eq!(actual, expected);
        HeaderMask::new(b"key", [7; 16], 0).apply(&mut actual, true);
        assert_eq!(actual, input);
    }

    #[test]
    fn masked_write_cancelled_with_same_length_replacement_delivers_both() {
        use concord_common::sync::lock;
        use std::sync::{Arc, Mutex};

        struct GateState {
            budget: usize,
            written: Vec<u8>,
        }
        struct GateWrite(Arc<Mutex<GateState>>);
        impl AsyncWrite for GateWrite {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                let mut g = lock(&self.0);
                if g.budget == 0 {
                    return Poll::Pending;
                }
                let take = buf.len().min(g.budget);
                g.written.extend_from_slice(&buf[..take]);
                g.budget -= take;
                Poll::Ready(Ok(take))
            }
            fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        let state = Arc::new(Mutex::new(GateState {
            budget: 2,
            written: Vec::new(),
        }));
        let mut writer = MaskedWrite::new(
            Box::new(GateWrite(state.clone())),
            Some(HeaderMask::new(b"key", [7; 16], 0)),
        );
        let mut cx = Context::from_waker(std::task::Waker::noop());

        assert!(matches!(
            Pin::new(&mut writer).poll_write(&mut cx, b"AAAA"),
            Poll::Ready(Ok(4))
        ));
        assert!(
            Pin::new(&mut writer)
                .poll_write(&mut cx, b"BBBB")
                .is_pending()
        );
        lock(&state).budget = usize::MAX;
        assert!(matches!(
            Pin::new(&mut writer).poll_write(&mut cx, b"BBBB"),
            Poll::Ready(Ok(4))
        ));
        assert!(matches!(
            Pin::new(&mut writer).poll_flush(&mut cx),
            Poll::Ready(Ok(()))
        ));

        let mut decoded = lock(&state).written.clone();
        HeaderMask::new(b"key", [7; 16], 0).apply(&mut decoded, true);
        assert_eq!(&decoded, b"AAAABBBB");
    }
}
