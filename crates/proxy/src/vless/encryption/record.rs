use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};

use concord_common::{BoxRead, BoxStream, BoxWrite, Stream};
use concord_transport::Outgoing;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::crypto::Aead;
use super::mask::{HeaderMask, MaskedRead, MaskedWrite};
use super::wire::{IV_LEN, RECORD_HEADER_LEN, record_body_len};
use super::{Client, invalid};

const MAX_PLAINTEXT: usize = 8192;
const TAG_LEN: usize = 16;

pub(super) struct Session {
    pub(super) united: Arc<[u8]>,
    pub(super) send: Aead,
    pub(super) receive: Receive,
    pub(super) iv: [u8; IV_LEN],
    pub(super) prewrite: Vec<u8>,
    pub(super) random: bool,
}

/// Forgotten if the server answers with something else than a record.
type Resumed = (Arc<Client>, [u8; 64]);

pub(super) enum Receive {
    /// A resumed session is keyed by the random the server's first bytes carry.
    AfterRandom { resume: Resumed },
    Keyed {
        aead: Aead,
        iv: [u8; IV_LEN],
        padding: Option<usize>,
    },
}

pub(crate) struct Encrypted {
    reader: EncryptedRead,
    writer: EncryptedWrite,
}

pub(crate) struct EncryptedRead {
    io: MaskedRead,
    aead: Option<Aead>,
    united: Arc<[u8]>,
    aes: bool,
    random: bool,
    resume: Option<Resumed>,
    state: ReadState,
    wire: Vec<u8>,
    needed: usize,
    plain_len: usize,
    have: usize,
    header: [u8; RECORD_HEADER_LEN],
    position: usize,
    failed: bool,
}

enum ReadState {
    Random,
    Padding,
    Header,
    Body,
    Plain,
}

pub(crate) struct EncryptedWrite {
    io: MaskedWrite,
    aead: Aead,
    united: Arc<[u8]>,
    prewrite: Vec<u8>,
    out: Outgoing,
}

impl Encrypted {
    pub(super) fn new(io: BoxStream, session: Session) -> Self {
        let (read, write) = io.into_split();
        let mask_out = session
            .random
            .then(|| HeaderMask::new(&session.united, session.iv, session.prewrite.len()));
        let aes = session.send.uses_aes();
        let (aead, mask_in, resume, state, needed) = match session.receive {
            Receive::AfterRandom { resume } => {
                (None, None, Some(resume), ReadState::Random, IV_LEN)
            }
            Receive::Keyed { aead, iv, padding } => {
                let mask = session
                    .random
                    .then(|| HeaderMask::new(&session.united, iv, padding.unwrap_or(0)));
                let (state, needed) = match padding {
                    Some(padding) => (ReadState::Padding, padding),
                    None => (ReadState::Header, RECORD_HEADER_LEN),
                };
                (Some(aead), mask, None, state, needed)
            }
        };
        Self {
            reader: EncryptedRead {
                io: MaskedRead {
                    inner: read,
                    mask: mask_in,
                },
                aead,
                united: session.united.clone(),
                aes,
                random: session.random,
                resume,
                state,
                wire: vec![0; needed],
                needed,
                plain_len: 0,
                have: 0,
                header: [0; RECORD_HEADER_LEN],
                position: 0,
                failed: false,
            },
            writer: EncryptedWrite {
                io: MaskedWrite::new(write, mask_out),
                aead: session.send,
                united: session.united,
                prewrite: session.prewrite,
                out: Outgoing::new(),
            },
        }
    }

    pub(crate) fn into_halves(self) -> (EncryptedRead, EncryptedWrite) {
        (self.reader, self.writer)
    }
}

impl EncryptedRead {
    /// The stream under the records, none of which is read once this is used.
    pub(crate) fn raw_mut(&mut self) -> &mut (dyn AsyncRead + Send + Unpin + 'static) {
        self.wire = Vec::new();
        &mut self.io
    }
    pub(crate) fn has_pending_plaintext(&self) -> bool {
        matches!(self.state, ReadState::Plain) && self.position < self.plain_len
    }
    pub(crate) fn drain_plaintext(&mut self, out: &mut Vec<u8>) {
        if matches!(self.state, ReadState::Plain) {
            let (plain, _) = self.wire.split_at(self.plain_len);
            let (_, remaining) = plain.split_at(self.position);
            out.extend_from_slice(remaining);
            self.next_state(ReadState::Header, RECORD_HEADER_LEN);
            self.position = 0;
        }
    }
    pub(crate) fn at_record_boundary(&self) -> bool {
        matches!(self.state, ReadState::Plain)
            || (matches!(self.state, ReadState::Header) && self.have == 0)
    }

    fn next_state(&mut self, state: ReadState, len: usize) {
        self.state = state;
        if len > self.wire.len() {
            self.wire.resize(len, 0);
        }
        self.needed = len;
        self.have = 0;
    }

    /// Opens a record into `out` when all of it fits there, and in `wire` otherwise.
    fn finish_block(&mut self, out: &mut ReadBuf<'_>) -> io::Result<()> {
        let wire = self
            .wire
            .get_mut(..self.needed)
            .ok_or_else(|| invalid("invalid record length"))?;
        if matches!(self.state, ReadState::Random) {
            let iv: [u8; IV_LEN] = (&*wire).try_into().map_err(invalid)?;
            self.aead = Some(Aead::new(&iv, &self.united, self.aes)?);
            if self.random {
                self.io.mask = Some(HeaderMask::new(&self.united, iv, 0));
            }
            self.next_state(ReadState::Header, RECORD_HEADER_LEN);
            return Ok(());
        }
        if matches!(self.state, ReadState::Header) {
            self.header = (&*wire).try_into().map_err(invalid)?;
            let Some(length) = record_body_len(self.header) else {
                self.invalidate();
                return Err(invalid("invalid record header; new handshake needed"));
            };
            self.next_state(ReadState::Body, length);
            return Ok(());
        }
        let aead = self
            .aead
            .as_mut()
            .ok_or_else(|| invalid("missing read key"))?;
        if matches!(self.state, ReadState::Padding) {
            aead.open_slice(wire, &[])?;
        } else {
            let rekey = if aead.needs_rekey() {
                let mut record = self.header.to_vec();
                record.extend_from_slice(wire);
                Some(Aead::new(&record, &self.united, self.aes)?)
            } else {
                None
            };
            let len = wire.len().saturating_sub(TAG_LEN);
            let direct = len > 0 && len <= out.remaining();
            if direct {
                aead.open_into(wire, out.initialize_unfilled_to(len), &self.header)?;
                out.advance(len);
            } else {
                self.plain_len = aead.open_slice(wire, &self.header)?;
            }
            if let Some(key) = rekey {
                *aead = key;
            }
            self.resume = None;
            if direct {
                self.next_state(ReadState::Header, RECORD_HEADER_LEN);
                return Ok(());
            }
            self.state = ReadState::Plain;
            self.position = 0;
            return Ok(());
        }
        self.next_state(ReadState::Header, RECORD_HEADER_LEN);
        Ok(())
    }

    fn invalidate(&mut self) {
        if let Some((client, pfs)) = self.resume.take() {
            client.invalidate(&pfs);
        }
    }
}

impl AsyncRead for EncryptedRead {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if this.failed {
            return Poll::Ready(Err(invalid("read after authentication failure")));
        }
        loop {
            if matches!(this.state, ReadState::Plain) {
                if this.position < this.plain_len {
                    let plain = this
                        .wire
                        .get(this.position..this.plain_len)
                        .ok_or_else(|| invalid("invalid plaintext cursor"))?;
                    let take = out.remaining().min(plain.len());
                    out.put_slice(plain.split_at(take).0);
                    this.position += take;
                    return Poll::Ready(Ok(()));
                }
                this.next_state(ReadState::Header, RECORD_HEADER_LEN);
            }
            while this.have < this.needed {
                let tail = this
                    .wire
                    .get_mut(this.have..this.needed)
                    .ok_or_else(|| invalid("invalid record cursor"))?;
                let mut read = ReadBuf::new(tail);
                let polled = Pin::new(&mut this.io).poll_read(cx, &mut read);
                let n = read.filled().len();
                if polled.is_pending()
                    && this.at_record_boundary()
                    && this.wire.len() > RECORD_HEADER_LEN
                {
                    this.wire = vec![0; RECORD_HEADER_LEN];
                }
                ready!(polled)?;
                if n == 0 {
                    if matches!(this.state, ReadState::Header) && this.have == 0 {
                        return Poll::Ready(Ok(()));
                    }
                    return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                }
                this.have += n;
            }
            let before = out.filled().len();
            if let Err(error) = this.finish_block(out) {
                this.failed = true;
                return Poll::Ready(Err(error));
            }
            if out.filled().len() > before {
                return Poll::Ready(Ok(()));
            }
        }
    }
}

impl EncryptedWrite {
    pub(crate) fn raw_mut(&mut self) -> &mut (dyn AsyncWrite + Send + Unpin + 'static) {
        &mut self.io
    }
}

fn seal_record(
    aead: &mut Aead,
    united: &[u8],
    prewrite: &mut Vec<u8>,
    out: &mut Vec<u8>,
    chunk: &[u8],
) -> io::Result<()> {
    let length = u16::try_from(chunk.len() + TAG_LEN)
        .map_err(invalid)?
        .to_be_bytes();
    let header = [23, 3, 3, length[0], length[1]];
    out.append(prewrite);
    let record_start = out.len();
    out.extend_from_slice(&header);
    aead.seal_append(chunk, out, &header)?;
    if aead.nonce_wrapped() {
        *aead = Aead::new(out.split_at(record_start).1, united, aead.uses_aes())?;
    }
    Ok(())
}

impl AsyncWrite for EncryptedWrite {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let aead = &mut this.aead;
        let united = &this.united;
        let prewrite = &mut this.prewrite;
        this.out
            .poll_write_record_try(&mut this.io, cx, data, MAX_PLAINTEXT, |out, chunk| {
                seal_record(aead, united, prewrite, out, chunk)
            })
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.out.poll_flush(&mut this.io, cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.out.poll_drain(&mut this.io, cx))?;
        Pin::new(&mut this.io).poll_shutdown(cx)
    }
}

impl AsyncRead for Encrypted {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().reader).poll_read(cx, out)
    }
}

impl AsyncWrite for Encrypted {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().writer).poll_write(cx, data)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().writer).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().writer).poll_shutdown(cx)
    }
}

impl Stream for Encrypted {
    concord_common::stream_policy!(own: into_split;
        default: read_requirements, write_requirements, poll_read_buffer, poll_write_buffer,
            tcp, peer_addr, needs_handshake, direct, into_tcp, write_closed);

    fn into_split(self: Box<Self>) -> (BoxRead, BoxWrite) {
        (Box::new(self.reader), Box::new(self.writer))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use concord_common::sync::lock;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;
    use crate::testing::{
        Gate, assert_flush_frees, assert_shutdown_resumes, pattern, poll_write, wait_for_read,
    };

    #[test]
    fn encrypted_write_cancelled_with_same_length_replacement_delivers_both_records() {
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

        let united: Arc<[u8]> = Arc::from(&[0x33u8; 32][..]);
        let iv = [0x44u8; 16];
        let state = Arc::new(Mutex::new(GateState {
            budget: 8,
            written: Vec::new(),
        }));
        let mut writer = EncryptedWrite {
            io: MaskedWrite::new(Box::new(GateWrite(state.clone())), None),
            aead: Aead::new(&iv, &united, true).unwrap(),
            united: united.clone(),
            prewrite: Vec::new(),
            out: Outgoing::new(),
        };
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

        let wire = lock(&state).written.clone();
        let mut opener = Aead::new(&iv, &united, true).unwrap();
        let mut cursor = 0;
        let mut plain = Vec::new();
        while cursor < wire.len() {
            let header = &wire[cursor..cursor + 5];
            let len = usize::from(u16::from_be_bytes([header[3], header[4]]));
            cursor += 5;
            let mut body = wire[cursor..cursor + len].to_vec();
            cursor += len;
            let n = opener.open_slice(&mut body, header).unwrap();
            plain.extend_from_slice(&body[..n]);
        }
        assert_eq!(plain, b"AAAABBBB");
    }

    #[test]
    fn an_idle_writer_holds_no_record_and_loses_none() {
        let united: Arc<[u8]> = Arc::from(&[0x33u8; 32][..]);
        let iv = [0x44u8; 16];
        let gate = Gate::new();
        let mut writer = EncryptedWrite {
            io: MaskedWrite::new(Box::new(gate.clone()), None),
            aead: Aead::new(&iv, &united, true).unwrap(),
            united: united.clone(),
            prewrite: Vec::new(),
            out: Outgoing::new(),
        };
        let data = pattern(4000);
        let mut sealer = Aead::new(&iv, &united, true).unwrap();
        let mut expected = Vec::new();
        for flushed in [true, false] {
            gate.set(100, true);
            let written = poll_write(&mut writer, &data);
            assert!(matches!(written, Poll::Ready(Ok(4000))));
            seal_record(&mut sealer, &united, &mut Vec::new(), &mut expected, &data).unwrap();
            if flushed {
                assert_flush_frees(&gate, &mut writer, data.len());
            } else {
                assert_shutdown_resumes(&gate, &mut writer, data.len());
            }
        }
        assert!(gate.written() == expected);
    }

    #[tokio::test]
    async fn a_reader_between_records_keeps_a_headers_room_and_half_a_record_stays() {
        let united: Arc<[u8]> = Arc::from(&[0x33u8; 32][..]);
        let iv = [0x44u8; 16];
        let (near, mut far) = tokio::io::duplex(1 << 16);
        let mut reader = EncryptedRead {
            io: MaskedRead {
                inner: Box::new(near),
                mask: None,
            },
            aead: Some(Aead::new(&iv, &united, true).unwrap()),
            united: united.clone(),
            aes: true,
            random: false,
            resume: None,
            state: ReadState::Header,
            wire: vec![0; RECORD_HEADER_LEN],
            needed: RECORD_HEADER_LEN,
            plain_len: 0,
            have: 0,
            header: [0; RECORD_HEADER_LEN],
            position: 0,
            failed: false,
        };
        let mut sealer = Aead::new(&iv, &united, true).unwrap();
        let mut record = |data: &[u8]| {
            let mut out = Vec::new();
            seal_record(&mut sealer, &united, &mut Vec::new(), &mut out, data).unwrap();
            out
        };
        let data = pattern(5000);
        far.write_all(&record(&data)).await.unwrap();
        let mut got = vec![0; data.len()];
        for part in got.chunks_mut(700) {
            reader.read_exact(part).await.unwrap();
        }
        assert!(got == data);
        wait_for_read(&mut reader);
        assert_eq!(reader.wire.capacity(), RECORD_HEADER_LEN);

        let again = record(b"again");
        for part in [&again[..3], &again[3..12]] {
            far.write_all(part).await.unwrap();
            wait_for_read(&mut reader);
        }
        far.write_all(&again[12..]).await.unwrap();
        let mut got = [0; 5];
        reader.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"again");

        reader.raw_mut();
        assert_eq!(reader.wire.capacity(), 0);
    }
}
