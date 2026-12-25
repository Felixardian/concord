use std::io::{self, Read};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};

use bytes::Bytes;
use concord_platform::HomeDir;
use flate2::Decompress;
use flate2::bufread::ZlibDecoder;
use http::HeaderMap;
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt, Full};
use hyper::body::{Body as HttpBody, Frame, Incoming, SizeHint};

use crate::body_pool::{BodyLease, reserve_charged};
pub(crate) use crate::rewrite::{BoundedText, Charge};
use crate::rules::LOCAL_PIECE;
use crate::shortage::Shortage;

pub(crate) type Body = UnsyncBoxBody<Bytes, io::Error>;

/// The file at `path` opened through `home` (handle-relative when elevated) and streamed in
/// [LOCAL_PIECE] pieces, or only the `(offset, len)` of it that `range` names. It states no
/// length, as the file may change while it is read.
pub(crate) async fn file_body(
    home: Arc<HomeDir>,
    path: PathBuf,
    range: Option<(u64, u64)>,
    tasks: &concord_common::Tasks,
) -> io::Result<Body> {
    use futures_util::TryStreamExt;
    use tokio::io::{AsyncReadExt as _, AsyncSeekExt as _};

    let std_file = tasks
        .spawn_blocking(move || home.open_read(&path))
        .await
        .map_err(io::Error::other)??;
    let mut file = tokio::fs::File::from_std(std_file);
    let meta = file.metadata().await?;
    if !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "not a regular file",
        ));
    }
    let (offset, len) = range.unwrap_or((0, u64::MAX));
    if offset > 0 {
        file.seek(io::SeekFrom::Start(offset)).await?;
    }
    let pieces = tokio_util::io::ReaderStream::with_capacity(file.take(len), LOCAL_PIECE)
        .map_ok(Frame::data);
    Ok(http_body_util::StreamBody::new(pieces).boxed_unsync())
}

pub(crate) fn empty() -> Body {
    full(Bytes::new())
}

pub(crate) fn full(data: impl Into<Bytes>) -> Body {
    Full::new(data.into())
        .map_err(|never| match never {})
        .boxed_unsync()
}

pub(crate) fn from_incoming(body: Incoming) -> Body {
    body.map_err(io::Error::other).boxed_unsync()
}

/// How a body that is to be read whole is encoded.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Coding {
    Identity,
    Gzip,
    Deflate,
}

impl Coding {
    /// `None` when a body of `length` under `header` is not to be buffered within `cap`.
    pub(crate) fn for_body(header: &HeaderMap, length: Option<u64>, cap: u64) -> Option<Self> {
        if length.is_some_and(|length| length > cap) {
            return None;
        }
        Self::of(header)
    }

    pub(crate) fn of(header: &HeaderMap) -> Option<Self> {
        // Removing the header removes every field of it, so only a single one is undone.
        let mut fields = header.get_all(http::header::CONTENT_ENCODING).iter();
        let encoding = match (fields.next(), fields.next()) {
            (None, _) => String::new(),
            (Some(value), None) => value.to_str().ok()?.trim().to_ascii_lowercase(),
            _ => return None,
        };
        match encoding.as_str() {
            "" | "identity" => Some(Self::Identity),
            coding => Self::named(coding),
        }
    }

    pub(crate) fn named(token: &str) -> Option<Self> {
        match token {
            "gzip" | "x-gzip" => Some(Self::Gzip),
            "deflate" => Some(Self::Deflate),
            _ => None,
        }
    }

    pub(crate) fn decoder(self, data: &[u8]) -> Box<dyn Read + Send + '_> {
        match self {
            Self::Identity => Box::new(data),
            Self::Gzip => Box::new(flate2::bufread::MultiGzDecoder::new(data)),
            Self::Deflate => {
                let inflate = Decompress::new(looks_like_zlib(data));
                Box::new(OneStream(ZlibDecoder::new_with_decompress(data, inflate)))
            }
        }
    }
}

/// `deflate` names a single stream: data past its end means the body is not what it says.
struct OneStream<'a>(ZlibDecoder<&'a [u8]>);

impl Read for OneStream<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let read = self.0.read(buf)?;
        if read == 0 && !buf.is_empty() && !self.0.get_ref().is_empty() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(read)
    }
}

/// Some servers send `deflate` without its zlib wrapper (RFC 9110, section 8.4.1.2).
fn looks_like_zlib(data: &[u8]) -> bool {
    match data {
        [cmf, flg, ..] => cmf & 0x0f == 8 && u16::from_be_bytes([*cmf, *flg]) % 31 == 0,
        _ => false,
    }
}

async fn read_decoded(
    mut decoder: impl Read + Send,
    held: usize,
    cap: usize,
    lease: &mut BodyLease,
) -> Result<Vec<u8>, Shortage> {
    let mut out = Vec::new();
    let mut piece = vec![0u8; 8192];
    loop {
        let read = decoder.read(&mut piece).map_err(|_| Shortage::Encoding)?;
        if read == 0 {
            return Ok(out);
        }
        let data = piece.get(..read).unwrap_or_default();
        append(&mut out, data, cap, held, lease)?;
        tokio::task::consume_budget().await;
    }
}

/// Appends `data` to `buf`, whose capacity doubles up to `cap` once `lease` covers it beside
/// `beside` other bytes; an error, when either has no room for it, leaves both as they were.
fn append(
    buf: &mut Vec<u8>,
    data: &[u8],
    cap: usize,
    beside: usize,
    lease: &mut BodyLease,
) -> Result<(), Shortage> {
    let need = buf.len().saturating_add(data.len());
    if need > cap {
        return Err(Shortage::Size);
    }
    if !reserve_charged(buf, need, cap, |target| {
        lease.ensure(beside.saturating_add(target))
    }) {
        return Err(Shortage::Bodies);
    }
    buf.extend_from_slice(data);
    Ok(())
}

/// `data` keeping `lease` until the last holder of it drops.
pub(crate) fn leased(data: Bytes, lease: BodyLease) -> Bytes {
    Bytes::from_owner(LeasedBytes {
        data,
        _lease: lease,
    })
}

struct LeasedBytes {
    data: Bytes,
    _lease: BodyLease,
}

impl AsRef<[u8]> for LeasedBytes {
    fn as_ref(&self) -> &[u8] {
        &self.data
    }
}

/// A body whose first wire bytes were already read, followed by an optional triggering frame
/// that exceeded the limit, then an optional untouched upstream tail stream and any trailers.
pub(crate) struct ResumedBody {
    head: Bytes,
    /// Covers `head`, and is what collecting the body goes on to charge.
    pub(crate) lease: BodyLease,
    overflow: Option<Bytes>,
    tail: Option<Body>,
    trailers: Option<HeaderMap>,
    pub(crate) length: Option<u64>,
}

impl ResumedBody {
    pub(crate) fn stream(body: Body, length: Option<u64>, lease: BodyLease) -> Self {
        Self {
            head: Bytes::new(),
            lease,
            overflow: None,
            tail: Some(body),
            trailers: None,
            length,
        }
    }

    pub(crate) fn from_buffered(
        mut head: Bytes,
        mut lease: BodyLease,
        trailers: Option<HeaderMap>,
        length: Option<u64>,
    ) -> Self {
        if head.is_empty() {
            head = Bytes::new();
            lease.release();
        }
        Self {
            head,
            lease,
            overflow: None,
            tail: None,
            trailers,
            length,
        }
    }

    pub(crate) fn into_body(self) -> Body {
        if self.head.is_empty()
            && self.lease.accounted() == 0
            && self.overflow.is_none()
            && self.trailers.is_none()
        {
            self.tail.unwrap_or_else(empty)
        } else {
            self.boxed_unsync()
        }
    }

    /// For one read to its end: `content` is all of it.
    fn into_whole(self, content: Content) -> WholeBody {
        WholeBody {
            content,
            trailers: self.trailers,
            length: self.length,
            lease: self.lease,
        }
    }

    /// The next data in replay order, gathering any trailers into `self.trailers`.
    fn poll_data(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<Option<Bytes>>> {
        if !self.head.is_empty() {
            let empty = self.lease.sibling();
            let lease = std::mem::replace(&mut self.lease, empty);
            let data = leased(std::mem::take(&mut self.head), lease);
            return Poll::Ready(Ok(Some(data)));
        }
        if let Some(overflow) = self.overflow.take()
            && !overflow.is_empty()
        {
            return Poll::Ready(Ok(Some(overflow)));
        }
        while let Some(tail) = self.tail.as_mut() {
            match ready!(Pin::new(tail).poll_frame(cx)) {
                Some(Ok(frame)) => match frame.into_data() {
                    Ok(data) => return Poll::Ready(Ok(Some(data))),
                    Err(frame) => {
                        if let Ok(more) = frame.into_trailers() {
                            self.trailers.get_or_insert_default().extend(more);
                        }
                    }
                },
                Some(Err(err)) => {
                    self.tail = None;
                    return Poll::Ready(Err(err));
                }
                None => self.tail = None,
            }
        }
        Poll::Ready(Ok(None))
    }
}

impl HttpBody for ResumedBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
        Poll::Ready(match ready!(self.poll_data(cx)) {
            Ok(Some(data)) => Some(Ok(Frame::data(data))),
            Ok(None) => self
                .trailers
                .take()
                .map(|trailers| Ok(Frame::trailers(trailers))),
            Err(err) => Some(Err(err)),
        })
    }

    fn is_end_stream(&self) -> bool {
        self.head.is_empty()
            && self.overflow.is_none()
            && self.tail.is_none()
            && self.trailers.is_none()
    }

    /// Exact only for what is all in hand and arrived with a length; otherwise it is sent
    /// chunked.
    fn size_hint(&self) -> SizeHint {
        if self.length.is_none() || self.tail.is_some() || self.trailers.is_some() {
            return SizeHint::default();
        }
        let left = self.head.len() + self.overflow.as_ref().map_or(0, Bytes::len);
        SizeHint::with_exact(left as u64)
    }
}

/// A collected body: what the wire carried and, if that was encoded, what it decodes to.
pub(crate) enum Content {
    /// One copy, shared by the wire frame, the rewrite and the script.
    Plain(Bytes),
    Encoded {
        wire: Bytes,
        decoded: Bytes,
    },
}

impl Content {
    pub(crate) fn bytes(&self) -> &[u8] {
        match self {
            Content::Plain(data) => data,
            Content::Encoded { decoded, .. } => decoded,
        }
    }

    pub(crate) fn wire(&self) -> &Bytes {
        match self {
            Content::Plain(data) => data,
            Content::Encoded { wire, .. } => wire,
        }
    }

    fn into_wire(self) -> Bytes {
        match self {
            Content::Plain(wire) | Content::Encoded { wire, .. } => wire,
        }
    }

    pub(crate) fn decoded(&self) -> Bytes {
        match self {
            Content::Plain(data) | Content::Encoded { decoded: data, .. } => data.clone(),
        }
    }
}

pub(crate) struct WholeBody {
    pub(crate) content: Content,
    pub(crate) trailers: Option<HeaderMap>,
    pub(crate) length: Option<u64>,
    pub(crate) lease: BodyLease,
}

pub(crate) enum BodyState {
    /// Not read, or reading it stopped: what was taken replays ahead of the rest, and
    /// collecting may go on from there.
    Open(ResumedBody),
    Whole(WholeBody),
    /// A rewrite of it failed once it was read to its end: it is sent as it came and is not
    /// buffered again.
    Sealed(ResumedBody),
}

/// The body of one direction of an exchange, holding the quota for its buffers; only a
/// rewrite at work shares it.
pub(crate) struct ExchangeBody {
    pub(crate) state: BodyState,
}

impl ExchangeBody {
    pub(crate) fn open(stream: Body, length: Option<u64>, lease: BodyLease) -> Self {
        Self {
            state: BodyState::Open(ResumedBody::stream(stream, length, lease)),
        }
    }

    /// The length it arrived with, or that of what has since taken its place.
    pub(crate) fn length(&self) -> Option<u64> {
        match &self.state {
            BodyState::Open(rest) | BodyState::Sealed(rest) => rest.length,
            BodyState::Whole(whole) => whole.length,
        }
    }

    /// `None` while the wire may still bring trailers; once it has been read to its end,
    /// those it brought, if any.
    pub(crate) fn trailers(&self) -> Option<Option<&HeaderMap>> {
        let trailers = match &self.state {
            BodyState::Open(rest) if rest.tail.is_some() => return None,
            BodyState::Open(rest) | BodyState::Sealed(rest) => &rest.trailers,
            BodyState::Whole(whole) => &whole.trailers,
        };
        Some(trailers.as_ref().filter(|trailers| !trailers.is_empty()))
    }

    /// Known to hold nothing, trailers included.
    pub(crate) fn is_empty(&self) -> bool {
        self.length() == Some(0) && (self.is_spent() || self.trailers() == Some(None))
    }

    /// Whether the wire of a body not read to its end has already ended, with no trailers.
    pub(crate) fn is_spent(&self) -> bool {
        matches!(&self.state, BodyState::Open(rest) if rest.trailers.is_none()
            && rest.tail.as_ref().is_some_and(HttpBody::is_end_stream))
    }

    pub(crate) fn lease_mut(&mut self) -> &mut BodyLease {
        match &mut self.state {
            BodyState::Open(rest) | BodyState::Sealed(rest) => &mut rest.lease,
            BodyState::Whole(whole) => &mut whole.lease,
        }
    }

    /// Moves the state out, leaving an empty body that holds no quota.
    pub(crate) fn take_state(&mut self) -> BodyState {
        let length = self.length();
        let lease = self.lease_mut().sibling();
        let rest = ResumedBody::stream(empty(), length, lease);
        std::mem::replace(&mut self.state, BodyState::Open(rest))
    }

    /// Takes `stream` as the body, dropping what was held of the one before.
    pub(crate) fn set_stream(&mut self, stream: Body, length: Option<u64>) {
        let lease = self.lease_mut().sibling();
        self.state = BodyState::Open(ResumedBody::stream(stream, length, lease));
    }

    /// Puts `around` the body as it would be sent now, its quota going with it.
    pub(crate) fn wrap(&mut self, around: impl FnOnce(Body) -> Body) {
        let length = self.length();
        let sent = self.take_state().into_body();
        self.set_stream(around(sent), length);
    }

    /// Puts `data` in place of the body, under the quota already held.
    pub(crate) fn replace(&mut self, data: impl Into<Bytes>, trailers: Option<HeaderMap>) {
        let data = data.into();
        let length = trailers
            .as_ref()
            .is_none_or(HeaderMap::is_empty)
            .then_some(data.len() as u64);
        let held = self.lease_mut();
        let sibling = held.sibling();
        let lease = std::mem::replace(held, sibling);
        self.state = BodyState::Whole(WholeBody {
            content: Content::Plain(data),
            trailers,
            length,
            lease,
        });
    }

    /// Takes the body out read whole within `limit`; one that does not fit or decode stays, to
    /// go on as it came. An error leaves an empty body.
    pub(crate) async fn read_whole(
        &mut self,
        coding: Coding,
        limit: i64,
    ) -> io::Result<Result<WholeBody, Shortage>> {
        let source = match self.take_state() {
            BodyState::Open(source) => source,
            BodyState::Whole(whole) => return Ok(Ok(whole)),
            sealed @ BodyState::Sealed(_) => {
                self.state = sealed;
                return Ok(Err(Shortage::Rewrite));
            }
        };
        Ok(match collect_body(source, limit, coding).await? {
            Ok(whole) => Ok(whole),
            Err((rest, why)) => {
                self.state = BodyState::Open(rest);
                Err(why)
            }
        })
    }

    /// The body to send under `headers`. Beside a declared trailer it leaves its size unsaid:
    /// hyper states a length of its own from an exact one.
    pub(crate) fn into_body(self, headers: &HeaderMap) -> Body {
        match self.state {
            BodyState::Open(mut rest) if headers.contains_key(http::header::TRAILER) => {
                rest.length = None;
                rest.boxed_unsync()
            }
            state => state.into_body(),
        }
    }
}

impl BodyState {
    /// Buffered data carries its lease until the last holder of the sent bytes drops it.
    fn into_body(self) -> Body {
        match self {
            BodyState::Open(rest) => rest.into_body(),
            BodyState::Sealed(rest) => rest.boxed_unsync(),
            BodyState::Whole(whole) => {
                let wire = whole.content.into_wire();
                ResumedBody::from_buffered(wire, whole.lease, whole.trailers, whole.length)
                    .boxed_unsync()
            }
        }
    }
}

/// Passes a body through once collecting stops: `wire` replays first, then whatever `source`
/// still holds.
fn fall_back(mut source: ResumedBody, wire: Vec<u8>) -> ResumedBody {
    source.head = freeze(wire);
    source.lease.shrink(source.head.len());
    source
}

fn freeze(mut buf: Vec<u8>) -> Bytes {
    buf.shrink_to_fit();
    buf.into()
}

/// Reads `source` whole, which its caller found to be encoded as `coding` and, by its
/// declared length, within `limit`. One that does not fit or decode comes back, with why.
pub(crate) async fn collect_body(
    mut source: ResumedBody,
    limit: i64,
    coding: Coding,
) -> io::Result<Result<WholeBody, (ResumedBody, Shortage)>> {
    let cap = usize::try_from(limit).unwrap_or(0);
    if source.head.len() > cap {
        return Ok(Err((source, Shortage::Size)));
    }
    // The wire bytes stay in one buffer, so that no list of frames grows with them. A prefix
    // is already charged and its allocation is taken over.
    let mut wire = Vec::from(std::mem::take(&mut source.head));
    if let Some(declared) = source
        .length
        .and_then(|length| usize::try_from(length).ok())
        .filter(|declared| (wire.len()..=cap).contains(declared))
    {
        // Only within the lease: a length past it, as an encoded body may declare, is charged
        // step by step as its bytes arrive.
        reserve_charged(&mut wire, declared, cap, |total| {
            total <= source.lease.accounted()
        });
    }
    while let Some(data) = std::future::poll_fn(|cx| source.poll_data(cx)).await? {
        if let Err(why) = append(&mut wire, &data, cap, 0, &mut source.lease) {
            source.overflow = Some(data);
            return Ok(Err((fall_back(source, wire), why)));
        }
    }
    if coding == Coding::Identity {
        return Ok(Ok(source.into_whole(Content::Plain(freeze(wire)))));
    }
    let (decoder, held) = (coding.decoder(&wire), wire.capacity());
    let decoded = read_decoded(decoder, held, cap, &mut source.lease).await;
    Ok(match decoded {
        Ok(decoded) => Ok(source.into_whole(Content::Encoded {
            wire: freeze(wire),
            decoded: freeze(decoded),
        })),
        Err(why) => Err((fall_back(source, wire), why)),
    })
}

pub(crate) type DataHook = Box<dyn FnMut(&Bytes) + Send>;
pub(crate) type EndHook = Box<dyn FnOnce() + Send>;

/// Watches the data of a body as it passes, and tells once when it ends, however it ends.
pub(crate) struct Tap {
    inner: Body,
    on_data: Option<DataHook>,
    on_end: Option<EndHook>,
}

impl Tap {
    pub fn new(inner: Body, on_data: Option<DataHook>, on_end: Option<EndHook>) -> Tap {
        Tap {
            inner,
            on_data,
            on_end,
        }
    }

    fn end(&mut self) {
        if let Some(on_end) = self.on_end.take() {
            on_end();
        }
    }
}

impl HttpBody for Tap {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
        let polled = ready!(Pin::new(&mut self.inner).poll_frame(cx));
        match &polled {
            Some(Ok(frame)) => {
                if let (Some(data), Some(hook)) = (frame.data_ref(), self.on_data.as_mut()) {
                    hook(data);
                }
            }
            _ => self.end(),
        }
        Poll::Ready(polled)
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

impl Drop for Tap {
    fn drop(&mut self) {
        self.end();
    }
}

/// A body that fails with `error` when first read.
pub(crate) fn failing(error: io::Error) -> Body {
    let stream = futures_util::stream::once(async move { Err::<Frame<Bytes>, io::Error>(error) });
    http_body_util::StreamBody::new(stream).boxed_unsync()
}

#[cfg(test)]
#[path = "body_tests.rs"]
mod tests;
