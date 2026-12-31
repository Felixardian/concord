use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use concord_common::escape::push_escaped;
use concord_common::http_text::{self, canonical_header};
use tokio::io::{AsyncRead, ReadBuf};

const MAX_HEAD: usize = 10 << 20;
pub(crate) const READ_CHUNK: usize = 4096;

/// An answer a carrier gives without a handler.
pub(crate) struct SimpleResponse {
    pub status: u16,
    pub reason: &'static str,
    pub headers: Vec<(String, Vec<u8>)>,
    pub body: Vec<u8>,
}

impl SimpleResponse {
    pub(crate) fn ok(headers: Vec<(String, Vec<u8>)>) -> Self {
        SimpleResponse {
            status: 200,
            reason: "OK",
            headers,
            body: Vec::new(),
        }
    }

    pub(crate) fn error(status: u16, reason: &'static str, body: impl Into<Vec<u8>>) -> Self {
        let headers = vec![
            (
                "Content-Type".to_string(),
                "text/plain; charset=utf-8".into(),
            ),
            ("X-Content-Type-Options".to_string(), "nosniff".into()),
        ];
        SimpleResponse {
            status,
            reason,
            headers,
            body: body.into(),
        }
    }

    /// Go's `http.NotFound`.
    pub(crate) fn not_found() -> Self {
        Self::error(404, "Not Found", b"404 page not found\n")
    }

    /// `headers` go ahead of the reply's own.
    pub(crate) fn after(mut self, mut headers: Vec<(String, Vec<u8>)>) -> Self {
        headers.append(&mut self.headers);
        self.headers = headers;
        self
    }

    /// A reply to `HEAD` states its body's length and sends none (`server.go:381`).
    pub(crate) fn wire_body(&self, head_only: bool) -> &[u8] {
        if head_only { &[] } else { &self.body }
    }
}

/// A request path as received and as decoded.
#[derive(Clone, Debug)]
pub(crate) struct RequestPath {
    raw: Vec<u8>,
    decoded: Vec<u8>,
}

impl RequestPath {
    pub(crate) fn parse(raw: &[u8]) -> io::Result<Self> {
        Ok(Self {
            raw: raw.to_vec(),
            decoded: percent_decode(raw)?,
        })
    }

    pub(crate) fn raw(&self) -> &[u8] {
        &self.raw
    }

    pub(crate) fn decoded(&self) -> &[u8] {
        &self.decoded
    }
}

pub(crate) fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

/// Headers as `net/http` writes them: canonical keys, sorted, values of one key
/// in insertion order.
#[derive(Clone, Debug, Default)]
pub(crate) struct HeaderMap {
    entries: Vec<(String, String)>,
}

impl HeaderMap {
    pub fn add(&mut self, key: &str, value: &str) {
        self.entries
            .push((canonical_header(key), value.to_string()));
    }

    pub fn set(&mut self, key: &str, value: &str) {
        self.remove(key);
        self.add(key, value);
    }

    pub fn set_exact(&mut self, key: &str, value: &str) {
        self.remove(key);
        self.entries.push((key.to_string(), value.to_string()));
    }

    pub fn remove(&mut self, key: &str) {
        self.entries.retain(|(k, _)| !k.eq_ignore_ascii_case(key));
    }

    pub fn get(&self, key: &str) -> Option<&str> {
        self.entries
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(key))
            .map(|(_, v)| v.as_str())
    }

    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.entries.iter().map(|(k, v)| (k.as_str(), v.as_str()))
    }

    pub fn write_sorted(&self, out: &mut Vec<u8>, skip: &[&str]) {
        let mut order: Vec<usize> = (0..self.entries.len()).collect();
        order.sort_by(|a, b| {
            let ka = self.entries.get(*a).map(|(k, _)| k.as_str());
            let kb = self.entries.get(*b).map(|(k, _)| k.as_str());
            ka.cmp(&kb).then(a.cmp(b))
        });
        for idx in order {
            let Some((key, value)) = self.entries.get(idx) else {
                continue;
            };
            if skip.iter().any(|s| s.eq_ignore_ascii_case(key)) {
                continue;
            }
            out.extend_from_slice(key.as_bytes());
            out.extend_from_slice(b": ");
            out.extend_from_slice(clean_value(value).as_bytes());
            out.extend_from_slice(b"\r\n");
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) enum Framing {
    None,
    Length(usize),
    Chunked,
}

/// A request head as `net/http` writes it. `headers` may name the user agent; its `Host` and
/// framing keys are left out.
pub(crate) fn write_request_head(
    out: &mut Vec<u8>,
    method: &str,
    target: &str,
    host: &str,
    headers: &HeaderMap,
    framing: Framing,
) {
    out.extend_from_slice(format!("{method} {target} HTTP/1.1\r\nHost: {host}\r\n").as_bytes());
    let user_agent = headers.get("User-Agent").unwrap_or("Go-http-client/1.1");
    if !user_agent.is_empty() {
        out.extend_from_slice(format!("User-Agent: {}\r\n", user_agent.trim()).as_bytes());
    }
    match framing {
        Framing::None => {}
        Framing::Length(n) => out.extend_from_slice(format!("Content-Length: {n}\r\n").as_bytes()),
        Framing::Chunked => out.extend_from_slice(b"Transfer-Encoding: chunked\r\n"),
    }
    headers.write_sorted(
        out,
        &[
            "Host",
            "User-Agent",
            "Content-Length",
            "Transfer-Encoding",
            "Trailer",
        ],
    );
    out.extend_from_slice(b"\r\n");
}

fn clean_value(value: &str) -> String {
    value
        .chars()
        .map(|c| if c == '\r' || c == '\n' { ' ' } else { c })
        .collect::<String>()
        .trim()
        .to_string()
}

pub(crate) struct ResponseHead {
    pub status: u16,
    pub reason: String,
    pub headers: Vec<(String, String)>,
}

impl ResponseHead {
    pub fn header(&self, key: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(key))
            .map(|(_, v)| v.as_str())
    }

    pub fn parse(head: &[u8]) -> io::Result<ResponseHead> {
        let text = std::str::from_utf8(head).map_err(|_| invalid("response head is not UTF-8"))?;
        let mut lines = text.split('\n').map(|l| l.strip_suffix('\r').unwrap_or(l));
        let status_line = lines.next().ok_or_else(|| invalid("empty response"))?;
        let mut parts = status_line.splitn(3, ' ');
        let version = parts.next().unwrap_or_default();
        if !version.starts_with("HTTP/") {
            return Err(invalid(format!("malformed HTTP response {status_line:?}")));
        }
        let status = parts
            .next()
            .and_then(|s| s.parse::<u16>().ok())
            .ok_or_else(|| invalid(format!("malformed HTTP status {status_line:?}")))?;
        let reason = parts.next().unwrap_or_default().to_string();
        let mut headers = Vec::new();
        for line in lines {
            if line.is_empty() {
                break;
            }
            let (key, value) = line
                .split_once(':')
                .ok_or_else(|| invalid(format!("malformed MIME header line {line:?}")))?;
            headers.push((key.trim().to_string(), value.trim().to_string()));
        }
        Ok(ResponseHead {
            status,
            reason,
            headers,
        })
    }
}

/// Judges one head line before the head is complete: at its LF with `None`, and again with
/// the byte that follows once that has arrived, as `textproto.Reader` peeks it.
pub(crate) type LineCheck = fn(index: usize, line: &[u8], next: Option<u8>) -> io::Result<()>;

/// Reads up to the blank line that ends an HTTP head and keeps whatever was read
/// past it, so a stream can carry on from there.
pub struct HeadReader {
    buf: Vec<u8>,
    scan: HeadScan,
    limit: usize,
    line_check: Option<LineCheck>,
}

impl Default for HeadReader {
    fn default() -> Self {
        HeadReader::with_limit(MAX_HEAD)
    }
}

impl HeadReader {
    pub(crate) fn with_limit(limit: usize) -> Self {
        HeadReader {
            buf: Vec::new(),
            scan: HeadScan::default(),
            limit,
            line_check: None,
        }
    }

    pub(crate) fn with_initial(mut self, rest: Vec<u8>) -> Self {
        self.buf = rest;
        self
    }

    pub(crate) fn with_line_check(mut self, check: LineCheck) -> Self {
        self.line_check = Some(check);
        self
    }

    pub(crate) fn poll_head<S: AsyncRead + Unpin + ?Sized>(
        &mut self,
        cx: &mut Context<'_>,
        io: &mut S,
    ) -> Poll<io::Result<Vec<u8>>> {
        loop {
            let within = self.buf.get(..self.limit).unwrap_or(&self.buf);
            if let Some(end) = self.scan.advance(within, self.line_check)? {
                let rest = self.buf.split_off(end);
                let head = std::mem::replace(&mut self.buf, rest);
                self.scan = HeadScan::default();
                return Poll::Ready(Ok(head));
            }
            if self.buf.len() >= self.limit {
                return Poll::Ready(Err(invalid("HTTP head too large")));
            }
            let mut chunk = [0u8; READ_CHUNK];
            let mut read = ReadBuf::new(&mut chunk);
            ready!(Pin::new(&mut *io).poll_read(cx, &mut read))?;
            let filled = read.filled();
            if filled.is_empty() {
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
            self.buf.extend_from_slice(filled);
        }
    }

    pub async fn read_head<S: AsyncRead + Unpin>(&mut self, io: &mut S) -> io::Result<Vec<u8>> {
        std::future::poll_fn(|cx| self.poll_head(cx, io)).await
    }

    pub fn into_rest(self) -> Vec<u8> {
        self.buf
    }
}

#[cfg(test)]
fn find_head_end(buf: &[u8]) -> Option<usize> {
    HeadScan::default().advance(buf, None).ok().flatten()
}

/// Where a head scan stopped, so a head that arrives over many reads is scanned once.
#[derive(Default)]
struct HeadScan {
    line_start: usize,
    line_index: usize,
    scanned: usize,
}

impl HeadScan {
    fn advance(&mut self, buf: &[u8], check: Option<LineCheck>) -> io::Result<Option<usize>> {
        let from = self.scanned;
        let Some(slice) = buf.get(from..) else {
            return Ok(None);
        };
        for (offset, byte) in slice.iter().enumerate() {
            if *byte != b'\n' {
                continue;
            }
            let idx = from + offset;
            let raw = buf.get(self.line_start..idx).unwrap_or_default();
            let line = raw.strip_suffix(b"\r").unwrap_or(raw);
            if line.is_empty() && self.line_index > 0 {
                return Ok(Some(idx + 1));
            }
            if let Some(check) = check {
                let next = buf.get(idx + 1).copied();
                check(self.line_index, line, next)?;
                if next.is_none() {
                    self.scanned = idx;
                    return Ok(None);
                }
            }
            self.line_index += 1;
            self.line_start = idx + 1;
        }
        self.scanned = buf.len();
        Ok(None)
    }
}

pub(crate) fn percent_decode(input: &(impl AsRef<[u8]> + ?Sized)) -> io::Result<Vec<u8>> {
    http_text::percent_decode(input.as_ref()).ok_or_else(|| invalid("invalid URL escape"))
}

/// Go's `url.URL.EscapedPath` for a path that carries no `RawPath`.
pub(crate) fn escape_path(path: &[u8]) -> String {
    let mut out = String::with_capacity(path.len());
    for &byte in path {
        match byte {
            b'a'..=b'z'
            | b'A'..=b'Z'
            | b'0'..=b'9'
            | b'-'
            | b'_'
            | b'.'
            | b'~'
            | b'$'
            | b'&'
            | b'+'
            | b','
            | b'/'
            | b':'
            | b';'
            | b'='
            | b'@' => out.push(char::from(byte)),
            _ => push_escaped(&mut out, byte),
        }
    }
    out
}

pub(crate) fn query_unescape(value: &(impl AsRef<[u8]> + ?Sized)) -> io::Result<Vec<u8>> {
    let spaced: Vec<u8> = value
        .as_ref()
        .iter()
        .map(|&b| if b == b'+' { b' ' } else { b })
        .collect();
    percent_decode(&spaced)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn head_end_accepts_bare_newlines() {
        assert_eq!(
            find_head_end(b"HTTP/1.1 200 OK\r\nA: b\r\n\r\nrest"),
            Some(25)
        );
        assert_eq!(find_head_end(b"HTTP/1.1 200 OK\nA: b\n\nrest"), Some(22));
        assert_eq!(find_head_end(b"HTTP/1.1 200 OK\r\nA: b\r\n"), None);
    }

    #[tokio::test]
    async fn the_head_limit_holds_however_the_head_arrives() {
        let head = b"GET / HTTP/1.1\r\n\r\n";
        for cut in [1, head.len() - 2, head.len()] {
            for (limit, fits) in [(head.len(), true), (head.len() - 1, false)] {
                let (first, last) = head.split_at(cut);
                let mut io = tokio::io::AsyncReadExt::chain(first, last);
                let read = HeadReader::with_limit(limit).read_head(&mut io).await;
                assert_eq!(read.is_ok(), fits, "{cut} of {limit}");
            }
        }
    }

    #[test]
    fn a_line_that_arrives_byte_by_byte_is_scanned_once() {
        let mut scan = HeadScan::default();
        let mut buf = Vec::new();
        for _ in 0..MAX_HEAD {
            buf.push(b'a');
            assert_eq!(scan.advance(&buf, None).unwrap(), None);
            // A second look at this byte would end the line here.
            *buf.last_mut().unwrap() = b'\n';
        }
        assert_eq!((scan.line_index, scan.scanned), (0, MAX_HEAD));
        buf.extend_from_slice(b"\r\n\r\n");
        assert_eq!(scan.advance(&buf, None).unwrap(), Some(buf.len()));
    }

    #[test]
    fn a_line_that_ends_a_read_is_judged_again_with_the_byte_that_follows() {
        let unfolded: LineCheck = |_, _, next| match next {
            Some(b' ') => Err(invalid("folded")),
            _ => Ok(()),
        };
        let fed = |head: &[u8]| {
            let mut scan = HeadScan::default();
            let mut ends = (1..=head.len()).map(|end| scan.advance(&head[..end], Some(unfolded)));
            ends.find(|end| !matches!(end, Ok(None)))
        };
        assert!(matches!(fed(b"A: b\r\nC: d\r\n\r\n"), Some(Ok(Some(14)))));
        assert!(matches!(fed(b"A: b\r\n c\r\n\r\n"), Some(Err(_))));
    }

    #[test]
    fn response_head_parses() {
        let head =
            ResponseHead::parse(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n")
                .unwrap();
        assert_eq!(head.status, 101);
        assert_eq!(head.header("upgrade"), Some("websocket"));
        assert!(ResponseHead::parse(b"garbage\r\n\r\n").is_err());
    }

    #[test]
    fn path_round_trips_like_go() {
        let decoded = percent_decode("/a%20b/%E4%B8%AD").unwrap();
        assert_eq!(escape_path(&decoded), "/a%20b/%E4%B8%AD");
        assert!(percent_decode("/bad%zz").is_err());
    }
}
