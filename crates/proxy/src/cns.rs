//! CNS, sing-box's HTTP-CONNECT tunnel with a weak XOR stream: the target
//! rides in a named request header, a bare flag line marks a UDP session, and
//! UDP datagrams travel as length-prefixed frames over the same connection.

use std::collections::BTreeMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};

use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use concord_common::{
    Address, BoxRead, BoxStream, BoxWrite, CoreError, DialCx, Outbound, OutboundInfo, OutboundKind,
    PacketBuf, PacketSession, Stream, Tasks,
};
use concord_config::proxy::{CnsOpts, ProxyDef};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::ctx::{BuildCtx, BuildError};
use crate::dgram::{Decoded, Decoder, Encoder, StreamSession};
use crate::node::Link;

const MAX_HEAD: usize = 32 * 1024;
const MAX_PENDING: usize = 64 * 1024;

fn fail(message: impl Into<String>) -> io::Error {
    io::Error::other(message.into())
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

/// The CNS stream cipher, in place; returns the next key position. The same
/// operation encrypts and decrypts, each direction counting on its own.
fn xor(data: &mut [u8], password: &[u8], mut sub: usize) -> usize {
    if password.is_empty() {
        return 0;
    }
    sub %= password.len();
    for byte in data {
        if let Some(key) = password.get(sub) {
            *byte ^= key | u8::try_from(sub).unwrap_or(0);
        }
        sub += 1;
        if sub == password.len() {
            sub = 0;
        }
    }
    sub
}

fn encrypt_host(target: &str, password: &str) -> String {
    if password.is_empty() {
        return target.to_string();
    }
    let mut data = target.as_bytes().to_vec();
    data.push(0);
    xor(&mut data, password.as_bytes(), 0);
    STANDARD.encode(data)
}

fn canonical(name: &str) -> String {
    name.split('-')
        .map(|part| {
            let mut chars = part.chars();
            match chars.next() {
                Some(first) => {
                    first.to_ascii_uppercase().to_string() + &chars.as_str().to_ascii_lowercase()
                }
                None => String::new(),
            }
        })
        .collect::<Vec<_>>()
        .join("-")
}

fn request_head(opts: &CnsOpts, target: &Address, udp: bool) -> io::Result<String> {
    let target = target.to_string();
    if target.contains(['\r', '\n']) {
        return Err(fail("invalid CNS destination"));
    }
    let camouflage = opts
        .headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("host"))
        .map(|(_, value)| value.trim().to_string())
        .unwrap_or_default();
    let connect_target = if camouflage.is_empty() {
        "/".to_string()
    } else if camouflage.contains([' ', '\t', '\r', '\n']) {
        return Err(fail("invalid CNS camouflage host"));
    } else if camouflage.parse::<SocketAddr>().is_ok()
        || (camouflage.starts_with('[') && camouflage.contains("]:"))
    {
        camouflage.clone()
    } else {
        let host = camouflage.trim_matches(['[', ']']);
        if host.contains(':') {
            format!("[{host}]:443")
        } else {
            format!("{host}:443")
        }
    };
    let mut head = format!(
        "CONNECT {connect_target} HTTP/1.1\r\n{}: {}\r\n",
        opts.key,
        encrypt_host(&target, &opts.password)
    );
    if udp {
        head.push_str(&opts.flag);
        head.push_str("\r\n");
    }
    let mut headers: BTreeMap<String, String> = BTreeMap::from([
        ("Host".into(), opts.server.clone()),
        ("Dnt".into(), "1".into()),
        ("Connection".into(), "keep-alive".into()),
    ]);
    for (name, value) in &opts.headers {
        headers.insert(canonical(name), value.clone());
    }
    for (name, value) in &headers {
        head.push_str(name);
        head.push_str(": ");
        head.push_str(value);
        head.push_str("\r\n");
    }
    head.push_str("\r\n");
    if head.len() > MAX_HEAD {
        return Err(fail("CNS handshake too large"));
    }
    Ok(head)
}

async fn handshake(
    stream: &mut BoxStream,
    opts: &CnsOpts,
    target: &Address,
    udp: bool,
) -> io::Result<()> {
    let head = request_head(opts, target, udp)?;
    stream.write_all(head.as_bytes()).await?;
    stream.flush().await?;
    let mut response = Vec::with_capacity(256);
    let mut byte = [0u8; 1];
    while !response.ends_with(b"\r\n\r\n") && !response.ends_with(b"\n\n") {
        if response.len() >= MAX_HEAD {
            return Err(fail("CNS handshake response too large"));
        }
        stream.read_exact(&mut byte).await?;
        response.push(byte[0]);
    }
    let line = response
        .split(|b| *b == b'\n')
        .next()
        .map(String::from_utf8_lossy)
        .unwrap_or_default();
    let code: u16 = line
        .trim_end()
        .split(' ')
        .nth(1)
        .and_then(|code| code.parse().ok())
        .ok_or_else(|| fail("malformed CNS handshake response"))?;
    if code != 200 {
        return Err(CoreError::TargetRefused(format!(
            "CNS handshake rejected: {}",
            line.trim_end()
        ))
        .into());
    }
    Ok(())
}

/// One direction of the XOR stream; writes queue encrypted bytes so a partial
/// write never loses the key position.
struct Cipher {
    password: Arc<[u8]>,
    read_sub: usize,
    write_sub: usize,
    pending: Vec<u8>,
    sent: usize,
}

impl Cipher {
    fn new(password: &Arc<[u8]>) -> Self {
        Cipher {
            password: password.clone(),
            read_sub: 0,
            write_sub: 0,
            pending: Vec::new(),
            sent: 0,
        }
    }

    fn poll_drain<W: AsyncWrite + Unpin + ?Sized>(
        &mut self,
        inner: &mut W,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        while self.sent < self.pending.len() {
            let rest = self.pending.get(self.sent..).unwrap_or_default();
            match Pin::new(&mut *inner).poll_write(cx, rest) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                }
                Poll::Ready(Ok(n)) => self.sent += n,
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Pending => return Poll::Pending,
            }
        }
        self.pending.clear();
        self.sent = 0;
        Poll::Ready(Ok(()))
    }

    fn poll_write<W: AsyncWrite + Unpin + ?Sized>(
        &mut self,
        inner: &mut W,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.pending.len() - self.sent > MAX_PENDING {
            ready!(self.poll_drain(inner, cx))?;
            if self.pending.len() - self.sent > MAX_PENDING {
                return Poll::Pending;
            }
        }
        let start = self.pending.len();
        self.pending.extend_from_slice(data);
        let queued = self.pending.get_mut(start..).unwrap_or_default();
        self.write_sub = xor(queued, &self.password, self.write_sub);
        let _ = self.poll_drain(inner, cx);
        Poll::Ready(Ok(data.len()))
    }

    fn poll_read<R: AsyncRead + Unpin + ?Sized>(
        &mut self,
        inner: &mut R,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        ready!(Pin::new(inner).poll_read(cx, buf))?;
        let filled = buf.filled_mut().get_mut(before..).unwrap_or_default();
        self.read_sub = xor(filled, &self.password, self.read_sub);
        Poll::Ready(Ok(()))
    }
}

struct CnsStream {
    inner: BoxStream,
    cipher: Cipher,
}

impl AsyncRead for CnsStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.cipher.poll_read(&mut this.inner, cx, buf)
    }
}

impl AsyncWrite for CnsStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        this.cipher.poll_write(&mut this.inner, cx, data)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.cipher.poll_drain(&mut this.inner, cx))?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.cipher.poll_drain(&mut this.inner, cx))?;
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

impl Stream for CnsStream {
    concord_common::stream_policy!(inner;
        forward: peer_addr, write_closed;
        own: into_split;
        default: read_requirements, write_requirements, poll_read_buffer, poll_write_buffer,
            tcp, needs_handshake, direct, into_tcp);

    fn into_split(self: Box<Self>) -> (BoxRead, BoxWrite) {
        let CnsStream { inner, cipher } = *self;
        let (read, write) = inner.into_split();
        (
            Box::new(Half {
                inner: read,
                cipher: Cipher {
                    read_sub: cipher.read_sub,
                    ..Cipher::new(&cipher.password)
                },
            }),
            Box::new(Half {
                inner: write,
                cipher,
            }),
        )
    }
}

struct Half<T> {
    inner: T,
    cipher: Cipher,
}

impl AsyncRead for Half<BoxRead> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.cipher.poll_read(&mut this.inner, cx, buf)
    }
}

impl AsyncWrite for Half<BoxWrite> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        this.cipher.poll_write(&mut this.inner, cx, data)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.cipher.poll_drain(&mut this.inner, cx))?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.cipher.poll_drain(&mut this.inner, cx))?;
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

/// UDP frames: a little-endian length over `0,0,0,atyp`, the address and the
/// payload, the whole frame XORed as stream bytes.
struct Frames {
    password: Arc<[u8]>,
    sub: usize,
    decrypted: usize,
}

impl Frames {
    fn new(password: &Arc<[u8]>) -> Self {
        Frames {
            password: password.clone(),
            sub: 0,
            decrypted: 0,
        }
    }
}

impl Encoder for Frames {
    fn headroom(&self) -> usize {
        24
    }

    fn encode(&self, _pkt: &mut PacketBuf, _dst: &Address) -> io::Result<()> {
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }

    fn encode_into(&self, pkt: &mut PacketBuf, dst: &Address, out: &mut Vec<u8>) -> io::Result<()> {
        // The session's encoder state lives behind `&self` here, so framing
        // goes through `encode` on a mutable copy in `poll_send_with`'s
        // closure instead; this path is never taken.
        let _ = (pkt, dst, out);
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }
}

impl Decoder for Frames {
    fn decode(&mut self, input: &mut [u8]) -> io::Result<Decoded> {
        let fresh = input.get_mut(self.decrypted..).unwrap_or_default();
        self.sub = xor(fresh, &self.password, self.sub);
        self.decrypted = input.len();
        let Some(&[lo, hi]) = input.get(..2) else {
            return Ok(Decoded::NeedMore);
        };
        let body_len = usize::from(u16::from_le_bytes([lo, hi]));
        if body_len < 10 {
            return Err(invalid(format!("invalid CNS UDP frame length: {body_len}")));
        }
        let Some(body) = input.get(2..2 + body_len) else {
            return Ok(Decoded::NeedMore);
        };
        if body.get(..3) != Some(&[0, 0, 0]) {
            return Err(invalid("invalid CNS UDP frame prefix"));
        }
        let (addr, header) = match body.get(3) {
            Some(1) => {
                let Some(octets) = body.get(4..8) else {
                    return Err(invalid("short CNS IPv4 UDP frame"));
                };
                let ip = IpAddr::from(<[u8; 4]>::try_from(octets).unwrap_or_default());
                (ip, 10)
            }
            Some(3) => {
                if body.len() < 22 {
                    return Err(invalid("short CNS IPv6 UDP frame"));
                }
                let octets = body.get(4..20).unwrap_or_default();
                let ip = IpAddr::from(<[u8; 16]>::try_from(octets).unwrap_or_default());
                (ip, 22)
            }
            other => {
                return Err(invalid(format!(
                    "unsupported CNS UDP address type: {}",
                    other.copied().unwrap_or_default()
                )));
            }
        };
        let port = body
            .get(header - 2..header)
            .map(|bytes| {
                u16::from_be_bytes([
                    bytes.first().copied().unwrap_or_default(),
                    bytes.get(1).copied().unwrap_or_default(),
                ])
            })
            .unwrap_or_default();
        let consumed = 2 + body_len;
        self.decrypted -= consumed;
        Ok(Decoded::Packet {
            addr: Some(Address::Socket(SocketAddr::new(addr, port))),
            payload: 2 + header..consumed,
            consumed,
        })
    }
}

fn encode_frame(
    frames: &mut Frames,
    pkt: &mut PacketBuf,
    dst: &Address,
    out: &mut Vec<u8>,
) -> io::Result<()> {
    let Some(ip) = dst.ip() else {
        return Err(fail("CNS UDP frames carry IP addresses only"));
    };
    let (atyp, header) = match ip {
        IpAddr::V4(_) => (1u8, 12usize),
        IpAddr::V6(_) => (3u8, 24usize),
    };
    let frame_len = header + pkt.len();
    let body_len = u16::try_from(frame_len - 2)
        .map_err(|_| fail(format!("CNS UDP packet too large: {}", pkt.len())))?;
    let start = out.len();
    out.extend_from_slice(&body_len.to_le_bytes());
    out.extend_from_slice(&[0, 0, 0, atyp]);
    match ip {
        IpAddr::V4(v4) => out.extend_from_slice(&v4.octets()),
        IpAddr::V6(v6) => out.extend_from_slice(&v6.octets()),
    }
    out.extend_from_slice(&dst.port().to_be_bytes());
    out.extend_from_slice(pkt.as_slice());
    let frame = out.get_mut(start..).unwrap_or_default();
    frames.sub = xor(frame, &frames.password, frames.sub);
    Ok(())
}

struct Cns {
    info: OutboundInfo,
    link: Link,
    opts: CnsOpts,
    password: Arc<[u8]>,
    udp: bool,
    tasks: Tasks,
}

impl Cns {
    async fn open(&self, cx: &DialCx<'_>, dst: &Address, udp: bool) -> io::Result<BoxStream> {
        let mut stream = self.link.open(cx).await?;
        handshake(&mut stream, &self.opts, dst, udp).await?;
        Ok(Box::new(CnsStream {
            inner: stream,
            cipher: Cipher::new(&self.password),
        }))
    }
}

#[async_trait]
impl Outbound for Cns {
    fn info(&self) -> &OutboundInfo {
        &self.info
    }

    fn underlay(&self) -> concord_common::Underlay<'_> {
        self.link.egress.underlay()
    }

    async fn connect(&self, cx: &DialCx<'_>, dst: &Address) -> io::Result<BoxStream> {
        self.open(cx, dst, false).await
    }

    async fn associate(
        &self,
        cx: &DialCx<'_>,
        hint: &Address,
    ) -> io::Result<Arc<dyn PacketSession>> {
        if !self.udp {
            return Err(CoreError::UdpUnsupported(self.info.name.to_string()).into());
        }
        let stream = self.open(cx, hint, true).await?;
        Ok(Arc::new(CnsPackets {
            session: StreamSession::new(
                stream,
                Frames::new(&self.password),
                Frames::new(&self.password),
                hint.clone(),
                &self.tasks,
            ),
        }))
    }
}

/// The session's encoder state must advance per frame, so sends frame through
/// the outbox closure rather than the shared `Encoder` value.
struct CnsPackets {
    session: StreamSession<Frames, Frames>,
}

impl PacketSession for CnsPackets {
    fn poll_send_with(
        &self,
        cx: &mut Context<'_>,
        ticket: Option<&mut concord_common::waiters::Ticket>,
        pkt: &mut PacketBuf,
        dst: &Address,
    ) -> Poll<io::Result<()>> {
        self.session
            .poll_send_framed(cx, ticket, pkt, dst, encode_frame)
    }

    fn poll_recv(&self, cx: &mut Context<'_>, buf: &mut PacketBuf) -> Poll<io::Result<Address>> {
        self.session.poll_recv(cx, buf)
    }

    fn headroom(&self) -> usize {
        self.session.headroom()
    }

    fn close(&self) {
        self.session.close();
    }
}

pub(crate) fn build(
    def: &ProxyDef,
    opts: &CnsOpts,
    ctx: &BuildCtx,
) -> Result<Arc<dyn Outbound>, BuildError> {
    let link = Link::plain(def, &opts.server, opts.port, &ctx.tasks);
    Ok(Arc::new(Cns {
        info: link
            .egress
            .info(OutboundKind::Cns, &opts.server, opts.port, def.common.udp),
        link,
        opts: opts.clone(),
        password: Arc::from(opts.password.as_bytes()),
        udp: def.common.udp,
        tasks: ctx.tasks.clone(),
    }))
}

#[cfg(test)]
mod tests {
    use tokio::io::duplex;

    use super::*;

    fn opts() -> CnsOpts {
        CnsOpts {
            server: "203.0.113.1".into(),
            port: 443,
            key: "Meng".into(),
            password: "pw".into(),
            flag: "httpUDP".into(),
            headers: Default::default(),
        }
    }

    #[test]
    fn xor_round_trips_with_position() {
        let mut data = b"hello world".to_vec();
        let next = xor(&mut data, b"pw", 0);
        assert_ne!(data, b"hello world");
        let back = xor(&mut data, b"pw", 0);
        assert_eq!(data, b"hello world");
        assert_eq!(next, back);
        let mut split = b"hello world".to_vec();
        let (a, b) = split.split_at_mut(5);
        let sub = xor(a, b"pw", 0);
        xor(b, b"pw", sub);
        let mut whole = b"hello world".to_vec();
        xor(&mut whole, b"pw", 0);
        assert_eq!(split, whole);
    }

    #[test]
    fn host_header_encrypts_with_trailing_nul() {
        let encoded = encrypt_host("example.com:443", "pw");
        let mut data = STANDARD.decode(&encoded).unwrap();
        xor(&mut data, b"pw", 0);
        assert_eq!(data, b"example.com:443\0");
        assert_eq!(encrypt_host("example.com:443", ""), "example.com:443");
    }

    #[test]
    fn request_head_shape() {
        let head = request_head(&opts(), &Address::new("example.com", 443), true).unwrap();
        let mut lines = head.lines();
        assert_eq!(lines.next().unwrap(), "CONNECT / HTTP/1.1");
        assert!(lines.next().unwrap().starts_with("Meng: "));
        assert_eq!(lines.next().unwrap(), "httpUDP");
        assert!(head.contains("Host: 203.0.113.1\r\n"));
        assert!(head.contains("Dnt: 1\r\n"));
        assert!(head.contains("Connection: keep-alive\r\n"));
        assert!(head.ends_with("\r\n\r\n"));
        let tcp = request_head(&opts(), &Address::new("example.com", 443), false).unwrap();
        assert!(!tcp.contains("httpUDP"));
    }

    #[test]
    fn camouflage_host_sets_connect_target() {
        let mut opts = opts();
        opts.headers.insert("Host".into(), "cdn.example.com".into());
        let head = request_head(&opts, &Address::new("example.com", 443), false).unwrap();
        assert!(head.starts_with("CONNECT cdn.example.com:443 HTTP/1.1\r\n"));
        assert!(head.contains("Host: cdn.example.com\r\n"));
    }

    #[tokio::test]
    async fn handshake_and_stream_round_trip() {
        let (near, mut far) = duplex(4096);
        let server = tokio::spawn(async move {
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                far.read_exact(&mut byte).await.unwrap();
                head.push(byte[0]);
            }
            far.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                .await
                .unwrap();
            let mut buf = [0u8; 5];
            far.read_exact(&mut buf).await.unwrap();
            xor(&mut buf, b"pw", 0);
            assert_eq!(&buf, b"hello");
            let mut reply = *b"world";
            xor(&mut reply, b"pw", 0);
            far.write_all(&reply).await.unwrap();
            String::from_utf8(head).unwrap()
        });
        let mut stream: BoxStream = Box::new(near);
        handshake(
            &mut stream,
            &opts(),
            &Address::new("example.com", 443),
            false,
        )
        .await
        .unwrap();
        let mut cns = CnsStream {
            inner: stream,
            cipher: Cipher::new(&Arc::from(b"pw".as_slice())),
        };
        cns.write_all(b"hello").await.unwrap();
        cns.flush().await.unwrap();
        let mut buf = [0u8; 5];
        cns.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"world");
        let head = server.await.unwrap();
        assert!(head.starts_with("CONNECT / HTTP/1.1\r\nMeng: "));
    }

    #[test]
    fn udp_frame_round_trip() {
        let password: Arc<[u8]> = Arc::from(b"pw".as_slice());
        let mut encoder = Frames::new(&password);
        let mut out = Vec::new();
        let mut pkt = PacketBuf::from_slice(b"dns-query");
        encode_frame(
            &mut encoder,
            &mut pkt,
            &Address::new("8.8.8.8", 53),
            &mut out,
        )
        .unwrap();
        let mut decoder = Frames::new(&password);
        // Feed it in two pieces: the second decode must not re-XOR the first.
        assert!(matches!(
            decoder.decode(&mut out.clone()).unwrap(),
            Decoded::Packet { .. }
        ));
        let mut decoder = Frames::new(&password);
        let mut partial = out.get(..5).unwrap().to_vec();
        assert!(matches!(
            decoder.decode(&mut partial).unwrap(),
            Decoded::NeedMore
        ));
        let mut whole = out.clone();
        // Simulate the session buffer: already-decrypted prefix stays, the
        // rest arrives raw.
        whole.get_mut(..5).unwrap().copy_from_slice(&partial);
        match decoder.decode(&mut whole).unwrap() {
            Decoded::Packet {
                addr,
                payload,
                consumed,
            } => {
                assert_eq!(addr, Some(Address::new("8.8.8.8", 53)));
                assert_eq!(whole.get(payload).unwrap(), b"dns-query");
                assert_eq!(consumed, out.len());
            }
            _ => panic!("expected a packet"),
        }
    }

    #[test]
    fn udp_frame_rejects_domain() {
        let password: Arc<[u8]> = Arc::from(b"".as_slice());
        let mut encoder = Frames::new(&password);
        let mut pkt = PacketBuf::from_slice(b"x");
        let err = encode_frame(
            &mut encoder,
            &mut pkt,
            &Address::new("example.com", 53),
            &mut Vec::new(),
        )
        .unwrap_err();
        assert!(err.to_string().contains("IP addresses only"));
    }
}
