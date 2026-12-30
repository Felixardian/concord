use std::io;

use concord_common::BoxStream;
use concord_common::http_text::canonical_header;
use http::uri::Authority;
use http::{HeaderMap, Request, StatusCode, Uri, Version, header};
use tokio::io::AsyncWriteExt;

use crate::server::stamp_date;

/// The protocol a `GET` asks to switch to, in lower case.
#[derive(Clone)]
pub(super) struct Upgrade(pub(super) String);

/// Where `upgrades` are served a request may name a path; elsewhere only a CONNECT target.
pub(super) fn parse(head: &[u8], upgrades: bool) -> Option<Request<()>> {
    let lines = head.iter().filter(|&&byte| byte == b'\n').count();
    let mut slots = vec![httparse::EMPTY_HEADER; lines];
    let mut parsed = httparse::Request::new(&mut slots);
    if parsed.parse(head).ok()?.is_partial() {
        return None;
    }
    let (method, target) = (parsed.method?, parsed.path?);
    let target: Uri = if upgrades && method != "CONNECT" {
        target.parse().ok()?
    } else {
        target.parse::<Authority>().ok()?.into()
    };
    let mut request = Request::builder().method(method).uri(target);
    if parsed.version == Some(0) {
        request = request.version(Version::HTTP_10);
    }
    for header in parsed.headers.iter() {
        request = request.header(header.name, header.value);
    }
    let mut request = request.body(()).ok()?;
    if let Some(upgrade) = upgrade(&request) {
        request.extensions_mut().insert(upgrade);
    }
    Some(request)
}

fn upgrade(request: &Request<()>) -> Option<Upgrade> {
    let protocol = request.headers().get(header::UPGRADE)?.to_str().ok()?;
    let mut options = (request.headers().get_all(header::CONNECTION).iter())
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','));
    let asked = options.any(|option| option.trim().eq_ignore_ascii_case("upgrade"));
    (asked && request.method() == http::Method::GET).then(|| Upgrade(protocol.to_ascii_lowercase()))
}

/// Without sing-box's `Transfer-Encoding`, which RFC 9110 §9.3.6 forbids here.
pub(super) async fn accept(stream: &mut BoxStream, mut headers: HeaderMap) -> io::Result<()> {
    stamp_date(&mut headers);
    write(stream, "200 OK", "", &headers).await
}

pub(super) async fn switch(
    stream: &mut BoxStream,
    protocol: &str,
    headers: &HeaderMap,
) -> io::Result<()> {
    let options = format!("Connection: Upgrade\r\nUpgrade: {protocol}\r\n");
    write(stream, "101 Switching Protocols", &options, headers).await
}

pub(super) async fn refuse(
    stream: &mut BoxStream,
    status: StatusCode,
    headers: &HeaderMap,
) -> io::Result<()> {
    write(
        stream,
        &status.to_string(),
        "Connection: close\r\n",
        headers,
    )
    .await
}

async fn write(
    stream: &mut BoxStream,
    status: &str,
    options: &str,
    headers: &HeaderMap,
) -> io::Result<()> {
    let mut head = format!("HTTP/1.1 {status}\r\n{options}").into_bytes();
    for (name, value) in headers {
        head.extend_from_slice(canonical_header(name.as_str()).as_bytes());
        head.extend_from_slice(b": ");
        head.extend_from_slice(value.as_bytes());
        head.extend_from_slice(b"\r\n");
    }
    head.extend_from_slice(b"\r\n");
    stream.write_all(&head).await?;
    stream.flush().await
}
