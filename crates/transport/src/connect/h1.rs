use std::io;

use concord_common::BoxStream;
use concord_common::http_text::canonical_header;
use http::uri::Authority;
use http::{HeaderMap, Request, Uri};
use tokio::io::AsyncWriteExt;

use crate::server::stamp_date;

pub(super) fn parse(head: &[u8]) -> Option<Request<()>> {
    let lines = head.iter().filter(|&&byte| byte == b'\n').count();
    let mut slots = vec![httparse::EMPTY_HEADER; lines];
    let mut parsed = httparse::Request::new(&mut slots);
    if parsed.parse(head).ok()?.is_partial() {
        return None;
    }
    let target: Authority = parsed.path?.parse().ok()?;
    let mut request = Request::builder()
        .method(parsed.method?)
        .uri(Uri::from(target));
    for header in parsed.headers.iter() {
        request = request.header(header.name, header.value);
    }
    request.body(()).ok()
}

/// Without sing-box's `Transfer-Encoding`, which RFC 9110 §9.3.6 forbids here.
pub(super) async fn accept(stream: &mut BoxStream, mut headers: HeaderMap) -> io::Result<()> {
    stamp_date(&mut headers);
    let mut head = b"HTTP/1.1 200 OK\r\n".to_vec();
    for (name, value) in &headers {
        head.extend_from_slice(canonical_header(name.as_str()).as_bytes());
        head.extend_from_slice(b": ");
        head.extend_from_slice(value.as_bytes());
        head.extend_from_slice(b"\r\n");
    }
    head.extend_from_slice(b"\r\n");
    stream.write_all(&head).await?;
    stream.flush().await
}
