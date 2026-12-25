use std::fmt;
use std::io;
use std::net::SocketAddr;

use bytes::Bytes;
use concord_common::{Address, BoxStream, DialCx, Tasks};
use concord_tls::TlsConnector;
use http::header::{ACCEPT_ENCODING, AUTHORIZATION, CONTENT_TYPE, HOST, USER_AGENT};
use http::request::Builder;
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};

use super::punch::Metadata;
use crate::node::Egress;

const MAX_BODY: usize = 64 * 1024;

pub(super) struct Reply {
    pub(super) addresses: Vec<SocketAddr>,
    pub(super) metadata: Metadata,
}

pub(super) struct Control {
    url: String,
    token: String,
    tls: TlsConnector,
    tasks: Tasks,
}

pub(crate) struct Target {
    pub(crate) https: bool,
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) authority: String,
    pub(crate) prefix: String,
}

pub(crate) fn target(url: &str) -> io::Result<Target> {
    let url = url.trim_end_matches('/');
    let uri: http::Uri = url
        .parse()
        .map_err(|err| io::Error::other(format!("parse control server URL {url:?}: {err}")))?;
    let https = match uri.scheme_str() {
        Some("https") => true,
        Some("http") => false,
        other => {
            return Err(io::Error::other(format!(
                "unsupported protocol scheme {:?}",
                other.unwrap_or_default()
            )));
        }
    };
    let host = uri
        .host()
        .filter(|host| !host.is_empty())
        .ok_or_else(|| io::Error::other(format!("no Host in control server URL {url:?}")))?;
    let port = uri.port_u16().unwrap_or(if https { 443 } else { 80 });
    Ok(Target {
        https,
        host: host.to_string(),
        port,
        authority: uri
            .authority()
            .map(|authority| authority.as_str().rsplit('@').next().unwrap_or_default())
            .unwrap_or_default()
            .to_string(),
        prefix: uri.path().trim_end_matches('/').to_string(),
    })
}

/// Go's `url.PathEscape`: what may stay in one path segment unescaped.
pub(crate) fn path_escape(segment: &str) -> String {
    let mut out = String::with_capacity(segment.len());
    for byte in segment.bytes() {
        if byte.is_ascii_alphanumeric() || b"-_.~$&+=:@".contains(&byte) {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

pub(crate) fn status_error(status: u16, body: &[u8]) -> io::Error {
    let parsed: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
    let text = |key: &str| {
        parsed
            .get(key)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string()
    };
    let (code, message) = (text("error"), text("message"));
    if message.is_empty() {
        io::Error::other(format!("control {status}/{code}"))
    } else {
        io::Error::other(format!("control {status}/{code}: {message}"))
    }
}

pub(crate) fn decode_hex<const N: usize>(text: &str, what: &str) -> io::Result<[u8; N]> {
    let bytes =
        hex::decode(text).map_err(|err| io::Error::other(format!("decode {what}: {err}")))?;
    let length = bytes.len();
    bytes
        .try_into()
        .map_err(|_| io::Error::other(format!("invalid {what} length: {length}")))
}

fn parse_reply(body: &[u8]) -> io::Result<Reply> {
    let value: Value = serde_json::from_slice(body)
        .map_err(|err| io::Error::other(format!("decode response: {err}")))?;
    let text = |key: &str| value.get(key).and_then(Value::as_str).unwrap_or_default();
    let mut addresses = Vec::new();
    for entry in value
        .get("addresses")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let address = entry
            .as_str()
            .and_then(|text| text.parse::<SocketAddr>().ok())
            .ok_or_else(|| io::Error::other(format!("decode response: invalid address {entry}")))?;
        addresses.push(address);
    }
    let metadata = Metadata {
        nonce: decode_hex(text("nonce"), "nonce")
            .map_err(|err| io::Error::other(format!("decode connect response metadata: {err}")))?,
        key: decode_hex(text("obfs"), "obfs")
            .map_err(|err| io::Error::other(format!("decode connect response metadata: {err}")))?,
    };
    Ok(Reply {
        addresses,
        metadata,
    })
}

impl Target {
    pub(crate) fn request(&self, method: Method, path: &str, bearer: &str) -> Builder {
        let request = Request::builder()
            .method(method)
            .uri(format!("{}{path}", self.prefix))
            .header(HOST, &self.authority)
            .header(USER_AGENT, "concord")
            .header(ACCEPT_ENCODING, "identity");
        if bearer.is_empty() {
            return request;
        }
        request.header(AUTHORIZATION, format!("Bearer {bearer}"))
    }
}

/// Sends the one request of a connection, which ends with the answer's body.
pub(crate) async fn send(
    io: BoxStream,
    request: Builder,
    body: Bytes,
    tasks: &Tasks,
) -> io::Result<Response<Incoming>> {
    let failed =
        |step: &str, err: &dyn fmt::Display| io::Error::other(format!("realm {step}: {err}"));
    let request = if body.is_empty() {
        request
    } else {
        request.header(CONTENT_TYPE, "application/json")
    };
    let request = request.body(Full::new(body));
    let request = request.map_err(|err| failed("build request", &err))?;
    let (mut sender, connection) = http1::Builder::new()
        .title_case_headers(true)
        .handshake(TokioIo::new(io))
        .await
        .map_err(|err| failed("http1 handshake", &err))?;
    tasks.spawn(async move {
        let _ = connection.await;
    });
    let response = sender.send_request(request).await;
    response.map_err(|err| failed("send request", &err))
}

/// The status and the body, which a refusal may lack.
pub(crate) async fn read(response: Response<Incoming>) -> io::Result<(StatusCode, Bytes)> {
    let status = response.status();
    let body = Limited::new(response.into_body(), MAX_BODY).collect().await;
    match body {
        Ok(body) => Ok((status, body.to_bytes())),
        Err(_) if !status.is_success() => Ok((status, Bytes::new())),
        Err(err) => Err(io::Error::other(format!("realm read body: {err}"))),
    }
}

impl Control {
    pub(super) fn new(url: String, token: String, tls: TlsConnector, tasks: Tasks) -> Self {
        Control {
            url,
            token,
            tls,
            tasks,
        }
    }

    async fn post(
        &self,
        cx: &DialCx<'_>,
        egress: &Egress,
        path: &str,
        body: Bytes,
    ) -> io::Result<(StatusCode, Bytes)> {
        let target = target(&self.url)?;
        let address = Address::new(&target.host, target.port);
        let io: BoxStream = if target.https {
            let dial = || egress.dial(cx, &address);
            Box::new(self.tls.connect_dialing(dial, &target.host).await?)
        } else {
            egress.dial(cx, &address).await?
        };
        let request = target.request(Method::POST, path, &self.token);
        read(send(io, request, body, &self.tasks).await?).await
    }

    /// Asks the control server to tell the registered server about us and
    /// returns where it will punch from, with the metadata it echoes back.
    pub(super) async fn connect(
        &self,
        cx: &DialCx<'_>,
        egress: &Egress,
        realm_id: &str,
        addresses: &[SocketAddr],
        metadata: &Metadata,
    ) -> io::Result<Reply> {
        let body = json!({
            "addresses": addresses.iter().map(ToString::to_string).collect::<Vec<_>>(),
            "nonce": hex::encode(metadata.nonce),
            "obfs": hex::encode(metadata.key),
        });
        let path = format!("/v1/{}/connect", path_escape(realm_id));
        let (status, reply) = self
            .post(cx, egress, &path, Bytes::from(body.to_string()))
            .await?;
        if !status.is_success() {
            return Err(status_error(status.as_u16(), &reply));
        }
        parse_reply(&reply)
    }
}

#[cfg(test)]
#[allow(
    clippy::disallowed_methods,
    reason = "the tests talk to loopback sockets directly"
)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    #[test]
    fn urls_split_into_host_port_and_prefix() {
        let plain = target("http://realm.test/").unwrap();
        assert!(!plain.https);
        assert_eq!((plain.host.as_str(), plain.port), ("realm.test", 80));
        assert_eq!(plain.prefix, "");
        let nested = target("https://realm.test:8443/api/").unwrap();
        assert!(nested.https);
        assert_eq!(
            (nested.authority.as_str(), nested.port),
            ("realm.test:8443", 8443)
        );
        assert_eq!(nested.prefix, "/api");
        let v6 = target("https://[2001:db8::1]:444").unwrap();
        assert_eq!(v6.host, "[2001:db8::1]");
        assert!(target("ftp://realm.test").is_err());
        assert!(target("realm.test").is_err());
    }

    #[test]
    fn a_malformed_control_url_is_quoted_in_full() {
        let url = "https://alice:secret@realm.test:8443/private\npath?key=value#fragment";
        let error = target(url).err().unwrap().to_string();
        assert!(
            error.starts_with(&format!("parse control server URL {url:?}: ")),
            "{error}"
        );
    }

    #[test]
    fn a_hostless_control_url_is_quoted_in_full() {
        let url = "https://alice:secret@:443/private?key=value#fragment";
        let error = target(url).err().unwrap().to_string();
        assert_eq!(error, format!("no Host in control server URL {url:?}"));
    }

    #[test]
    fn realm_ids_are_escaped_like_go() {
        assert_eq!(path_escape("my-realm_1"), "my-realm_1");
        assert_eq!(path_escape("a/b c?"), "a%2Fb%20c%3F");
        assert_eq!(path_escape("a;b,c"), "a%3Bb%2Cc");
        assert_eq!(path_escape("é"), "%C3%A9");
    }

    #[test]
    fn errors_carry_the_servers_code_and_message() {
        let err = status_error(
            404,
            br#"{"error":"realm_not_found","message":"realm not registered"}"#,
        );
        assert_eq!(
            err.to_string(),
            "control 404/realm_not_found: realm not registered"
        );
        assert_eq!(status_error(502, b"<html>").to_string(), "control 502/");
    }

    #[test]
    fn replies_need_sixteen_and_thirty_two_bytes_of_metadata() {
        let good = json!({
            "addresses": ["203.0.113.1:5000", "[2001:db8::1]:6000"],
            "nonce": "11".repeat(16),
            "obfs": "22".repeat(32),
        });
        let reply = parse_reply(good.to_string().as_bytes()).unwrap();
        assert_eq!(reply.addresses.len(), 2);
        assert_eq!(reply.metadata.nonce, [0x11; 16]);
        assert_eq!(reply.metadata.key, [0x22; 32]);
        let short = json!({"addresses": [], "nonce": "11", "obfs": "22".repeat(32)});
        assert!(parse_reply(short.to_string().as_bytes()).is_err());
        let bad = json!({"addresses": ["nope"], "nonce": "11".repeat(16), "obfs": "22".repeat(32)});
        assert!(parse_reply(bad.to_string().as_bytes()).is_err());
    }

    async fn serve(response: &'static [u8]) -> (SocketAddr, tokio::task::JoinHandle<Vec<u8>>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let (mut conn, _) = listener.accept().await.unwrap();
            let mut seen = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                let read = conn.read(&mut buf).await.unwrap();
                seen.extend_from_slice(&buf[..read]);
                if let Some(end) = seen.windows(4).position(|w| w == b"\r\n\r\n") {
                    let head = String::from_utf8_lossy(&seen[..end]).to_lowercase();
                    let length: usize = head
                        .lines()
                        .find_map(|line| line.strip_prefix("content-length: "))
                        .and_then(|value| value.parse().ok())
                        .unwrap_or(0);
                    if seen.len() >= end + 4 + length {
                        break;
                    }
                }
            }
            conn.write_all(response).await.unwrap();
            conn.shutdown().await.unwrap();
            seen
        });
        (addr, task)
    }

    #[tokio::test]
    async fn an_answer_is_read_however_it_is_framed() {
        for (answer, status, body) in [
            (
                &b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}EXTRA"[..],
                200,
                "{}",
            ),
            (b"HTTP/1.1 404 Not Found\r\n\r\nnope", 404, "nope"),
            (
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhi\r\n0\r\n\r\n",
                200,
                "hi",
            ),
        ] {
            let (addr, server) = serve(answer).await;
            let io = Box::new(tokio::net::TcpStream::connect(addr).await.unwrap());
            let target = target(&format!("http://{addr}")).unwrap();
            let request = target.request(Method::POST, "/v1/r/connect", "secret");
            let tasks = Tasks::current(Default::default(), Default::default());
            let response = send(io, request, Bytes::from("{}"), &tasks).await.unwrap();
            let (got, read) = read(response).await.unwrap();
            assert_eq!((got.as_u16(), &read[..]), (status, body.as_bytes()));
            server.await.unwrap();
        }
    }

    #[tokio::test]
    async fn an_answer_past_the_limit_is_an_error() {
        let body = "x".repeat(MAX_BODY + 1);
        let answer = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let (addr, server) = serve(answer.leak().as_bytes()).await;
        let io = Box::new(tokio::net::TcpStream::connect(addr).await.unwrap());
        let target = target(&format!("http://{addr}")).unwrap();
        let request = target.request(Method::POST, "/v1/r/connect", "");
        let tasks = Tasks::current(Default::default(), Default::default());
        let response = send(io, request, Bytes::from("{}"), &tasks).await.unwrap();
        assert!(read(response).await.is_err());
        server.abort();
    }
}
