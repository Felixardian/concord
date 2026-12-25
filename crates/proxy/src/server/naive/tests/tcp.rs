#![allow(clippy::disallowed_methods, reason = "loopback sockets")]

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;

use super::*;
use crate::server::quic_testing::client_tls;

struct Listener {
    addr: SocketAddr,
    flows: Arc<Flows>,
}

fn over_tcp(tls: Option<TcpTls>) -> NaiveServer {
    NaiveServer {
        tls,
        networks: Networks {
            tcp: true,
            udp: false,
        },
        ..server()
    }
}

async fn listen_tcp(server: &NaiveServer) -> Listener {
    let service = with_env(|env| build(server, env)).unwrap().stream.unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let flows = Arc::new(Flows::default());
    flows.hold();
    let cx = inbound_cx(flows.clone());
    tokio::spawn(async move {
        while let Ok((stream, src)) = listener.accept().await {
            let peer = Peer { src, local: addr };
            tokio::spawn(service.clone().serve(stream, peer, cx.clone()));
        }
    });
    Listener { addr, flows }
}

/// Sends `request` and returns all that comes back before the connection ends.
async fn exchange(addr: SocketAddr, request: &[u8]) -> Vec<u8> {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(request).await.unwrap();
    let mut answer = Vec::new();
    let read = timeout(SOON, stream.read_to_end(&mut answer)).await;
    read.expect("the connection stayed open").unwrap();
    answer
}

async fn read_head(stream: &mut (impl AsyncRead + Unpin)) -> String {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(timeout(SOON, stream.read_u8()).await.unwrap().unwrap());
    }
    String::from_utf8(head).unwrap()
}

fn connect(target: &str, headers: &str) -> String {
    let auth = basic("alice:one");
    format!("CONNECT {target} HTTP/1.1\r\nHost: x\r\nProxy-Authorization: {auth}\r\n{headers}\r\n")
}

#[tokio::test]
async fn an_http1_tunnel_keeps_the_bytes_sent_with_its_request() {
    let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = echo.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut stream, _) = echo.accept().await.unwrap();
        let (mut read, mut write) = stream.split();
        tokio::io::copy(&mut read, &mut write).await.unwrap();
    });
    let listener = listen_tcp(&over_tcp(None)).await;
    listener.flows.forward();

    let mut stream = TcpStream::connect(listener.addr).await.unwrap();
    let request = connect(&target.to_string(), "") + "early ";
    stream.write_all(request.as_bytes()).await.unwrap();
    let head = read_head(&mut stream).await;
    assert!(head.starts_with("HTTP/1.1 200 OK\r\nPadding: "), "{head}");
    stream.write_all(b"late").await.unwrap();
    let mut echoed = [0; 10];
    timeout(SOON, stream.read_exact(&mut echoed))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&echoed, b"early late");
    let opened = listener.flows.opened();
    assert_eq!(opened, [(Address::Socket(target), Some("alice".into()))]);
    let local = stream.local_addr().unwrap();
    assert_eq!(listener.flows.sources(), [local]);
}

#[tokio::test]
async fn an_http1_answer_carries_the_padding_and_no_framing() {
    let listener = listen_tcp(&over_tcp(None)).await;
    let mut stream = TcpStream::connect(listener.addr).await.unwrap();
    let request = connect(
        "example.com:443",
        "Padding: ~~\r\nPadding-Type-Request: 1, 0\r\n",
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    let head = read_head(&mut stream).await;
    let names: Vec<&str> = head
        .lines()
        .skip(1)
        .filter_map(|line| Some(line.split_once(": ")?.0))
        .collect();
    let mut sorted = names.clone();
    sorted.sort_unstable();
    assert_eq!(sorted, ["Date", "Padding", "Padding-Type-Reply"], "{head}");
}

#[tokio::test]
async fn a_refused_http1_request_gets_no_answer_and_opens_nothing() {
    let listener = listen_tcp(&over_tcp(None)).await;
    let wrong = basic("alice:two");
    let long = format!("X: {}\r\n", "x".repeat(80 << 10));
    for request in [
        "CONNECT example.com:443 HTTP/1.1\r\nHost: x\r\nPadding: ~~\r\n\r\n".to_owned(),
        format!("CONNECT example.com:443 HTTP/1.1\r\nProxy-Authorization: {wrong}\r\n\r\n"),
        connect("example.com:443", "").replace("CONNECT", "GET"),
        connect("example.com", ""),
        connect("/", ""),
        connect("http://example.com:443/", ""),
        connect("example.com:443", "Padding-Type-Request: 2\r\n"),
        connect("example.com:443", "no colon\r\n"),
    ] {
        let answer = exchange(listener.addr, request.as_bytes()).await;
        assert!(answer.is_empty(), "{request}: {answer:?}");
    }
    let mut stream = TcpStream::connect(listener.addr).await.unwrap();
    let _ = stream
        .write_all(connect("example.com:443", &long).as_bytes())
        .await;
    let answered = timeout(SOON, stream.read(&mut [0])).await.unwrap();
    assert!(matches!(answered, Ok(0) | Err(_)), "{answered:?}");
    assert!(listener.flows.opened().is_empty());
}

async fn h2_status(stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static) -> StatusCode {
    let (mut h2, connection) = h2::client::handshake(stream).await.unwrap();
    tokio::spawn(connection);
    let request = Request::connect("example.com:443")
        .header("proxy-authorization", basic("alice:one"))
        .body(())
        .unwrap();
    let (response, _body) = h2.send_request(request, false).unwrap();
    timeout(SOON, response).await.unwrap().unwrap().status()
}

#[tokio::test]
async fn a_listener_without_a_certificate_takes_http2_from_its_first_byte() {
    let listener = listen_tcp(&over_tcp(None)).await;
    let stream = TcpStream::connect(listener.addr).await.unwrap();
    assert_eq!(h2_status(stream).await, 200);
    assert_eq!(listener.flows.wait_for(1).await.len(), 1);
}

#[tokio::test]
async fn a_tls_listener_offers_http2_first_and_takes_http1() {
    let made = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let mut tls = unnamed_tls();
    tls.certificate = made.cert.pem();
    tls.private_key = made.signing_key.serialize_pem();
    let ech_key = String::new();
    let listener = listen_tcp(&over_tcp(Some(TcpTls { tls, ech_key }))).await;
    for (offered, chosen) in [
        (vec!["http/1.1", "h2"], Some("h2")),
        (vec!["http/1.1"], Some("http/1.1")),
        (vec![], None),
    ] {
        let mut config = client_tls();
        config.alpn_protocols = offered.iter().map(|name| name.as_bytes().into()).collect();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
        let stream = TcpStream::connect(listener.addr).await.unwrap();
        let name = "localhost".try_into().unwrap();
        let mut stream = connector.connect(name, stream).await.unwrap();
        let alpn = stream.get_ref().1.alpn_protocol();
        assert_eq!(alpn, chosen.map(str::as_bytes));
        if chosen == Some("h2") {
            assert_eq!(h2_status(stream).await, 200);
        } else {
            let request = connect("example.com:443", "");
            stream.write_all(request.as_bytes()).await.unwrap();
            assert!(read_head(&mut stream).await.contains(" 200 "));
        }
    }
}
