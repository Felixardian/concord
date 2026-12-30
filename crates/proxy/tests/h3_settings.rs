use std::net::SocketAddr;
use std::sync::Arc;

use concord_test_support::localhost_tls;
use tokio::io::AsyncReadExt;

fn endpoints() -> (quinn::Endpoint, quinn::Endpoint, SocketAddr) {
    let (mut server_tls, mut client_tls) = localhost_tls(&[&rustls::version::TLS13]);
    server_tls.alpn_protocols = vec![b"h3".to_vec()];
    let server = quinn::Endpoint::server(
        quinn::ServerConfig::with_crypto(Arc::new(
            quinn::crypto::rustls::QuicServerConfig::try_from(server_tls).unwrap(),
        )),
        "127.0.0.1:0".parse().unwrap(),
    )
    .unwrap();
    let addr = server.local_addr().unwrap();
    client_tls.alpn_protocols = vec![b"h3".to_vec()];
    let mut client = quinn::Endpoint::client("127.0.0.1:0".parse::<SocketAddr>().unwrap()).unwrap();
    client.set_default_client_config(quinn::ClientConfig::new(Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(client_tls).unwrap(),
    )));
    (server, client, addr)
}

async fn capture_settings(datagrams: bool, legacy: Option<bool>) -> Vec<u8> {
    capture_settings_mode(datagrams, legacy, false).await
}

async fn capture_settings_mode(datagrams: bool, legacy: Option<bool>, minimal: bool) -> Vec<u8> {
    let (server, client, addr) = endpoints();
    let received = tokio::spawn(async move {
        let conn = server.accept().await.unwrap().await.unwrap();
        loop {
            let mut stream = conn.accept_uni().await.unwrap();
            if stream.read_u8().await.unwrap() != 0 {
                continue;
            }
            let mut frame = [0; 2];
            stream.read_exact(&mut frame).await.unwrap();
            assert_eq!(frame[0], 4);
            assert!(frame[1] < 64);
            let mut result = vec![0, frame[0], frame[1]];
            let mut payload = vec![0; usize::from(frame[1])];
            stream.read_exact(&mut payload).await.unwrap();
            result.extend_from_slice(&payload);
            return result;
        }
    });
    let conn = client.connect(addr, "localhost").unwrap().await.unwrap();
    let mut builder = h3::client::builder();
    builder.send_grease(false).enable_datagram(datagrams);
    if minimal {
        builder
            .omit_zero_settings(true)
            .max_field_section_size(10 << 20);
    }
    if let Some(legacy) = legacy {
        builder.enable_legacy_datagram(legacy);
    }
    let (_driver, _requests) = builder
        .build::<_, _, bytes::Bytes>(h3_quinn::Connection::new(conn))
        .await
        .unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(5), received)
        .await
        .unwrap()
        .unwrap()
}

#[tokio::test]
async fn h3_settings_without_legacy_match_unpatched_upstream_bytes() {
    for (datagrams, golden) in [
        (
            false,
            "00041706ffffffffffffffff0800ab603742003300ab60374300",
        ),
        (true, "00041706ffffffffffffffff0800ab603742003301ab60374300"),
    ] {
        let expected = hex::decode(golden).unwrap();
        for legacy in [None, Some(false)] {
            assert_eq!(capture_settings(datagrams, legacy).await, expected);
        }
    }
}

#[tokio::test]
async fn h3_settings_legacy_switch_adds_the_exact_warp_setting_bytes() {
    let expected =
        hex::decode("00041a06ffffffffffffffff0800ab603742003301ab60374300427601").unwrap();
    assert_eq!(capture_settings(true, Some(true)).await, expected);
}

#[tokio::test]
async fn h3_cf_connect_ip_is_decoded_from_a_real_request_stream() {
    decodes_a_protocol(h3::ext::Protocol::CF_CONNECT_IP, "cf-connect-ip").await;
}

#[tokio::test]
async fn h3_connect_ip_is_decoded_from_a_real_request_stream() {
    decodes_a_protocol(h3::ext::Protocol::CONNECT_IP, "connect-ip").await;
}

async fn decodes_a_protocol(protocol: h3::ext::Protocol, token: &'static str) {
    let (server, client, addr) = endpoints();
    let serving = tokio::spawn(async move {
        let conn = server.accept().await.unwrap().await.unwrap();
        let mut h3 =
            h3::server::Connection::<_, bytes::Bytes>::new(h3_quinn::Connection::new(conn))
                .await
                .unwrap();
        let resolver = h3.accept().await.unwrap().unwrap();
        let (request, mut stream) = resolver.resolve_request().await.unwrap();
        assert_eq!(request.method(), http::Method::CONNECT);
        assert_eq!(request.uri(), "https://cloudflareaccess.com/");
        assert_eq!(
            request
                .extensions()
                .get::<h3::ext::Protocol>()
                .unwrap()
                .as_str(),
            token
        );
        assert_eq!(request.headers()["capsule-protocol"], "?1");
        stream.send_response(http::Response::new(())).await.unwrap();
        stream.finish().await.unwrap();
        // Keep the endpoint alive until the response is acknowledged by the client.
        while let Some(mut data) = stream.recv_data().await.unwrap() {
            use bytes::Buf;
            data.advance(data.remaining());
        }
    });
    let conn = client.connect(addr, "localhost").unwrap().await.unwrap();
    let (mut driver, mut requests) = h3::client::builder()
        .enable_extended_connect(true)
        .build::<_, _, bytes::Bytes>(h3_quinn::Connection::new(conn))
        .await
        .unwrap();
    let drive = tokio::spawn(async move {
        driver.wait_idle().await;
    });
    let mut request = http::Request::builder()
        .method(http::Method::CONNECT)
        .uri("https://cloudflareaccess.com/")
        .header("capsule-protocol", "?1")
        .body(())
        .unwrap();
    request.extensions_mut().insert(protocol);
    let mut stream = requests.send_request(request).await.unwrap();
    let response = tokio::time::timeout(std::time::Duration::from_secs(5), stream.recv_response())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(response.status(), http::StatusCode::OK);
    stream.finish().await.unwrap();
    serving.await.unwrap();
    drive.abort();
    assert_eq!(
        "connect-udp".parse::<h3::ext::Protocol>().ok(),
        Some(h3::ext::Protocol::CONNECT_UDP)
    );
    assert_eq!(
        "webtransport".parse::<h3::ext::Protocol>().ok(),
        Some(h3::ext::Protocol::WEB_TRANSPORT)
    );
    assert_eq!(
        "cf-connect-ip".parse::<h3::ext::Protocol>().ok(),
        Some(h3::ext::Protocol::CF_CONNECT_IP)
    );
    assert!("unknown".parse::<h3::ext::Protocol>().is_err());
}

async fn read_varint(read: &mut quinn::RecvStream) -> u64 {
    let first = read.read_u8().await.unwrap();
    let mut value = u64::from(first & 63);
    for _ in 1..(1usize << (first >> 6)) {
        value = (value << 8) | u64::from(read.read_u8().await.unwrap());
    }
    value
}

async fn capture_request_headers(
    method: http::Method,
    protocol: Option<h3::ext::Protocol>,
) -> Vec<u8> {
    let (server, client, addr) = endpoints();
    let serving = tokio::spawn(async move {
        let conn = server.accept().await.unwrap().await.unwrap();
        let (_send, mut recv) = conn.accept_bi().await.unwrap();
        assert_eq!(read_varint(&mut recv).await, 1);
        let len = usize::try_from(read_varint(&mut recv).await).unwrap();
        let mut headers = vec![0; len];
        recv.read_exact(&mut headers).await.unwrap();
        headers
    });
    let conn = client.connect(addr, "localhost").unwrap().await.unwrap();
    let (_driver, mut sender) = h3::client::builder()
        .send_grease(false)
        .build::<_, _, bytes::Bytes>(h3_quinn::Connection::new(conn))
        .await
        .unwrap();
    let mut request = http::Request::builder()
        .method(method)
        .uri("https://cloudflareaccess.com/")
        .body(())
        .unwrap();
    if let Some(protocol) = protocol {
        request.extensions_mut().insert(protocol);
    }
    let _stream = sender.send_request(request).await.unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(5), serving)
        .await
        .unwrap()
        .unwrap()
}

#[tokio::test]
async fn h3_connect_qpack_omits_scheme_and_path_while_other_requests_match_upstream() {
    for (method, protocol, golden) in [
        (
            http::Method::CONNECT,
            None,
            "0000cf508e2507b649681d8519085421721e9f",
        ),
        (
            http::Method::POST,
            None,
            "0000d4d7508e2507b649681d8519085421721e9fc1",
        ),
        (
            http::Method::CONNECT,
            Some(h3::ext::Protocol::CF_CONNECT_IP),
            "0000cfd7508e2507b649681d8519085421721e9fc12f00b95d8749c87a3f8924ab10f55452256357",
        ),
    ] {
        assert_eq!(
            capture_request_headers(method, protocol).await,
            hex::decode(golden).unwrap()
        );
    }
}

#[tokio::test]
async fn h3_settings_omit_disabled_extensions_only_when_opted_in() {
    // quic-go 2548683b http3/client.go:33,123-127 and frames.go:263-296.
    for (ip, golden) in [
        (true, "00040a0680a000003301427601"),
        (false, "0004050680a00000"),
    ] {
        assert_eq!(
            capture_settings_mode(ip, Some(ip), true).await,
            hex::decode(golden).unwrap()
        );
    }
}

async fn peer_datagram_support(control: &'static [u8]) -> bool {
    peer_support(control).await.0
}

/// Whether a server that sends `control` takes datagrams, and extended CONNECT.
async fn peer_support(control: &'static [u8]) -> (bool, Option<bool>) {
    let (server, client, addr) = endpoints();
    let (peer, conn) = tokio::join!(
        async { server.accept().await.unwrap().await.unwrap() },
        async { client.connect(addr, "localhost").unwrap().await.unwrap() },
    );
    let (mut driver, _requests) = h3::client::builder()
        .build::<_, _, bytes::Bytes>(h3_quinn::Connection::new(conn))
        .await
        .unwrap();
    let early =
        std::future::poll_fn(|cx| std::task::Poll::Ready(driver.poll_peer_datagrams(cx))).await;
    assert!(
        early.is_pending(),
        "answered before the peer's SETTINGS: {early:?}"
    );
    assert_eq!(driver.peer_extended_connect(), None);
    let mut settings = peer.open_uni().await.unwrap();
    settings.write_all(control).await.unwrap();
    let support = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        std::future::poll_fn(|cx| driver.poll_peer_datagrams(cx)),
    )
    .await
    .unwrap()
    .unwrap();
    drop(settings);
    (support, driver.peer_extended_connect())
}

#[tokio::test]
async fn a_client_learns_whether_the_server_takes_extended_connect() {
    for (control, takes) in [
        (&[0x00, 0x04, 0x02, 0x08, 0x01][..], true),
        (&[0x00, 0x04, 0x02, 0x08, 0x00][..], false),
        (&[0x00, 0x04, 0x00][..], false),
    ] {
        assert_eq!(peer_support(control).await.1, Some(takes));
    }
}

#[tokio::test]
async fn peer_datagram_support_is_answered_from_the_peers_settings_once_they_arrive() {
    assert!(peer_datagram_support(&[0x00, 0x04, 0x02, 0x33, 0x01]).await);
    assert!(!peer_datagram_support(&[0x00, 0x04, 0x02, 0x33, 0x00]).await);
    assert!(!peer_datagram_support(&[0x00, 0x04, 0x00]).await);
}

#[tokio::test]
async fn a_server_learns_datagram_support_from_the_clients_settings() {
    for (settings, support) in [
        (&[0x00, 0x04, 0x02, 0x33, 0x01][..], true),
        (&[0x00, 0x04, 0x00][..], false),
    ] {
        let (server, client, addr) = endpoints();
        let (accepted, client) = tokio::join!(
            async { server.accept().await.unwrap().await.unwrap() },
            async { client.connect(addr, "localhost").unwrap().await.unwrap() },
        );
        let mut h3 =
            h3::server::Connection::<_, bytes::Bytes>::new(h3_quinn::Connection::new(accepted))
                .await
                .unwrap();
        let early =
            std::future::poll_fn(|cx| std::task::Poll::Ready(h3.poll_peer_datagrams(cx))).await;
        assert!(early.is_pending());
        let mut control = client.open_uni().await.unwrap();
        control.write_all(settings).await.unwrap();
        let learnt = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            std::future::poll_fn(|cx| h3.poll_peer_datagrams(cx)),
        );
        assert_eq!(learnt.await.unwrap().unwrap(), support);
    }
}

#[tokio::test]
async fn a_peer_with_only_warps_draft_00_datagram_setting_supports_datagrams() {
    assert!(peer_datagram_support(&[0x00, 0x04, 0x03, 0x42, 0x76, 0x01]).await);
}

#[tokio::test]
async fn a_goaway_shows_before_the_next_request_is_asked_for() {
    let (server, client, addr) = endpoints();
    let (peer, conn) = tokio::join!(
        async { server.accept().await.unwrap().await.unwrap() },
        async { client.connect(addr, "localhost").unwrap().await.unwrap() },
    );
    let (mut driver, requests) = h3::client::builder()
        .build::<_, _, bytes::Bytes>(h3_quinn::Connection::new(conn))
        .await
        .unwrap();
    assert!(!requests.peer_going_away());
    let mut control = peer.open_uni().await.unwrap();
    // The control stream, empty SETTINGS, then GOAWAY for stream 0.
    let frames = [0x00, 0x04, 0x00, 0x07, 0x01, 0x00];
    control.write_all(&frames).await.unwrap();
    let seen = std::future::poll_fn(|cx| {
        let ended = driver.poll_close(cx).is_ready();
        if ended || requests.peer_going_away() {
            std::task::Poll::Ready(requests.peer_going_away())
        } else {
            std::task::Poll::Pending
        }
    });
    let seen = tokio::time::timeout(std::time::Duration::from_secs(5), seen);
    assert!(seen.await.unwrap());
}

/// A peer sends as many fields as the bytes it is allowed hold, more than a `HeaderMap` does.
#[tokio::test]
async fn a_message_with_more_fields_than_a_header_map_holds_is_refused() {
    let mut fields = http::HeaderMap::new();
    for _ in 0..30_000 {
        fields.append("a", http::HeaderValue::from_static(""));
    }
    let (server, client, addr) = endpoints();
    let too_many = fields.clone();
    let serving = tokio::spawn(async move {
        let conn = server.accept().await.unwrap().await.unwrap();
        let mut h3 = h3::server::builder()
            .max_field_section_size(1 << 20)
            .build::<_, bytes::Bytes>(h3_quinn::Connection::new(conn))
            .await
            .unwrap();
        let request = h3.accept().await.unwrap().unwrap();
        assert!(request.resolve_request().await.is_err());
        let request = h3.accept().await.unwrap().unwrap();
        let (_, mut stream) = request.resolve_request().await.unwrap();
        let mut response = http::Response::new(());
        *response.headers_mut() = too_many;
        stream.send_response(response).await.unwrap();
        stream.finish().await.unwrap();
        let _ = h3.accept().await;
    });
    let conn = client.connect(addr, "localhost").unwrap().await.unwrap();
    let (mut driver, mut requests) = h3::client::new(h3_quinn::Connection::new(conn))
        .await
        .unwrap();
    let driving = tokio::spawn(async move { driver.wait_idle().await });
    let mut request = http::Request::get("https://localhost/").body(()).unwrap();
    *request.headers_mut() = fields;
    let mut refused = requests.send_request(request).await.unwrap();
    assert!(refused.recv_response().await.is_err());
    let request = http::Request::get("https://localhost/").body(()).unwrap();
    let mut answered = requests.send_request(request).await.unwrap();
    assert!(answered.recv_response().await.is_err());
    drop((refused, answered, requests));
    driving.await.unwrap();
    serving.await.unwrap();
}
