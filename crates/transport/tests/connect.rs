//! The shared CONNECT server against plain h2 and h3 clients.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bytes::{Buf, Bytes};
use concord_common::{BoxStream, Tasks};
use concord_transport::connect::{
    Authenticated, ConnectLimits, Responder, limit_transport, serve_h2, serve_h3,
};
use h3::error::{Code, StreamError};
use http::{HeaderMap, HeaderValue, Method, Request, StatusCode};
use quinn::VarInt;
use tokio::io::{AsyncWriteExt, duplex};
use tokio::sync::{Notify, mpsc};
use tokio::time::{sleep, timeout};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

#[path = "support/quic.rs"]
mod quic;

const LIMITS: ConnectLimits = ConnectLimits {
    idle: Duration::from_secs(180),
    max_head: 64 << 10,
    protocol: None,
};
const SOON: Duration = Duration::from_secs(10);

fn tasks() -> Tasks {
    Tasks::current(TaskTracker::new(), CancellationToken::new())
}

fn connect(path: &str) -> Request<()> {
    Request::builder()
        .method(Method::CONNECT)
        .uri("example.com:443")
        .header("case", path)
        .body(())
        .unwrap()
}

fn padding() -> HeaderMap {
    HeaderMap::from_iter([("padding".parse().unwrap(), HeaderValue::from_static("~~"))])
}

/// Refuses `refuse` and `drop`; echoes anything else in a task of its own.
async fn answer(request: Request<()>, responder: Responder) {
    match request.headers()["case"].to_str().unwrap() {
        "refuse" => {
            let status = StatusCode::PROXY_AUTHENTICATION_REQUIRED;
            responder.refuse(status, HeaderMap::new()).await.unwrap();
        }
        "drop" => {}
        "lose" => drop(responder.accept(padding()).await.unwrap()),
        _ => {
            let tunnel = responder.accept(padding()).await.unwrap();
            tokio::spawn(async move {
                let (mut read, mut write) = tokio::io::split(tunnel);
                let _ = tokio::io::copy(&mut read, &mut write).await;
                let _ = write.shutdown().await;
            });
        }
    }
}

/// The names a response carries in order, with `date` checked for its form.
fn names(headers: &HeaderMap) -> Vec<(&str, &str)> {
    let mut all = Vec::new();
    for (name, value) in headers {
        let value = value.to_str().unwrap();
        if name == "date" {
            assert!(value.len() == 29 && value.ends_with(" GMT"), "{value}");
            all.push((name.as_str(), ""));
        } else {
            all.push((name.as_str(), value));
        }
    }
    all
}

type H2Client = h2::client::SendRequest<Bytes>;

async fn h2_client(limits: ConnectLimits) -> (H2Client, tokio::task::JoinHandle<()>) {
    let (client, server) = duplex(64 << 10);
    let served = tokio::spawn(async move {
        serve_h2(Box::new(server) as BoxStream, limits, &tasks(), answer).await;
    });
    let (sender, connection) = h2::client::handshake(client).await.unwrap();
    tokio::spawn(connection);
    (sender.ready().await.unwrap(), served)
}

#[tokio::test]
async fn an_h2_refusal_arrives_whole_while_the_request_body_is_open() {
    let (mut client, _served) = h2_client(LIMITS).await;
    let (response, mut upload) = client.send_request(connect("refuse"), false).unwrap();
    upload
        .send_data(Bytes::from_static(b"early"), false)
        .unwrap();
    let response = timeout(SOON, response).await.unwrap().unwrap();
    assert_eq!(response.status(), StatusCode::PROXY_AUTHENTICATION_REQUIRED);
    assert_eq!(
        names(response.headers()),
        [("content-length", "0"), ("date", "")]
    );
    assert!(response.body().is_end_stream());
    let reset = std::future::poll_fn(|cx| upload.poll_reset(cx));
    let reason = timeout(SOON, reset).await.unwrap().unwrap();
    assert_eq!(reason, h2::Reason::NO_ERROR);
}

#[tokio::test]
async fn an_h2_tunnel_answers_200_and_keeps_each_direction() {
    let (mut client, _served) = h2_client(LIMITS).await;
    let (response, mut upload) = client.send_request(connect("echo"), false).unwrap();
    let response = timeout(SOON, response).await.unwrap().unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(names(response.headers()), [("padding", "~~"), ("date", "")]);
    upload.send_data(Bytes::from_static(b"ping"), true).unwrap();
    let mut body = response.into_body();
    let mut echoed = Vec::new();
    while let Some(chunk) = timeout(SOON, body.data()).await.unwrap() {
        echoed.extend_from_slice(&chunk.unwrap());
    }
    assert_eq!(echoed, b"ping");
}

#[tokio::test]
async fn an_h2_request_head_over_the_limit_is_refused() {
    let limits = ConnectLimits {
        max_head: 1024,
        ..LIMITS
    };
    let (mut client, _served) = h2_client(limits).await;
    let (response, _upload) = client
        .send_request(connect(&"x".repeat(1024)), false)
        .unwrap();
    let response = timeout(SOON, response).await.unwrap().unwrap();
    assert_eq!(response.status(), 431);
}

#[tokio::test(start_paused = true)]
async fn an_h2_connection_closes_once_no_stream_is_open_for_its_idle_time() {
    let (mut client, served) = h2_client(LIMITS).await;
    let (response, mut upload) = client.send_request(connect("echo"), false).unwrap();
    let response = response.await.unwrap();
    sleep(LIMITS.idle * 2).await;
    assert!(!served.is_finished(), "an open stream keeps the connection");
    upload.send_data(Bytes::new(), true).unwrap();
    let mut body = response.into_body();
    while let Some(chunk) = body.data().await {
        assert!(chunk.unwrap().is_empty());
    }
    let since = tokio::time::Instant::now();
    timeout(LIMITS.idle * 2, served).await.unwrap().unwrap();
    let idle = since.elapsed();
    assert!(idle >= LIMITS.idle && idle < LIMITS.idle + SOON, "{idle:?}");
}

#[tokio::test]
async fn an_h3_request_head_over_the_limit_is_refused() {
    let limits = ConnectLimits {
        max_head: 1024,
        ..LIMITS
    };
    let h3 = h3_client(limits, &Authenticated::default(), answer).await;
    let (mut send, _recv) = h3.connection.open_bi().await.unwrap();
    // The start of a HEADERS frame of 4096 bytes, which h3's own client would not send.
    send.write_all(&[0x01, 0x50, 0x00]).await.unwrap();
    let stopped = timeout(SOON, send.stopped()).await.unwrap().unwrap();
    assert_eq!(stopped, Some(VarInt::from_u32(0x107)), "H3_EXCESSIVE_LOAD");
}

type H3Client = h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>;

struct H3 {
    client: H3Client,
    connection: quinn::Connection,
    _endpoints: (quinn::Endpoint, quinn::Endpoint),
}

async fn h3_client<F, A>(limits: ConnectLimits, authed: &Authenticated, on_request: F) -> H3
where
    F: Fn(Request<()>, Responder) -> A + Clone + Send + Sync + 'static,
    A: Future<Output = ()> + Send + 'static,
{
    let mut transport = quinn::TransportConfig::default();
    limit_transport(&mut transport, 16);
    let endpoints = quic::endpoints_with_transport(transport, quinn::TransportConfig::default());
    let (server, client) = endpoints.clone();
    let authed = authed.clone();
    tokio::spawn(async move {
        let connection = server.accept().await.unwrap().await.unwrap();
        serve_h3(connection, limits, &authed, &tasks(), on_request).await;
    });
    let connection = client
        .connect(endpoints.0.local_addr().unwrap(), "localhost")
        .unwrap()
        .await
        .unwrap();
    let quic = h3_quinn::Connection::new(connection.clone());
    let (mut driver, client) = h3::client::new(quic).await.unwrap();
    tokio::spawn(async move { std::future::poll_fn(|cx| driver.poll_close(cx)).await });
    H3 {
        client,
        connection,
        _endpoints: endpoints,
    }
}

fn remote_code(error: StreamError) -> Code {
    match error {
        StreamError::RemoteTerminate { code, .. } => code,
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn an_h3_refusal_arrives_whole_while_the_request_body_is_open() {
    let mut h3 = h3_client(LIMITS, &Authenticated::default(), answer).await;
    let mut stream = h3.client.send_request(connect("refuse")).await.unwrap();
    let response = timeout(SOON, stream.recv_response())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(response.status(), StatusCode::PROXY_AUTHENTICATION_REQUIRED);
    assert_eq!(
        names(response.headers()),
        [("content-length", "0"), ("date", "")]
    );
    assert!(
        stream.recv_data().await.unwrap().is_none(),
        "ends with a FIN"
    );
    let stopped = timeout(SOON, async {
        loop {
            if let Err(error) = stream.send_data(Bytes::from_static(b"more")).await {
                return remote_code(error);
            }
            sleep(Duration::from_millis(5)).await;
        }
    });
    assert_eq!(stopped.await.unwrap(), Code::H3_NO_ERROR);
}

#[tokio::test]
async fn an_h3_tunnel_answers_200_and_keeps_each_direction() {
    let mut h3 = h3_client(LIMITS, &Authenticated::default(), answer).await;
    let mut stream = h3.client.send_request(connect("echo")).await.unwrap();
    let response = timeout(SOON, stream.recv_response())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(names(response.headers()), [("padding", "~~"), ("date", "")]);
    stream.send_data(Bytes::from_static(b"ping")).await.unwrap();
    stream.finish().await.unwrap();
    let mut echoed = Vec::new();
    while let Some(mut chunk) = timeout(SOON, stream.recv_data()).await.unwrap().unwrap() {
        echoed.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
    }
    assert_eq!(echoed, b"ping");
}

#[tokio::test]
async fn an_h3_stream_given_up_is_cancelled_both_ways() {
    let mut h3 = h3_client(LIMITS, &Authenticated::default(), answer).await;
    for case in ["drop", "lose"] {
        let mut stream = h3.client.send_request(connect(case)).await.unwrap();
        // The reset may overtake the response.
        let read = timeout(SOON, async {
            stream.recv_response().await?;
            while stream.recv_data().await?.is_some() {}
            Ok(())
        });
        let read: Result<(), StreamError> = read.await.unwrap();
        let code = remote_code(read.expect_err(case));
        assert_eq!(code, Code::H3_REQUEST_CANCELLED, "{case}");
        let write = timeout(SOON, async {
            loop {
                if let Err(error) = stream.send_data(Bytes::from_static(b"more")).await {
                    return remote_code(error);
                }
                sleep(Duration::from_millis(5)).await;
            }
        });
        assert_eq!(write.await.unwrap(), Code::H3_REQUEST_CANCELLED, "{case}");
    }
}

const CHUNK: usize = 16 << 10;

/// Waits until `window` is used up but for the chunk each sender has under way, then checks
/// that nothing goes past it.
async fn fills(sent: &AtomicUsize, window: usize) {
    let full = async {
        while sent.load(Ordering::SeqCst) <= window - 4 * CHUNK {
            sleep(Duration::from_millis(5)).await;
        }
    };
    let filled = timeout(SOON, full).await;
    assert!(filled.is_ok(), "{sent:?} of {window}");
    sleep(Duration::from_millis(300)).await;
    let sent = sent.load(Ordering::SeqCst);
    assert!(sent <= window, "{sent} past {window}");
}

#[tokio::test]
async fn a_stranger_fills_the_first_window_and_a_marked_connection_the_larger() {
    let authed = Authenticated::default();
    let (tunnels, mut held) = mpsc::unbounded_channel();
    let keep = move |_: Request<()>, responder: Responder| {
        let tunnels = tunnels.clone();
        async move {
            let tunnel = responder.accept(HeaderMap::new()).await.unwrap();
            tunnels.send(tunnel).unwrap();
        }
    };
    let mut h3 = h3_client(LIMITS, &authed, keep).await;
    let sent = Arc::new(AtomicUsize::new(0));
    let mut unread = Vec::new();
    for _ in 0..3 {
        let mut stream = h3.client.send_request(connect("keep")).await.unwrap();
        stream.recv_response().await.unwrap();
        unread.push((stream, held.recv().await.unwrap()));
    }
    let mut tunnels = Vec::new();
    for (mut stream, tunnel) in unread {
        tunnels.push(tunnel);
        let sent = sent.clone();
        tokio::spawn(async move {
            while stream
                .send_data(Bytes::from_static(&[0; CHUNK]))
                .await
                .is_ok()
            {
                sent.fetch_add(CHUNK, Ordering::SeqCst);
            }
        });
    }
    fills(&sent, 3 << 20).await;
    authed.mark();
    authed.mark();
    fills(&sent, 15 << 20).await;
}

#[tokio::test]
async fn h3_requests_are_taken_one_at_a_time_until_the_connection_is_marked() {
    let authed = Authenticated::default();
    let (running, release) = (Arc::new(AtomicUsize::new(0)), Arc::new(Notify::new()));
    let hold = {
        let (running, release) = (running.clone(), release.clone());
        move |_: Request<()>, responder: Responder| {
            let (running, release) = (running.clone(), release.clone());
            async move {
                running.fetch_add(1, Ordering::SeqCst);
                release.notified().await;
                let _ = responder
                    .refuse(StatusCode::NOT_FOUND, HeaderMap::new())
                    .await;
            }
        }
    };
    let mut h3 = h3_client(LIMITS, &authed, hold).await;
    let mut streams = Vec::new();
    for _ in 0..3 {
        streams.push(h3.client.send_request(connect("hold")).await.unwrap());
    }
    let reaches = async |count| {
        while running.load(Ordering::SeqCst) < count {
            sleep(Duration::from_millis(5)).await;
        }
    };
    timeout(SOON, reaches(1)).await.unwrap();
    sleep(Duration::from_millis(300)).await;
    assert_eq!(running.load(Ordering::SeqCst), 1);

    authed.mark();
    release.notify_one();
    timeout(SOON, reaches(3)).await.unwrap();
}

#[tokio::test]
async fn an_h3_request_that_never_completes_is_given_up() {
    let mut h3 = h3_client(LIMITS, &Authenticated::default(), answer).await;
    let (mut stuck, mut answer) = h3.connection.open_bi().await.unwrap();
    // A HEADERS frame of 32 bytes, of which one arrives.
    stuck.write_all(&[0x01, 0x20, 0x00]).await.unwrap();
    sleep(Duration::from_millis(300)).await;
    let mut next = h3.client.send_request(connect("refuse")).await.unwrap();
    let waits = timeout(Duration::from_millis(300), next.recv_response()).await;
    assert!(waits.is_err(), "the stuck request holds the only place");

    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(15)).await;
    tokio::time::resume();
    let response = timeout(SOON, next.recv_response()).await.unwrap().unwrap();
    assert_eq!(response.status(), StatusCode::PROXY_AUTHENTICATION_REQUIRED);
    let ended = timeout(SOON, answer.read_to_end(1)).await.unwrap();
    assert!(ended.is_err() || ended.unwrap().is_empty());
}

#[tokio::test]
async fn an_h3_connection_closes_once_no_stream_is_open_for_its_idle_time() {
    let limits = ConnectLimits {
        idle: Duration::from_secs(3),
        ..LIMITS
    };
    let mut h3 = h3_client(limits, &Authenticated::default(), answer).await;
    let mut stream = h3.client.send_request(connect("echo")).await.unwrap();
    stream.recv_response().await.unwrap();
    tokio::time::pause();
    tokio::time::advance(limits.idle * 3).await;
    tokio::time::resume();
    sleep(Duration::from_millis(100)).await;
    assert!(h3.connection.close_reason().is_none(), "a tunnel keeps it");
    stream.finish().await.unwrap();
    assert!(stream.recv_data().await.unwrap().is_none());
    drop(stream);
    let closed = timeout(SOON, h3.connection.closed()).await.unwrap();
    let quinn::ConnectionError::ApplicationClosed(close) = closed else {
        panic!("{closed:?}");
    };
    assert_eq!(close.error_code, VarInt::from_u32(0x100));
}

#[tokio::test]
async fn waiting_for_authentication_ends_when_it_is_marked() {
    let authed = Authenticated::default();
    let waiting = tokio::spawn({
        let authed = authed.clone();
        async move { authed.wait().await }
    });
    tokio::task::yield_now().await;
    assert!(!waiting.is_finished() && !authed.is_marked());
    authed.mark();
    timeout(SOON, waiting).await.unwrap().unwrap();
}
