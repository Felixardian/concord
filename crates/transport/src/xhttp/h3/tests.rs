use super::*;
use bytes::Buf;
use concord_test_support::Watched;
use futures_util::FutureExt;
use std::time::Duration;
use tokio::sync::oneshot::error::TryRecvError;

#[path = "../../../tests/support/quic.rs"]
mod quic;

#[tokio::test]
async fn xhttp_h3_fixed_body_cancellation_resets_a_blocked_send() {
    let mut server_transport = quinn::TransportConfig::default();
    server_transport.stream_receive_window(1024u32.into());
    let mut client_transport = quinn::TransportConfig::default();
    client_transport.send_window(1024);
    let (endpoint, client) = quic::endpoints_with_transport(server_transport, client_transport);
    let remote = endpoint.local_addr().unwrap();
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    let (read_tx, read_rx) = tokio::sync::oneshot::channel();
    let peer = tokio::spawn(async move {
        let conn = endpoint.accept().await.unwrap().await.unwrap();
        let mut http = ::h3::server::Connection::<_, Bytes>::new(h3_quinn::Connection::new(conn))
            .await
            .unwrap();
        let request = http.accept().await.unwrap().unwrap();
        let (_, mut stream) = request.resolve_request().await.unwrap();
        ready_tx.send(()).unwrap();
        read_rx.await.unwrap();
        loop {
            match stream.recv_data().await {
                Ok(Some(_)) => {}
                Err(::h3::error::StreamError::RemoteTerminate { code, .. }) => {
                    assert_eq!(code, ::h3::error::Code::H3_REQUEST_CANCELLED);
                    break;
                }
                Ok(None) => panic!("truncated POST ended with FIN"),
                Err(err) => panic!("unexpected stream error: {err}"),
            }
        }
    });
    let dial: QuicDialFn = Arc::new(move || {
        let client = client.clone();
        Box::pin(async move {
            let conn = client.connect(remote, "localhost").unwrap().await.unwrap();
            Ok((conn, Arc::new(client) as Arc<dyn Send + Sync>))
        })
    });
    let transport = H3Transport::new(
        dial,
        concord_common::Tasks::current(Default::default(), Default::default()),
    );
    let request = Built::test_new(
        "POST",
        "localhost",
        "/packet/0",
        crate::http1::HeaderMap::default(),
    );
    let scope = crate::DialScope::default();
    let mut fixed = Box::pin(transport.fixed(&request, vec![0x42; 32 * 1024], &scope));
    tokio::select! {
        result = &mut fixed => panic!("body unexpectedly completed: {result:?}"),
        _ = ready_rx => {},
    }
    assert!(fixed.as_mut().now_or_never().is_none());
    drop(fixed);
    read_tx.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(10), peer)
        .await
        .unwrap()
        .unwrap();
    transport.close();
}

/// The peer's window is far smaller than the DATA frame, so quinn takes it in parts.
#[tokio::test]
async fn an_h3_body_is_sent_from_its_own_memory_and_let_go_afterwards() {
    let limit = Duration::from_secs(10);
    for stopped in [false, true] {
        let mut server_transport = quinn::TransportConfig::default();
        server_transport.stream_receive_window(1024u32.into());
        let (endpoint, client) =
            quic::endpoints_with_transport(server_transport, quinn::TransportConfig::default());
        let remote = endpoint.local_addr().unwrap();
        let (resume_tx, resume_rx) = tokio::sync::oneshot::channel::<()>();
        let peer = tokio::spawn(async move {
            let conn = endpoint.accept().await.unwrap().await.unwrap();
            let mut http =
                ::h3::server::Connection::<_, Bytes>::new(h3_quinn::Connection::new(conn))
                    .await
                    .unwrap();
            let request = http.accept().await.unwrap().unwrap();
            let (_, mut stream) = request.resolve_request().await.unwrap();
            resume_rx.await.unwrap();
            let mut got = Vec::new();
            if stopped {
                stream.stop_sending(::h3::error::Code::H3_REQUEST_REJECTED);
            } else {
                while let Some(mut data) = stream.recv_data().await.unwrap() {
                    got.extend_from_slice(&data.copy_to_bytes(data.remaining()));
                }
            }
            (got, stream, http, endpoint)
        });

        let conn = client.connect(remote, "localhost").unwrap().await.unwrap();
        let (mut driver, mut requests) = ::h3::client::new(h3_quinn::Connection::new(conn))
            .await
            .unwrap();
        let driver =
            tokio::spawn(async move { std::future::poll_fn(|cx| driver.poll_close(cx)).await });
        let request = http::Request::post("https://localhost/up")
            .body(())
            .unwrap();
        let mut stream = requests.send_request(request).await.unwrap();

        let payload: Vec<u8> = (0..16 * 1024).map(|n| (n % 251) as u8).collect();
        let (body, mut released) = Watched::new(payload.clone());
        let mut send = Box::pin(stream.send_data(Bytes::from_owner(body)));
        assert!(send.as_mut().now_or_never().is_none());
        resume_tx.send(()).unwrap();
        let sent = tokio::time::timeout(limit, send)
            .await
            .expect("the peer's answer did not wake the send");
        if stopped {
            assert!(sent.is_err());
        } else {
            sent.unwrap();
            // Nothing else has run since the last part was taken, so it is not acknowledged yet.
            assert_eq!(released.try_recv(), Err(TryRecvError::Empty), "copied");
            stream.finish().await.unwrap();
        }
        let (got, ..) = tokio::time::timeout(limit, peer).await.unwrap().unwrap();
        if !stopped {
            assert_eq!(got, payload);
        }
        drop(stream);
        tokio::time::timeout(limit, released)
            .await
            .expect("the body outlived its stream")
            .unwrap_err();
        driver.abort();
    }
}
