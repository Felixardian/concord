use std::convert::identity;
use std::io;
use std::sync::Arc;

use concord_common::serve::HANDSHAKE_TIMEOUT;
use concord_common::{BoxStream, Tasks};
use futures_util::future::BoxFuture;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::time::timeout;

use super::padding::padding_conn;
use super::smux::{SmuxSession, SmuxStream};
use super::wire::{MuxStreamRequest, read_stream_request, server_stream};
use super::yamux::YamuxSession;
use super::{MuxProtocol, h2mux};
use crate::http1::invalid;

pub type OnMuxStream =
    Arc<dyn Fn(MuxStreamRequest, BoxStream) -> BoxFuture<'static, ()> + Send + Sync>;

/// Serves one sing-mux session, as sing-mux's `Service.NewConnection` (`server.go:52-85`):
/// reads the client's session request, parses each stream's request header under
/// `HANDSHAKE_TIMEOUT`, and hands the claimed stream to `on_stream`, answering with the
/// success status before its first byte. `padding` refuses a client that does not pad.
/// Returns once the session ends; a stream it had taken by then goes on by itself.
pub async fn serve_session(
    mut conn: BoxStream,
    padding: bool,
    tasks: &Tasks,
    on_stream: OnMuxStream,
) -> io::Result<()> {
    let (protocol, padded) = read_request(&mut conn).await?;
    if padded {
        conn = padding_conn(conn);
    } else if padding {
        return Err(invalid("non-padded connection rejected"));
    }
    match MuxProtocol::from_id(protocol) {
        Some(MuxProtocol::Smux) => {
            let (_session, mut accepted) = SmuxSession::server(conn, tasks);
            while let Some(stream) = accepted.recv().await {
                claim_stream(stream, SmuxStream::claim, tasks, &on_stream);
            }
        }
        Some(MuxProtocol::Yamux) => {
            let (session, mut accepted) = YamuxSession::server(conn, tasks);
            while let Some(stream) = accepted.recv().await {
                claim_stream(stream, identity, tasks, &on_stream);
            }
            drop(accepted);
            session.shutdown().await;
        }
        Some(MuxProtocol::H2Mux) => {
            h2mux::serve(conn, &|stream| {
                claim_stream(stream, identity, tasks, &on_stream);
            })
            .await;
        }
        None => return Err(invalid(format!("unexpected protocol {protocol}"))),
    }
    Ok(())
}

fn claim_stream<S, F>(mut stream: S, finish: F, tasks: &Tasks, on_stream: &OnMuxStream)
where
    S: AsyncRead + Unpin + Send + 'static,
    F: FnOnce(S) -> BoxStream + Send + 'static,
{
    let on_stream = Arc::clone(on_stream);
    tasks.spawn(async move {
        let Ok(Ok(request)) = timeout(HANDSHAKE_TIMEOUT, read_stream_request(&mut stream)).await
        else {
            return;
        };
        on_stream(request, server_stream(finish(stream))).await;
    });
}

/// `ReadRequest` (`protocol.go:38-73`): the version, the protocol and, from version 1,
/// whether the client pads, with the padding it sent first.
async fn read_request(conn: &mut BoxStream) -> io::Result<(u8, bool)> {
    let version = conn.read_u8().await?;
    if version > 1 {
        return Err(invalid(format!("unsupported version: {version}")));
    }
    let protocol = conn.read_u8().await?;
    if version == 0 || conn.read_u8().await? == 0 {
        return Ok((protocol, false));
    }
    let skip = conn.read_u16().await?;
    let skipped = tokio::io::copy(
        &mut (&mut *conn).take(u64::from(skip)),
        &mut tokio::io::sink(),
    )
    .await?;
    if skipped < u64::from(skip) {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    Ok((protocol, true))
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::time::Duration;

    use concord_common::Address;
    use concord_common::sync::lock;
    use tokio::io::{AsyncWriteExt, DuplexStream, duplex};
    use tokio::sync::mpsc;
    use tokio_util::sync::CancellationToken;
    use tokio_util::task::TaskTracker;

    use super::super::{MuxDialFn, SingMuxClient, SingMuxOptions};
    use super::*;

    const PIPE: usize = 1 << 20;
    const SENT: &[u8] = &[7; 32 * 1024];

    fn owner() -> (Tasks, TaskTracker, CancellationToken) {
        let (tracker, stop) = (TaskTracker::new(), CancellationToken::new());
        (Tasks::current(tracker.clone(), stop.clone()), tracker, stop)
    }

    fn client(protocol: MuxProtocol, tasks: Tasks) -> (Arc<SingMuxClient>, DuplexStream) {
        let (near, far) = duplex(PIPE);
        let near = Arc::new(Mutex::new(Some(near)));
        let dial: MuxDialFn = Arc::new(move |_| {
            let near = lock(&near).take();
            Box::pin(async move {
                let near = near.ok_or(io::ErrorKind::ConnectionRefused)?;
                Ok(Box::new(near) as BoxStream)
            })
        });
        let options = SingMuxOptions {
            protocol,
            max_connections: 1,
            ..SingMuxOptions::default()
        };
        (SingMuxClient::with_windows(options, dial, tasks, None), far)
    }

    /// Every byte of a client that opened a stream, sent on it and closed its connection.
    async fn a_finished_client(protocol: MuxProtocol) -> Vec<u8> {
        let (client, mut far) = client(protocol, owner().0);
        client.idle().keep(false);
        let target = Address::new("example.com", 443);
        let mut stream = client
            .connect_tcp(&target, &Default::default())
            .await
            .unwrap();
        stream.write_all(SENT).await.unwrap();
        stream.shutdown().await.unwrap();
        drop(stream);
        let mut sent = Vec::new();
        timeout(Duration::from_secs(5), far.read_to_end(&mut sent))
            .await
            .expect("the client kept its connection")
            .unwrap();
        sent
    }

    async fn a_closed_session_still_delivers(protocol: MuxProtocol) {
        delivers(&[], &a_finished_client(protocol).await).await;
    }

    /// Serves a client whose `early` bytes come first and the `rest` together with its close.
    async fn delivers(early: &[u8], rest: &[u8]) {
        let (mut near, far) = duplex(PIPE);
        near.write_all(early).await.unwrap();
        let (tasks, ..) = owner();
        let (read, mut reads) = mpsc::unbounded_channel();
        let on_stream: OnMuxStream = Arc::new(move |_, mut stream| {
            let read = read.clone();
            Box::pin(async move {
                // A real one dials its target first.
                tokio::time::sleep(Duration::from_millis(10)).await;
                let mut data = Vec::new();
                let end = stream.read_to_end(&mut data).await;
                let _ = read.send((data, end.map_err(|err| err.kind())));
            })
        });
        let late = async {
            if !early.is_empty() {
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
            near.write_all(rest).await.unwrap();
            near.shutdown().await.unwrap();
        };
        let served = serve_session(Box::new(far), false, &tasks, on_stream);
        let _ = tokio::join!(late, served);
        let (data, end) = timeout(Duration::from_secs(5), reads.recv())
            .await
            .expect("the stream was never handed on")
            .expect("the stream was dropped");
        assert_eq!(data.len(), SENT.len());
        assert_eq!(end, Ok(SENT.len()));
    }

    #[tokio::test]
    async fn smux_streams_outlive_their_session() {
        a_closed_session_still_delivers(MuxProtocol::Smux).await;
    }

    #[tokio::test]
    async fn yamux_streams_outlive_their_session() {
        a_closed_session_still_delivers(MuxProtocol::Yamux).await;
    }

    #[tokio::test]
    async fn h2mux_streams_outlive_their_session() {
        a_closed_session_still_delivers(MuxProtocol::H2Mux).await;
    }

    /// Where the HEADERS of the first request in an HTTP/2 client's bytes end.
    fn past_headers(sent: &[u8]) -> usize {
        let magic = b"SM\r\n\r\n";
        let mut at = sent.windows(6).position(|w| w == magic).unwrap() + 6;
        loop {
            let len = usize::from(u16::from_be_bytes([sent[at + 1], sent[at + 2]]));
            let kind = sent[at + 3];
            at += 9 + len;
            if kind == 1 {
                return at;
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn an_h2mux_stream_already_taken_outlives_its_session() {
        let sent = a_finished_client(MuxProtocol::H2Mux).await;
        let (early, rest) = sent.split_at(past_headers(&sent));
        delivers(early, rest).await;
    }

    /// A served session with one stream that has named half its target.
    async fn half_named(protocol: MuxProtocol) -> (Box<dyn Send>, TaskTracker, CancellationToken) {
        let (client, far) = client(protocol, owner().0);
        let (tasks, tracker, stop) = owner();
        let on_stream: OnMuxStream = Arc::new(|_, _| panic!("half a target was served"));
        let owner = tasks.clone();
        tasks.spawn(async move {
            let _ = serve_session(Box::new(far), false, &owner, on_stream).await;
        });
        let session = client
            .new_session(&Default::default(), Arc::default(), None)
            .await
            .unwrap();
        let mut stream = session.open().await.unwrap();
        stream.write_all(&[0, 0, 1, 127]).await.unwrap();
        stream.flush().await.unwrap();
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(tracker.len() > 1, "{protocol:?}");
        tracker.close();
        (Box::new((stream, session)), tracker, stop)
    }

    const PROTOCOLS: [MuxProtocol; 3] = [MuxProtocol::Smux, MuxProtocol::Yamux, MuxProtocol::H2Mux];

    #[tokio::test(start_paused = true)]
    async fn half_a_target_does_not_wait_out_its_time_once_the_session_ends() {
        for protocol in PROTOCOLS {
            let (session, tracker, _stop) = half_named(protocol).await;
            drop(session);
            let ended = timeout(HANDSHAKE_TIMEOUT / 4, tracker.wait()).await;
            assert!(ended.is_ok(), "{protocol:?}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn stopping_the_listener_ends_streams_at_once() {
        for protocol in PROTOCOLS {
            let (_session, tracker, stop) = half_named(protocol).await;
            stop.cancel();
            let ended = timeout(Duration::from_millis(1), tracker.wait()).await;
            assert!(ended.is_ok(), "{protocol:?}");
        }
    }
}
