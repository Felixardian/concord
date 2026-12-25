use std::task::{Context, Poll};

use bytes::Bytes;
use h3::error::{Code, StreamError};
use h3::server::RequestStream;
use http::Response;

use super::{H3Upload, Receive, Transmit, h3_io_error, whole};

pub(crate) type ServerSend = RequestStream<h3_quinn::SendStream<Bytes>, Bytes>;

/// The body of a request. Dropped before its end, it is cancelled: quinn alone would stop it
/// with code 0, which HTTP/3 does not define.
pub(crate) struct ServerRecv(pub(crate) RequestStream<h3_quinn::RecvStream, Bytes>);

impl Receive for ServerRecv {
    fn poll_data(&mut self, cx: &mut Context<'_>) -> Poll<Result<Option<Bytes>, StreamError>> {
        self.0.poll_recv_data(cx).map_ok(whole)
    }

    fn stop_sending(&mut self, code: Code) {
        self.0.stop_sending(code);
    }
}

impl Drop for ServerRecv {
    fn drop(&mut self) {
        self.0.stop_sending(Code::H3_REQUEST_CANCELLED);
    }
}

impl Transmit for ServerSend {
    async fn send(&mut self, body: Bytes) -> Result<(), StreamError> {
        self.send_data(body).await
    }

    async fn end(&mut self) -> Result<(), StreamError> {
        self.finish().await
    }

    fn reset(&mut self, code: Code) {
        self.stop_stream(code);
    }
}

impl H3Upload<ServerSend> {
    pub(crate) async fn respond(&mut self, response: Response<()>) -> std::io::Result<()> {
        let sent = self.stream.send_response(response).await;
        sent.map_err(h3_io_error)
    }
}
