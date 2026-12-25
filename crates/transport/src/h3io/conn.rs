use bytes::Bytes;
use concord_common::Tasks;
use h3::error::{Code, StreamError};
use http::Request;
use quinn::VarInt;
use tokio::task::JoinHandle;

type Requests = h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>;
type Driver = h3::client::Connection<h3_quinn::Connection, Bytes>;
pub type BidiStream = h3::client::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>;

pub const H3_NO_ERROR: VarInt = VarInt::from_u32(Code::H3_NO_ERROR.value() as u32);

/// A client connection and whether it still takes streams. Dropping it stops its driver.
pub struct H3Conn {
    pub conn: quinn::Connection,
    requests: Requests,
    driver: JoinHandle<()>,
}

impl Drop for H3Conn {
    fn drop(&mut self) {
        self.driver.abort();
    }
}

impl H3Conn {
    /// `guard` is dropped once the connection ends, though an idle node still holds this.
    pub fn spawn(
        conn: quinn::Connection,
        (mut driver, requests): (Driver, Requests),
        guard: impl Send + 'static,
        tasks: &Tasks,
    ) -> Self {
        let driver = tasks.spawn(async move {
            let _guard = guard;
            let _ = driver.wait_idle().await;
        });
        H3Conn {
            conn,
            requests,
            driver,
        }
    }

    pub fn close(&self) {
        self.conn.close(H3_NO_ERROR, b"");
    }

    pub fn is_closed(&self) -> bool {
        self.conn.close_reason().is_some()
    }

    /// Whether a new request may go out here, which a GOAWAY rules out.
    pub fn takes_streams(&self) -> bool {
        !self.is_closed() && !self.requests.peer_going_away()
    }

    pub async fn send(&self, request: Request<()>) -> Result<BidiStream, StreamError> {
        self.requests.clone().send_request(request).await
    }
}
