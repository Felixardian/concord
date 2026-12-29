mod io;

use std::io as stdio;
use std::sync::Arc;

use ::h3::error::StreamError;
use bytes::Bytes;
use concord_common::session_slot::SessionSlot;
use futures_util::future::BoxFuture;
use tokio::io::AsyncReadExt;

use crate::h3io::{BidiStream, H3Conn, H3Upload, H3Writer, h3_io_error as error};

use super::BoxRead;
use super::request::Built;
use super::transport::Pending;

pub type QuicDialFn = Arc<
    dyn Fn() -> BoxFuture<'static, stdio::Result<(quinn::Connection, Arc<dyn Send + Sync>)>>
        + Send
        + Sync,
>;

struct Session(H3Conn);

impl Drop for Session {
    fn drop(&mut self) {
        self.0.close();
    }
}

pub(crate) struct H3Transport {
    dial: QuicDialFn,
    tasks: concord_common::Tasks,
    session: SessionSlot<Session>,
}

impl H3Transport {
    pub(super) fn new(dial: QuicDialFn, tasks: concord_common::Tasks) -> Self {
        Self {
            dial,
            tasks,
            session: SessionSlot::default(),
        }
    }

    async fn establish(&self, scope: &crate::DialScope) -> stdio::Result<Arc<Session>> {
        let (conn, guard) = scope.scoped((self.dial)()).await?;
        let made = ::h3::client::builder()
            .send_grease(false)
            .build(h3_quinn::Connection::new(conn.clone()))
            .await
            .map_err(error)?;
        let h3 = H3Conn::spawn(conn, made, guard, &self.tasks);
        Ok(Arc::new(Session(h3)))
    }

    /// The connection a request goes out on, and how sending it there went.
    async fn send(
        &self,
        request: http::Request<()>,
        scope: &crate::DialScope,
    ) -> stdio::Result<(Arc<Session>, Result<BidiStream, StreamError>)> {
        let session = self
            .session
            .offer_unless(
                scope.is_barred(),
                |session| session.0.takes_streams(),
                self.establish(scope),
                drop,
            )
            .await?;
        let sent = session.0.send(request).await;
        if sent.is_err() {
            self.session.forget(&session);
        }
        Ok((session, sent))
    }

    async fn request(
        &self,
        req: &Built,
        scope: &crate::DialScope,
    ) -> stdio::Result<(BidiStream, Arc<Session>)> {
        let mut request = http::Request::builder()
            .method(req.method.as_str())
            .version(http::Version::HTTP_3)
            .uri(format!("https://{}{}", req.host, req.path_and_query()));
        for (key, value) in req.headers.iter() {
            if !key.eq_ignore_ascii_case("host") {
                request = request.header(key, value);
            }
        }
        let request = request.body(()).map_err(error)?;
        let (mut session, mut sent) = self.send(request.clone(), scope).await?;
        if matches!(
            sent,
            Err(StreamError::RemoteClosing { .. } | StreamError::ConnectionError { .. })
        ) {
            (session, sent) = self.send(request, scope).await?;
        }
        Ok((sent.map_err(error)?, session))
    }

    fn response(mut recv: crate::h3io::RecvStream, session: Arc<Session>) -> Pending {
        Box::pin(async move {
            let response = recv.recv_response().await.map_err(error)?;
            let status = response.status().as_u16();
            Ok((status, Box::new(io::Reader::new(recv, session)) as BoxRead))
        })
    }

    pub(super) async fn fixed(
        &self,
        req: &Built,
        body: Vec<u8>,
        scope: &crate::DialScope,
    ) -> stdio::Result<u16> {
        let (stream, session) = self.request(req, scope).await?;
        let (send, recv) = stream.split();
        let mut upload = H3Upload::new(send);
        if !body.is_empty() {
            upload.send(Bytes::from(body)).await?;
        }
        upload.finish().await?;
        let (status, mut reader) = Self::response(recv, session).await?;
        let mut sink = [0; 1024];
        while reader.read(&mut sink).await? > 0 {}
        Ok(status)
    }

    pub(super) async fn download(
        &self,
        req: &Built,
        scope: &crate::DialScope,
    ) -> stdio::Result<Pending> {
        let (stream, session) = self.request(req, scope).await?;
        let (send, recv) = stream.split();
        H3Upload::new(send).finish().await?;
        Ok(Self::response(recv, session))
    }

    pub(super) async fn stream(
        &self,
        req: &Built,
        scope: &crate::DialScope,
    ) -> stdio::Result<(super::Upload, Pending)> {
        let (stream, session) = self.request(req, scope).await?;
        let (send, recv) = stream.split();
        Ok((
            super::Upload::Other(Box::new(H3Writer::new(send, session.clone()))),
            Self::response(recv, session),
        ))
    }

    pub(super) fn close(&self) {
        if let Some(session) = self.session.reset() {
            session.0.close();
        }
    }
}

#[cfg(test)]
mod tests;
