use std::io;
use std::sync::Arc;
use std::time::Duration;

use ::h3::error::{Code, StreamError};
use concord_common::{BoxStream, DialCx};
use concord_config::proxy::NaiveOpts;
use concord_quic::{BbrProfile, ObfsSpec, Transport, bbr_factory, bbr_window};
use concord_transport::h2io::ResponseCheck;
use concord_transport::h3io::{
    H3Body, H3Conn, H3Response, H3Writer, RecvStream, SendStream, h3_io_error,
};
use http::Request;
use quinn::congestion::ControllerFactory;

use super::conn;
use crate::ctx::{BuildCtx, BuildError};
use crate::node::Egress;
use crate::quic::{LinkTransport, QuicLink, node_crypto};

const STREAM_WINDOW: u64 = 6 * 1024 * 1024;
const SESSION_WINDOW: u64 = 15 * 1024 * 1024;
const KEEP_ALIVE: Duration = Duration::from_secs(15);
const MAX_FIELD_SECTION: u64 = 256 * 1024;
const DATAGRAM_FRAME: u64 = 65536;
/// The Priority Field Value naiveproxy sends for each CONNECT: default urgency, incremental.
const CONNECT_PRIORITY: &[u8] = b"i";
const ALPN: &str = "h3";

pub(super) fn link(
    opts: &NaiveOpts,
    egress: Egress,
    ctx: &BuildCtx,
) -> Result<QuicLink, BuildError> {
    let (server_name, crypto) = node_crypto(&opts.tls, &opts.server, ALPN, ctx)?;
    Ok(QuicLink {
        egress,
        server: concord_common::Address::new(&opts.server, opts.port),
        server_name: Some(server_name),
        crypto,
        transport: LinkTransport::Fixed(transport(opts, ctx.quic_windows)?),
        obfs: ObfsSpec::None,
        hop: None,
        tasks: ctx.tasks.clone(),
    })
}

/// cronet-go's QUIC windows and congestion control (`naive_client.go:399-408`); Cubic when unset,
/// as Chromium builds it.
fn transport(
    opts: &NaiveOpts,
    limit: Option<concord_common::QuicWindowLimit>,
) -> Result<Arc<quinn::TransportConfig>, BuildError> {
    let congestion: Option<Arc<dyn ControllerFactory + Send + Sync>> =
        match opts.quic_congestion_control.as_str() {
            "" | "cubic" => None,
            "reno" => Some(Arc::new(concord_quic::new_reno(
                concord_quic::INITIAL_PACKET_SIZE,
            ))),
            "bbr" => Some(bbr_factory(BbrProfile::Standard, bbr_window(0))),
            other => {
                return Err(BuildError::invalid(format!(
                    "unknown quic congestion control: {other}"
                )));
            }
        };
    Ok(Transport {
        stream_window: concord_quic::or_default(opts.stream_receive_window, STREAM_WINDOW),
        conn_window: concord_quic::or_default(opts.quic_session_receive_window, SESSION_WINDOW),
        peer_bounded_send: false,
        idle: concord_quic::MAX_IDLE,
        keep_alive: Some(KEEP_ALIVE),
        datagram_frame: DATAGRAM_FRAME,
        streams: None,
        mtu_discovery: true,
        congestion,
        limit,
    }
    .build())
}

pub(super) struct Session {
    h3: H3Conn,
}

pub(super) struct Opened {
    send: SendStream,
    recv: RecvStream,
    session: Arc<Session>,
}

/// A stream the server never processed (RFC 9114 §5.2, §8.1) may go again.
fn refused(err: StreamError) -> io::Error {
    let again = match &err {
        StreamError::RemoteClosing { .. } => true,
        StreamError::RemoteTerminate { code, .. } => *code == Code::H3_REQUEST_REJECTED,
        _ => false,
    };
    let err = h3_io_error(err);
    if again { conn::unprocessed(err) } else { err }
}

impl Session {
    pub(super) async fn connect(link: &QuicLink, cx: &DialCx<'_>) -> io::Result<Arc<Session>> {
        let quic = link.connect(cx).await?;
        let made = ::h3::client::builder()
            .max_field_section_size(MAX_FIELD_SECTION)
            .omit_zero_settings(true)
            .enable_datagram(true)
            .open_qpack_streams(false)
            .grease_control_only(true)
            .priority_update(Some(CONNECT_PRIORITY))
            .build(h3_quinn::Connection::new(quic.conn.clone()))
            .await
            .map_err(h3_io_error)?;
        Ok(Arc::new(Session {
            h3: H3Conn::spawn(quic.conn.clone(), made, quic, &link.tasks),
        }))
    }

    pub(super) fn usable(&self) -> bool {
        self.h3.takes_streams()
    }

    pub(super) fn close(&self) {
        self.h3
            .conn
            .close(quinn::VarInt::from_u32(0), b"network changed");
    }

    pub(super) async fn open(self: &Arc<Self>, request: Request<()>) -> io::Result<Opened> {
        let stream = self.h3.send(request).await.map_err(refused)?;
        let (send, recv) = stream.split();
        Ok(Opened {
            send,
            recv,
            session: self.clone(),
        })
    }
}

impl Opened {
    pub(super) fn early(self, check: ResponseCheck) -> BoxStream {
        let writer = H3Writer::new(self.send, self.session.clone());
        Box::new(
            H3Body::new(H3Response::new(self.recv, check, self.session), writer)
                .without_half_close(),
        )
    }

    pub(super) async fn answered(
        mut self,
        check: impl FnOnce(&http::response::Parts) -> io::Result<()>,
    ) -> io::Result<BoxStream> {
        let response = self.recv.recv_response().await.map_err(refused)?;
        check(&response.into_parts().0)?;
        let writer = H3Writer::new(self.send, self.session.clone());
        Ok(Box::new(
            H3Body::new(H3Response::answered(self.recv, self.session), writer).without_half_close(),
        ))
    }
}
