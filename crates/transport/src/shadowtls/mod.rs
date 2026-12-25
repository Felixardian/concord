mod conn;
mod frames;
mod hello;
mod server;
mod tap;

use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::Poll;

use concord_common::BoxStream;
use concord_common::sync::lock;
use concord_tls::{DecoyHandshake, TlsConnector, TlsOptions, TrustStore};
use rand::RngExt;
use tokio::io::{AsyncRead, ReadBuf};

use self::conn::{HMAC_SIZE, new_hmac, v2_conn, v3_conn};
pub use self::server::{
    Accepted, Dial, HandshakeTarget, ShadowTlsServer, ShadowTlsServerOptions, ShadowTlsUser,
    ShadowTlsVersion, WildcardSni,
};
use self::tap::{HashingRead, Lent, V3State, V3Tap};
use crate::http1::invalid;

pub const DEFAULT_ALPN: [&str; 2] = ["h2", "http/1.1"];
pub const WS_ALPN: [&str; 1] = ["http/1.1"];

const SESSION_ID_OFFSET: usize = 39;
const SESSION_ID_LEN: usize = 32;

#[derive(Clone, Debug)]
pub struct ShadowTlsOptions {
    pub password: String,
    /// 0 selects version 2, as mihomo does.
    pub version: u8,
    /// `server_name` is the decoy host and `alpn` defaults to [`DEFAULT_ALPN`].
    pub tls: TlsOptions,
}

enum Handshake {
    V1(TlsConnector),
    V2(DecoyHandshake),
    V3(DecoyHandshake),
}

pub struct ShadowTlsClient {
    password: String,
    handshake: Handshake,
}

impl ShadowTlsClient {
    pub fn new(options: ShadowTlsOptions, trust: Arc<TrustStore>) -> io::Result<Self> {
        let mut tls = options.tls;
        if tls.alpn.is_empty() {
            tls.alpn = DEFAULT_ALPN.iter().map(|alpn| (*alpn).to_owned()).collect();
        }
        // mihomo strips X25519MLKEM768 from v2's hello only; v2 does not work with it.
        let decoy = |hybrid| DecoyHandshake::new(&tls, trust.clone(), hybrid);
        let handshake = match options.version {
            1 => TlsConnector::tls12_only(tls, trust).map(Handshake::V1),
            0 | 2 => decoy(false).map(Handshake::V2),
            3 => decoy(true).map(Handshake::V3),
            version => {
                return Err(invalid(format!(
                    "shadow-tls: unknown protocol version: {version}"
                )));
            }
        }
        .map_err(io::Error::other)?;
        Ok(ShadowTlsClient {
            password: options.password,
            handshake,
        })
    }

    pub async fn connect(&self, io: BoxStream, target_host: &str) -> io::Result<BoxStream> {
        let lent = Lent::new(io);
        match &self.handshake {
            Handshake::V1(connector) => {
                let conn = connector
                    .connect(Box::new(lent.clone()), target_host)
                    .await?;
                drop(conn);
                lent.take()
            }
            Handshake::V2(decoy) => {
                let mac = Arc::new(Mutex::new(new_hmac(self.password.as_bytes())));
                let tap = HashingRead::new(lent.clone(), mac.clone());
                let (mut stream, _) = decoy
                    .run(Box::new(tap), target_host, &|_: &[u8]| random_session_id())
                    .await?;
                read_ready(&mut stream).await;
                drop(stream);
                let prefix = lock(&mac).prefix();
                Ok(v2_conn(lent.take()?, Some(prefix)))
            }
            Handshake::V3(decoy) => {
                let state = Arc::new(Mutex::new(V3State::default()));
                let tap = V3Tap::new(lent.clone(), &self.password, state.clone());
                let password = self.password.clone();
                let sealer = move |hello: &[u8]| seal_session_id(password.as_bytes(), hello);
                let (stream, _) = decoy.run(Box::new(tap), target_host, &sealer).await?;
                drop(stream);
                let (server_random, read_mac, authorized, leftover) = {
                    let state = lock(&state);
                    (
                        state.server_random,
                        state.read_mac.clone(),
                        state.authorized,
                        state.leftover,
                    )
                };
                if !authorized || leftover != 0 {
                    return Err(invalid("shadow-tls: traffic hijacked"));
                }
                let server_random =
                    server_random.ok_or_else(|| invalid("shadow-tls: no server random"))?;
                let mut add = new_hmac(self.password.as_bytes());
                add.update(&server_random);
                add.update(b"C");
                let mut verify = new_hmac(self.password.as_bytes());
                verify.update(&server_random);
                verify.update(b"S");
                Ok(v3_conn(lent.take()?, add, verify, read_mac))
            }
        }
    }
}

/// The server hashes every byte it wrote, session tickets included, and mihomo's own client
/// hashes whatever one socket read returned; a client that stops at the last record it parsed
/// would hash less than the server expects.
async fn read_ready(stream: &mut BoxStream) {
    let mut scratch = [0u8; 4096];
    std::future::poll_fn(|cx| {
        loop {
            let mut buf = ReadBuf::new(&mut scratch);
            match Pin::new(&mut *stream).poll_read(cx, &mut buf) {
                Poll::Ready(Ok(())) if !buf.filled().is_empty() => {}
                _ => return Poll::Ready(()),
            }
        }
    })
    .await;
}

fn random_session_id() -> io::Result<[u8; SESSION_ID_LEN]> {
    let mut id = [0u8; SESSION_ID_LEN];
    rand::rng().fill(&mut id);
    Ok(id)
}

fn seal_session_id(password: &[u8], hello: &[u8]) -> io::Result<[u8; SESSION_ID_LEN]> {
    let (Some(head), Some(tail)) = (
        hello.get(..SESSION_ID_OFFSET),
        hello.get(SESSION_ID_OFFSET + SESSION_ID_LEN..),
    ) else {
        return Err(invalid("shadow-tls: unexpected ClientHello length"));
    };
    let mut id = [0u8; SESSION_ID_LEN];
    let (random, zeros) = id.split_at_mut(SESSION_ID_LEN - HMAC_SIZE);
    rand::rng().fill(random);
    zeros.fill(0);
    let mut mac = new_hmac(password);
    mac.update(head);
    mac.update(random);
    mac.update(zeros);
    mac.update(tail);
    zeros.copy_from_slice(&mac.tag());
    Ok(id)
}
