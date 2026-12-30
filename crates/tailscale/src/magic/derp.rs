//! The frames of the relay (DERP) protocol: a type byte, a big-endian length and a body.

use std::io;

use crypto_box::aead::Aead as _;
use crypto_box::{Nonce, PublicKey, SalsaBox};
use serde::Deserialize;
use tokio::io::{AsyncBufRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use ts_keys::NodePublicKey;
use ts_packet::PacketMut;

/// `derp.MaxPacketSize`.
pub(super) const MAX_PACKET: usize = 64 << 10;
/// What `derp.Client.recvTimeout` takes of any frame.
const MAX_FRAME: u32 = 1 << 20;
/// What `derp.Client.recvServerKey` takes of the greeting.
const MAX_GREETING: u32 = 1 << 10;
/// Only logged; as much as `derphttp` keeps of an error's body.
const MAX_HEALTH_TEXT: u32 = 1 << 10;

/// `derp.Magic`.
const MAGIC: [u8; 8] = *b"DERP\xf0\x9f\x94\x91";
/// `derp.ClientInfo` as Go encodes it, at `derp.ProtocolVersion` 2.
const CLIENT_INFO_JSON: &[u8] = br#"{"version":2,"CanAckPings":true}"#;
const KEY_BYTES: u32 = 32;
const NONCE_BYTES: usize = 24;
const PING_BYTES: u32 = 8;

const SERVER_KEY: u8 = 0x01;
const CLIENT_INFO: u8 = 0x02;
const SERVER_INFO: u8 = 0x03;
pub(super) const SEND_PACKET: u8 = 0x04;
const RECV_PACKET: u8 = 0x05;
pub(super) const NOTE_PREFERRED: u8 = 0x07;
const PEER_GONE: u8 = 0x08;
const PING: u8 = 0x12;
pub(super) const PONG: u8 = 0x13;
const HEALTH: u8 = 0x14;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct SendLimit {
    pub(super) per_second: u64,
    pub(super) burst: u64,
}

pub(super) enum Frame {
    Packet(NodePublicKey, PacketMut),
    PeerGone(NodePublicKey),
    Ping([u8; 8]),
    ServerInfo(Option<SendLimit>),
    Health(Vec<u8>),
    Other,
}

fn invalid(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("relay {what}"))
}

async fn header<R: AsyncBufRead + Unpin>(io: &mut R) -> io::Result<(u8, u32)> {
    let kind = io.read_u8().await?;
    Ok((kind, io.read_u32().await?))
}

async fn array<const N: usize, R: AsyncBufRead + Unpin>(io: &mut R) -> io::Result<[u8; N]> {
    let mut bytes = [0; N];
    io.read_exact(&mut bytes).await?;
    Ok(bytes)
}

async fn bytes<R: AsyncBufRead + Unpin>(io: &mut R, len: u32) -> io::Result<Vec<u8>> {
    let mut bytes = vec![0; len as usize];
    io.read_exact(&mut bytes).await?;
    Ok(bytes)
}

async fn skip<R: AsyncBufRead + Unpin>(io: &mut R, len: u32) -> io::Result<()> {
    let len = u64::from(len);
    let mut rest = (&mut *io).take(len);
    if tokio::io::copy_buf(&mut rest, &mut tokio::io::sink()).await? < len {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    Ok(())
}

pub(super) async fn read_server_key<R: AsyncBufRead + Unpin>(io: &mut R) -> io::Result<PublicKey> {
    let (kind, len) = header(io).await?;
    let least = MAGIC.len() as u32 + KEY_BYTES;
    if kind != SERVER_KEY || !(least..=MAX_GREETING).contains(&len) {
        return Err(invalid("sent no greeting"));
    }
    if array::<8, _>(io).await? != MAGIC {
        return Err(invalid("sent no greeting"));
    }
    let key = array::<32, _>(io).await?;
    skip(io, len - least).await?;
    Ok(PublicKey::from(key))
}

/// Reads one frame. Not cancel-safe. `seal` is between this node and the server.
pub(super) async fn read<R: AsyncBufRead + Unpin>(
    io: &mut R,
    seal: &SalsaBox,
) -> io::Result<Frame> {
    let (kind, mut len) = header(io).await?;
    if len > MAX_FRAME {
        return Err(invalid("frame is too long"));
    }
    let frame = match kind {
        RECV_PACKET if len >= KEY_BYTES && (len - KEY_BYTES) as usize <= MAX_PACKET => {
            let from = NodePublicKey::from_bytes(array(io).await?);
            // Its own allocation, of its own size: the queues behind this count lengths.
            let mut packet = PacketMut::new((len - KEY_BYTES) as usize);
            io.read_exact(packet.as_mut()).await?;
            return Ok(Frame::Packet(from, packet));
        }
        PEER_GONE if len >= KEY_BYTES => {
            len -= KEY_BYTES;
            Frame::PeerGone(NodePublicKey::from_bytes(array(io).await?))
        }
        PING if len >= PING_BYTES => {
            len -= PING_BYTES;
            Frame::Ping(array(io).await?)
        }
        SERVER_INFO => {
            let body = bytes(io, len).await?;
            return Ok(Frame::ServerInfo(open_server_info(&body, seal)?));
        }
        HEALTH => {
            let text = len.min(MAX_HEALTH_TEXT);
            len -= text;
            Frame::Health(bytes(io, text).await?)
        }
        _ => Frame::Other,
    };
    skip(io, len).await?;
    Ok(frame)
}

fn open_server_info(body: &[u8], seal: &SalsaBox) -> io::Result<Option<SendLimit>> {
    #[derive(Default, Deserialize)]
    #[serde(default, rename_all = "PascalCase")]
    struct Info {
        token_bucket_bytes_per_second: i64,
        token_bucket_bytes_burst: i64,
    }
    let refused = || invalid("server info does not open");
    let (nonce, sealed) = body
        .split_first_chunk::<NONCE_BYTES>()
        .ok_or_else(refused)?;
    let text = seal
        .decrypt(&Nonce::from(*nonce), sealed)
        .map_err(|_| refused())?;
    let info: Info =
        serde_json::from_slice(&text).map_err(|_| invalid("server info is unreadable"))?;
    let per_second = u64::try_from(info.token_bucket_bytes_per_second).unwrap_or_default();
    let burst = u64::try_from(info.token_bucket_bytes_burst).unwrap_or_default();
    Ok((per_second > 0).then_some(SendLimit { per_second, burst }))
}

pub(super) async fn write<W: AsyncWrite + Unpin>(
    io: &mut W,
    kind: u8,
    parts: &[&[u8]],
) -> io::Result<()> {
    let len: usize = parts.iter().map(|part| part.len()).sum();
    let len = u32::try_from(len).map_err(|_| invalid("frame is too long"))?;
    io.write_u8(kind).await?;
    io.write_u32(len).await?;
    for part in parts {
        io.write_all(part).await?;
    }
    Ok(())
}

pub(super) async fn write_client_info<W: AsyncWrite + Unpin>(
    io: &mut W,
    own: &NodePublicKey,
    seal: &SalsaBox,
) -> io::Result<()> {
    let nonce = Nonce::from(rand::random::<[u8; NONCE_BYTES]>());
    let sealed = seal
        .encrypt(&nonce, CLIENT_INFO_JSON)
        .map_err(|_| io::Error::other("sealing for the relay failed"))?;
    let own = own.to_crypto_box();
    write(io, CLIENT_INFO, &[own.as_bytes(), &nonce, &sealed]).await
}

#[cfg(test)]
mod tests {
    use tokio::io::BufReader;
    use ts_keys::NodeKeyPair;

    use super::*;

    fn seal() -> SalsaBox {
        let (ours, theirs) = (NodeKeyPair::random(), NodeKeyPair::random());
        SalsaBox::new(
            &theirs.public.to_crypto_box(),
            &ours.private.to_crypto_box(),
        )
    }

    async fn server_info(wire: &mut Vec<u8>, seal: &SalsaBox, info: &str) {
        let nonce = Nonce::from(rand::random::<[u8; NONCE_BYTES]>());
        let sealed = seal.encrypt(&nonce, info.as_bytes()).unwrap();
        write(wire, SERVER_INFO, &[&nonce, &sealed]).await.unwrap();
    }

    async fn read_all(wire: &[u8]) -> io::Result<Frame> {
        read(&mut BufReader::new(wire), &seal()).await
    }

    #[tokio::test]
    async fn a_packet_split_into_single_bytes_is_put_together_in_its_own_size() {
        let (mut near, far) = tokio::io::duplex(1);
        let from = NodeKeyPair::random().public;
        let key = from.to_crypto_box();
        let writer = tokio::spawn(async move {
            write(&mut near, RECV_PACKET, &[key.as_bytes(), b"payload"]).await
        });
        let frame = read(&mut BufReader::new(far), &seal()).await.unwrap();
        writer.await.unwrap().unwrap();
        let Frame::Packet(sender, packet) = frame else {
            panic!("not a packet");
        };
        assert_eq!(sender, from);
        assert_eq!(packet.as_ref(), b"payload");
        assert_eq!(packet.capacity(), packet.len());
    }

    #[tokio::test]
    async fn an_oversized_length_is_refused_before_its_body() {
        let mut wire = vec![RECV_PACKET];
        wire.extend((MAX_FRAME + 1).to_be_bytes());
        let error = read_all(&wire).await.err().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn what_is_unknown_or_longer_than_known_is_skipped() {
        let mut wire = Vec::new();
        write(&mut wire, 0x99, &[&[7; 20000]]).await.unwrap();
        write(&mut wire, PING, &[b"12345678", b"more"])
            .await
            .unwrap();
        write(&mut wire, PEER_GONE, &[&[3; 32], &[1]])
            .await
            .unwrap();
        write(&mut wire, RECV_PACKET, &[b"short"]).await.unwrap();
        let long = vec![0; MAX_PACKET + 1];
        write(&mut wire, RECV_PACKET, &[&[1; 32], &long])
            .await
            .unwrap();
        write(&mut wire, PING, &[b"87654321"]).await.unwrap();

        let (mut io, seal) = (BufReader::new(wire.as_slice()), seal());
        let mut next = async || read(&mut io, &seal).await.unwrap();
        assert!(matches!(next().await, Frame::Other));
        assert!(matches!(next().await, Frame::Ping(data) if &data == b"12345678"));
        assert!(matches!(next().await, Frame::PeerGone(_)));
        assert!(matches!(next().await, Frame::Other));
        assert!(matches!(next().await, Frame::Other));
        assert!(matches!(next().await, Frame::Ping(data) if &data == b"87654321"));
    }

    #[tokio::test]
    async fn server_info_opens_only_with_the_servers_box() {
        let ours = seal();
        let limited = r#"{"version":2,"TokenBucketBytesPerSecond":10,"TokenBucketBytesBurst":20}"#;
        let mut wire = Vec::new();
        server_info(&mut wire, &ours, limited).await;
        let frame = read(&mut BufReader::new(wire.as_slice()), &ours).await;
        let limit = SendLimit {
            per_second: 10,
            burst: 20,
        };
        assert!(matches!(frame, Ok(Frame::ServerInfo(Some(got))) if got == limit));
        assert!(read_all(&wire).await.is_err());
    }
}
