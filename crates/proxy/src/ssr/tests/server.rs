use std::io;
use std::sync::{Arc, Mutex};

use aes::Aes128;
use aes::cipher::{BlockCipherDecrypt, KeyInit};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use bytes::BytesMut;
use concord_common::sync::lock;
use concord_common::{BoxStream, PacketBuf, PeekedStream};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};

use crate::addr_codec::SOCKS;
use crate::ssr::chain::{ChainDecoder, ChainEncoder, Half, rc4_for, udp_rand_len};
use crate::ssr::cipher::{Decrypting, SsrCipher, kdf};
use crate::ssr::protocol::{
    AesDecoder, AesEncoder, AesKeys, Hash, Kind, PacketProtocol, ProtocolFactory, Sha1V4Decoder,
    Sha1V4Encoder, aes_salt, hmac, hmac_md5,
};
use crate::ssr::stream::{Decode, Encode, codec};

type SharedIv = Arc<Mutex<Vec<u8>>>;

struct KeepsIv {
    inner: Decrypting,
    iv_len: usize,
    peer_iv: SharedIv,
}

impl Decode for KeepsIv {
    fn decode(&mut self, input: &mut BytesMut, decoded: &mut BytesMut) -> io::Result<()> {
        let mut peer_iv = lock(&self.peer_iv);
        if peer_iv.is_empty() && input.len() >= self.iv_len {
            peer_iv.extend_from_slice(&input[..self.iv_len]);
        }
        self.inner.decode(input, decoded)
    }
}

/// The server's first chain frame carries two bytes in front of its payload.
struct ServerChain {
    inner: ChainEncoder,
    started: bool,
}

impl Encode for ServerChain {
    fn encode(&mut self, out: &mut Vec<u8>, data: &[u8]) -> io::Result<()> {
        if std::mem::replace(&mut self.started, true) {
            return self.inner.encode(out, data);
        }
        self.inner.encode(out, &[&[0, 0], data].concat())
    }
}

fn be16(bytes: &[u8]) -> usize {
    usize::from(u16::from_be_bytes([bytes[0], bytes[1]]))
}

fn rand_block(frame: &[u8], at: usize) -> usize {
    if frame[at] < 255 {
        usize::from(frame[at])
    } else {
        be16(&frame[at + 1..])
    }
}

async fn read_to(io: &mut BoxStream, frame: &mut Vec<u8>, len: usize) -> io::Result<()> {
    let have = frame.len();
    frame.resize(len, 0);
    io.read_exact(&mut frame[have..]).await.map(drop)
}

/// Checks the client's first frame, then serves what it carried and the frames behind it.
async fn accept_protocol(
    f: &ProtocolFactory,
    mut io: BoxStream,
    peer_iv: &SharedIv,
) -> io::Result<BoxStream> {
    if f.kind == Kind::Origin {
        return Ok(io);
    }
    let user_key = &f.user.key;
    let mut frame = Vec::new();
    read_to(&mut io, &mut frame, 2).await?;
    let mac_key = [lock(peer_iv).as_slice(), &f.base.key].concat();
    let (payload, stream): (Vec<u8>, BoxStream) = match f.kind {
        Kind::Origin => unreachable!(),
        Kind::Sha1V4 => {
            let total = be16(&frame);
            read_to(&mut io, &mut frame, total).await?;
            let block = rand_block(&frame, 6);
            assert_eq!(
                hmac(Hash::Sha1, &mac_key, &frame[..total - 10])[..10],
                frame[total - 10..]
            );
            (
                frame[6 + block + 12..total - 10].to_vec(),
                Box::new(codec(io, Sha1V4Encoder(None), Sha1V4Decoder)),
            )
        }
        Kind::Aes(hash) => {
            read_to(&mut io, &mut frame, 7 + 4 + 16 + 4).await?;
            let secret = format!("{}{}", STANDARD.encode(user_key), aes_salt(hash));
            let cipher = Aes128::new_from_slice(&kdf(secret.as_bytes(), 16)).unwrap();
            let mut block = aes::Block::try_from(&frame[11..27]).unwrap();
            cipher.decrypt_block(&mut block);
            let total = usize::from(u16::from_le_bytes([block[12], block[13]]));
            let rand_len = usize::from(u16::from_le_bytes([block[14], block[15]]));
            read_to(&mut io, &mut frame, total).await?;
            assert_eq!(
                hmac(hash, user_key, &frame[..total - 4])[..4],
                frame[total - 4..]
            );
            let encoder = AesEncoder {
                keys: AesKeys::new(hash, user_key),
                overhead: f.base.overhead,
                head: None,
            };
            (
                frame[7 + 4 + 16 + 4 + rand_len..total - 4].to_vec(),
                Box::new(codec(io, encoder, AesDecoder(AesKeys::new(hash, user_key)))),
            )
        }
        Kind::Chain(kind) => {
            read_to(&mut io, &mut frame, 36).await?;
            let client_hash = hmac_md5(&mac_key, &frame[..4]);
            assert_eq!(client_hash[..8], frame[4..12]);
            let server_hash = hmac_md5(user_key, &frame[12..32]);
            assert_eq!(server_hash[..4], frame[32..36]);
            let half = |hash| {
                let rc4 = rc4_for(user_key, &client_hash);
                Half::new(kind, f.base.overhead, user_key, f.sizes.clone(), hash, rc4)
            };
            let encoder = ServerChain {
                inner: ChainEncoder {
                    head: Vec::new(),
                    half: half(server_hash),
                },
                started: false,
            };
            let decoder = ChainDecoder {
                half: half(client_hash),
                skip: 0,
            };
            (Vec::new(), Box::new(codec(io, encoder, decoder)))
        }
    };
    Ok(Box::new(PeekedStream::new(payload, stream)))
}

pub(crate) struct Fixture {
    pub cipher: SsrCipher,
    pub factory: Arc<ProtocolFactory>,
    pub obfs: crate::ssr::obfs::ObfsFactory,
}

pub(crate) async fn serve_tcp(listener: TcpListener, fixture: Arc<Fixture>) {
    loop {
        let Ok((socket, _)) = listener.accept().await else {
            return;
        };
        let fixture = fixture.clone();
        tokio::spawn(async move {
            if let Err(err) = handle(socket, &fixture).await {
                eprintln!("server: {err}");
            }
        });
    }
}

async fn handle(socket: tokio::net::TcpStream, fixture: &Fixture) -> io::Result<()> {
    let peer_iv: SharedIv = Arc::default();
    let mut io = super::server_obfs::accept(&fixture.obfs, socket).await?;
    if let Some((encrypting, inner)) = fixture.cipher.codecs()? {
        let decrypting = KeepsIv {
            inner,
            iv_len: fixture.cipher.iv_len(),
            peer_iv: peer_iv.clone(),
        };
        io = Box::new(codec(io, encrypting, decrypting));
    }
    let mut stream = accept_protocol(&fixture.factory, io, &peer_iv).await?;
    let mut head = Vec::new();
    let _target = loop {
        let mut byte = [0u8; 1];
        if stream.read(&mut byte).await? == 0 {
            return Ok(());
        }
        head.push(byte[0]);
        if let Some((addr, used)) = SOCKS.parse(&head)? {
            assert_eq!(used, head.len());
            break addr;
        }
    };
    let mut buf = vec![0u8; 8192];
    loop {
        let n = stream.read(&mut buf).await?;
        if n == 0 {
            return stream.shutdown().await;
        }
        stream.write_all(&buf[..n]).await?;
        stream.flush().await?;
    }
}

pub(crate) async fn serve_udp(socket: UdpSocket, fixture: Arc<Fixture>) {
    let protocol = fixture.factory.packet();
    let mut buf = vec![0u8; 65536];
    loop {
        let Ok((n, from)) = socket.recv_from(&mut buf).await else {
            return;
        };
        let mut pkt = PacketBuf::with_headroom(64);
        pkt.extend_from_slice(&buf[..n]);
        fixture.cipher.open_packet(&mut pkt).unwrap();
        match &protocol {
            PacketProtocol::Plain => {}
            PacketProtocol::Aes { hash, user_key, .. } => {
                let len = pkt.len();
                assert_eq!(
                    hmac(*hash, user_key, &pkt.as_slice()[..len - 4])[..4],
                    pkt.as_slice()[len - 4..]
                );
                pkt.truncate(len - 8);
            }
            PacketProtocol::Chain { key, user_key, .. } => {
                let len = pkt.len();
                let data = pkt.as_slice();
                assert_eq!(hmac_md5(user_key, &data[..len - 1])[..1], data[len - 1..]);
                let md5 = hmac_md5(key, &data[len - 8..len - 5]);
                pkt.truncate(len - 8 - udp_rand_len(&md5));
                rc4_for(user_key, &md5).apply(pkt.as_mut_slice());
            }
        }
        let (addr, used) = SOCKS.parse(pkt.as_slice()).unwrap().unwrap();
        pkt.consume(used);
        let mut reply = PacketBuf::with_headroom(64);
        let mut head = Vec::new();
        SOCKS.write(&addr, &mut head).unwrap();
        reply.extend_from_slice(&head);
        reply.extend_from_slice(pkt.as_slice());
        match &protocol {
            PacketProtocol::Plain => {}
            PacketProtocol::Aes { hash, key, .. } => {
                let mac = hmac(*hash, key, reply.as_slice());
                reply.extend_from_slice(&mac[..4]);
            }
            PacketProtocol::Chain { key, user_key, .. } => {
                let mut tail = [0u8; 7];
                rand::fill(&mut tail[..]);
                let md5 = hmac_md5(key, &tail);
                rc4_for(user_key, &md5).apply(reply.as_mut_slice());
                reply.extend_from_slice(&vec![3u8; udp_rand_len(&md5)]);
                reply.extend_from_slice(&tail);
                let mac = hmac_md5(user_key, reply.as_slice());
                reply.extend_from_slice(&mac[..1]);
            }
        }
        fixture.cipher.seal_packet(&mut reply).unwrap();
        let _ = socket.send_to(reply.as_slice(), from).await;
    }
}
