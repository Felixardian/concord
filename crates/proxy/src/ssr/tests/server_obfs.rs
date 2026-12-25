use std::io;

use bytes::{Buf, BytesMut};
use concord_common::BoxStream;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::ssr::obfs::{Kind, ObfsFactory};
use crate::ssr::protocol::{Hash, hmac};
use crate::ssr::stream::{Decode, Encode, codec};

pub(super) struct TlsServer {
    pub(super) key: Vec<u8>,
    client_id: Vec<u8>,
}

struct HttpReply {
    sent: bool,
}

struct HttpRequest {
    got: bool,
}

struct TlsRecords;

pub(super) async fn accept(factory: &ObfsFactory, mut socket: TcpStream) -> io::Result<BoxStream> {
    Ok(match factory.kind {
        Kind::Plain => Box::new(socket),
        Kind::HttpSimple | Kind::HttpPost => Box::new(codec(
            socket,
            HttpReply { sent: false },
            HttpRequest { got: false },
        )),
        Kind::RandomHead => {
            assert_ne!(socket.read(&mut [0; 256]).await?, 0);
            socket.write_all(&[0x55; 40]).await?;
            Box::new(socket)
        }
        Kind::Tls => {
            let tls = TlsServer::greeted(&mut socket, factory.key.clone()).await?;
            socket.write_all(&tls.flight()).await?;
            socket.read_exact(&mut [0; 43]).await?;
            Box::new(codec(socket, TlsRecords, TlsRecords))
        }
    })
}

fn unhex(path: &[u8]) -> Vec<u8> {
    path.split(|b| *b == b'%')
        .skip(1)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

impl TlsServer {
    pub(super) async fn greeted<S: AsyncRead + Unpin>(
        socket: &mut S,
        key: Vec<u8>,
    ) -> io::Result<Self> {
        let mut hello = vec![0; 5];
        socket.read_exact(&mut hello).await?;
        hello.resize(5 + usize::from(u16::from_be_bytes([hello[3], hello[4]])), 0);
        socket.read_exact(&mut hello[5..]).await?;
        let tls = TlsServer {
            key,
            client_id: hello[44..76].to_vec(),
        };
        assert_eq!(hello[33..43], tls.mac(&hello[11..33])[..]);
        Ok(tls)
    }

    fn mac(&self, data: &[u8]) -> Vec<u8> {
        let mut key = self.key.clone();
        key.extend_from_slice(&self.client_id);
        hmac(Hash::Sha1, &key, data)[..10].to_vec()
    }

    pub(super) fn flight(&self) -> Vec<u8> {
        let mut random = vec![7u8; 22];
        random.extend_from_slice(&self.mac(&random.clone()));
        let mut body = vec![3, 3];
        body.extend_from_slice(&random);
        body.push(0x20);
        body.extend_from_slice(&self.client_id);
        body.extend_from_slice(&[0xc0, 0x2f, 0, 0, 0]);
        let mut out = vec![0x16, 3, 3];
        out.extend_from_slice(&u16::try_from(body.len() + 4).unwrap().to_be_bytes());
        out.extend_from_slice(&[2, 0]);
        out.extend_from_slice(&u16::try_from(body.len()).unwrap().to_be_bytes());
        out.extend_from_slice(&body);
        if self.client_id.first().is_some_and(|byte| byte & 1 == 1) {
            out.extend_from_slice(&[0x16, 3, 3, 0, 8, 4, 0, 0, 4, 1, 2, 3, 4]);
        }
        out.extend_from_slice(&[0x14, 3, 3, 0, 1, 1, 0x16, 3, 3, 0, 0x20]);
        out.extend_from_slice(&[9u8; 22]);
        let mac = self.mac(&out);
        out.extend_from_slice(&mac);
        out
    }
}

impl Encode for HttpReply {
    fn encode(&mut self, out: &mut Vec<u8>, data: &[u8]) -> io::Result<()> {
        if !std::mem::replace(&mut self.sent, true) {
            out.extend_from_slice(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
        }
        out.extend_from_slice(data);
        Ok(())
    }
}

impl Decode for HttpRequest {
    fn decode(&mut self, input: &mut BytesMut, decoded: &mut BytesMut) -> io::Result<()> {
        if !self.got {
            let Some(end) = input.windows(4).position(|w| w == b"\r\n\r\n") else {
                return Ok(());
            };
            let line_end = input.iter().position(|b| *b == b'\r').unwrap();
            let line = &input[..line_end];
            let path = &line[line.iter().position(|b| *b == b'/').unwrap()..];
            let path = &path[..path.iter().position(|b| *b == b' ').unwrap()];
            decoded.extend_from_slice(&unhex(path));
            input.advance(end + 4);
            self.got = true;
        }
        decoded.extend_from_slice(input);
        input.clear();
        Ok(())
    }
}

impl Encode for TlsRecords {
    fn encode(&mut self, out: &mut Vec<u8>, data: &[u8]) -> io::Result<()> {
        for chunk in data.chunks(8000) {
            out.extend_from_slice(&[0x17, 3, 3]);
            out.extend_from_slice(&u16::try_from(chunk.len()).unwrap().to_be_bytes());
            out.extend_from_slice(chunk);
        }
        Ok(())
    }
}

impl Decode for TlsRecords {
    fn decode(&mut self, input: &mut BytesMut, decoded: &mut BytesMut) -> io::Result<()> {
        while input.len() >= 5 {
            assert_eq!(input[..3], [0x17, 3, 3]);
            let size = usize::from(u16::from_be_bytes([input[3], input[4]]));
            if input.len() < 5 + size {
                break;
            }
            decoded.extend_from_slice(&input[5..5 + size]);
            input.advance(5 + size);
        }
        Ok(())
    }
}
