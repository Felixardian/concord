#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "tests use fixed wire shapes"
)]

use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::AsyncWrite;

use super::super::datagram::HEADER_MAX;
use super::*;

/// What each write to the stream held.
#[derive(Clone, Default)]
struct Writes(Arc<Mutex<Vec<Vec<u8>>>>);

impl Writes {
    fn take(&self) -> Vec<Vec<u8>> {
        std::mem::take(&mut lock(&self.0))
    }
}

struct Stream {
    writes: Writes,
    broken: bool,
}

impl AsyncWrite for Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.broken {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        lock(&self.writes.0).push(data.to_vec());
        Poll::Ready(Ok(data.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

fn sender(broken: bool) -> (LinkSend, Writes) {
    let writes = Writes::default();
    let write = Stream {
        writes: writes.clone(),
        broken,
    };
    let send = LinkSend {
        write: Box::new(write),
        capsules: StreamBuffer::default(),
        datagrams: None,
        dialect: Dialect::Standard,
    };
    (send, writes)
}

async fn packet(send: &mut LinkSend, fill: u8, len: usize) -> io::Result<()> {
    let mut packet = BytesMut::zeroed(HEADER_MAX);
    packet.resize(HEADER_MAX + len, fill);
    let sent = send.packet(Packet::from_bytes(packet), &[]).await?;
    assert!(sent.is_none());
    Ok(())
}

fn capsule(fill: u8, len: usize) -> Vec<u8> {
    let mut packet = BytesMut::zeroed(HEADER_MAX);
    packet.resize(HEADER_MAX + len, fill);
    capsule::encode_datagram(&mut packet).unwrap();
    packet.to_vec()
}

#[tokio::test]
async fn a_batch_goes_into_the_stream_in_few_writes_and_leaves_no_buffer() {
    let (mut send, writes) = sender(false);
    packet(&mut send, 1, 100).await.unwrap();
    packet(&mut send, 2, 1280).await.unwrap();
    assert!(writes.take().is_empty());
    send.flush().await.unwrap();
    assert_eq!(
        writes.take(),
        [[capsule(1, 100), capsule(2, 1280)].concat()]
    );
    assert_eq!(send.capsules.tailroom(), 0);

    let long = COPY_BUFFER_SIZE + 1;
    let lens = [&[1280; 60][..], &[long, 100]].concat();
    for (fill, &len) in (0..).zip(&lens) {
        packet(&mut send, fill, len).await.unwrap();
    }
    send.flush().await.unwrap();
    let written = writes.take();
    assert_eq!(written.len(), 5);
    let sent = (0..).zip(&lens).map(|(fill, &len)| capsule(fill, len));
    assert!(written.concat() == sent.collect::<Vec<_>>().concat());
}

#[tokio::test]
async fn a_control_capsule_keeps_its_place_among_packets() {
    let (mut send, writes) = sender(false);
    let control = Control::Assign(Vec::new());
    packet(&mut send, 1, 100).await.unwrap();
    send.control(&control).await.unwrap();
    packet(&mut send, 2, 100).await.unwrap();
    send.flush().await.unwrap();
    let assign = vec![capsule::ADDRESS_ASSIGN as u8, 0];
    let expected = [capsule(1, 100), assign, capsule(2, 100)].concat();
    assert_eq!(writes.take().concat(), expected);
}

#[tokio::test]
async fn packets_a_stream_did_not_take_are_dropped() {
    let (mut send, _) = sender(true);
    packet(&mut send, 1, 100).await.unwrap();
    assert!(send.flush().await.is_err());
    assert!(send.capsules.is_empty());
}
