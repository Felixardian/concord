use std::io;

use bytes::Bytes;
use concord_common::BoxWrite;
use concord_common::stream_buffer::StreamBuffer;
use tokio::io::AsyncWriteExt;
use tokio::sync::{OwnedSemaphorePermit, mpsc, oneshot};

use super::HEADER;

/// What the session writer takes from its queue, in order.
pub(super) enum Outbound {
    Frame(StreamBuffer),
    /// Answered once every frame queued ahead of it is written and flushed.
    Flushed(oneshot::Sender<()>),
    Ended(oneshot::Sender<()>),
}

impl From<[u8; HEADER]> for Outbound {
    fn from(frame: [u8; HEADER]) -> Self {
        Outbound::Frame(Bytes::copy_from_slice(&frame).into())
    }
}

impl From<StreamBuffer> for Outbound {
    fn from(frame: StreamBuffer) -> Self {
        Outbound::Frame(frame)
    }
}

pub(super) type Queued = (Outbound, OwnedSemaphorePermit);

pub(super) async fn write_frames(
    mut io: BoxWrite,
    mut rx: mpsc::Receiver<Queued>,
) -> io::Result<()> {
    while let Some((next, place)) = rx.recv().await {
        drop(place);
        let frame = match next {
            Outbound::Frame(frame) => frame,
            Outbound::Flushed(done) => {
                let _ = done.send(());
                continue;
            }
            Outbound::Ended(done) => {
                io.shutdown().await?;
                let _ = done.send(());
                continue;
            }
        };
        io.write_all(frame.as_slice()).await?;
        io.flush().await?;
    }
    Ok(())
}
