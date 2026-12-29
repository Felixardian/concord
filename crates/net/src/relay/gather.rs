use std::collections::VecDeque;
use std::io::{self, IoSlice, IoSliceMut};
use std::sync::LazyLock;
use std::task::{Context, Poll, ready};

use concord_common::packet::workers;
use concord_common::pressure::under_memory_pressure;
use concord_common::stream_buffer::{COPY_BUFFER_SIZE, ReadBufferOptions, StreamBuffer};
use tokio::net::TcpStream;
use tokio::sync::{Semaphore, SemaphorePermit};
use tokio::task::coop::poll_proceed;

use super::Fault;

pub(super) const AFTER: u64 = 512 * 1000;
// sing's batch of 8 buffers of 65,535 bytes, in the 32 KiB buffers the pool already keeps.
const BUFFERS: usize = 16;

// A worker moves one batch at a time, so more are held only by writers that are blocked.
static BATCHES: LazyLock<Semaphore> = LazyLock::new(|| Semaphore::new(workers()));

struct Batch {
    buffers: VecDeque<StreamBuffer>,
    _permit: SemaphorePermit<'static>,
}

impl Batch {
    /// `None` at the end of the source.
    fn read(src: &TcpStream, permit: SemaphorePermit<'static>) -> io::Result<Option<Self>> {
        let options = ReadBufferOptions::for_copy(Default::default(), Default::default())?;
        let mut buffers: [StreamBuffer; BUFFERS] = std::array::from_fn(|_| options.take());
        let mut left = {
            let mut slices = buffers
                .each_mut()
                .map(|buffer| IoSliceMut::new(buffer.spare_mut()));
            src.try_read_vectored(&mut slices)?
        };
        if left == 0 {
            return Ok(None);
        }
        let mut filled = VecDeque::with_capacity(left.div_ceil(COPY_BUFFER_SIZE));
        for mut buffer in buffers {
            let take = left.min(buffer.spare_mut().len());
            if take == 0 {
                break;
            }
            buffer.advance(take)?;
            filled.push_back(buffer);
            left -= take;
        }
        Ok(Some(Batch {
            buffers: filled,
            _permit: permit,
        }))
    }

    fn poll_write(&mut self, cx: &mut Context<'_>, dst: &TcpStream) -> Poll<io::Result<usize>> {
        let written = loop {
            ready!(dst.poll_write_ready(cx))?;
            let slices: [IoSlice<'_>; BUFFERS] = std::array::from_fn(|index| {
                IoSlice::new(self.buffers.get(index).map_or(&[], StreamBuffer::as_slice))
            });
            let slices = slices
                .get(..self.buffers.len())
                .ok_or(io::ErrorKind::InvalidData)?;
            match dst.try_write_vectored(slices) {
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {}
                Ok(0) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                result => break result?,
            }
        };
        let mut left = written;
        while left > 0 {
            let front = self.buffers.front_mut().ok_or(io::ErrorKind::InvalidData)?;
            let consumed = front.len().min(left);
            front.consume(consumed)?;
            left -= consumed;
            if front.is_empty() {
                self.buffers.pop_front();
            }
        }
        Poll::Ready(Ok(written))
    }
}

#[derive(Default)]
pub(super) struct Gather {
    batch: Option<Batch>,
    owed: usize,
}

impl Gather {
    /// The bytes written, 0 at the end of the source, or `None` when no batch may be taken now.
    pub(super) fn poll_copy(
        &mut self,
        cx: &mut Context<'_>,
        src: &TcpStream,
        dst: &TcpStream,
    ) -> Poll<Result<Option<usize>, Fault>> {
        loop {
            if let Some(batch) = &mut self.batch {
                let written = ready!(batch.poll_write(cx, dst)).map_err(Fault::Sink)?;
                if batch.buffers.is_empty() {
                    self.batch = None;
                }
                self.charge(written);
                return Poll::Ready(Ok(Some(written)));
            }
            while self.owed > 0 {
                ready!(poll_proceed(cx)).made_progress();
                self.owed -= 1;
            }
            ready!(src.poll_read_ready(cx)).map_err(Fault::Source)?;
            if under_memory_pressure() {
                return Poll::Ready(Ok(None));
            }
            let Ok(permit) = BATCHES.try_acquire() else {
                return Poll::Ready(Ok(None));
            };
            match Batch::read(src, permit) {
                Ok(Some(batch)) => {
                    self.charge(batch.buffers.iter().map(StreamBuffer::len).sum());
                    self.batch = Some(batch);
                }
                Ok(None) => return Poll::Ready(Ok(Some(0))),
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {}
                Err(err) => return Poll::Ready(Err(Fault::Source(err))),
            }
        }
    }

    /// Tokio charges a socket call one unit of the task's budget whatever its size, so a batch owes
    /// the calls it replaced or it would hold the worker 16 times as long.
    fn charge(&mut self, bytes: usize) {
        self.owed += bytes.div_ceil(COPY_BUFFER_SIZE).saturating_sub(1);
    }
}

#[cfg(test)]
mod tests;
