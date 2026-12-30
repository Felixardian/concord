use std::cell::Cell;
use std::io::{self, ErrorKind, Read};

use brotli_decompressor::reader::DecompressorCustomAlloc;
use brotli_decompressor::{Allocator, SliceWrapper, StandardAlloc};
use ruzstd::decoding::{BlockDecodingStrategy, FrameDecoder};

const END_OF_FRAME: [u8; 7] = [1, 0, 0, 0, 0, 0, 0];

pub(super) struct Zstd {
    decoder: FrameDecoder,
    is_broken: bool,
}

impl Zstd {
    /// Stops at the block that brings `enough`. ruzstd gives nothing out of the window, which may
    /// be 128 MiB, before its frame ends, so the frame is ended there.
    pub fn new(mut data: &[u8], enough: usize) -> Option<Self> {
        let mut decoder = FrameDecoder::new();
        decoder.init(&mut data).ok()?;
        let read = decoder.decode_blocks(&mut data, BlockDecodingStrategy::UptoBytes(enough));
        let mut is_broken = read.is_err();
        if !decoder.is_finished() {
            let ended = decoder.decode_blocks(&END_OF_FRAME[..], BlockDecodingStrategy::All);
            is_broken |= ended.is_err();
        }
        Some(Self { decoder, is_broken })
    }
}

impl Read for Zstd {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self.decoder.read(buf)? {
            0 if self.is_broken => Err(ErrorKind::InvalidData.into()),
            read => Ok(read),
        }
    }
}

pub(super) struct Allowance {
    left: Cell<usize>,
    is_short: Cell<bool>,
}

impl Allowance {
    pub fn of(left: Option<u64>) -> Self {
        let left = left.map_or(usize::MAX, |left| {
            usize::try_from(left).unwrap_or(usize::MAX)
        });
        Self {
            left: Cell::new(left),
            is_short: Cell::new(false),
        }
    }

    pub fn is_short(&self) -> bool {
        self.is_short.get()
    }
}

#[derive(Clone, Copy)]
struct Counted<'a>(&'a Allowance);

type Memory<T> = <StandardAlloc as Allocator<T>>::AllocatedMemory;

impl<T: Clone + Default> Allocator<T> for Counted<'_> {
    type AllocatedMemory = Memory<T>;

    fn alloc_cell(&mut self, len: usize) -> Memory<T> {
        let size = len.saturating_mul(size_of::<T>());
        let Some(left) = self.0.left.get().checked_sub(size) else {
            self.0.is_short.set(true);
            return Memory::<T>::default();
        };
        self.0.left.set(left);
        StandardAlloc::default().alloc_cell(len)
    }

    fn free_cell(&mut self, cell: Memory<T>) {
        let left = self.0.left.get();
        self.0
            .left
            .set(left.saturating_add(size_of_val(cell.slice())));
    }
}

/// It must not be read where `allowance` is short already: a table it starts with is not checked
/// for.
pub(super) fn brotli<'a>(data: &'a [u8], allowance: &'a Allowance) -> impl Read + 'a {
    let memory = Counted(allowance);
    let input = StandardAlloc::default().alloc_cell(4096);
    DecompressorCustomAlloc::<_, Memory<u8>, _, _, _>::new(data, input, memory, memory, memory)
}

#[cfg(test)]
#[path = "bounded_tests.rs"]
mod tests;
