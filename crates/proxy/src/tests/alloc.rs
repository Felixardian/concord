#![allow(
    unsafe_code,
    reason = "a counting global allocator wraps the system one"
)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

struct Counting;

thread_local! {
    static ARMED: Cell<bool> = const { Cell::new(false) };
    static ALLOCS: Cell<usize> = const { Cell::new(0) };
    static BYTES: Cell<isize> = const { Cell::new(0) };
}

fn note(allocs: usize, taken: usize, freed: usize) {
    if ARMED.try_with(Cell::get).unwrap_or(false) {
        let _ = ALLOCS.try_with(|count| count.set(count.get() + allocs));
        let change = taken.cast_signed() - freed.cast_signed();
        let _ = BYTES.try_with(|bytes| bytes.set(bytes.get() + change));
    }
}

// SAFETY: forwards every call to the system allocator unchanged.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        note(1, layout.size(), 0);
        // SAFETY: the caller's contract passes straight through to the system allocator.
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        note(1, layout.size(), 0);
        // SAFETY: the caller's contract passes straight through to the system allocator.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        note(1, new_size, layout.size());
        // SAFETY: the caller's contract passes straight through to the system allocator.
        unsafe { System.realloc(ptr, layout, new_size) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        note(0, 0, layout.size());
        // SAFETY: the caller's contract passes straight through to the system allocator.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

struct Disarm;

impl Drop for Disarm {
    fn drop(&mut self) {
        ARMED.with(|armed| armed.set(false));
    }
}

fn armed<R>(f: impl FnOnce() -> R) -> R {
    ALLOCS.with(|count| count.set(0));
    BYTES.with(|bytes| bytes.set(0));
    ARMED.with(|armed| armed.set(true));
    let _guard = Disarm;
    f()
}

#[cfg(feature = "server")]
pub(crate) fn measure<R>(f: impl FnOnce() -> R) -> (R, usize) {
    let out = armed(f);
    (out, ALLOCS.with(Cell::get))
}

/// How many more bytes `f` gave back to the heap than it took.
pub(crate) fn freed<R>(f: impl FnOnce() -> R) -> (R, isize) {
    let out = armed(f);
    (out, -BYTES.with(Cell::get))
}
