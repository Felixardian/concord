use std::sync::atomic::fence;

use super::*;

pub struct TestProducer {
    raw: *mut RawRxRing,
}

// SAFETY: `TestProducer` is the sole producer for its ring and takes `&mut self` for writes,
// coordinating with the single `RxRing` consumer solely through `RawRxRing`'s SPSC atomics.
// Intentionally `!Sync` so safe callers cannot publish concurrently from two threads.
unsafe impl Send for TestProducer {}

unsafe extern "C" fn test_space(_handle: i64) {}

unsafe extern "C" fn test_release(raw: *mut RawRxRing) {
    // SAFETY: allocated by `new_pair_at` with `Box::into_raw` and exact-length slices.
    let r = unsafe { &*raw };
    if r.refcount.fetch_sub(1, Ordering::AcqRel) != 1 {
        return;
    }
    fence(Ordering::Acquire);
    // SAFETY: last owner reclaims all allocated buffers and the ring itself.
    let mut boxed = unsafe { Box::from_raw(raw) };
    for cell in &mut boxed.slots {
        let slot = cell.get_mut();
        if !slot.oversized.is_null() && !slot.lens.is_null() {
            // SAFETY: `oversized` and `lens` were allocated as `Box<[T]>` of length `BATCH`;
            // non-null oversized entries were allocated as `Box<[u8]>` of exact length `*len`.
            unsafe {
                let ptrs = Box::from_raw(std::ptr::slice_from_raw_parts_mut(slot.oversized, BATCH));
                let lens = std::slice::from_raw_parts(slot.lens, BATCH);
                for (&ptr, &len) in ptrs.iter().zip(lens) {
                    if !ptr.is_null() {
                        drop(Box::from_raw(std::ptr::slice_from_raw_parts_mut(
                            ptr,
                            len as usize,
                        )));
                    }
                }
            }
            slot.oversized = std::ptr::null_mut();
        }
        if !slot.data.is_null() {
            // SAFETY: allocated by `ensure_slot` as a `Box<[u8]>` of length `BATCH * RX_STRIDE`.
            unsafe {
                drop(Box::from_raw(std::ptr::slice_from_raw_parts_mut(
                    slot.data,
                    BATCH * RX_STRIDE,
                )));
            }
            slot.data = std::ptr::null_mut();
        }
        if !slot.lens.is_null() {
            // SAFETY: allocated by `ensure_slot` as a `Box<[u32]>` of length `BATCH`.
            unsafe {
                drop(Box::from_raw(std::ptr::slice_from_raw_parts_mut(
                    slot.lens, BATCH,
                )));
            }
            slot.lens = std::ptr::null_mut();
        }
    }
}

pub fn new_pair_at(initial_cursor: u32) -> (RxRing, TestProducer) {
    let ptr = NonNull::from(Box::leak(Box::new(RawRxRing {
        head: CellU64::new(u64::from(initial_cursor)),
        _pad0: [0; 7],
        tail_gen: CellU64::new(pack_tail_gen(1, initial_cursor)),
        _pad1: [0; 7],
        rust_parked: CellU32::new(0),
        go_parked: CellU32::new(0),
        refcount: CellU32::new(2),
        _reserved: 0,
        slots: std::array::from_fn(|_| {
            UnsafeCell::new(RawSlot {
                data: std::ptr::null_mut(),
                lens: std::ptr::null_mut(),
                oversized: std::ptr::null_mut(),
            })
        }),
    })));
    // SAFETY: `ptr` is non-null with refcount 2 (1 for `RxRing`, 1 for `TestProducer`).
    let ring = unsafe { RxRing::from_raw(ptr, 0, test_release, test_space) };
    (ring, TestProducer { raw: ptr.as_ptr() })
}

pub fn new_pair() -> (RxRing, TestProducer) {
    new_pair_at(0)
}

impl TestProducer {
    pub(super) fn raw(&self) -> &RawRxRing {
        // SAFETY: `TestProducer` holds one refcount on `self.raw` until `Drop`.
        unsafe { &*self.raw }
    }

    pub fn head(&self) -> u32 {
        self.raw().head.load(Ordering::Acquire) as u32
    }

    fn slot_mut(&mut self, idx: usize) -> *mut RawSlot {
        // SAFETY: sole `&mut self` producer owns uninitialized chunks and unused positions.
        unsafe {
            let base = (&raw const (*self.raw).slots).cast::<UnsafeCell<RawSlot>>();
            UnsafeCell::raw_get(base.add(idx))
        }
    }

    fn ensure_slot(&mut self, idx: usize) {
        // SAFETY: sole producer initialization before publishing `tail_gen`.
        let slot = unsafe { &mut *self.slot_mut(idx) };
        if slot.data.is_null() {
            slot.data = Box::into_raw(vec![0u8; BATCH * RX_STRIDE].into_boxed_slice()).cast();
            slot.lens = Box::into_raw(vec![0u32; BATCH].into_boxed_slice()).cast();
            slot.oversized =
                Box::into_raw(vec![std::ptr::null_mut::<u8>(); BATCH].into_boxed_slice()).cast();
        }
    }

    fn free_oversized_at(&mut self, chunk_idx: usize, off: usize) {
        // SAFETY: position `off` is outside `[head, tail)` so owned exclusively by producer.
        let slot = unsafe { &mut *self.slot_mut(chunk_idx) };
        if !slot.oversized.is_null() && !slot.lens.is_null() {
            // SAFETY: `oversized` and `lens` have `BATCH` entries; non-null entries are exact
            // `Box<[u8]>` slices of length `*slot.lens.add(off)`.
            unsafe {
                let ptr_slot = slot.oversized.add(off);
                if !(*ptr_slot).is_null() {
                    let len = *slot.lens.add(off) as usize;
                    drop(Box::from_raw(std::ptr::slice_from_raw_parts_mut(
                        *ptr_slot, len,
                    )));
                    *ptr_slot = std::ptr::null_mut();
                }
            }
        }
    }

    /// Simulates Go's non-blocking producer push (returns `false` when full, closed, or
    /// when any packet exceeds `u32::MAX` bytes).
    pub fn try_push(&mut self, packets: &[&[u8]], on_readable: impl FnOnce()) -> bool {
        if packets.iter().any(|pkt| u32::try_from(pkt.len()).is_err()) {
            return false;
        }
        let cur = self.raw().tail_gen.load(Ordering::Acquire);
        let (epoch, tail) = unpack_tail_gen(cur);
        if epoch & 1 == 0 {
            return false;
        }
        let head = self.raw().head.load(Ordering::Acquire) as u32;
        let used = tail.wrapping_sub(head) as usize;
        if used + packets.len() > RX_PACKETS {
            return false;
        }
        for (k, pkt) in packets.iter().enumerate() {
            let len_u32 = u32::try_from(pkt.len()).unwrap_or(0);
            let pos = (tail.wrapping_add(k as u32) as usize) & (RX_PACKETS - 1);
            let chunk_idx = pos / BATCH;
            let off = pos % BATCH;
            self.ensure_slot(chunk_idx);
            self.free_oversized_at(chunk_idx, off);
            // SAFETY: position `pos` is outside `[head, tail)` until `tail_gen` `SeqCst` CAS.
            let slot = unsafe { &mut *self.slot_mut(chunk_idx) };
            if pkt.len() > RX_STRIDE {
                let ptr = Box::into_raw(pkt.to_vec().into_boxed_slice()).cast::<u8>();
                // SAFETY: `oversized` and `lens` have `BATCH` entries.
                unsafe {
                    *slot.oversized.add(off) = ptr;
                    *slot.lens.add(off) = len_u32;
                }
            } else {
                // SAFETY: `data` holds `BATCH * RX_STRIDE` bytes and `pkt.len() <= RX_STRIDE`.
                unsafe {
                    std::ptr::copy_nonoverlapping(
                        pkt.as_ptr(),
                        slot.data.add(off * RX_STRIDE),
                        pkt.len(),
                    );
                    *slot.lens.add(off) = len_u32;
                }
            }
        }
        let next = pack_tail_gen(epoch, tail.wrapping_add(packets.len() as u32));
        if self
            .raw()
            .tail_gen
            .compare_exchange(cur, next, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return false;
        }
        if self.raw().rust_parked.load(Ordering::SeqCst) != 0 {
            on_readable();
        }
        true
    }
}

impl Drop for TestProducer {
    fn drop(&mut self) {
        // SAFETY: release producer's refcount.
        unsafe { test_release(self.raw) };
    }
}
