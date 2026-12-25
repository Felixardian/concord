use std::cell::RefCell;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};

/// Test-only thread-local TSO/weak store-buffer fault injector.
///
/// When enabled during Dekker negative tests, a non-`SeqCst` store is delayed in a local
/// store buffer while a subsequent load from a different address reads the pre-store stale
/// value (simulating architectural store->load reordering allowed by `Release`/`Acquire`).
/// Only `Ordering::SeqCst` flushes the buffer before the load, so downgrading either half of
/// a Dekker pair in production `RxRing` methods deterministically fails red on every CPU.
#[derive(Default)]
struct Injector {
    active: bool,
    buffered_store: Option<(usize, u64)>,
    stale_load: Option<(usize, u64)>,
    watch_store: Option<(usize, usize)>,
}

thread_local! {
    static INJECTOR: RefCell<Injector> = const { RefCell::new(Injector {
        active: false,
        buffered_store: None,
        stale_load: None,
        watch_store: None,
    }) };
}

pub(crate) fn with_stale_load<R>(
    watch_load_addr: usize,
    stale_val: u64,
    f: impl FnOnce() -> R,
) -> R {
    INJECTOR.with(|cell| {
        let mut st = cell.borrow_mut();
        st.active = true;
        st.buffered_store = None;
        st.stale_load = Some((watch_load_addr, stale_val));
    });
    struct Guard;
    impl Drop for Guard {
        fn drop(&mut self) {
            INJECTOR.with(|cell| {
                let mut st = cell.borrow_mut();
                st.active = false;
                st.buffered_store = None;
                st.stale_load = None;
            });
        }
    }
    let _guard = Guard;
    f()
}

pub(crate) fn count_stores<R>(watch_addr: usize, f: impl FnOnce() -> R) -> (R, usize) {
    INJECTOR.with(|cell| {
        cell.borrow_mut().watch_store = Some((watch_addr, 0));
    });
    struct Guard;
    impl Drop for Guard {
        fn drop(&mut self) {
            INJECTOR.with(|cell| {
                cell.borrow_mut().watch_store = None;
            });
        }
    }
    let _guard = Guard;
    let out = f();
    let count = INJECTOR.with(|cell| cell.borrow().watch_store.map_or(0, |(_, n)| n));
    (out, count)
}

fn load_stale(addr: usize, ord: Ordering) -> Option<u64> {
    INJECTOR.with(|cell| {
        let st = cell.borrow();
        if !st.active {
            return None;
        }
        if ord == Ordering::SeqCst && st.buffered_store.is_none() {
            return None;
        }
        let cross_addr_buffered = st.buffered_store.is_some_and(|(b_addr, _)| b_addr != addr);
        if (cross_addr_buffered || ord != Ordering::SeqCst)
            && let Some((w_addr, w_val)) = st.stale_load
            && w_addr == addr
        {
            return Some(w_val);
        }
        None
    })
}

fn record_store(addr: usize, val: u64, ord: Ordering) {
    INJECTOR.with(|cell| {
        let mut st = cell.borrow_mut();
        if let Some((watch_addr, count)) = &mut st.watch_store
            && *watch_addr == addr
        {
            *count += 1;
        }
        if !st.active {
            return;
        }
        st.buffered_store = (ord != Ordering::SeqCst).then_some((addr, val));
    });
}

#[repr(transparent)]
pub(crate) struct CellU64(AtomicU64);

impl CellU64 {
    pub(crate) const fn new(v: u64) -> Self {
        Self(AtomicU64::new(v))
    }

    pub(crate) fn load(&self, ord: Ordering) -> u64 {
        load_stale(std::ptr::from_ref(self).addr(), ord).unwrap_or_else(|| self.0.load(ord))
    }

    pub(crate) fn store(&self, val: u64, ord: Ordering) {
        record_store(std::ptr::from_ref(self).addr(), val, ord);
        self.0.store(val, ord);
    }

    pub(crate) fn compare_exchange(
        &self,
        current: u64,
        new: u64,
        success: Ordering,
        failure: Ordering,
    ) -> Result<u64, u64> {
        let res = self.0.compare_exchange(current, new, success, failure);
        if res.is_ok() {
            record_store(std::ptr::from_ref(self).addr(), new, success);
        }
        res
    }
}

#[repr(transparent)]
pub(crate) struct CellU32(AtomicU32);

impl CellU32 {
    pub(crate) const fn new(v: u32) -> Self {
        Self(AtomicU32::new(v))
    }

    pub(crate) fn load(&self, ord: Ordering) -> u32 {
        load_stale(std::ptr::from_ref(self).addr(), ord)
            .map_or_else(|| self.0.load(ord), |stale| stale as u32)
    }

    pub(crate) fn store(&self, val: u32, ord: Ordering) {
        record_store(std::ptr::from_ref(self).addr(), u64::from(val), ord);
        self.0.store(val, ord);
    }

    pub(crate) fn fetch_sub(&self, val: u32, ord: Ordering) -> u32 {
        self.0.fetch_sub(val, ord)
    }
}
