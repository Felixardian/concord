//! `libconcord_ios.a`: the Rust core for an iOS Packet Tunnel extension. Its C ABI is
//! `concord_start`, which builds the core, `concord_memory_pressure` for the extension's dispatch
//! source, and the session and listener functions of `concord-ffi`. The Swift glue is the host's. Everything
//! here is tested on a macOS host.

#![allow(unsafe_code, reason = "the exported C functions and syslog")]

mod abi;
mod core;
mod log;
mod platform;

#[cfg(all(target_os = "ios", not(target_abi = "sim")))]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// Pages go back to the system as soon as they are free. The system's allocator leaves them
/// reusable, and iOS counts those against the extension again once it compresses its memory.
/// Threads keep no caches, whose few objects would hold on to pages that are otherwise free.
#[cfg(all(target_os = "ios", not(target_abi = "sim")))]
#[unsafe(export_name = "_rjem_malloc_conf")]
pub static MALLOC_CONF: Option<&'static libc::c_char> = Some({
    // SAFETY: `CStr::as_ptr` returns a valid pointer to a `'static` NUL-terminated C string.
    unsafe { &*c"narenas:2,dirty_decay_ms:0,muzzy_decay_ms:0,tcache:false".as_ptr() }
});

pub use abi::{ConcordIosOptions, concord_memory_pressure, concord_start};
