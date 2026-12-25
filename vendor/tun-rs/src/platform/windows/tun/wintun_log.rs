use crate::platform::windows::ffi::encode_utf16;
use crate::platform::windows::tun::wintun_raw;

// Concord: the host's own callback replaces the one that wrote to the `log` crate.
/// Receives wintun's messages, and this crate's on each adapter it creates with a timestamp of 0,
/// as `(level, timestamp, message)`: `WINTUN_LOGGER_CALLBACK` in `wintun.h`. Wintun calls it from
/// any thread; `message` is a NUL-terminated UTF-16 string that lives for the call.
#[cfg(target_pointer_width = "64")]
pub type WintunLogger = unsafe extern "C" fn(i32, u64, *const u16);
/// See the 64-bit definition.
#[cfg(target_pointer_width = "32")]
pub type WintunLogger = unsafe extern "stdcall" fn(i32, u64, *const u16);

pub(crate) const INFO: i32 = wintun_raw::WINTUN_LOGGER_LEVEL_WINTUN_LOG_INFO;
pub(crate) const WARN: i32 = wintun_raw::WINTUN_LOGGER_LEVEL_WINTUN_LOG_WARN;

pub(crate) fn report(logger: Option<WintunLogger>, level: i32, message: &str) {
    if let Some(logger) = logger {
        let message = encode_utf16(message);
        // SAFETY: `message` is NUL-terminated and outlives the call.
        unsafe { logger(level, 0, message.as_ptr()) }
    }
}
