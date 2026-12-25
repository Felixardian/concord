mod device;
mod dns;
pub(crate) mod ffi;
#[cfg(any(
    feature = "interruptible",
    feature = "async_tokio",
    feature = "async_io"
))]
mod interrupt;
mod netsh;
mod tap;
mod tun;
#[cfg(any(
    feature = "interruptible",
    feature = "async_tokio",
    feature = "async_io"
))]
pub use interrupt::InterruptEvent;

pub use device::DeviceImpl;
pub use tun::WintunLogger;

// Concord: an error of a start step says which step it was.
pub(crate) fn in_step<T>(step: &str, result: std::io::Result<T>) -> std::io::Result<T> {
    result.map_err(|e| std::io::Error::new(e.kind(), format!("{step}: {e}")))
}
// Concord: for the async wrapper's wintun read wait.
#[cfg(feature = "async_tokio")]
pub(crate) use tun::TunDevice;
