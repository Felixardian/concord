use std::io;
use std::task::{Context, Poll};
#[cfg(any(target_os = "linux", target_os = "android"))]
use std::{
    pin::Pin,
    sync::{Arc, Mutex},
    task::ready,
};

#[cfg(any(target_os = "linux", target_os = "android"))]
use concord_common::sync::lock;
use tokio::io::Interest;
#[cfg(any(target_os = "linux", target_os = "android"))]
use tokio::io::unix::AsyncFd;

/// Tokio's reactor watching a socket or TUN another reactor owns, which Linux and Android's TUN
/// queues hand their sockets to while idle. No other platform hands sockets between reactors,
/// so there [`AVAILABLE`](Self::AVAILABLE) is false and none is ever made.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub struct SocketObserver(Observed);

#[cfg(any(target_os = "linux", target_os = "android"))]
enum Observed {
    Socket(AsyncFd<Source>),
    Tun {
        fd: Arc<AsyncFd<Source>>,
        /// Holds the reader's waker between polls: tokio has no poll-style wait for an error.
        error: Mutex<Option<ErrorWait>>,
    },
}

#[cfg(any(target_os = "linux", target_os = "android"))]
type ErrorWait = Pin<Box<dyn Future<Output = io::Result<()>> + Send>>;

#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub struct SocketObserver(std::convert::Infallible);

#[cfg(any(target_os = "linux", target_os = "android"))]
struct Source(Arc<dyn std::os::fd::AsRawFd + Send + Sync>);

#[cfg(any(target_os = "linux", target_os = "android"))]
impl std::os::fd::AsRawFd for Source {
    fn as_raw_fd(&self) -> std::os::fd::RawFd {
        self.0.as_raw_fd()
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
impl SocketObserver {
    pub const AVAILABLE: bool = true;

    /// Registers `source` with the current runtime's reactor.
    pub fn register(
        source: Arc<dyn std::os::fd::AsRawFd + Send + Sync>,
        interest: Interest,
    ) -> io::Result<Self> {
        Self::watch(source, interest).map(|fd| Self(Observed::Socket(fd)))
    }

    /// A TUN whose interface was deleted reports only `EPOLLERR`, and its read then fails.
    pub fn register_tun(source: Arc<dyn std::os::fd::AsRawFd + Send + Sync>) -> io::Result<Self> {
        let fd = Self::watch(source, Interest::READABLE | Interest::WRITABLE)?;
        Ok(Self(Observed::Tun {
            fd: Arc::new(fd),
            error: Mutex::new(None),
        }))
    }

    fn watch(
        source: Arc<dyn std::os::fd::AsRawFd + Send + Sync>,
        interest: Interest,
    ) -> io::Result<AsyncFd<Source>> {
        // SAFETY: the source Arc keeps the descriptor open and stable until deregistration.
        unsafe { AsyncFd::register_with_interest(Source(source), interest) }
            .map_err(|error| error.into_parts().1)
    }

    fn fd(&self) -> &AsyncFd<Source> {
        match &self.0 {
            Observed::Socket(fd) => fd,
            Observed::Tun { fd, .. } => fd,
        }
    }

    pub fn poll_read_ready(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Poll::Ready(result) = self.fd().poll_read_ready(cx) {
            return Poll::Ready(result.map(|_| ()));
        }
        let Observed::Tun { fd, error } = &self.0 else {
            return Poll::Pending;
        };
        let mut error = lock(error);
        let wait = error.get_or_insert_with(|| {
            let fd = Arc::clone(fd);
            Box::pin(async move { fd.ready(Interest::ERROR).await.map(|_| ()) })
        });
        let result = ready!(wait.as_mut().poll(cx));
        *error = None;
        Poll::Ready(result)
    }

    pub fn poll_write_ready(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.fd()
            .poll_write_ready(cx)
            .map(|result| result.map(|_| ()))
    }

    pub fn try_io<T>(
        &self,
        interest: Interest,
        operation: impl FnOnce() -> io::Result<T>,
    ) -> io::Result<T> {
        let Observed::Tun { fd, .. } = &self.0 else {
            return self.fd().try_io(interest, |_| operation());
        };
        let unread = interest.is_readable() && fd.try_io(interest, |_| Ok(())).is_err();
        let side = if unread { Interest::ERROR } else { interest };
        fd.try_io(side, |_| operation())
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
impl SocketObserver {
    pub const AVAILABLE: bool = false;

    pub fn poll_read_ready(&self, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.0 {}
    }

    pub fn poll_write_ready(&self, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.0 {}
    }

    pub fn try_io<T>(
        &self,
        _interest: Interest,
        _operation: impl FnOnce() -> io::Result<T>,
    ) -> io::Result<T> {
        match self.0 {}
    }
}
