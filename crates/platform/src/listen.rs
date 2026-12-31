use std::convert::Infallible;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::TcpListener;

/// The kernel lowers it to its own limit (Linux and macOS `somaxconn`; Windows `SOMAXCONN`
/// asks the provider for its maximum), the limit Go reads for every listener.
pub const LISTEN_BACKLOG: i32 = i32::MAX;
const MIN_BACKOFF: Duration = Duration::from_millis(5);
const MAX_BACKOFF: Duration = Duration::from_secs(1);

pub fn next_backoff(previous: Duration) -> Duration {
    (previous * 2).clamp(MIN_BACKOFF, MAX_BACKOFF)
}

/// A wildcard that cannot be bound as IPv6 falls back to IPv4; a taken port
/// does not, because the IPv4 attempt would only hide the conflict.
pub fn bind_wildcard<T>(
    port: u16,
    mut bind: impl FnMut(SocketAddr) -> io::Result<T>,
) -> io::Result<T> {
    match bind((Ipv6Addr::UNSPECIFIED, port).into()) {
        Err(err)
            if !matches!(
                err.kind(),
                io::ErrorKind::AddrInUse | io::ErrorKind::PermissionDenied
            ) =>
        {
            bind((Ipv4Addr::UNSPECIFIED, port).into())
        }
        bound => bound,
    }
}

/// Where `protocol` is refused, as MPTCP can be, the type's default serves.
pub fn listener_socket(
    addr: SocketAddr,
    ty: Type,
    protocol: Option<Protocol>,
    dual_stack: bool,
    mark: u32,
) -> io::Result<Socket> {
    let domain = Domain::for_address(addr);
    let socket = match Socket::new(domain, ty, protocol) {
        Err(_) if protocol.is_some() => Socket::new(domain, ty, None),
        opened => opened,
    }?;
    crate::transparent::prepare_listener(&socket, dual_stack)?;
    if mark != 0 {
        crate::set_routing_mark(&socket, mark)?;
    }
    Ok(socket)
}

pub fn listen_wildcard(port: u16) -> io::Result<TcpListener> {
    bind_wildcard(port, |addr| {
        let socket = listener_socket(addr, Type::STREAM, None, addr.is_ipv6(), 0)?;
        socket.bind(&addr.into())?;
        socket.listen(LISTEN_BACKLOG)?;
        socket.set_nonblocking(true)?;
        TcpListener::from_std(socket.into())
    })
}

pub async fn accept_loop<T, Fut>(
    name: &str,
    mut accept: impl FnMut() -> Fut,
    mut on_accept: impl FnMut(T),
) -> Infallible
where
    Fut: Future<Output = io::Result<T>>,
{
    let mut delay = Duration::ZERO;
    loop {
        match accept().await {
            Ok(accepted) => {
                delay = Duration::ZERO;
                on_accept(accepted);
            }
            Err(err) if is_lost_connection(&err) => {}
            Err(err) => {
                if delay.is_zero() {
                    tracing::warn!("{name}: accept failed: {err}");
                }
                delay = next_backoff(delay);
                tokio::time::sleep(delay).await;
            }
        }
    }
}

/// Errors accept(2) says to retry like `EAGAIN`: they belong to the dequeued connection.
pub(crate) fn is_lost_connection(err: &io::Error) -> bool {
    match err.kind() {
        io::ErrorKind::ConnectionAborted
        | io::ErrorKind::ConnectionReset
        | io::ErrorKind::ConnectionRefused
        | io::ErrorKind::Interrupted
        | io::ErrorKind::NetworkUnreachable
        | io::ErrorKind::HostUnreachable => true,
        // WSAENETDOWN means the whole network subsystem failed.
        #[cfg(unix)]
        io::ErrorKind::NetworkDown => true,
        _ => is_pending_errno(err),
    }
}

/// Errors of a UDP receive that belong to one datagram, not to the socket. Windows fails the
/// receive of one longer than the buffer, which others cut short.
pub fn is_lost_datagram(err: &io::Error) -> bool {
    #[cfg(windows)]
    if err.raw_os_error() == Some(windows_sys::Win32::Networking::WinSock::WSAEMSGSIZE) {
        return true;
    }
    is_lost_connection(err)
}

/// By errno, as `EOPNOTSUPP` shares the `Unsupported` kind with `ENOSYS`, which keeps backing off.
#[cfg(unix)]
fn is_pending_errno(err: &io::Error) -> bool {
    match err.raw_os_error() {
        Some(libc::EPROTO | libc::ENOPROTOOPT | libc::EHOSTDOWN | libc::EOPNOTSUPP) => true,
        #[cfg(any(target_os = "linux", target_os = "android"))]
        Some(libc::ENONET) => true,
        _ => false,
    }
}

#[cfg(not(unix))]
fn is_pending_errno(_: &io::Error) -> bool {
    false
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;

    use super::*;

    #[tokio::test(start_paused = true)]
    async fn accept_errors_back_off_from_five_milliseconds_and_lost_connections_do_not() {
        let mut steps = VecDeque::from([
            Err(io::Error::from(io::ErrorKind::ConnectionAborted)),
            Err(io::Error::from_raw_os_error(24)),
            Err(io::Error::other("second in streak")),
            Ok(()),
            Err(io::Error::other("after recovery")),
        ]);
        let start = tokio::time::Instant::now();
        let mut elapsed_ms = Vec::new();
        let mut accepted = 0;
        let accept = || {
            elapsed_ms.push(start.elapsed().as_millis());
            let next = steps.pop_front();
            async move {
                match next {
                    Some(step) => step,
                    None => std::future::pending().await,
                }
            }
        };
        let run = accept_loop("test", accept, |()| accepted += 1);
        let never = tokio::time::timeout(Duration::from_secs(60), run).await;
        assert!(never.is_err());
        assert_eq!(accepted, 1);
        assert_eq!(elapsed_ms, [0, 0, 5, 15, 15, 20]);
    }

    #[test]
    fn backoff_doubles_from_five_milliseconds_to_one_second() {
        let mut delay = Duration::ZERO;
        let mut seen = Vec::new();
        for _ in 0..10 {
            delay = next_backoff(delay);
            seen.push(delay.as_millis());
        }
        assert_eq!(seen, [5, 10, 20, 40, 80, 160, 320, 640, 1000, 1000]);
    }

    #[test]
    fn errors_of_one_connection_do_not_back_off() {
        for kind in [
            io::ErrorKind::ConnectionAborted,
            io::ErrorKind::ConnectionReset,
            io::ErrorKind::ConnectionRefused,
            io::ErrorKind::Interrupted,
            io::ErrorKind::NetworkUnreachable,
            io::ErrorKind::HostUnreachable,
        ] {
            assert!(is_lost_connection(&io::Error::from(kind)), "{kind:?}");
        }
        assert!(!is_lost_connection(&io::Error::other("x")));
        assert!(!is_lost_connection(&io::Error::from(
            io::ErrorKind::PermissionDenied
        )));
    }

    #[cfg(unix)]
    #[test]
    fn pending_errnos_retry_and_persistent_ones_back_off() {
        let raw = io::Error::from_raw_os_error;
        let pending = [
            libc::EPROTO,
            libc::ENOPROTOOPT,
            libc::EHOSTDOWN,
            libc::EOPNOTSUPP,
            libc::ENETDOWN,
        ];
        #[cfg(any(target_os = "linux", target_os = "android"))]
        assert!(is_lost_connection(&raw(libc::ENONET)));
        for errno in pending {
            assert!(is_lost_connection(&raw(errno)), "errno {errno}");
        }
        for errno in [
            libc::ENOSYS,
            libc::EPERM,
            libc::EMFILE,
            libc::ENFILE,
            libc::ENOBUFS,
        ] {
            assert!(!is_lost_connection(&raw(errno)), "errno {errno}");
        }
    }
}
