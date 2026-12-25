#[cfg(any(windows, test))]
#[cfg_attr(
    not(windows),
    allow(dead_code, reason = "only Windows shares its table reads")
)]
mod batch;
#[cfg(target_os = "macos")]
mod darwin;
#[cfg(linux_host)]
mod linux;
#[cfg(any(windows, test))]
#[cfg_attr(
    not(windows),
    allow(dead_code, reason = "only parsed in tests off Windows")
)]
mod mib;
#[cfg(windows)]
mod nsi;
pub mod procnet;
#[cfg(windows)]
mod windows;

#[cfg(not(windows))]
use concord_common::{FlowKey, ProcessInfo};

#[cfg(windows)]
pub(crate) use windows::Owners;

#[derive(Clone, Copy)]
enum Bound {
    Exactly,
    Wildcard,
}

/// A socket bound to the source address owns the flow over a wildcard one on the same port,
/// wherever either sits in the system's table.
fn closest_bind<T>(sockets: impl IntoIterator<Item = (Bound, T)>) -> Option<T> {
    let mut wildcard = None;
    for (bound, socket) in sockets {
        match bound {
            Bound::Exactly => return Some(socket),
            Bound::Wildcard => wildcard = wildcard.or(Some(socket)),
        }
    }
    wildcard
}

#[cfg(any(windows, target_os = "macos", linux_host, test))]
pub(crate) async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> T + Send + 'static,
) -> Option<T> {
    tokio::task::spawn_blocking(work)
        .await
        .inspect_err(|err| tracing::warn!("process lookup task failed: {err}"))
        .ok()
}

/// Next buffer capacity for a kernel-sized table read: starts at `needed`, then at least
/// doubles on retry, returning `None` once the capacity cannot strictly grow within `max`.
#[cfg(any(target_os = "macos", windows, test))]
pub(crate) fn next_capacity(prev: usize, needed: usize, max: usize) -> Option<usize> {
    let next = needed.max(prev.saturating_mul(2)).min(max);
    (next > prev).then_some(next)
}

#[cfg(not(windows))]
#[derive(Default)]
pub(crate) struct Owners;

#[cfg(not(windows))]
impl Owners {
    /// `None` on Android, where only the embedding app can answer.
    pub(crate) async fn find(&self, flow: &FlowKey) -> Option<ProcessInfo> {
        #[cfg(target_os = "macos")]
        use darwin::find;
        #[cfg(linux_host)]
        use linux::find;
        #[cfg(any(target_os = "macos", linux_host))]
        {
            let (network, src) = (flow.network, flow.src);
            blocking(move || find(network, src)).await.flatten()
        }
        #[cfg(not(any(target_os = "macos", linux_host)))]
        {
            let _ = flow;
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn next_capacity_grows_monotonically_and_stops_at_max() {
        assert_eq!(next_capacity(0, 10, 100), Some(10));
        assert_eq!(next_capacity(10, 12, 100), Some(20));
        assert_eq!(next_capacity(20, 60, 100), Some(60));
        assert_eq!(next_capacity(60, 70, 100), Some(100));
        assert_eq!(next_capacity(100, 120, 100), None);
        assert_eq!(next_capacity(0, 0, 100), None);
    }
}
