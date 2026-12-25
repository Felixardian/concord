use std::io;
use std::sync::Arc;
use std::time::Duration;

use tokio::task::LocalKey;

use crate::CoreError;

/// One step in the resolution path inherited by nested dials.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub enum DnsHop {
    Outbound(Arc<str>),
    Listener(Arc<str>),
}

tokio::task_local! {
    /// A pooled dial starts a fresh `DialCx`, so loops across pools need the enclosing nodes.
    pub static POOL_DIALS: Vec<Arc<str>>;
    /// Nodes whose mux sessions the current dial is establishing.
    pub static MUX_DIALS: Vec<Arc<str>>;
    /// The DNS path across a node’s own lookups.
    pub static THROUGH: Arc<[DnsHop]>;
}

type Dialing = LocalKey<Vec<Arc<str>>>;

/// Fails when this task is already inside a dial for `node`. By instance: two nodes of different
/// providers may share a name.
pub fn refuse_loop(chain: &'static Dialing, node: &Arc<str>) -> Result<(), CoreError> {
    let entered = chain.try_with(|dialing| dialing.iter().any(|seen| Arc::ptr_eq(seen, node)));
    if entered.unwrap_or(false) {
        return Err(CoreError::DialerLoop(node.to_string()));
    }
    Ok(())
}

/// What `chain` is to hold inside a dial for `node`.
pub fn enter_dial(chain: &'static Dialing, node: &Arc<str>) -> Result<Vec<Arc<str>>, CoreError> {
    refuse_loop(chain, node)?;
    let mut dialing = chain.try_with(Clone::clone).unwrap_or_default();
    dialing.push(node.clone());
    Ok(dialing)
}

/// Capture before publishing a shared dial. Any waiter can poll it, including the first poll.
pub fn inherit<F: Future>(dial: F) -> impl Future<Output = F::Output> {
    let dial = POOL_DIALS.scope(POOL_DIALS.try_with(Clone::clone).unwrap_or_default(), dial);
    let dial = MUX_DIALS.scope(MUX_DIALS.try_with(Clone::clone).unwrap_or_default(), dial);
    let dial = THROUGH.scope(THROUGH.try_with(Arc::clone).unwrap_or_default(), dial);
    crate::query_trail::on_trail(dial)
}

/// `future`, failing with `TimedOut` once `wait` is over.
pub async fn bounded<T>(
    wait: Option<Duration>,
    future: impl Future<Output = io::Result<T>>,
) -> io::Result<T> {
    match wait {
        Some(wait) => tokio::time::timeout(wait, future)
            .await
            .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?,
        None => future.await,
    }
}
