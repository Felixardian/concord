use std::future::Future;
use std::io;

use tokio::sync::watch;

pub struct Resets(watch::Sender<()>);

#[derive(Clone)]
pub struct Ticket(watch::Receiver<()>);

impl Default for Resets {
    fn default() -> Self {
        Resets(watch::Sender::new(()))
    }
}

impl Resets {
    pub fn ticket(&self) -> Ticket {
        Ticket(self.0.subscribe())
    }

    pub fn bump(&self) {
        self.0.send_replace(());
    }
}

impl Ticket {
    pub fn current(&self) -> bool {
        matches!(self.0.has_changed(), Ok(false))
    }

    /// Drops `dial` once a reset runs: one begun on the old network may never finish.
    pub async fn dial<T>(&self, dial: impl Future<Output = io::Result<T>>) -> io::Result<T> {
        let mut resets = self.0.clone();
        tokio::select! {
            biased;
            _ = resets.changed() => Err(overtaken()),
            dialled = dial => dialled,
        }
    }

    /// Ends once a reset runs, and never when the pool is gone without one.
    pub async fn reset(&self) {
        if self.0.clone().changed().await.is_err() {
            std::future::pending().await
        }
    }
}

pub fn overtaken() -> io::Error {
    io::Error::new(
        io::ErrorKind::ConnectionAborted,
        "the network changed while connecting",
    )
}
