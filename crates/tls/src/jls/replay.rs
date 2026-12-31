use std::sync::Mutex;

use concord_common::seen::SeenKeys;
use concord_common::sync::lock;

/// Maximum authenticated ClientHello randoms kept per JLS listener.
const REPLAY_CAPACITY: usize = 16_384;

/// Bounded capacity-only FIFO replay filter for authenticated JLS ClientHello randoms.
/// Outlives the server a reload replaces (reference-choices `JLS replay filter`).
pub struct JlsReplays(Mutex<SeenKeys<[u8; 32]>>);

impl Default for JlsReplays {
    fn default() -> Self {
        Self::with_capacity(REPLAY_CAPACITY)
    }
}

impl JlsReplays {
    /// Records an authenticated ClientHello `random`. Returns `true` if fresh, or `false` if
    /// already present (caller falls back with zero server bytes).
    pub(super) fn record_authenticated(&self, random: [u8; 32]) -> bool {
        lock(&self.0).first(&random, |random| *random)
    }

    pub(super) fn with_capacity(capacity: usize) -> Self {
        Self(Mutex::new(SeenKeys::new(capacity)))
    }
}
