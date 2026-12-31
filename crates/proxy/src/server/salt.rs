use std::sync::{Arc, Mutex};

use concord_common::seen::SeenKeys;

use crate::util::lock;

const MAX_SALTS: usize = 16_384;

/// Bounded FIFO filter of authenticated AEAD salts, held across reloads so a captured
/// connection cannot be replayed against a listener.
pub(super) struct SaltFilter(Mutex<SeenKeys<Arc<[u8]>>>);

impl Default for SaltFilter {
    fn default() -> Self {
        Self(Mutex::new(SeenKeys::new(MAX_SALTS)))
    }
}

impl SaltFilter {
    /// Records an authenticated salt. Returns `false` if the salt was already seen.
    pub(super) fn record(&self, salt: &[u8]) -> bool {
        lock(&self.0).first(salt, |salt| salt.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn salt_filter_rejects_duplicates_and_evicts_oldest_at_cap() {
        let salt = |n: usize| {
            let mut salt = [0u8; 16];
            salt[..8].copy_from_slice(&u64::try_from(n).unwrap().to_be_bytes());
            salt
        };
        let filter = SaltFilter::default();
        assert!(filter.record(&salt(0)));
        assert!(!filter.record(&salt(0)));

        for n in 1..=MAX_SALTS {
            assert!(filter.record(&salt(n)));
        }
        assert!(!filter.record(&salt(1)));
        assert!(!filter.record(&salt(MAX_SALTS)));
        assert!(filter.record(&salt(0)));
    }
}
