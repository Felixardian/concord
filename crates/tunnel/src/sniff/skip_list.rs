use std::net::IpAddr;
use std::time::Duration;

use concord_dns::LruCache;
use tokio::time::Instant;

pub(super) type SkipKey = (Option<IpAddr>, u16);

const CAPACITY: usize = 128;
const MAX_AGE: Duration = Duration::from_secs(600);
pub(super) const FAILURES_BEFORE_SKIP: u8 = 5;

/// Destinations whose sniffing failed: how often, and until when that counts.
pub(super) struct SkipList(LruCache<SkipKey, (u8, Instant)>);

impl Default for SkipList {
    fn default() -> Self {
        SkipList(LruCache::new(CAPACITY))
    }
}

impl SkipList {
    pub(super) fn get(&mut self, key: &SkipKey) -> Option<u8> {
        let (failures, expires) = *self.0.get(key)?;
        if expires <= Instant::now() {
            self.0.remove(key);
            return None;
        }
        Some(failures)
    }

    pub(super) fn record_failure(&mut self, key: SkipKey) {
        let failures = self.get(&key).unwrap_or(0).min(FAILURES_BEFORE_SKIP) + 1;
        self.0.insert(key, (failures, Instant::now() + MAX_AGE));
    }

    pub(super) fn delete(&mut self, key: &SkipKey) {
        self.0.remove(key);
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    fn key(n: u8) -> SkipKey {
        (Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, n))), 443)
    }

    #[tokio::test(start_paused = true)]
    async fn failures_count_up_and_saturate_past_the_threshold() {
        let mut list = SkipList::default();
        assert_eq!(list.get(&key(1)), None);
        for expected in 1..=6 {
            list.record_failure(key(1));
            assert_eq!(list.get(&key(1)), Some(expected));
        }
        list.record_failure(key(1));
        assert_eq!(list.get(&key(1)), Some(6));
    }

    #[tokio::test(start_paused = true)]
    async fn delete_forgets_the_destination() {
        let mut list = SkipList::default();
        list.record_failure(key(1));
        list.delete(&key(1));
        assert_eq!(list.get(&key(1)), None);
    }

    #[tokio::test(start_paused = true)]
    async fn entries_expire_after_ten_minutes() {
        let mut list = SkipList::default();
        list.record_failure(key(1));
        tokio::time::advance(Duration::from_secs(599)).await;
        assert_eq!(list.get(&key(1)), Some(1));
        tokio::time::advance(Duration::from_secs(601)).await;
        assert_eq!(list.get(&key(1)), None);
    }

    #[tokio::test(start_paused = true)]
    async fn a_new_failure_renews_the_age() {
        let mut list = SkipList::default();
        list.record_failure(key(1));
        tokio::time::advance(Duration::from_secs(400)).await;
        list.record_failure(key(1));
        tokio::time::advance(Duration::from_secs(400)).await;
        assert_eq!(list.get(&key(1)), Some(2));
    }

    #[tokio::test(start_paused = true)]
    async fn the_least_recently_used_destination_is_evicted() {
        let mut list = SkipList::default();
        for n in 0..=127 {
            list.record_failure((Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, n))), 80));
        }
        assert_eq!(
            list.get(&(Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0))), 80)),
            Some(1)
        );
        list.record_failure(key(1));
        assert_eq!(
            list.get(&(Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))), 80)),
            None
        );
        assert_eq!(
            list.get(&(Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0))), 80)),
            Some(1)
        );
    }
}
