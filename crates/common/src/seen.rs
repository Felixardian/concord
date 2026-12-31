use std::borrow::Borrow;
use std::collections::{HashSet, VecDeque};
use std::hash::Hash;

/// The last `capacity` distinct keys; a new one past that forgets the oldest.
pub struct SeenKeys<K> {
    capacity: usize,
    order: VecDeque<K>,
    present: HashSet<K>,
}

impl<K: Clone + Eq + Hash> SeenKeys<K> {
    pub fn new(capacity: usize) -> Self {
        SeenKeys {
            capacity,
            order: VecDeque::new(),
            present: HashSet::new(),
        }
    }

    pub fn first<Q>(&mut self, key: &Q, own: impl FnOnce(&Q) -> K) -> bool
    where
        K: Borrow<Q>,
        Q: Eq + Hash + ?Sized,
    {
        if self.present.contains(key) {
            return false;
        }
        if self.order.len() >= self.capacity
            && let Some(oldest) = self.order.pop_front()
        {
            self.present.remove::<K>(&oldest);
        }
        let key = own(key);
        self.present.insert(key.clone());
        self.order.push_back(key);
        true
    }
}
