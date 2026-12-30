use std::any::Any;
use std::sync::{Arc, Mutex, Weak};

use crate::IdleConnections;
use crate::sync::lock;

/// Connections held by their users, and by the pool too while it is to keep them. Dropping the
/// last hold on one has to close it.
pub struct IdleSet<T: ?Sized> {
    keep: bool,
    conns: Vec<Pooled<T>>,
}

struct Pooled<T: ?Sized> {
    conn: Weak<T>,
    kept: Option<Arc<T>>,
}

impl<T: ?Sized> Default for IdleSet<T> {
    fn default() -> Self {
        IdleSet {
            keep: true,
            conns: Vec::new(),
        }
    }
}

impl<T: ?Sized> IdleSet<T> {
    pub fn push(&mut self, conn: &Arc<T>) {
        self.conns.push(Pooled {
            conn: Arc::downgrade(conn),
            kept: self.keep.then(|| conn.clone()),
        });
    }

    pub fn iter(&self) -> impl Iterator<Item = Arc<T>> {
        self.conns.iter().filter_map(|pooled| pooled.conn.upgrade())
    }

    /// Takes out the connections `stays` turns down, and those already closed.
    pub fn retain(&mut self, mut stays: impl FnMut(&Arc<T>) -> bool) -> Vec<Arc<T>> {
        let mut removed = Vec::new();
        self.conns.retain(|pooled| {
            let Some(conn) = pooled.conn.upgrade() else {
                return false;
            };
            let stays = stays(&conn);
            if !stays {
                removed.push(conn);
            }
            stays
        });
        removed
    }

    pub fn take(&mut self) -> Vec<Arc<T>> {
        self.retain(|_| false)
    }

    /// Returns what it let go of, for the caller to drop outside its lock.
    fn keep(&mut self, keep: bool) -> Vec<Arc<T>> {
        self.keep = keep;
        let released = self.conns.iter_mut().filter_map(|pooled| {
            let kept = keep.then(|| pooled.conn.upgrade()).flatten();
            std::mem::replace(&mut pooled.kept, kept)
        });
        released.collect()
    }
}

pub fn hold_all<'a>(
    pools: impl IntoIterator<Item = &'a dyn IdleConnections>,
) -> Option<Arc<dyn Any + Send + Sync>> {
    let held = pools.into_iter().filter_map(IdleConnections::hold);
    let held: Vec<_> = held.collect();
    (!held.is_empty()).then(|| Arc::new(held) as _)
}

/// Pools made one by one, each to keep its connections as the ones before it do.
#[derive(Default)]
pub struct Slots<S> {
    unkept: bool,
    pub made: Vec<Arc<S>>,
}

impl<S: IdleConnections + Default> Slots<S> {
    pub fn add(&mut self) -> Arc<S> {
        let slot = Arc::<S>::default();
        slot.keep(!self.unkept);
        self.made.push(slot.clone());
        slot
    }
}

impl<S: IdleConnections> IdleConnections for Mutex<Slots<S>> {
    fn keep(&self, keep: bool) {
        let mut slots = lock(self);
        slots.unkept = !keep;
        slots.made.iter().for_each(|slot| slot.keep(keep));
    }

    fn hold(&self) -> Option<Arc<dyn Any + Send + Sync>> {
        hold_all(lock(self).made.iter().map(|slot| &**slot as _))
    }
}

pub trait IdlePool: Send {
    type Conn: Send + Sync + ?Sized + 'static;

    fn idle(&mut self) -> &mut IdleSet<Self::Conn>;
}

impl<T: Send + Sync + ?Sized + 'static> IdlePool for IdleSet<T> {
    type Conn = T;

    fn idle(&mut self) -> &mut IdleSet<T> {
        self
    }
}

impl<P: IdlePool> IdleConnections for Mutex<P> {
    fn keep(&self, keep: bool) {
        let released = lock(self).idle().keep(keep);
        drop(released);
    }

    fn hold(&self) -> Option<Arc<dyn Any + Send + Sync>> {
        let held: Vec<_> = lock(self).idle().iter().collect();
        (!held.is_empty()).then(|| Arc::new(held) as _)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pool_made_later_keeps_as_the_ones_before_it() {
        let slots = Mutex::<Slots<Mutex<IdleSet<()>>>>::default();
        let conn = Arc::new(());
        slots.keep(false);
        lock(&lock(&slots).add()).push(&conn);
        assert_eq!(Arc::strong_count(&conn), 1);
        slots.keep(true);
        lock(&lock(&slots).add()).push(&conn);
        assert_eq!(Arc::strong_count(&conn), 3);
    }
}
