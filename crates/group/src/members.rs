use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::sync::Arc;

pub use concord_config::members::Emptiness;

use crate::health::HealthWatch;
use crate::node::{Ghost, Leaf, Node};

/// Tells the current members from replaced ones by the instance of their name. Members of one name are all current.
#[derive(Default)]
pub(crate) struct Names {
    first: HashMap<Arc<str>, usize>,
    namesakes: Vec<Arc<str>>,
}

impl Names {
    fn new(nodes: &[Node]) -> Names {
        let mut names = Names {
            first: HashMap::with_capacity(nodes.len()),
            namesakes: Vec::new(),
        };
        for (position, node) in nodes.iter().enumerate() {
            match names.first.entry(node.name().clone()) {
                Entry::Vacant(entry) => _ = entry.insert(position),
                Entry::Occupied(_) => names.namesakes.push(node.name().clone()),
            }
        }
        names
    }

    pub fn is_current(&self, name: &Arc<str>) -> bool {
        let first = self.first.get_key_value(&**name).map(|(first, _)| first);
        (first.into_iter().chain(&self.namesakes)).any(|held| Arc::ptr_eq(held, name))
    }
}

pub struct Members {
    id: u64,
    nodes: Arc<[Node]>,
    ghosts: Vec<Arc<Ghost>>,
    names: Arc<Names>,
    factors: Box<[f64]>,
    versions: Vec<u32>,
    emptiness: Emptiness,
    watch: Option<Arc<HealthWatch>>,
}

impl Drop for Members {
    fn drop(&mut self) {
        if let Some(watch) = &self.watch {
            for node in self.nodes.iter() {
                node.health().unwatch(watch);
            }
        }
    }
}

impl Members {
    pub(crate) fn empty(provider_count: usize) -> Members {
        Members {
            id: 0,
            nodes: Arc::new([]),
            ghosts: Vec::new(),
            names: Arc::default(),
            factors: Box::new([]),
            versions: vec![u32::MAX; provider_count],
            emptiness: Emptiness::Fallback,
            watch: None,
        }
    }

    pub(crate) fn new(
        id: u64,
        nodes: Arc<[Node]>,
        ghosts: Vec<Arc<Ghost>>,
        factors: Box<[f64]>,
        versions: Vec<u32>,
        emptiness: Emptiness,
        watch: Option<Arc<HealthWatch>>,
    ) -> Members {
        Members {
            id,
            names: Arc::new(Names::new(&nodes)),
            nodes,
            ghosts,
            factors,
            versions,
            emptiness,
            watch,
        }
    }

    pub(crate) fn only_direct(&self, empty_fallback: &Leaf) -> bool {
        match self.emptiness {
            Emptiness::NotEmpty => self.nodes.iter().all(Node::only_direct),
            Emptiness::Fallback => empty_fallback.info().kind.is_direct(),
            Emptiness::Quarantined => false,
        }
    }

    pub(crate) fn id(&self) -> u64 {
        self.id
    }

    pub fn nodes(&self) -> &[Node] {
        &self.nodes
    }

    pub fn ghosts(&self) -> &[Arc<Ghost>] {
        &self.ghosts
    }

    pub(crate) fn versions(&self) -> &[u32] {
        &self.versions
    }

    pub fn emptiness(&self) -> Emptiness {
        self.emptiness
    }

    pub fn find(&self, name: &str) -> Option<&Node> {
        self.index_of(name).and_then(|index| self.nodes.get(index))
    }

    pub(crate) fn index_of(&self, name: &str) -> Option<usize> {
        self.names.first.get(name).copied()
    }

    pub(crate) fn names(&self) -> &Arc<Names> {
        &self.names
    }

    pub(crate) fn has_unique_names(&self) -> bool {
        self.names.namesakes.is_empty()
    }

    pub(crate) fn factor(&self, index: usize) -> f64 {
        self.factors.get(index).copied().unwrap_or(1.0)
    }

    #[cfg(test)]
    pub(crate) fn for_test(names: &[Arc<str>], factors: &[f64]) -> Members {
        use std::sync::atomic::{AtomicU64, Ordering};

        use concord_common::OutboundKind;

        use crate::node::Leaf;
        use crate::priority::normalize_factor;

        static TEST_ID: AtomicU64 = AtomicU64::new(1);
        let behavior = Arc::new(crate::tests::Behavior::default());
        let nodes: Vec<Node> = names
            .iter()
            .map(|name| {
                let outbound = crate::tests::FakeNode::outbound(
                    name,
                    OutboundKind::Direct,
                    true,
                    behavior.clone(),
                );
                Node::Leaf(Leaf::new(outbound, None))
            })
            .collect();
        let factors: Box<[f64]> = factors
            .iter()
            .map(|factor| normalize_factor(*factor))
            .collect();
        let emptiness = if nodes.is_empty() {
            Emptiness::Fallback
        } else {
            Emptiness::NotEmpty
        };
        Members::new(
            TEST_ID.fetch_add(1, Ordering::Relaxed),
            nodes.into(),
            Vec::new(),
            factors,
            Vec::new(),
            emptiness,
            None,
        )
    }
}
