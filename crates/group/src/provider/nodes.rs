use std::collections::HashMap;
use std::sync::Arc;

use concord_config::LoadReport;

use crate::node::{Leaf, Node};

#[derive(Default)]
pub(crate) struct Content {
    pub nodes: Vec<Node>,
    pub report: LoadReport,
}

/// What a provider holds right now. A new content gives a new value with the
/// next version, so a reader never sees half of an update.
pub struct ProviderNodes {
    version: u32,
    nodes: Vec<Node>,
    first: HashMap<Arc<str>, usize>,
    report: LoadReport,
}

impl ProviderNodes {
    pub(crate) fn new(version: u32, content: Content) -> Self {
        let Content { nodes, report } = content;
        let mut first = HashMap::new();
        for (index, node) in nodes.iter().enumerate() {
            first.entry(node.name().clone()).or_insert(index);
        }
        ProviderNodes {
            version,
            nodes,
            first,
            report,
        }
    }

    pub(crate) fn report(&self) -> &LoadReport {
        &self.report
    }

    pub fn version(&self) -> u32 {
        self.version
    }

    pub fn nodes(&self) -> &[Node] {
        &self.nodes
    }

    pub fn len(&self) -> usize {
        self.first.len()
    }

    pub fn is_empty(&self) -> bool {
        self.first.is_empty()
    }

    pub fn get(&self, name: &str) -> Option<&Arc<Leaf>> {
        match self.nodes.get(self.winner(name)?)? {
            Node::Leaf(leaf) => Some(leaf),
            Node::Group(_) => None,
        }
    }

    pub(crate) fn winner(&self, name: &str) -> Option<usize> {
        self.first.get(name).copied()
    }

    pub(crate) fn winners(&self) -> impl Iterator<Item = &Node> {
        self.nodes
            .iter()
            .enumerate()
            .filter_map(|(i, node)| (self.winner(node.name()) == Some(i)).then_some(node))
    }
}
