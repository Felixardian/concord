use std::borrow::Cow;
use std::sync::Arc;

use concord_common::{Outbound, OutboundInfo};
use concord_config::members::Candidate;

use crate::group::Group;
use crate::health::NodeHealth;

/// A proxy the core builds a connection from, with the results of its tests.
pub struct Leaf {
    outbound: Arc<dyn Outbound>,
    provider: Option<Arc<str>>,
    health: NodeHealth,
}

impl Leaf {
    /// The node keeps no idle connection until `Outbounds::refer_to` reaches it.
    pub fn new(outbound: Arc<dyn Outbound>, provider: Option<Arc<str>>) -> Arc<Leaf> {
        if let Some(idle) = outbound.idle() {
            idle.keep(false);
        }
        let available = outbound.unavailable().is_none();
        Arc::new(Leaf {
            outbound,
            provider,
            health: NodeHealth::new(available),
        })
    }

    pub fn outbound(&self) -> &Arc<dyn Outbound> {
        &self.outbound
    }

    pub fn info(&self) -> &OutboundInfo {
        self.outbound.info()
    }

    pub fn name(&self) -> &Arc<str> {
        &self.outbound.info().name
    }

    pub fn provider(&self) -> Option<&Arc<str>> {
        self.provider.as_ref()
    }

    pub fn health(&self) -> &NodeHealth {
        &self.health
    }

    pub(crate) fn wire_name(&self) -> Cow<'static, str> {
        match self.outbound.unavailable() {
            Some(why) => why.type_name.clone(),
            None => self.info().kind.wire_name().into(),
        }
    }
}

#[derive(Clone)]
pub enum Node {
    Leaf(Arc<Leaf>),
    Group(Arc<Group>),
}

impl Node {
    pub(crate) fn is_unavailable(&self) -> bool {
        matches!(self, Node::Leaf(leaf) if leaf.outbound().unavailable().is_some())
    }

    pub(crate) fn only_direct(&self) -> bool {
        match self {
            Node::Leaf(leaf) => leaf.info().kind.is_direct(),
            Node::Group(group) => group.only_direct(),
        }
    }

    pub fn name(&self) -> &Arc<str> {
        match self {
            Node::Leaf(leaf) => leaf.name(),
            Node::Group(group) => group.name(),
        }
    }

    /// The spelling the host compares: `Shadowsocks`, `Selector` and so on.
    pub fn type_name(&self) -> &str {
        match self {
            Node::Leaf(leaf) => match leaf.outbound().unavailable() {
                Some(why) => &why.type_name,
                None => leaf.info().kind.wire_name(),
            },
            Node::Group(group) => group.type_name(),
        }
    }

    pub fn health(&self) -> &NodeHealth {
        match self {
            Node::Leaf(leaf) => leaf.health(),
            Node::Group(group) => group.health(),
        }
    }

    pub fn same(&self, other: &Node) -> bool {
        match (self, other) {
            (Node::Leaf(a), Node::Leaf(b)) => Arc::ptr_eq(a, b),
            (Node::Group(a), Node::Group(b)) => Arc::ptr_eq(a, b),
            _ => false,
        }
    }

    pub fn provider(&self) -> Option<&Arc<str>> {
        match self {
            Node::Leaf(leaf) => leaf.provider(),
            Node::Group(_) => None,
        }
    }
}

impl Candidate for Node {
    fn name(&self) -> &str {
        Node::name(self)
    }

    fn type_name(&self) -> &str {
        Node::type_name(self)
    }
}
