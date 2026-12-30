use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use concord_common::sync::lock;
use concord_common::{Address, Network, Underlay};

use super::{Outbounds, dummy_flow};
use crate::check::identity;
use crate::group::{Pick, Touch};
use crate::node::{Leaf, Node};

/// By identity. Holding the nodes keeps an identity from passing to another one.
pub(super) type Referenced = HashMap<usize, Arc<Leaf>>;

impl Outbounds {
    /// Only the nodes that traffic sent to `names` takes now keep their idle connections.
    pub fn refer_to<'a>(&self, names: impl IntoIterator<Item = &'a str>) {
        let next = self.reached(names);
        let mut referenced = lock(&self.referenced);
        for (id, leaf) in &next {
            if !referenced.contains_key(id) {
                keep(leaf, true);
            }
        }
        for (id, leaf) in referenced.iter() {
            if !next.contains_key(id) {
                keep(leaf, false);
            }
        }
        *referenced = next;
    }

    /// Closes the connections nothing uses now, which `refer_to` leaves open.
    pub fn close_idle(&self) {
        let referenced = lock(&self.referenced);
        for leaf in referenced.values() {
            keep(leaf, false);
            keep(leaf, true);
        }
        let nodes = referenced.len();
        tracing::debug!("[Idle] closed the connections nothing used, if any, of {nodes} nodes");
    }

    fn reached<'a>(&self, names: impl IntoIterator<Item = &'a str>) -> Referenced {
        let flow = dummy_flow(Address::new("", 0), Network::Tcp);
        let mut groups = HashSet::new();
        let mut leaves = Referenced::new();
        let roots = names.into_iter().filter_map(|name| self.node(name));
        let mut pending: Vec<Node> = roots.collect();
        while let Some(node) = pending.pop() {
            let id = identity(&node);
            match node {
                Node::Group(group) => {
                    if !groups.insert(id) {
                        continue;
                    }
                    if group.is_load_balance() {
                        let members = group.members();
                        pending.extend(group.listed(&members).iter().cloned());
                    } else if let Pick::Node(picked) = group.pick(&flow, None, Touch::Peek) {
                        pending.push(picked);
                    }
                }
                Node::Leaf(leaf) => {
                    if leaves.insert(id, leaf.clone()).is_some() {
                        continue;
                    }
                    match leaf.outbound().underlay() {
                        Underlay::Policy(name) | Underlay::Dialer(name) => {
                            pending.extend(self.node(name));
                        }
                        Underlay::Own | Underlay::Device => {}
                    }
                }
            }
        }
        leaves
    }
}

fn keep(leaf: &Leaf, keep: bool) {
    if let Some(idle) = leaf.outbound().idle() {
        idle.keep(keep);
    }
}
