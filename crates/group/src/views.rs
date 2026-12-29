use std::collections::HashSet;
use std::sync::Arc;

use concord_common::{Address, Excerpt, Network, Underlay};

use crate::group::Group;
use crate::health::HealthSnapshot;
use crate::node::{Item, Leaf, Node};
use crate::outbounds::{Entry, Outbounds, dummy_flow};

pub use concord_config::listing::{GroupView, NodeView, Provided, ProxyView, ProxyViews};

fn node_view(leaf: &Leaf) -> NodeView {
    NodeView {
        name: leaf.name().clone(),
        kind: leaf.info().kind.wire_name(),
        provider: leaf.provider().cloned(),
        dialer_proxy: match leaf.outbound().underlay() {
            Underlay::Dialer(via) => Some(via.into()),
            Underlay::Own | Underlay::Device | Underlay::Policy(_) => None,
        },
    }
}

impl Outbounds {
    fn group_view(&self, group: &Arc<Group>, of: &Excerpt) -> GroupView {
        let flow = dummy_flow(Address::new("", 0), Network::Tcp);
        let members = group.members();
        let (listing, more) = group.listing(&members, of);
        let view = GroupView {
            name: group.name().clone(),
            kind: group.kind(),
            now: Some(group.now(&flow)),
            all: Some(listing),
            more,
            test_url: group.url().to_string(),
            expected_status: Some(group.expected_text().to_string()),
            fixed: Some(group.fixed(&members)),
            hidden: group.hidden(),
            icon: group.icon().to_string(),
            empty_fallback: group.empty_fallback().name().clone(),
        };
        view.of_its_kind(&self.shared.default_url)
    }

    fn own_leaves(&self) -> impl Iterator<Item = &Arc<Leaf>> {
        let names = self.node_order().iter();
        names.filter_map(|name| match self.table().get(name) {
            Some(Entry::Leaf(leaf)) => Some(leaf),
            _ => None,
        })
    }

    /// The profile's own nodes and groups, including those whose name a provider's node
    /// takes in `views`.
    pub fn profile_members(&self) -> Vec<(ProxyView, NodeStateView)> {
        let leaves = self.own_leaves().map(|leaf| {
            let state = self.state_of(&Node::Leaf(leaf.clone()));
            (ProxyView::Node(node_view(leaf)), state)
        });
        let groups = self.groups().iter().map(|group| {
            let state = self.state_of(&Node::Group(group.clone()));
            (
                ProxyView::Group(self.group_view(group, &Excerpt::default())),
                state,
            )
        });
        leaves.chain(groups).collect()
    }

    /// The profile's own node or group of the name, whatever a rule reaches by it.
    pub fn profile_node(&self, name: &str) -> Option<Node> {
        if let Some(group) = self.groups().iter().find(|g| g.name().as_ref() == name) {
            return Some(Node::Group(group.clone()));
        }
        let leaf = self
            .own_leaves()
            .find(|leaf| leaf.name().as_ref() == name)?;
        Some(Node::Leaf(leaf.clone()))
    }

    fn visit_routable(&self, mut visit: impl FnMut(Node)) {
        let mut provided = Provided::default();
        let mut from_providers = Vec::new();
        for provider in self.providers() {
            for item in provider.nodes().winners() {
                let dropped = matches!(item, Item::Ghost(_));
                if provided.takes(item.name(), dropped)
                    && let Item::Live(node) = item
                {
                    from_providers.push(node.clone());
                }
            }
        }
        for name in self.node_order() {
            if !provided.has(name)
                && let Some(Entry::Leaf(leaf)) = self.table().get(name)
            {
                visit(Node::Leaf(leaf.clone()));
            }
        }
        for node in from_providers {
            visit(node);
        }
        for group in self.groups() {
            if !provided.has(group.name()) {
                visit(Node::Group(group.clone()));
            } else if provided.has_dropped(group.name()) {
                // A quarantined name hides the row but still settles the group's stale pick.
                group.now(&dummy_flow(Address::new("", 0), Network::Tcp));
            }
        }
    }

    /// What `proxy.list` shows: group names in config order with the built-in
    /// `GLOBAL` first, and every routable name, where a provider's node wins a
    /// name it shares with a node of the profile.
    /// `of` picks from each group's members, `only` leaves out every other group, and a node
    /// in none of what is left is left out.
    pub fn views(&self, of: &Excerpt, only: Option<&str>) -> ProxyViews {
        let groups = self.groups().iter().map(|group| group.name());
        let all = ProxyViews::order(groups, self.builtin_global());

        let (mut leaves, mut groups) = (Vec::new(), Vec::new());
        self.visit_routable(|item| match item {
            Node::Leaf(leaf) => leaves.push(leaf),
            Node::Group(group) => {
                if only.is_none_or(|only| only == group.name().as_ref()) {
                    groups.push(self.group_view(&group, of));
                }
            }
        });
        if !of.is_whole() || only.is_some() {
            let members = groups.iter().flat_map(|group| group.all.iter().flatten());
            let members: HashSet<_> = members.collect();
            leaves.retain(|leaf| members.contains(leaf.name()));
        }
        let leaves = leaves
            .iter()
            .map(|leaf| (leaf.name().clone(), ProxyView::Node(node_view(leaf))));
        let groups = groups
            .into_iter()
            .map(|group| (group.name.clone(), ProxyView::Group(group)));
        let proxies = leaves.chain(groups).collect();
        ProxyViews { all, proxies }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeStateView {
    pub name: Arc<str>,
    pub udp: bool,
    pub health: HealthSnapshot,
}

impl Outbounds {
    /// Every routable name when `names` is `None`; unknown names are left out.
    pub fn node_states(&self, names: Option<&[String]>) -> Vec<NodeStateView> {
        if let Some(names) = names {
            return names
                .iter()
                .filter_map(|name| self.node(name))
                .map(|node| self.state_of(&node))
                .collect();
        }
        let mut states = Vec::new();
        self.visit_routable(|node| states.push(self.state_of(&node)));
        states
    }

    fn state_of(&self, node: &Node) -> NodeStateView {
        NodeStateView {
            udp: self.udp_of(node),
            health: node.health().snapshot(),
            name: node.name().clone(),
        }
    }

    pub(crate) fn provider_leaf(&self, provider: &str, name: &str) -> Option<Arc<Leaf>> {
        self.provider(provider)?.nodes().get(name).cloned()
    }

    pub fn provider_member(&self, provider: &str, name: &str) -> Option<(NodeView, NodeStateView)> {
        let leaf = self.provider_leaf(provider, name)?;
        let state = self.state_of(&Node::Leaf(leaf.clone()));
        Some((node_view(&leaf), state))
    }

    /// One provider's own nodes, including those whose name another node hides in `views`.
    pub fn provider_members(&self, provider: &str) -> Vec<(NodeView, NodeStateView)> {
        let Some(provider) = self.provider(provider) else {
            return Vec::new();
        };
        let nodes = provider.nodes();
        nodes
            .items()
            .iter()
            .filter_map(|item| match item {
                Item::Live(node @ Node::Leaf(leaf)) => Some((node_view(leaf), self.state_of(node))),
                _ => None,
            })
            .collect()
    }
}
