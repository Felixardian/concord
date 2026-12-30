mod published;

use std::borrow::Cow;
use std::collections::HashSet;
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use arc_swap::ArcSwap;
use concord_common::sync::lock;
use concord_common::{CoreError, Excerpt, FlowMeta, Network, OutboundKind, is_refused};
use concord_config::group::GroupKind;
use concord_config::members::{Selection, selected};
use concord_platform::is_local_exhaustion;
use tokio::time::Instant;

use crate::TestUrl;
use crate::check::Check;
use crate::health::{HealthWatch, NodeHealth, StatusRanges};
pub use crate::members::{Emptiness, Members};
use crate::node::{Item, Leaf, Node};
use crate::priority::{Priority, normalize_factor};
use crate::provider::ProxyProvider;
use crate::shared::Shared;
use crate::smart::Owner;
use crate::strategy::Strategy;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Touch {
    Yes,
    /// Starts no health check, but drops a dead pin and settles a sticky session.
    No,
    /// Leaves the user's pins and the sticky sessions as they are.
    Peek,
}

pub enum Policy {
    Select { default_selected: Arc<str> },
    UrlTest { tolerance: u16 },
    Smart { tolerance: u16, priority: Priority },
    Fallback,
    LoadBalance(Strategy),
}

impl Policy {
    fn kind(&self) -> GroupKind {
        match self {
            Policy::Select { .. } => GroupKind::Select,
            Policy::UrlTest { .. } => GroupKind::UrlTest,
            Policy::Smart { .. } => GroupKind::Smart,
            Policy::Fallback => GroupKind::Fallback,
            Policy::LoadBalance(_) => GroupKind::LoadBalance,
        }
    }
}

#[cfg(test)]
std::thread_local! {
    static URL_TEST_SCANS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static FASTEST_MID_SCAN: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
pub(crate) fn take_url_test_scans() -> usize {
    URL_TEST_SCANS.with(|scans| scans.replace(0))
}

#[cfg(test)]
pub(crate) fn set_fastest_mid_scan(hook: impl FnOnce() + 'static) {
    FASTEST_MID_SCAN.with(|slot| *slot.borrow_mut() = Some(Box::new(hook)));
}

#[cfg(test)]
fn fire_fastest_mid_scan() {
    let hook = FASTEST_MID_SCAN.with(|slot| slot.borrow_mut().take());
    if let Some(hook) = hook {
        hook();
    }
}

pub enum Pick {
    Node(Node),
    Rejected { reason: Arc<str>, shown: Arc<str> },
}

impl Pick {
    pub fn name(&self) -> &str {
        match self {
            Pick::Node(node) => node.name(),
            Pick::Rejected { shown, .. } => shown,
        }
    }

    pub(crate) fn same(&self, other: &Pick) -> bool {
        match (self, other) {
            (Pick::Node(a), Pick::Node(b)) => a.same(b),
            (Pick::Rejected { shown: a, .. }, Pick::Rejected { shown: b, .. }) => a == b,
            _ => false,
        }
    }
}

pub(crate) struct GroupParts {
    pub name: Arc<str>,
    pub policy: Policy,
    pub url: TestUrl,
    pub expected_text: String,
    pub expected: StatusRanges,
    pub disable_udp: bool,
    pub hidden: bool,
    pub icon: String,
    pub empty_fallback: Arc<Leaf>,
    pub explicit_fallback: bool,
    pub refused: bool,
    pub quarantined: Arc<HashSet<String>>,
    pub own: Vec<Item>,
    pub uses: Vec<Arc<ProxyProvider>>,
    pub selection: Selection,
    pub own_check: Option<Arc<Check>>,
    pub test_timeout: Duration,
    pub max_failed: u32,
    pub interval: Duration,
    pub shared: Arc<Shared>,
}

#[derive(Default)]
struct FastState {
    node: Option<Node>,
    cached: Option<Cached>,
}

struct Cached {
    epoch: u64,
    members_id: u64,
    pin: Option<Arc<str>>,
    node: Node,
}

#[derive(Default)]
struct FailState {
    count: u32,
    first: Option<Instant>,
    checking: bool,
}

pub struct Group {
    parts: GroupParts,
    members: ArcSwap<Members>,
    next_members_id: AtomicU64,
    health_watch: Arc<HealthWatch>,
    // Also guards a saved pick awaiting the first external provider contents.
    rebuild: Mutex<Option<String>>,
    health: NodeHealth,
    fast: Mutex<FastState>,
    fail: Mutex<FailState>,
    smart: Option<Owner>,
    only_direct: bool,
}

impl Group {
    pub(crate) fn new(parts: GroupParts) -> Arc<Group> {
        let smart = match &parts.policy {
            Policy::Smart { tolerance, .. } => Some(Owner::new(
                *tolerance,
                parts.max_failed,
                parts.interval,
                parts.test_timeout,
                *parts.shared.memory.salt(),
            )),
            _ => None,
        };
        let mut group = Group {
            members: ArcSwap::from_pointee(Members::empty(parts.uses.len())),
            next_members_id: AtomicU64::new(1),
            health_watch: HealthWatch::new(),
            parts,
            rebuild: Mutex::default(),
            health: NodeHealth::default(),
            fast: Mutex::new(FastState::default()),
            fail: Mutex::new(FailState::default()),
            smart,
            only_direct: false,
        };
        let members = Arc::new(group.compute());
        group.only_direct =
            group.parts.uses.is_empty() && members.only_direct(&group.parts.empty_fallback);
        group.members.store(members);
        if group.parts.uses.is_empty() {
            // `is_current` follows provider versions alone; another reason to recompute needs `own`.
            group.parts.own = Vec::new();
        }
        Arc::new(group)
    }

    pub fn name(&self) -> &Arc<str> {
        &self.parts.name
    }

    pub(crate) fn only_direct(&self) -> bool {
        self.only_direct
    }

    pub fn policy(&self) -> &Policy {
        &self.parts.policy
    }

    pub(crate) fn kind(&self) -> GroupKind {
        self.parts.policy.kind()
    }

    pub fn type_name(&self) -> &'static str {
        self.kind().display_name()
    }

    pub fn health(&self) -> &NodeHealth {
        &self.health
    }

    pub fn url(&self) -> &TestUrl {
        &self.parts.url
    }

    pub fn expected_text(&self) -> &str {
        &self.parts.expected_text
    }

    pub fn expected(&self) -> &StatusRanges {
        &self.parts.expected
    }

    pub fn hidden(&self) -> bool {
        self.parts.hidden
    }

    pub fn icon(&self) -> &str {
        &self.parts.icon
    }

    pub fn disable_udp(&self) -> bool {
        self.parts.disable_udp
    }

    pub fn is_load_balance(&self) -> bool {
        matches!(self.parts.policy, Policy::LoadBalance(_))
    }

    pub(crate) fn is_smart(&self) -> bool {
        self.smart.is_some()
    }

    pub fn is_selectable(&self) -> bool {
        match self.parts.policy {
            Policy::Select { .. }
            | Policy::UrlTest { .. }
            | Policy::Smart { .. }
            | Policy::Fallback => true,
            Policy::LoadBalance(_) => false,
        }
    }

    /// A fallback or load balancer only counts TCP, as mihomo's `ListenPacketContext` of those never reports.
    pub(crate) fn counts_failed_dials(&self, network: Network) -> bool {
        match self.parts.policy {
            Policy::UrlTest { .. } | Policy::Smart { .. } => true,
            Policy::Fallback | Policy::LoadBalance(_) => network == Network::Tcp,
            Policy::Select { .. } => false,
        }
    }

    pub fn empty_fallback(&self) -> &Arc<Leaf> {
        &self.parts.empty_fallback
    }

    pub(crate) fn smart(&self) -> Option<&Owner> {
        self.smart.as_ref()
    }

    pub(crate) fn shared(&self) -> &Arc<Shared> {
        &self.parts.shared
    }

    pub(crate) fn health_watch(&self) -> &Arc<HealthWatch> {
        &self.health_watch
    }

    fn watches_health(&self) -> bool {
        match self.parts.policy {
            Policy::UrlTest { .. } | Policy::Smart { .. } | Policy::Fallback => true,
            Policy::Select { .. } | Policy::LoadBalance(_) => false,
        }
    }

    pub(crate) fn test_timeout(&self) -> Duration {
        self.parts.test_timeout
    }

    pub(crate) fn own_check(&self) -> Option<&Arc<Check>> {
        self.parts.own_check.as_ref()
    }

    pub(crate) fn checks(&self) -> impl Iterator<Item = &Arc<Check>> {
        self.parts
            .own_check
            .iter()
            .chain(self.parts.uses.iter().map(|provider| provider.check()))
    }

    pub fn touch(&self) {
        for check in self.checks() {
            check.touch();
        }
    }

    pub fn members(&self) -> Arc<Members> {
        let current = self.members.load_full();
        if self.is_current(&current) {
            return current;
        }
        let mut pending = lock(&self.rebuild);
        let current = self.members.load_full();
        if self.is_current(&current) {
            return current;
        }
        let next = Arc::new(self.compute());
        if let Some(pick) = pending.as_deref() {
            if self.keeps(&next, pick) {
                self.parts
                    .shared
                    .selections
                    .restore_provider_pick(&self.parts.name, pick);
                *pending = None;
            } else if !self.awaits_provider(&next) {
                *pending = None;
            }
        }
        self.members.store(next.clone());
        next
    }

    pub(crate) fn lists(&self, members: &Members, proxy: &str) -> bool {
        members.find(proxy).is_some()
            || (members.emptiness() == Emptiness::Fallback
                && self.empty_fallback().name().as_ref() == proxy)
    }

    fn is_dropped(&self, members: &Members, name: &str) -> bool {
        members.ghosts().iter().any(|ghost| *ghost.name == *name)
            || self.parts.quarantined.contains(name)
    }

    /// A dropped member cannot be picked anew, but a group already set to one refuses.
    fn keeps(&self, members: &Members, proxy: &str) -> bool {
        self.lists(members, proxy) || self.is_dropped(members, proxy)
    }

    pub(crate) fn awaits_provider(&self, members: &Members) -> bool {
        self.parts
            .uses
            .iter()
            .zip(members.versions())
            .any(|(p, version)| p.is_external() && *version == 0)
    }

    pub(crate) fn restore_pick(&self, proxy: &str) -> bool {
        let members = self.members();
        if self.keeps(&members, proxy) {
            return true;
        }
        if self.awaits_provider(&members) {
            *lock(&self.rebuild) = Some(proxy.to_owned());
        }
        false
    }

    pub(crate) fn cancel_pending_pick(&self) {
        *lock(&self.rebuild) = None;
    }

    fn compute(&self) -> Members {
        let parts = &self.parts;
        let snapshots: Vec<_> = parts.uses.iter().map(|provider| provider.nodes()).collect();
        let versions: Vec<u32> = snapshots
            .iter()
            .map(|snapshot| snapshot.version())
            .collect();

        let provided: Vec<(&str, &[Item])> = parts
            .uses
            .iter()
            .zip(&snapshots)
            .map(|(provider, snapshot)| (provider.name().as_ref(), snapshot.items()))
            .collect();
        let items = parts.selection.members(&parts.own, &provided);

        let mut nodes = Vec::with_capacity(items.len());
        let mut ghosts = Vec::new();
        for item in items {
            match item {
                Item::Live(node) => nodes.push(node),
                Item::Ghost(ghost) => ghosts.push(ghost),
            }
        }
        let factors: Box<[f64]> = match &parts.policy {
            Policy::Smart { priority, .. } if !priority.is_empty() => nodes
                .iter()
                .map(|node| normalize_factor(priority.factor(node.name())))
                .collect(),
            _ => Box::new([]),
        };
        let any_dropped = !ghosts.is_empty() || parts.refused;
        let emptiness = Emptiness::of(nodes.is_empty(), any_dropped, parts.explicit_fallback);
        let id = self.next_members_id.fetch_add(1, Ordering::Relaxed);
        let watch = if self.watches_health() {
            for node in &nodes {
                node.health().watch(&self.health_watch);
            }
            Some(Arc::clone(&self.health_watch))
        } else {
            None
        };
        let nodes = self.shared_with_check(nodes);
        Members::new(id, nodes, ghosts, factors, versions, emptiness, watch)
    }

    fn shared_with_check(&self, nodes: Vec<Node>) -> Arc<[Node]> {
        let checked = self.own_check().and_then(|check| check.static_list());
        match checked {
            Some(own)
                if own.len() == nodes.len() && own.iter().zip(&nodes).all(|(a, b)| a.same(b)) =>
            {
                Arc::clone(own)
            }
            _ => nodes.into(),
        }
    }

    pub(crate) fn listed<'a>(&self, members: &'a Members) -> Cow<'a, [Node]> {
        let fallback = || Node::Leaf(self.parts.empty_fallback.clone());
        members.emptiness().listed(members.nodes(), fallback)
    }

    pub fn listing(&self, members: &Members, of: &Excerpt) -> (Vec<Arc<str>>, Option<u32>) {
        #[cfg(test)]
        LISTING_CALLS.with(|calls| calls.set(calls.get() + 1));
        let listed = self.listed(members);
        let names = listed.iter().map(Node::name);
        of.take(names.filter(|name| of.has(name)).cloned())
    }

    pub fn pick(self: &Arc<Self>, flow: &FlowMeta, host: Option<&str>, touch: Touch) -> Pick {
        if touch == Touch::Yes {
            self.touch();
        }
        let members = self.members();
        self.pick_with_members(&members, flow, host, touch)
    }

    fn pick_with_members(
        self: &Arc<Self>,
        members: &Arc<Members>,
        flow: &FlowMeta,
        host: Option<&str>,
        touch: Touch,
    ) -> Pick {
        match members.emptiness() {
            Emptiness::Fallback => {
                return Pick::Node(Node::Leaf(self.parts.empty_fallback.clone()));
            }
            Emptiness::Quarantined => {
                let shown = members
                    .ghosts()
                    .first()
                    .map(|ghost| ghost.name.clone())
                    .unwrap_or_default();
                return Pick::Rejected {
                    reason: Arc::from(format!(
                        "every node of group {} is not supported by this core",
                        self.parts.name
                    )),
                    shown,
                };
            }
            Emptiness::NotEmpty => {}
        }
        let nodes = members.nodes();
        let Some(first) = nodes.first() else {
            return Pick::Node(Node::Leaf(self.parts.empty_fallback.clone()));
        };
        match &self.parts.policy {
            Policy::Select { default_selected } => {
                let pick = self.parts.shared.selections.get(&self.parts.name);
                let pick = pick.as_deref().unwrap_or_default();
                let is_dropped = |name: &str| self.is_dropped(members, name);
                let find = |name: &str| members.find(name);
                match selected(pick, default_selected, first, find, is_dropped) {
                    Ok(node) => Pick::Node(node.clone()),
                    Err(dropped) => Pick::Rejected {
                        reason: Arc::from(format!(
                            "the selected node {dropped} is not supported by this core"
                        )),
                        shown: Arc::from(dropped),
                    },
                }
            }
            Policy::UrlTest { tolerance } => Pick::Node(self.url_test_pick(members, *tolerance)),
            Policy::Smart { .. } => {
                let index = self
                    .smart
                    .as_ref()
                    .map_or(0, |owner| owner.pick(self, members, flow, host, touch));
                Pick::Node(nodes.get(index).unwrap_or(first).clone())
            }
            Policy::Fallback => {
                let url = &self.parts.url;
                if let Some(pin) = self.parts.shared.selections.get(&self.parts.name)
                    && let Some(node) = members.find(&pin)
                {
                    if node.health().alive_for(url) {
                        return Pick::Node(node.clone());
                    }
                    let selections = &self.parts.shared.selections;
                    if touch != Touch::Peek
                        && !selections.is_probing(&self.parts.name)
                        && selections.revoke(&self.parts.name)
                    {
                        self.parts.shared.route.moved();
                    }
                }
                let node = nodes
                    .iter()
                    .find(|node| node.health().alive_for(url))
                    .unwrap_or(first);
                Pick::Node(node.clone())
            }
            Policy::LoadBalance(strategy) => {
                let index = strategy.pick(nodes, flow, host, &self.parts.url, touch);
                Pick::Node(nodes.get(index).unwrap_or(first).clone())
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn url_test_pick_with(&self, members: &Arc<Members>, tolerance: u16) -> Node {
        self.url_test_pick(members, tolerance)
    }

    fn url_test_pick(&self, members: &Arc<Members>, tolerance: u16) -> Node {
        let shared = &self.parts.shared;
        let url = &self.parts.url;
        let members_id = members.id();
        let mut state = lock(&self.fast);
        let pin = shared.selections.get(&self.parts.name);
        let epoch = self.health_watch.epoch();
        if let Some(cached) = &state.cached
            && cached.epoch == epoch
            && cached.members_id == members_id
            && cached.pin == pin
        {
            return cached.node.clone();
        }
        #[cfg(test)]
        URL_TEST_SCANS.with(|scans| scans.set(scans.get() + 1));
        let nodes = members.nodes();
        let stale_members = state
            .cached
            .as_ref()
            .is_some_and(|cached| cached.members_id > members_id);
        let chosen = if stale_members {
            let mut prev = state.node.clone();
            self.fastest(&mut prev, nodes, pin.as_deref(), url, tolerance)
        } else {
            self.fastest(&mut state.node, nodes, pin.as_deref(), url, tolerance)
        };
        let changed = !stale_members
            && state
                .cached
                .as_ref()
                .is_none_or(|cached| !cached.node.same(&chosen));
        if !stale_members {
            state.cached = Some(Cached {
                epoch,
                members_id,
                pin,
                node: chosen.clone(),
            });
        }
        drop(state);
        if changed {
            shared.request_refresh();
        }
        chosen
    }

    fn fastest(
        &self,
        previous: &mut Option<Node>,
        nodes: &[Node],
        pin: Option<&str>,
        url: &TestUrl,
        tolerance: u16,
    ) -> Node {
        if let Some(pin) = pin
            && let Some(node) = nodes
                .iter()
                .find(|node| node.name().as_ref() == pin && node.health().alive_for(url))
        {
            *previous = Some(node.clone());
            return node.clone();
        }
        let mut fast = nodes
            .first()
            .cloned()
            .unwrap_or_else(|| Node::Leaf(self.parts.empty_fallback.clone()));
        let score = |node: &Node| f64::from(node.health().last_delay_for(url));
        let mut best = score(&fast);
        #[cfg(test)]
        fire_fastest_mid_scan();
        let mut previous_exists = false;
        for (index, node) in nodes.iter().enumerate() {
            if previous.as_ref().is_some_and(|prev| prev.same(node)) {
                previous_exists = true;
            }
            if index == 0 || !node.health().alive_for(url) {
                continue;
            }
            let delay = score(node);
            if delay < best {
                fast = node.clone();
                best = delay;
            }
        }
        let keep = previous.as_ref().filter(|prev| {
            previous_exists
                && prev.health().alive_for(url)
                && score(prev) <= score(&fast) + f64::from(tolerance)
        });
        let chosen = keep.cloned().unwrap_or(fast);
        *previous = Some(chosen.clone());
        chosen
    }

    /// The name the host shows as the current pick; empty for load balancing.
    pub fn now(self: &Arc<Self>, flow: &FlowMeta) -> String {
        if self.is_load_balance() {
            return String::new();
        }
        self.pick_with_members_id(flow).0.name().to_string()
    }

    pub(crate) fn pick_with_members_id(self: &Arc<Self>, flow: &FlowMeta) -> (Pick, u64) {
        let members = self.members();
        let pick = self.pick_with_members(&members, flow, None, Touch::No);
        (pick, members.id())
    }

    /// The manual pick, empty for one the group does not list.
    pub(crate) fn fixed(&self, members: &Members) -> String {
        let pick = self.parts.shared.selections.get(&self.parts.name);
        pick.filter(|pick| self.lists(members, pick))
            .map_or_else(String::new, |pick| pick.to_string())
    }

    /// A load balancer answers for its members. Other groups defer unless disabled.
    pub(crate) fn udp_decision(&self) -> Option<bool> {
        (self.disable_udp() || self.is_load_balance()).then_some(!self.disable_udp())
    }

    /// Counts a failed dial through this group. True when enough failed within
    /// the test window, or one was refused outright, that the group should test
    /// its members now. Running out of descriptors or memory says nothing about
    /// the members, and a test would only ask for more; nor does a dial that was
    /// kept off a node.
    pub(crate) fn dial_failed(&self, child: Option<OutboundKind>, err: &io::Error) -> bool {
        if child.is_some_and(|kind| {
            matches!(
                kind,
                OutboundKind::Direct
                    | OutboundKind::Compatible
                    | OutboundKind::Reject
                    | OutboundKind::RejectDrop
                    | OutboundKind::Pass
                    | OutboundKind::PassRule
            )
        }) || matches!(
            CoreError::find(err),
            Some(CoreError::UdpUnsupported(_) | CoreError::BarredNode(_))
        ) || is_local_exhaustion(err)
        {
            return false;
        }
        let mut fail = lock(&self.fail);
        let refused = is_refused(err);
        let trigger = if refused {
            true
        } else {
            fail.count += 1;
            if fail.count == 1 {
                fail.first = Some(Instant::now());
                false
            } else if fail
                .first
                .is_some_and(|first| first.elapsed() > self.parts.test_timeout)
            {
                fail.count = 0;
                false
            } else {
                fail.count >= self.parts.max_failed
            }
        };
        if trigger && !fail.checking {
            fail.checking = true;
            return true;
        }
        false
    }

    pub(crate) fn dial_succeeded(&self) {
        let mut fail = lock(&self.fail);
        if !fail.checking {
            fail.count = 0;
        }
    }

    pub(crate) fn finish_checking(&self) {
        let mut fail = lock(&self.fail);
        fail.checking = false;
        fail.count = 0;
    }
}

#[cfg(test)]
thread_local! {
    static LISTING_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
pub(crate) fn take_listing_calls() -> usize {
    LISTING_CALLS.with(|calls| calls.replace(0))
}
