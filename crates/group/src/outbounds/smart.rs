mod dial;

use std::io;
use std::sync::Arc;
use std::time::Duration;

use concord_common::{CoreError, FlowMeta, is_refused};
use concord_platform::is_local_exhaustion;
use futures_util::future::join_all;

use super::{Chains, Outbounds, Passed, Resolved, Route, non_route};
use crate::group::{Group, Members, Policy, Touch};
use crate::node::Node;
use crate::shared::Place;
use crate::smart::{
    Budget, Cut, FailKind, Failed, Left, Owner, SmartFlow, Stamp, Stored, Traffic, hashed, run,
};

pub use self::dial::{Before, SmartAttempt, SmartDial};

/// A smart group on a chain, with the member of it the chain went through.
struct OnChain<'a> {
    chain: &'a [Arc<str>],
    position: usize,
    member: &'a Arc<str>,
    group: &'a Arc<Group>,
    owner: &'a Owner,
}

pub struct DialFailure<'a> {
    pub err: &'a io::Error,
    pub elapsed: Duration,
    pub cut: Cut,
    pub corroborated: bool,
}

fn fail_kind(err: &io::Error) -> Option<FailKind> {
    match CoreError::find(err) {
        Some(CoreError::TargetRefused(_)) => return Some(FailKind::TargetRefused),
        Some(
            CoreError::UdpUnsupported(_)
            | CoreError::Loopback(_)
            | CoreError::DialerLoop(_)
            | CoreError::BarredNode(_)
            | CoreError::Rejected(_)
            | CoreError::FdPressure,
        ) => return None,
        _ => {}
    }
    if is_local_exhaustion(err) {
        return None;
    }
    if is_refused(err) {
        return Some(FailKind::Refused);
    }
    Some(match err.kind() {
        io::ErrorKind::TimedOut => FailKind::Timeout,
        _ => FailKind::Other,
    })
}

/// A selection the user made holds the group on its member, as `Owner::pick` reads it: one naming a proxy no
/// longer a member is ignored there, and one on an ejected member was revoked by the pick that met it.
fn pinned(group: &Group, members: &Members) -> bool {
    group
        .shared()
        .selections
        .get(group.name())
        .is_some_and(|pin| members.find(&pin).is_some())
}

impl Outbounds {
    /// Smart groups on `chain`, innermost first.
    fn smart_on<'a>(&'a self, chain: &'a [Arc<str>]) -> impl Iterator<Item = OnChain<'a>> {
        chain
            .iter()
            .enumerate()
            .skip(1)
            .filter_map(|(position, name)| {
                let group = self.chain_group(name)?;
                Some(OnChain {
                    chain,
                    position,
                    member: chain.get(position.checked_sub(1)?)?,
                    group,
                    owner: group.smart()?,
                })
            })
    }

    pub fn smart_traffic(&self, meta: &FlowMeta, host: Option<&str>) -> Traffic {
        Traffic {
            network: meta.network,
            site: self.shared.memory.site_key(meta, host),
        }
    }

    pub fn has_smart(&self, chain: &[Arc<str>]) -> bool {
        self.smart_on(chain).next().is_some()
    }

    pub fn network_epoch(&self) -> u64 {
        self.shared.network.current()
    }

    /// `epoch` is the network the dial began on; a failure that outlived it is dropped.
    pub fn smart_dial_failed(
        &self,
        epoch: u64,
        chain: &[Arc<str>],
        traffic: Traffic,
        failure: &DialFailure<'_>,
    ) {
        let Some(kind) = fail_kind(failure.err) else {
            return;
        };
        let failed = Failed {
            kind,
            elapsed: failure.elapsed,
            cut: failure.cut,
        };
        let now = Stamp::now();
        let booked = self.shared.network.publish_on(epoch, || {
            self.smart_on(chain)
                .map(|on| {
                    let state = on.owner.state();
                    let actions =
                        state.dial_failed(now, on.member, traffic, failed, failure.corroborated);
                    (on.group, actions)
                })
                .collect::<Vec<_>>()
        });
        for (group, actions) in booked.into_iter().flatten() {
            run(group, actions);
        }
    }

    /// The attempt through `chain` was left early, by no fault of its member.
    fn smart_dial_cut(&self, epoch: u64, chain: &[Arc<str>]) {
        self.shared.network.publish_on(epoch, || {
            for on in self.smart_on(chain) {
                on.owner.state().dial_cut(on.member);
            }
        });
    }

    pub fn smart_dial_succeeded(
        &self,
        chain: &[Arc<str>],
        flow: Option<&SmartFlow>,
        elapsed: Duration,
    ) {
        let now = Stamp::now();
        if let Some(flow) = flow {
            flow.dial_succeeded(now, elapsed);
            return;
        }
        for on in self.smart_on(chain) {
            on.owner
                .state()
                .dial_succeeded(now, on.member, None, elapsed);
        }
    }

    /// Allocate the flow IDs before dialing so a new binding cannot claim a pending attempt.
    pub fn smart_flow(&self, chain: &[Arc<str>], traffic: Traffic) -> Option<SmartFlow> {
        let site = traffic.site?;
        let taps: Vec<_> = self
            .smart_on(chain)
            .map(|on| {
                let tap = on
                    .owner
                    .state()
                    .flow(on.member.clone(), site, traffic.network, false);
                (on.group.clone(), tap)
            })
            .collect();
        (!taps.is_empty()).then(|| SmartFlow::new(taps))
    }

    /// A round of tests that reached `url` hands each smart group on that URL the results for its own members.
    /// `epoch` is the network the round began on; nothing is handed over once it changed.
    pub(crate) fn feed_smart(&self, url: &crate::TestUrl, results: &[(&Node, bool)], epoch: u64) {
        let now = Stamp::now();
        for group in &self.groups {
            let Some(owner) = group.smart().filter(|_| group.url() == url) else {
                continue;
            };
            let members = group.members();
            let own: Vec<(Arc<str>, bool)> = results
                .iter()
                .filter(|(node, _)| members.names().is_current(node.name()))
                .map(|(node, answered)| (node.name().clone(), *answered))
                .collect();
            if !own.is_empty() {
                let probed = self
                    .shared
                    .network
                    .publish_on(epoch, || owner.state().probe_round(now, &own));
                if let Some(actions) = probed {
                    run(group, actions);
                }
            }
        }
    }

    /// `network` names the one the device is on now, when it can be told from others.
    pub fn network_changed(&self, network: Option<&str>) {
        self.move_network(network, || ());
    }

    /// The device moved to another interface: its sessions go before a test can start on the new one.
    pub fn reset_network(&self, network: Option<&str>) {
        self.move_network(network, || self.reset_sessions());
        self.link_changed();
        for group in &self.groups {
            let retests = match group.policy() {
                Policy::UrlTest { .. } | Policy::Fallback => true,
                Policy::Select { .. } | Policy::Smart { .. } | Policy::LoadBalance(_) => false,
            };
            if retests {
                group.checks().for_each(|check| check.retest());
            }
        }
    }

    fn move_network(&self, network: Option<&str>, clear: impl FnOnce()) {
        let next = self.shared.memory.network(network);
        let epoch = self.shared.network.advance(next, |from| {
            clear();
            let stays = from.is_some() && from == next;
            let mut left = Vec::new();
            for (group, owner) in self.smart_groups() {
                let learned = owner.state().reset_network(stays);
                left.extend(from.zip(learned).map(|(network, learned)| Left {
                    network,
                    group,
                    learned,
                }));
            }
            if !stays {
                self.shared.unsaved.leave(left);
            }
        });
        let Some(me) = self.me.upgrade() else {
            return;
        };
        if !self.has_smart_groups() {
            return;
        }
        self.shared.request_refresh();
        self.shared.tasks.spawn(async move {
            let smart = me.groups.iter().filter(|group| group.is_smart());
            let checks = smart.flat_map(|group| group.checks());
            tokio::select! {
                biased;
                () = me.shared.network.left(epoch) => {}
                _ = join_all(checks.map(|check| check.check(&me))) => {}
            }
        });
    }

    fn smart_groups(&self) -> impl Iterator<Item = (u64, &Owner)> {
        self.groups.iter().filter_map(|group| {
            let owner = group.smart()?;
            Some((hashed(self.shared.memory.salt(), group.name()), owner))
        })
    }

    fn has_smart_groups(&self) -> bool {
        self.groups.iter().any(|group| group.is_smart())
    }

    pub fn keeps_smart(&self) -> bool {
        self.has_smart_groups() && self.shared.memory.is_kept()
    }

    /// Names the network these outbounds came up on, as `network_changed` names the next.
    pub fn begin_network(&self, network: Option<&str>) {
        let network = self.shared.memory.network(network);
        self.shared.network.begin(network);
    }

    /// Hands the groups what `file` holds of their network the first time on it, and returns its new content.
    pub fn sync_smart(&self, file: &[u8]) -> Option<Vec<u8>> {
        let shared = &self.shared;
        let salt = shared.memory.salt();
        let mut stored = Stored::read(salt, file);
        for left in shared.unsaved.take_left() {
            stored.put(left.network, left.group, left.learned);
        }
        let Place { epoch, network } = shared.network.place();
        if let Some(network) = network {
            stored.renew(network);
            for (group, owner) in self.smart_groups() {
                let learned = shared.network.publish_on(epoch, || {
                    owner.state().sync_memory(stored.get(network, group))
                });
                if let Some(learned) = learned {
                    stored.put(network, group, learned);
                }
            }
        }
        let groups: Vec<u64> = self.smart_groups().map(|(group, _)| group).collect();
        let new = stored.write(salt, &groups);
        (new != file).then_some(new)
    }

    pub async fn smart_learned(&self) {
        self.shared.unsaved.learned().await;
    }

    pub async fn smart_moved(&self) {
        self.shared.unsaved.moved().await;
    }

    pub(crate) fn smart_retryable(err: &io::Error) -> bool {
        matches!(
            fail_kind(err),
            Some(FailKind::Timeout | FailKind::Refused | FailKind::Other)
        )
    }

    pub(crate) fn smart_returnable(err: &io::Error) -> bool {
        fail_kind(err).is_some()
    }

    pub fn smart_budget(&self, chain: &[Arc<str>], traffic: Traffic) -> Option<Budget> {
        let on = self.smart_on(chain).next()?;
        let members = on.group.members();
        let tests = members
            .find(on.member)
            .and_then(|node| node.health().delays_for(on.group.url()))
            .map(|delays| delays.median);
        let state = on.owner.state();
        Some(state.connect_budget(on.member, traffic.site, tests))
    }

    /// Whether an attempt through `chain` may be cut short: not in a pinned group, nor when no member left untried is
    /// both live and routable. An ejected member is a redial's last resort, only for after a failure.
    pub(crate) fn smart_has_more(
        &self,
        chain: &[Arc<str>],
        meta: &FlowMeta,
        host: Option<&str>,
        tried: &[Arc<str>],
    ) -> bool {
        let Some(on) = self.smart_on(chain).next() else {
            return false;
        };
        let members = on.group.members();
        if pinned(on.group, &members) {
            return false;
        }
        let live = on.owner.state().live_untried(
            Stamp::now(),
            members.nodes().iter().map(Node::name),
            tried,
            |i| matches!(members.nodes().get(i), Some(Node::Leaf(n)) if non_route(n).is_none()),
        );
        self.has_route(&members, &live, meta, host)
    }

    pub(crate) fn smart_member(&self, chain: &[Arc<str>]) -> Option<Arc<str>> {
        self.smart_on(chain).next().map(|on| on.member.clone())
    }

    pub(crate) fn smart_retry(
        &self,
        chain: &[Arc<str>],
        meta: &FlowMeta,
        host: Option<&str>,
        tried: &[Arc<str>],
    ) -> Option<(Route, Arc<str>)> {
        let on = self.smart_on(chain).next()?;
        let members = on.group.members();
        if pinned(on.group, &members) {
            return None;
        }
        let candidates = on.owner.candidates(on.group, &members);
        let site = self.smart_traffic(meta, host).site;
        let order = on
            .owner
            .state()
            .retry_order(Stamp::now(), site, &candidates, tried);
        self.route_through(&on, &members, order, meta, host, Touch::Yes)
    }

    pub(crate) fn smart_return(
        &self,
        chain: &[Arc<str>],
        meta: &FlowMeta,
        host: Option<&str>,
        member: &str,
    ) -> Option<(Route, Arc<str>)> {
        let on = self.smart_on(chain).next()?;
        let members = on.group.members();
        if pinned(on.group, &members) {
            return None;
        }
        let order = members.index_of(member).into_iter().collect();
        self.route_through(&on, &members, order, meta, host, Touch::Yes)
    }

    fn has_route(
        &self,
        members: &Members,
        order: &[usize],
        meta: &FlowMeta,
        host: Option<&str>,
    ) -> bool {
        order.iter().any(|&index| {
            members.nodes().get(index).is_some_and(|node| {
                matches!(
                    self.walk_with(node.clone(), meta, host, Touch::No, Chains::Skip),
                    Resolved::Route(_)
                )
            })
        })
    }

    /// The route through the first of `order` that walks to one, with the groups outside the smart group kept.
    fn route_through(
        &self,
        on: &OnChain<'_>,
        members: &Members,
        order: Vec<usize>,
        meta: &FlowMeta,
        host: Option<&str>,
        touch: Touch,
    ) -> Option<(Route, Arc<str>)> {
        let outer = on.chain.get(on.position..).unwrap_or_default();
        let mut passed = Passed::default();
        for group in outer.iter().rev().filter_map(|name| self.chain_group(name)) {
            passed.enter(group);
        }
        for index in order {
            let Some(node) = members.nodes().get(index) else {
                continue;
            };
            let Resolved::Route(walked) = self.walk(node.clone(), meta, host, touch) else {
                continue;
            };
            let outer_providers = outer.iter().map(|_| Arc::from(""));
            let route = Route {
                chain: walked.chain.iter().chain(outer).cloned().collect(),
                provider_chain: (walked.provider_chain.iter().cloned())
                    .chain(outer_providers)
                    .collect(),
                exit_group: passed.exit_group.or(walked.exit_group),
                udp: passed.udp.unwrap_or(walked.udp),
                leaf: walked.leaf,
            };
            return Some((route, node.name().clone()));
        }
        None
    }
}
