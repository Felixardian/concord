use std::collections::HashMap;
use std::io;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use arc_swap::ArcSwap;
use async_trait::async_trait;
use concord_common::{Address, BoxStream, CoreError, DialCx, NodeDialer, Outbound, PacketSession};
use concord_config::ConfigError;
use concord_config::builtin::Builtin;
use concord_config::group::{GroupDef, GroupKind, LbStrategy};
use concord_config::members::Selection;
use concord_config::profile::Profile;
use concord_config::proxy::ProxyKind;

use super::{Outbounds, PickCache};
use crate::check::{Check, CheckParams, Source};
use crate::deps::{DEFAULT_TEST_TIMEOUT, GroupDeps};
use crate::error::GroupError;
use crate::group::{Group, GroupParts, Policy};
use crate::health::StatusRanges;
use crate::node::{Leaf, Node};
use crate::priority::Priority;
use crate::provider::ProxyProvider;
use crate::shared::Shared;
use crate::strategy::Strategy;

const DEFAULT_MAX_FAILED_TIMES: u32 = 5;

struct WeakNodes(Weak<Outbounds>);

#[async_trait]
impl NodeDialer for WeakNodes {
    async fn dial_via(&self, name: &str, cx: &DialCx<'_>, dst: &Address) -> io::Result<BoxStream> {
        match self.0.upgrade() {
            Some(outbounds) => outbounds.dial_via(name, cx, dst).await,
            None => Err(CoreError::UnknownNode(name.to_string()).into()),
        }
    }

    async fn associate_via(
        &self,
        name: &str,
        cx: &DialCx<'_>,
        hint: &Address,
    ) -> io::Result<Arc<dyn PacketSession>> {
        match self.0.upgrade() {
            Some(outbounds) => outbounds.associate_via(name, cx, hint).await,
            None => Err(CoreError::UnknownNode(name.to_string()).into()),
        }
    }
}

fn policy_of(def: &GroupDef) -> Policy {
    match def.kind {
        GroupKind::Select => Policy::Select {
            default_selected: Arc::from(def.default_selected.as_str()),
        },
        GroupKind::UrlTest => Policy::UrlTest {
            tolerance: def.tolerance,
        },
        GroupKind::Smart => Policy::Smart {
            tolerance: def.tolerance,
            priority: Priority::compile(&def.policy_priority),
        },
        GroupKind::Fallback => Policy::Fallback,
        GroupKind::LoadBalance => {
            let in_user = def.hash_key == "in-user";
            Policy::LoadBalance(match def.strategy {
                LbStrategy::ConsistentHashing => Strategy::ConsistentHashing { in_user },
                LbStrategy::RoundRobin => Strategy::RoundRobin(Mutex::new(0)),
                LbStrategy::StickySessions => Strategy::StickySessions {
                    in_user,
                    cache: Mutex::new(Default::default()),
                },
            })
        }
    }
}

struct Builder<'a> {
    profile: &'a Profile,
    shared: &'a Arc<Shared>,
    table: HashMap<Arc<str>, Node>,
    providers: &'a [Arc<ProxyProvider>],
    building: Vec<String>,
}

impl Builder<'_> {
    fn group(&mut self, name: &str) -> Result<Arc<Group>, GroupError> {
        if let Some(Node::Group(group)) = self.table.get(name) {
            return Ok(group.clone());
        }
        if self.building.iter().any(|building| building == name) {
            return Err(GroupError::Cycle(self.building.clone()));
        }
        let profile = self.profile;
        let Some(def) = profile.groups.iter().find(|def| def.name == name) else {
            return Err(ConfigError::new(format!("proxy group {name} not found")).into());
        };
        self.building.push(name.to_string());
        let group = self.build_group(def)?;
        self.building.pop();
        self.table
            .insert(group.name().clone(), Node::Group(group.clone()));
        Ok(group)
    }

    fn own_members(&mut self, def: &GroupDef) -> Result<Vec<Node>, GroupError> {
        let mut own = Vec::with_capacity(def.proxies.len());
        for name in &def.proxies {
            let node = match self.table.get(name.as_str()) {
                Some(node) => node.clone(),
                None if self.profile.groups.iter().any(|group| &group.name == name) => {
                    Node::Group(self.group(name)?)
                }
                None => {
                    return Err(GroupError::NotFound {
                        group: def.name.clone(),
                        name: name.clone(),
                    });
                }
            };
            own.push(node);
        }
        Ok(own)
    }

    fn resolve_providers(&self, def: &GroupDef) -> Result<Vec<Arc<ProxyProvider>>, GroupError> {
        let mut uses = Vec::with_capacity(def.use_providers.len());
        for name in &def.use_providers {
            let provider = self
                .providers
                .iter()
                .find(|provider| provider.name().as_ref() == name.as_str());
            uses.push(provider.cloned().ok_or_else(|| GroupError::NotFound {
                group: def.name.clone(),
                name: name.clone(),
            })?);
        }
        Ok(uses)
    }

    fn empty_fallback(&self, def: &GroupDef) -> Result<Arc<Leaf>, GroupError> {
        match self.table.get(def.empty_fallback.as_str()) {
            Some(Node::Leaf(leaf)) => Ok(leaf.clone()),
            _ => Err(ConfigError::new(format!("{} is missing", def.empty_fallback)).into()),
        }
    }

    fn build_group(&mut self, def: &GroupDef) -> Result<Arc<Group>, GroupError> {
        let own = self.own_members(def)?;
        let uses = self.resolve_providers(def)?;

        let shared = self.shared.clone();
        let checked_at = uses.iter().filter_map(|used| used.health_check_url());
        let url = def.test_url(checked_at, &shared.default_url).clone();
        let expected = StatusRanges::parse(&def.expected_status).unwrap_or_default();

        let empty_fallback = self.empty_fallback(def)?;
        let policy = policy_of(def);

        let own_check = if own.is_empty() {
            None
        } else {
            Some(Check::new(
                CheckParams {
                    url: Some(url.clone()),
                    timeout_ms: def.timeout,
                    interval_secs: def.interval,
                    lazy: def.lazy,
                    expected: expected.clone(),
                },
                Source::static_nodes(own.clone()),
            ))
        };
        if let Some(explicit_url) = &def.url {
            let interval =
                if !own.is_empty() && def.kind != GroupKind::Select && def.interval_is_zero {
                    0
                } else {
                    def.interval
                };
            for provider in &uses {
                provider
                    .check()
                    .register_extra(explicit_url, &expected, &def.filter, interval);
            }
        }

        Ok(Group::new(GroupParts {
            name: Arc::from(def.name.as_str()),
            policy,
            url,
            expected_text: def.expected_status.clone(),
            expected,
            disable_udp: def.disable_udp,
            hidden: def.hidden,
            icon: def.icon.clone(),
            empty_fallback,
            own,
            uses,
            selection: Selection::of(def)?,
            own_check,
            test_timeout: if def.timeout > 0 {
                Duration::from_millis(u64::from(def.timeout))
            } else {
                DEFAULT_TEST_TIMEOUT
            },
            max_failed: if def.max_failed_times > 0 {
                def.max_failed_times
            } else {
                DEFAULT_MAX_FAILED_TIMES
            },
            interval: Duration::from_secs(u64::from(def.interval)),
            shared,
        }))
    }
}

impl Outbounds {
    /// Takes the proxy definitions out of `profile`, freeing each as its node is built.
    pub fn build(profile: &mut Profile, deps: GroupDeps) -> Result<Arc<Outbounds>, GroupError> {
        let shared = Shared::new(&deps, profile.platform);
        let factory = deps.factory.clone();
        let mut table: HashMap<Arc<str>, Node> = HashMap::new();
        let mut node_order: Vec<Arc<str>> = Vec::new();
        for which in Builtin::LISTED.into_iter().chain(Builtin::replies()) {
            table.insert(Arc::from(which.name()), own_leaf(factory.builtin(which)));
        }
        node_order.extend(Builtin::LISTED.map(|which| Arc::from(which.name())));
        for outbound in deps.extra_builtins {
            let name = outbound.info().name.clone();
            table.insert(name.clone(), own_leaf(outbound));
            node_order.push(name);
        }
        let mut state_dirs = crate::state_dirs::StateDirs::default();
        for (index, mut def) in std::mem::take(&mut profile.proxies).into_iter().enumerate() {
            if table.contains_key(def.name.as_str()) {
                return Err(
                    ConfigError::new(format!("proxy {} is the duplicate name", def.name)).into(),
                );
            }
            state_dirs
                .claim(&shared.home, &mut def)
                .map_err(|err| ConfigError::new(err.to_string()))?;
            let outbound = factory
                .build_def(&def)
                .map_err(|err| ConfigError::new(format!("proxy {index} [{}]: {err}", def.name)))?;
            // The load has reported what it found unavailable itself.
            if !matches!(def.kind, ProxyKind::Unavailable(_))
                && let Some(why) = outbound.unavailable()
            {
                profile
                    .report
                    .unavailable_node(None, &def.name, &why.reason);
            }
            let name = outbound.info().name.clone();
            table.insert(name.clone(), own_leaf(outbound));
            node_order.push(name);
        }
        let profile: &Profile = profile;

        let mut providers = Vec::with_capacity(profile.proxy_providers.len());
        for def in &profile.proxy_providers {
            providers.push(ProxyProvider::new(def, shared.clone())?);
        }

        let mut builder = Builder {
            profile,
            shared: &shared,
            table,
            providers: &providers,
            building: Vec::new(),
        };
        let mut groups = Vec::with_capacity(profile.groups.len());
        for def in &profile.groups {
            groups.push(builder.group(&def.name)?);
        }
        let table = builder.table;
        let mut checks: Vec<Arc<Check>> = Vec::new();
        for group in &groups {
            checks.extend(group.own_check().cloned());
        }
        checks.extend(providers.iter().map(|provider| provider.check().clone()));

        let outbounds = Arc::new_cyclic(|weak: &Weak<Outbounds>| {
            let nodes: Arc<dyn NodeDialer> = Arc::new(WeakNodes(weak.clone()));
            let env = (deps.env)(nodes);
            factory.attach(&env);
            Outbounds {
                env: ArcSwap::from_pointee(env),
                me: weak.clone(),
                shared,
                table,
                groups,
                builtin_global: profile.groups.iter().any(|def| def.builtin_global),
                node_order,
                providers,
                checks,
                last_picks: Mutex::new(PickCache::default()),
                background: AtomicBool::new(false),
                referenced: Mutex::default(),
            }
        });
        let _ = outbounds.shared.owner.set(Arc::downgrade(&outbounds));
        outbounds.seed_picks();
        Ok(outbounds)
    }
}

fn own_leaf(outbound: Arc<dyn Outbound>) -> Node {
    Node::Leaf(Leaf::new(outbound, None))
}
