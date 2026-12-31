//! The groups and nodes a profile has, as the core shows them and as an app can while no core runs it.

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

use concord_common::mesh::TAILSCALE;
use concord_common::{OutboundKind, TestUrl};

use crate::builtin::{Builtin, GLOBAL};
use crate::error::Result;
use crate::group::{GroupDef, GroupKind};
use crate::members::{Candidate, Selection, selected};
use crate::provider::{ProxyProviderDef, ProxySource, parse_provider_content_bounded};
use crate::proxy::{Capabilities, ProxyDef, ProxyKind, parse_proxy};
use crate::{Map, Profile};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeView {
    pub name: Arc<str>,
    pub kind: Cow<'static, str>,
    pub provider: Option<Arc<str>>,
    pub dialer_proxy: Option<Arc<str>>,
    /// Why it cannot be used.
    pub unavailable: Option<Arc<str>>,
}

/// `now` is `None` where no single member is known to be used, and `all` where a load balancer
/// has no members; `expected_status` and `fixed` exist only on the kinds the host reads them from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupView {
    pub name: Arc<str>,
    pub kind: GroupKind,
    pub now: Option<String>,
    pub all: Option<Vec<Arc<str>>>,
    /// How many members an excerpt leaves out of `all`.
    pub more: Option<u32>,
    pub test_url: String,
    pub expected_status: Option<String>,
    pub fixed: Option<String>,
    pub hidden: bool,
    pub icon: String,
    pub empty_fallback: Arc<str>,
}

impl GroupView {
    /// Leaves out what a group of its kind has none of.
    pub fn of_its_kind(mut self, default_url: &TestUrl) -> GroupView {
        match self.kind {
            GroupKind::LoadBalance => {
                self.now = None;
                self.all = self.all.filter(|all| !all.is_empty());
                self.fixed = None;
            }
            GroupKind::Select => {
                self.expected_status = None;
                self.fixed = None;
                if self.test_url == **default_url {
                    self.test_url.clear();
                }
            }
            GroupKind::UrlTest | GroupKind::Smart | GroupKind::Fallback => {}
        }
        self
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProxyView {
    Node(NodeView),
    Group(GroupView),
}

#[derive(Clone, Debug, Default)]
pub struct ProxyViews {
    pub all: Vec<Arc<str>>,
    pub proxies: Vec<(Arc<str>, ProxyView)>,
}

impl ProxyViews {
    /// Group names in config order, the built-in `GLOBAL` first.
    pub fn order<'a>(
        groups: impl Iterator<Item = &'a Arc<str>>,
        builtin_global: bool,
    ) -> Vec<Arc<str>> {
        let first = builtin_global.then(|| Arc::from(GLOBAL));
        let named = groups.filter(|name| !(builtin_global && name.as_ref() == GLOBAL));
        first.into_iter().chain(named.cloned()).collect()
    }
}

#[derive(Clone)]
struct Listed {
    name: Arc<str>,
    kind: Cow<'static, str>,
    dialer_proxy: Option<Arc<str>>,
    unavailable: Option<Arc<str>>,
}

impl Candidate for Listed {
    fn name(&self) -> &str {
        &self.name
    }

    fn type_name(&self) -> &str {
        &self.kind
    }
}

impl Listed {
    fn new(name: &str, kind: &'static str) -> Listed {
        Listed {
            name: name.into(),
            kind: kind.into(),
            dialer_proxy: None,
            unavailable: None,
        }
    }

    fn builtin(node: Builtin) -> Listed {
        Listed::new(node.name(), node.kind().wire_name())
    }

    fn node(def: &ProxyDef) -> Listed {
        if let ProxyKind::Unavailable(why) = &def.kind {
            return Listed {
                name: def.name.as_str().into(),
                kind: why.type_name.clone(),
                dialer_proxy: None,
                unavailable: Some(why.reason.clone()),
            };
        }
        let dialer = def.common.dialer_proxy.as_str();
        // The running node has no `underlay` to report, though it dials through the proxy.
        let is_reported = def.uses_dialer() && !matches!(def.kind, ProxyKind::EasyTier(_));
        Listed {
            dialer_proxy: (is_reported && !dialer.is_empty()).then(|| dialer.into()),
            ..Listed::new(&def.name, def.kind.outbound_kind().wire_name())
        }
    }
}

pub struct ListingOptions<'a> {
    pub capabilities: &'a Capabilities,
    pub default_url: &'a TestUrl,
    /// By group. One whose group has no such member counts for nothing.
    pub picks: &'a BTreeMap<String, String>,
}

/// What a proxy provider has as listed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProviderContent {
    pub count: usize,
    /// False where there is no file or it does not read, which leaves its `payload`.
    pub loaded: bool,
}

pub struct Listing {
    pub views: ProxyViews,
    /// In the order of the profile's.
    pub providers: Vec<ProviderContent>,
}

struct Provider {
    name: Arc<str>,
    items: Vec<Listed>,
}

impl Listing {
    /// A group that picks by itself has no `now`, as nothing was tested. `content` gives what a
    /// provider's file holds.
    pub fn of(
        profile: &Profile,
        options: &ListingOptions<'_>,
        content: impl Fn(&ProxyProviderDef) -> Option<Vec<u8>>,
    ) -> Result<Listing> {
        let own = own_nodes(profile);
        let mut contents = Vec::with_capacity(profile.proxy_providers.len());
        let mut providers = Vec::with_capacity(profile.proxy_providers.len());
        for def in &profile.proxy_providers {
            let (items, loaded) = nodes_of(def, options.capabilities, &content);
            let names = items.iter().map(|item| &item.name);
            let count = names.collect::<HashSet<_>>().len();
            contents.push(ProviderContent { count, loaded });
            providers.push(Provider {
                name: def.name.as_str().into(),
                items,
            });
        }
        let table = Table::of(profile, &own, &providers);
        let builtin_global = profile.groups.iter().any(|def| def.builtin_global);
        let groups = profile
            .groups
            .iter()
            .map(|def| table.group(profile, def, options));
        let groups = groups.collect::<Result<Vec<_>>>()?;

        let mut taken: HashSet<_> = table.nodes.keys().copied().collect();
        let mut from_providers = Vec::new();
        for Provider { name, items } in &providers {
            for item in items {
                if taken.insert(&item.name) {
                    from_providers.push(node_view(item, Some(name)));
                }
            }
        }
        let all = ProxyViews::order(groups.iter().map(|group| &group.name), builtin_global);
        let own = own.iter().map(|item| node_view(item, None));
        let mut proxies: Vec<_> = own.chain(from_providers).collect();
        proxies.extend(
            groups
                .into_iter()
                .map(|group| (group.name.clone(), ProxyView::Group(group))),
        );
        Ok(Listing {
            views: ProxyViews { all, proxies },
            providers: contents,
        })
    }
}

fn node_view(item: &Listed, provider: Option<&Arc<str>>) -> (Arc<str>, ProxyView) {
    let view = NodeView {
        name: item.name.clone(),
        kind: item.kind.clone(),
        provider: provider.cloned(),
        dialer_proxy: item.dialer_proxy.clone(),
        unavailable: item.unavailable.clone(),
    };
    (item.name.clone(), ProxyView::Node(view))
}

fn own_nodes(profile: &Profile) -> Vec<Listed> {
    let mesh = profile.mesh.tailscale.as_ref();
    let mesh = mesh.map(|_| Listed::new(TAILSCALE, OutboundKind::Tailscale.wire_name()));
    let builtins = Builtin::LISTED.into_iter().map(Listed::builtin);
    builtins
        .chain(mesh)
        .chain(profile.proxies.iter().map(Listed::node))
        .collect()
}

fn nodes_of(
    def: &ProxyProviderDef,
    capabilities: &Capabilities,
    content: impl Fn(&ProxyProviderDef) -> Option<Vec<u8>>,
) -> (Vec<Listed>, bool) {
    let listed = |maps: Vec<Map>| {
        let selected = def.select_proxies(maps)?;
        let nodes = selected
            .iter()
            .map(|map| Ok(Listed::node(&parse_proxy(map, capabilities)?)));
        nodes.collect::<Result<Vec<_>>>()
    };
    let is_inline = matches!(def.source, ProxySource::Inline { .. });
    let bytes = (!is_inline).then(|| content(def)).flatten();
    let bytes = bytes.filter(|bytes| bytes.len() as u64 <= def.limit());
    let loaded = bytes.and_then(|bytes| {
        let key = Some(def.age_secret_key.as_str());
        let maps = parse_provider_content_bounded(&bytes, key, def.limit());
        maps.and_then(listed).ok()
    });
    match loaded {
        Some(nodes) => (nodes, true),
        None => (
            listed(def.initial_payload().to_vec()).unwrap_or_default(),
            false,
        ),
    }
}

struct Table<'a> {
    nodes: HashMap<&'a str, Listed>,
    providers: HashMap<&'a str, &'a [Listed]>,
}

impl<'a> Table<'a> {
    fn of(profile: &'a Profile, own: &'a [Listed], providers: &'a [Provider]) -> Table<'a> {
        let replies = Builtin::replies().map(|reply| (reply.name(), Listed::builtin(reply)));
        let own = own.iter().map(|item| (item.name.as_ref(), item.clone()));
        let providers = providers
            .iter()
            .map(|provider| (provider.name.as_ref(), &provider.items[..]));
        let mut nodes: HashMap<_, _> = replies.chain(own).collect();
        for def in &profile.groups {
            let group = Listed::new(&def.name, def.kind.display_name());
            nodes.entry(def.name.as_str()).or_insert(group);
        }
        Table {
            nodes,
            providers: providers.collect(),
        }
    }

    fn group(
        &self,
        profile: &Profile,
        def: &GroupDef,
        options: &ListingOptions<'_>,
    ) -> Result<GroupView> {
        let own = def
            .proxies
            .iter()
            .filter_map(|name| self.nodes.get(name.as_str()).cloned());
        let own: Vec<_> = own.collect();
        let uses = def.use_providers.iter();
        let uses = uses.filter_map(|name| Some((name.as_str(), *self.providers.get(&**name)?)));
        let uses: Vec<_> = uses.collect();
        let items = Selection::of(def)?.members(&own, &uses);
        let empty_fallback: Arc<str> = def.empty_fallback.as_str().into();
        let is_empty = items.is_empty();
        let mut all: Vec<_> = items.into_iter().map(|item| item.name).collect();
        if is_empty {
            all.push(empty_fallback.clone());
        }

        let pick = options.picks.get(&def.name).map_or("", String::as_str);
        let find = |name: &str| all.iter().find(|listed| ***listed == *name);
        let fixed = find(pick).map_or_else(String::new, ToString::to_string);
        let used = def.use_providers.iter();
        let used = used.filter_map(|name| profile.proxy_providers.iter().find(|p| p.name == *name));
        let checked_at = used.filter_map(|provider| provider.health_check.url.as_ref());
        let url = def.test_url(checked_at, options.default_url);
        let now = (def.kind == GroupKind::Select).then(|| match all.first() {
            Some(first) if !is_empty => {
                selected(pick, &def.default_selected, first, find).to_string()
            }
            _ => empty_fallback.to_string(),
        });
        let view = GroupView {
            name: def.name.as_str().into(),
            kind: def.kind,
            now,
            all: Some(all),
            more: None,
            test_url: url.to_string(),
            expected_status: Some(def.expected_status.clone()),
            fixed: Some(fixed),
            hidden: def.hidden,
            icon: def.icon.clone(),
            empty_fallback,
        };
        Ok(view.of_its_kind(options.default_url))
    }
}
