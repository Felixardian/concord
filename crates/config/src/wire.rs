//! What a host reads of a listing, whether the core answers or the host lists a config itself.

use concord_proto::types::{self as wire, GroupInfo, NodeInfo, ProxyGroups};

use crate::listing::{GroupView, NodeView, ProxyView, ProxyViews};
use crate::subscription::SubscriptionInfo;

impl From<&NodeView> for NodeInfo {
    fn from(view: &NodeView) -> Self {
        NodeInfo {
            name: view.name.to_string(),
            kind: view.kind.to_string(),
            provider: view.provider.as_ref().map(ToString::to_string),
            dialer_proxy: view.dialer_proxy.as_ref().map(ToString::to_string),
            unavailable: view.unavailable.as_ref().map(ToString::to_string),
        }
    }
}

impl From<&GroupView> for GroupInfo {
    fn from(view: &GroupView) -> Self {
        let names = |all: &Vec<_>| all.iter().map(ToString::to_string).collect();
        GroupInfo {
            name: view.name.to_string(),
            kind: view.kind.display_name().to_string(),
            now: view.now.clone(),
            all: view.all.as_ref().map(names),
            more: view.more,
            test_url: view.test_url.clone(),
            expected_status: view.expected_status.clone(),
            fixed: view.fixed.clone(),
            hidden: view.hidden,
            icon: view.icon.clone(),
            empty_fallback: view.empty_fallback.to_string(),
        }
    }
}

impl From<&ProxyViews> for ProxyGroups {
    fn from(views: &ProxyViews) -> Self {
        let mut proxies = ProxyGroups {
            order: views.all.iter().map(ToString::to_string).collect(),
            groups: Vec::new(),
            nodes: Vec::new(),
        };
        for (_, view) in &views.proxies {
            match view {
                ProxyView::Group(group) => proxies.groups.push(group.into()),
                ProxyView::Node(node) => proxies.nodes.push(node.into()),
            }
        }
        proxies
    }
}

impl From<SubscriptionInfo> for wire::SubscriptionInfo {
    fn from(info: SubscriptionInfo) -> Self {
        wire::SubscriptionInfo {
            upload: info.upload,
            download: info.download,
            total: info.total,
            expire: info.expire,
        }
    }
}
