use std::sync::Arc;

use concord_config::profile::Profile;
use concord_config::provider::{ProxySource, RuleSource};
use concord_tunnel::Runtime;
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

/// The policies `profile` names outside its rules. Read before a build takes it apart.
pub(crate) fn pinned(profile: &Profile) -> Box<[Box<str>]> {
    let proxies = profile.proxy_providers.iter();
    let proxies = proxies.filter_map(|provider| match &provider.source {
        ProxySource::Http(source) => Some(&source.proxy),
        ProxySource::File { .. } | ProxySource::Inline { .. } => None,
    });
    let rules = profile.rule_providers.iter();
    let rules = rules.filter_map(|provider| match &provider.source {
        RuleSource::Http(source) => Some(&source.proxy),
        RuleSource::File { .. } | RuleSource::Inline { .. } => None,
    });
    let inbounds = &profile.inbounds;
    let listeners = inbounds.listeners.iter().flat_map(|def| def.policies());
    let tunnels = inbounds.tunnels.iter();
    let tunnels = tunnels.filter_map(|def| def.proxy.as_deref());
    let ntp = profile.ntp.enable.then_some(&*profile.ntp.dialer_proxy);
    let downloads = proxies.chain(rules).map(String::as_str);
    let named = profile.dns.upstream_proxy_names().chain(downloads);
    named
        .chain(listeners)
        .chain(tunnels)
        .chain(ntp)
        .filter(|name| !name.is_empty())
        .map(Box::from)
        .collect()
}

/// Runs while the config of `runtime` is in force. Changes that land during a pass are one more.
pub(crate) async fn follow(
    runtime: Arc<Runtime>,
    mut changes: watch::Receiver<()>,
    stop: CancellationToken,
) {
    while let Some(Ok(())) = stop.run_until_cancelled(changes.changed()).await {
        runtime.keep_referenced();
    }
    runtime.outbounds.refer_to([]);
}
