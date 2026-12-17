use std::io;
use std::sync::Arc;

use async_trait::async_trait;
use concord_common::{Address, RouteStamp, Tasks};
use concord_tls::TrustStore;
use concord_tunnel::Tunnel;

use crate::probe::{Dialed, ProbeEnv};
use crate::proxy_tasks::ProxyTasks;
use crate::resources::TunnelFetcher;
use crate::route::RouteCounters;

pub(crate) struct TunnelProbes {
    pub tunnel: Tunnel,
    pub tasks: Arc<ProxyTasks>,
    pub route: Arc<RouteCounters>,
    pub fetcher: Arc<TunnelFetcher>,
}

#[async_trait]
impl ProbeEnv for TunnelProbes {
    async fn dial(&self, target: &Address, proxy: Option<&str>) -> io::Result<Dialed> {
        let (stream, chains) = self.tunnel.dial_inner_routed(target, proxy).await?;
        Ok(Dialed {
            stream,
            chains: chains.iter().map(ToString::to_string).collect(),
        })
    }

    fn knows(&self, proxy: &str) -> bool {
        self.tunnel
            .runtime()
            .is_some_and(|runtime| runtime.outbounds.node(proxy).is_some())
    }

    fn stamp(&self) -> RouteStamp {
        self.route.stamp()
    }

    fn target_hash(&self, proxy: &str, urls: &[String]) -> Option<u64> {
        use std::hash::{DefaultHasher, Hasher};
        let runtime = self.tunnel.runtime()?;
        let mut hash = DefaultHasher::new();
        for url in urls {
            let target = crate::probe::probe_address(url)?;
            runtime.hash_probe_route(&target, proxy, &mut hash)?;
        }
        (!urls.is_empty()).then(|| hash.finish())
    }

    fn trust(&self) -> Arc<TrustStore> {
        self.fetcher.identity.load().trust.clone()
    }

    fn tasks(&self) -> Tasks {
        self.tasks.tasks()
    }

    async fn resumed(&self) {
        self.tunnel.resumed().await;
    }
}
