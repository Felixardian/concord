use std::sync::Arc;

use concord_download::FetchErrorKind;
use concord_group::{
    DelayTarget, NodeStateView, NodeView, Outbounds, ProviderError, ProxyProvider,
};

use super::Engine;
use crate::error::{BoxError, Failure, ResourceError};
use crate::resources::{Loaded, RuleProvider, RuleProviders};
use crate::views::{ProviderHolds, ProviderKind, ProviderView};

/// The proxy and rule providers of the config in force.
pub struct Providers<'a> {
    pub(super) engine: &'a Engine,
}

enum Found {
    Proxy(Arc<ProxyProvider>),
    Rule(Arc<RuleProviders>, Arc<RuleProvider>),
}

impl<'a> Providers<'a> {
    fn rule_providers(&self) -> Option<Arc<RuleProviders>> {
        self.engine.resources.rule_providers()
    }

    fn outbounds(&self) -> Option<Arc<Outbounds>> {
        self.engine.outbounds()
    }

    pub fn list(&self) -> Vec<ProviderView> {
        let mut views: Vec<ProviderView> = Vec::new();
        if let Some(outbounds) = self.outbounds() {
            for provider in outbounds.providers() {
                if provider.is_external() {
                    views.push(proxy_provider_view(&provider));
                }
            }
        }
        if let Some(rules) = self.rule_providers() {
            for provider in &rules.list {
                if provider.is_listed() {
                    views.push(rule_provider_view(provider));
                }
            }
        }
        views.sort_by(|a, b| a.name.cmp(&b.name));
        views
    }

    pub fn get(&self, name: &str, kind: Option<ProviderKind>) -> Option<ProviderView> {
        match self.find(name, kind)? {
            Found::Proxy(provider) => provider
                .is_external()
                .then(|| proxy_provider_view(&provider)),
            Found::Rule(_, provider) => provider.is_listed().then(|| rule_provider_view(&provider)),
        }
    }

    pub fn listed_proxy(&self, name: &str) -> Option<ListedProxyProvider<'a>> {
        let outbounds = self.outbounds()?;
        let provider = outbounds.provider(name)?;
        provider.is_external().then(|| ListedProxyProvider {
            providers: Providers {
                engine: self.engine,
            },
            outbounds,
            provider,
        })
    }

    pub async fn update(&self, name: &str, kind: Option<ProviderKind>) -> Result<(), Failure> {
        match self.find(name, kind).ok_or_else(|| not_found(name))? {
            Found::Proxy(provider) => self.pull_proxy(&provider).await,
            Found::Rule(rules, provider) => self.pull_rule(&rules, &provider).await,
        }
    }

    /// Of a kind, only what `list` has. Without one, the rule provider of the name, else the
    /// proxy provider; an inline rule provider comes after a proxy provider that is not inline.
    fn find(&self, name: &str, kind: Option<ProviderKind>) -> Option<Found> {
        let as_rule = |(rules, provider)| Found::Rule(rules, provider);
        match kind {
            Some(ProviderKind::Proxy) => {
                let listed = self.listed_proxy(name);
                listed.map(|listed| Found::Proxy(listed.provider))
            }
            Some(ProviderKind::Rule) => {
                let listed = self.rule(name).filter(|(_, rule)| rule.is_listed());
                listed.map(as_rule)
            }
            None => self
                .rule(name)
                .filter(|(_, rule)| rule.is_listed() || self.listed_proxy(name).is_none())
                .map(as_rule)
                .or_else(|| self.outbounds()?.provider(name).map(Found::Proxy)),
        }
    }

    fn rule(&self, name: &str) -> Option<(Arc<RuleProviders>, Arc<RuleProvider>)> {
        let rules = self.rule_providers()?;
        let provider = rules.get(name)?.clone();
        Some((rules, provider))
    }

    async fn pull_rule(
        &self,
        rules: &RuleProviders,
        provider: &Arc<RuleProvider>,
    ) -> Result<(), Failure> {
        let name = provider.handle.name();
        let _claim = rules
            .claim(provider)
            .ok_or_else(|| updating_failure(name))?;
        let outcome = rules.reported(provider, rules.pull(provider)).await;
        drop(_claim);
        outcome.map_err(|err| request_failure(err, Some(name)))?;
        self.refresh_route();
        Ok(())
    }

    async fn pull_proxy(&self, provider: &ProxyProvider) -> Result<(), Failure> {
        let updated = provider.update().await;
        updated.map_err(|err| proxy_update_failure(provider.name(), err))?;
        self.refresh_route();
        Ok(())
    }

    pub async fn side_load(
        &self,
        name: &str,
        kind: Option<ProviderKind>,
        data: String,
    ) -> Result<(), Failure> {
        match self.find(name, kind).ok_or_else(|| not_found(name))? {
            Found::Proxy(provider) => {
                let loaded = provider.side_load(data.into_bytes()).await;
                loaded.map_err(|err| match err {
                    ProviderError::Updating => updating_failure(name),
                    other => update_failure(name, other),
                })?;
            }
            Found::Rule(_, provider) if !provider.is_listed() => {
                return Err(update_failure(name, "not external provider"));
            }
            Found::Rule(rules, provider) => {
                let _claim = rules
                    .claim(&provider)
                    .ok_or_else(|| updating_failure(name))?;
                let outcome = rules.side_load(&provider, data.into_bytes()).await;
                drop(_claim);
                outcome.map_err(|err| update_failure(name, err))?;
            }
        }
        self.refresh_route();
        Ok(())
    }

    fn refresh_route(&self) {
        if let Some(outbounds) = self.outbounds() {
            outbounds.refresh_picks();
        }
    }
}

/// A listed proxy provider, held with the config that listed it: what is asked of it reaches
/// this provider, whatever a reload has since put under its name.
pub struct ListedProxyProvider<'a> {
    providers: Providers<'a>,
    outbounds: Arc<Outbounds>,
    provider: Arc<ProxyProvider>,
}

impl ListedProxyProvider<'_> {
    pub fn view(&self) -> ProviderView {
        proxy_provider_view(&self.provider)
    }

    pub fn members(&self) -> Vec<(NodeView, NodeStateView)> {
        self.outbounds.provider_members(self.provider.name())
    }

    pub fn member(&self, name: &str) -> Option<(NodeView, NodeStateView)> {
        self.outbounds.provider_member(self.provider.name(), name)
    }

    pub fn target(&self, name: &str) -> Option<DelayTarget> {
        self.outbounds.provider_target(self.provider.name(), name)
    }

    pub async fn update(&self) -> Result<(), Failure> {
        self.providers.pull_proxy(&self.provider).await
    }

    pub async fn health_check(&self) {
        self.provider.health_check(&self.outbounds).await;
    }
}

fn proxy_provider_view(provider: &ProxyProvider) -> ProviderView {
    ProviderView {
        name: provider.name().to_string(),
        vehicle: provider.vehicle_type(),
        count: provider.count(),
        path: provider.path(),
        updated_at: provider.updated_at(),
        holds: ProviderHolds::Proxies {
            subscription: provider.subscription_info(),
            test_url: provider
                .health_check_url()
                .map_or("", |url| &**url)
                .to_owned(),
            expected_status: provider.expected_text().to_string(),
        },
    }
}

fn rule_provider_view(provider: &RuleProvider) -> ProviderView {
    let set = provider.handle.load();
    let loaded = set.format().map(|_| set.behavior());
    let behavior = provider.def.behavior.or(loaded);
    let format = provider.def.format.or(set.format());
    let (updated_at, load_error) = match provider.loaded() {
        Loaded::NotYet => (None, None),
        Loaded::Failed(err) => (None, Some(err)),
        Loaded::At(at) => (Some(at), None),
    };
    ProviderView {
        name: provider.def.name.clone(),
        vehicle: provider.vehicle(),
        count: set.count(),
        path: provider.path_text(),
        updated_at,
        holds: ProviderHolds::Rules {
            behavior,
            format,
            load_error,
            from_module: provider.def.from_module,
        },
    }
}

fn updating_failure(name: &str) -> Failure {
    Failure::ProviderUpdating {
        provider: name.to_string(),
    }
}

fn not_found(name: &str) -> Failure {
    Failure::ProviderNotFound {
        provider: name.to_string(),
    }
}

fn update_failure(name: &str, source: impl Into<BoxError>) -> Failure {
    Failure::ProviderUpdate {
        provider: name.to_string(),
        source: source.into(),
    }
}

/// A download that failed, for the provider named, if any.
pub(super) fn request_failure(err: ResourceError, provider: Option<&str>) -> Failure {
    let timed_out = match &err {
        ResourceError::Status(_) => false,
        ResourceError::Fetch(fetch) => fetch.kind == FetchErrorKind::Timeout,
        ResourceError::Other(_) | ResourceError::Load(_) => match provider {
            Some(name) => return update_failure(name, err),
            None => return Failure::core(err.to_string()),
        },
    };
    Failure::Request {
        provider: provider.map(str::to_string),
        timed_out,
        source: err.into(),
    }
}

fn proxy_update_failure(name: &str, err: ProviderError) -> Failure {
    let timed_out = match &err {
        ProviderError::NotFound => return not_found(name),
        ProviderError::Updating => return updating_failure(name),
        ProviderError::Status(_) => false,
        ProviderError::Fetch(fetch) => fetch.kind == FetchErrorKind::Timeout,
        ProviderError::Content(_)
        | ProviderError::Config(_)
        | ProviderError::Budget(_)
        | ProviderError::Read(_)
        | ProviderError::Io(_) => return update_failure(name, err),
    };
    Failure::Request {
        provider: Some(name.to_string()),
        timed_out,
        source: err.into(),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use async_trait::async_trait;
    use concord_common::NullSink;
    use concord_config::provider::{
        HttpSource, RuleBehavior, RuleFormat, RuleProviderDef, RuleSource,
    };
    use concord_download::{FetchError, FetchErrorKind, FetchHead, FetchRequest, Fetcher};
    use concord_platform::HomeDir;
    use concord_rules::RuleSetStore;
    use tokio::io::AsyncWriteExt as _;

    use super::*;
    use crate::engine::tests::running;

    struct CancelGateFetcher {
        pause: AtomicBool,
        entered: Arc<tokio::sync::Notify>,
        release: Arc<tokio::sync::Notify>,
        body: &'static [u8],
    }

    #[async_trait]
    impl Fetcher for CancelGateFetcher {
        async fn get_into(
            &self,
            _: FetchRequest,
            sink: &mut (dyn tokio::io::AsyncWrite + Send + Unpin),
        ) -> Result<FetchHead, FetchError> {
            if self.pause.swap(false, Ordering::AcqRel) {
                self.entered.notify_one();
                self.release.notified().await;
                return Err(FetchError::new(FetchErrorKind::Connection, "released"));
            }
            sink.write_all(self.body)
                .await
                .map_err(FetchError::from_io)?;
            Ok(FetchHead {
                status: 200,
                headers: Vec::new(),
            })
        }
    }

    #[tokio::test]
    async fn cancelling_rule_provider_update_and_side_load_releases_claim() {
        let (engine, _, home_dir) = running("rules:\n  - MATCH,DIRECT\n").await;
        let home = Arc::new(HomeDir::new(home_dir.path()));
        let entered = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let fetcher = Arc::new(CancelGateFetcher {
            pause: AtomicBool::new(true),
            entered: entered.clone(),
            release: release.clone(),
            body: b"DOMAIN,ok.example\n",
        });
        let defs = vec![RuleProviderDef {
            name: "rp".to_string(),
            behavior: Some(RuleBehavior::Classical),
            format: Some(RuleFormat::Text),
            interval: 0,
            source: RuleSource::Http(HttpSource {
                url: "http://rules.test/rp.txt".to_string(),
                path: "rules/rp.txt".to_string(),
                proxy: String::new(),
                header: Default::default(),
                size_limit: 0,
            }),
            fallback: Vec::new(),
            from_module: false,
            raw: Default::default(),
        }];
        let store = Arc::new(RuleSetStore::new());
        let providers = Arc::new(
            RuleProviders::new(
                defs,
                &store,
                engine.resources.geo(),
                home,
                fetcher.clone(),
                Arc::new(NullSink),
                engine.env.route.clone(),
            )
            .unwrap(),
        );
        engine.resources.take_rule_providers(providers);

        // 1. Cancel `Providers::update` while awaiting fetch inside claim.
        {
            let prov = engine.providers();
            let pending = prov.update("rp", None);
            tokio::pin!(pending);
            tokio::select! {
                res = &mut pending => panic!("update finished before barrier: {res:?}"),
                () = entered.notified() => {}
            }
            for attempt in ["B", "C"] {
                assert!(
                    matches!(
                        engine.providers().update("rp", None).await,
                        Err(Failure::ProviderUpdating { .. })
                    ),
                    "concurrent update {attempt} must see live claim while A is paused"
                );
            }
            // Drop `pending` here to cancel the update request.
        }
        engine
            .providers()
            .update("rp", None)
            .await
            .expect("update after cancelled update must not stay stuck in ProviderUpdating");

        // 2. Cancel `Providers::side_load` while awaiting geo fault fetch inside parse under claim.
        fetcher.pause.store(true, Ordering::Release);
        {
            let prov = engine.providers();
            let pending = prov.side_load("rp", None, "GEOIP,CN\nDOMAIN,side.example\n".to_string());
            tokio::pin!(pending);
            tokio::select! {
                res = &mut pending => panic!("side_load finished before barrier: {res:?}"),
                () = entered.notified() => {}
            }
            for attempt in ["B", "C"] {
                assert!(
                    matches!(
                        engine
                            .providers()
                            .side_load("rp", None, "DOMAIN,other.example\n".to_string())
                            .await,
                        Err(Failure::ProviderUpdating { .. })
                    ),
                    "concurrent side_load {attempt} must see live claim while A is paused"
                );
            }
            // Drop `pending` here to cancel the side_load request.
        }
        engine
            .providers()
            .side_load("rp", None, "DOMAIN,after.example\n".to_string())
            .await
            .expect("side_load after cancelled side_load must not stay stuck in ProviderUpdating");

        engine.shutdown().await;
    }
}
