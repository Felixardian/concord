mod nodes;

use std::sync::{Arc, Mutex, Weak};
use std::time::SystemTime;

use arc_swap::ArcSwap;
use concord_common::ResourceKind;
use concord_common::sync::lock;
use concord_config::LoadReport;
use concord_config::provider::{ProxyProviderDef, ProxySource, parse_provider_content_bounded};
pub use concord_config::subscription::SubscriptionInfo;
use concord_config::subscription::{INFO_LIMIT, info_file};
use concord_download::FetchHead;
use md5::{Digest, Md5};
use serde_json::{Map, Value};

use nodes::Content;
pub use nodes::ProviderNodes;

use crate::cache::{Payload, confine_source};
use crate::check::{Check, CheckParams, Source};
use crate::deps::NodeFactory;
use crate::error::{GroupError, ProviderError};
use crate::health::StatusRanges;
use crate::node::{Leaf, Node};
use crate::outbounds::Outbounds;
use crate::resource::{Claim, Contents, Context, Resource};
use crate::shared::Shared;
use concord_platform::HomeDir;

use crate::state_dirs::StateDirs;

type Hash = [u8; 16];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VehicleType {
    File,
    Http,
    Inline,
}

impl VehicleType {
    pub fn as_str(self) -> &'static str {
        match self {
            VehicleType::File => "File",
            VehicleType::Http => "HTTP",
            VehicleType::Inline => "Inline",
        }
    }
}

pub struct ProxyProvider {
    pub(crate) resource: Resource,
    def: Arc<ProxyProviderDef>,
    nodes: ArcSwap<ProviderNodes>,
    info: Mutex<Option<SubscriptionInfo>>,
    check: Arc<Check>,
    shared: Arc<Shared>,
}

fn md5(bytes: &[u8]) -> Hash {
    Md5::digest(bytes).into()
}

async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> T + Send + 'static,
) -> Result<T, ProviderError> {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|err| ProviderError::Io(err.to_string()))
}

pub(crate) fn items_from_maps(
    def: &ProxyProviderDef,
    factory: &dyn NodeFactory,
    home: &HomeDir,
    provider: &Arc<str>,
    maps: Vec<Map<String, Value>>,
) -> Result<Content, String> {
    let mut state_dirs = StateDirs::default();
    let selected = def.select_proxies(maps).map_err(|err| err.to_string())?;
    let mut nodes = Vec::with_capacity(selected.len());
    let mut report = LoadReport::default();
    for (index, map) in selected.iter().enumerate() {
        let mut claimed = Ok(());
        let outbound = factory
            .build_map(map, &mut |def| {
                report.provider_node_options(provider, index, def);
                claimed = state_dirs.claim(home, def);
            })
            .map_err(|err| format!("proxy {index} error: {err}"))?;
        claimed.map_err(|err| format!("proxy {index} error: {err}"))?;
        if let Some(why) = outbound.unavailable() {
            let name = &outbound.info().name;
            report.unavailable_node(Some((provider, index)), name, &why.reason);
        }
        nodes.push(Node::Leaf(Leaf::new(outbound, Some(provider.clone()))));
    }
    Ok(Content { nodes, report })
}

fn items_from_bytes(
    def: &ProxyProviderDef,
    factory: &dyn NodeFactory,
    home: &HomeDir,
    provider: &Arc<str>,
    bytes: &[u8],
    decrypt_limit: u64,
) -> Result<Content, ProviderError> {
    let key = Some(def.age_secret_key.as_str()).filter(|key| !key.is_empty());
    let maps =
        parse_provider_content_bounded(bytes, key, decrypt_limit).map_err(ProviderError::Config)?;
    items_from_maps(def, factory, home, provider, maps).map_err(ProviderError::Content)
}

fn parse_provider_source(
    source: &Payload,
    def: &ProxyProviderDef,
    factory: &dyn NodeFactory,
    home: &HomeDir,
    name: &Arc<str>,
    limit: u64,
) -> Result<Content, ProviderError> {
    source
        .with_bytes(limit, |bytes| {
            items_from_bytes(def, factory, home, name, bytes, limit)
        })
        .map_err(ProviderError::from_io)?
}

impl ProxyProvider {
    pub(crate) fn new(
        def: &ProxyProviderDef,
        shared: Arc<Shared>,
    ) -> Result<Arc<ProxyProvider>, GroupError> {
        let fail = |message: String| GroupError::Provider {
            provider: def.name.clone(),
            message,
        };
        let confine = |path: &str| {
            confine_source(&shared.home, path).map_err(|err| fail(format!("{err}: {path}")))
        };
        let path = match &def.source {
            ProxySource::File { path } => Some(confine(path)?),
            ProxySource::Http(http) if http.path.is_empty() => Some(confine(&format!(
                "proxies/{}",
                hex::encode(md5(http.url.as_bytes()))
            ))?),
            ProxySource::Http(http) => Some(confine(&http.path)?),
            ProxySource::Inline { .. } => None,
        };
        let kind = ResourceKind::ProxyProvider;
        let resource = Resource::new(kind, &def.name, path, def.interval, def.limit());
        if resource.path.is_none() {
            resource.set_updated_at(SystemTime::now());
        }
        let payload = def.initial_payload();
        let initial = if payload.is_empty() {
            Content::default()
        } else {
            items_from_maps(
                def,
                shared.factory.as_ref(),
                &shared.home,
                &resource.name,
                payload.to_vec(),
            )
            .map_err(fail)?
        };
        let health = &def.health_check;
        let params = CheckParams {
            url: health.url.clone(),
            timeout_ms: health.timeout,
            interval_secs: if health.enable { health.interval } else { 0 },
            lazy: health.lazy,
            expected: StatusRanges::parse(&health.expected_status).unwrap_or_default(),
        };
        Ok(Arc::new_cyclic(|weak: &Weak<ProxyProvider>| {
            ProxyProvider {
                resource,
                def: Arc::new(def.clone()),
                nodes: ArcSwap::from_pointee(ProviderNodes::new(0, initial)),
                info: Mutex::default(),
                check: Check::new(params, Source::provider(weak.clone())),
                shared,
            }
        }))
    }

    pub fn name(&self) -> &Arc<str> {
        &self.resource.name
    }

    pub fn vehicle_type(&self) -> VehicleType {
        match self.def.source {
            ProxySource::File { .. } => VehicleType::File,
            ProxySource::Http(_) => VehicleType::Http,
            ProxySource::Inline { .. } => VehicleType::Inline,
        }
    }

    /// Inline providers are not offered to the host for updating.
    pub fn is_external(&self) -> bool {
        self.vehicle_type() != VehicleType::Inline
    }

    pub fn version(&self) -> u32 {
        self.nodes.load().version()
    }

    pub fn nodes(&self) -> Arc<ProviderNodes> {
        self.nodes.load_full()
    }

    pub(crate) fn current_nodes(&self) -> arc_swap::Guard<Arc<ProviderNodes>> {
        self.nodes.load()
    }

    pub fn count(&self) -> usize {
        self.nodes.load().len()
    }

    pub(crate) fn check(&self) -> &Arc<Check> {
        &self.check
    }

    pub fn health_check_url(&self) -> Option<&crate::TestUrl> {
        self.check.url()
    }

    pub fn expected_text(&self) -> &str {
        &self.def.health_check.expected_status
    }

    pub async fn health_check(&self, owner: &Outbounds) {
        self.check.check(owner).await;
    }

    pub fn path(&self) -> String {
        self.resource.path_text()
    }

    pub fn updated_at(&self) -> Option<SystemTime> {
        self.resource.updated_at()
    }

    pub fn subscription_info(&self) -> Option<SubscriptionInfo> {
        *lock(&self.info)
    }

    fn save_info(&self, userinfo: &str) {
        let Some(info) = SubscriptionInfo::read(userinfo.as_bytes()) else {
            tracing::warn!(
                "[Provider] {} ignore a subscription-userinfo of {} bytes",
                self.name(),
                userinfo.len()
            );
            return;
        };
        *lock(&self.info) = Some(info);
        if let Some(path) = &self.resource.path {
            let kept = (self.shared.home).write_atomic(info_file(path), userinfo.as_bytes());
            if let Err(err) = kept {
                tracing::debug!("[Provider] {} keep subscription info: {err}", self.name());
            }
        }
    }

    fn restore_info(&self) {
        let Some(path) = &self.resource.path else {
            return;
        };
        let bytes = match (self.shared.home).read_bounded(info_file(path), INFO_LIMIT) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return,
            Err(err) => {
                tracing::warn!(
                    "[Provider] {} ignore unreadable subscription info: {err}",
                    self.name()
                );
                return;
            }
        };
        let mut info = lock(&self.info);
        *info = info.or_else(|| SubscriptionInfo::read(&bytes));
    }

    /// The manual update the host asks for. Two at once are refused.
    pub async fn update(&self) -> Result<(), ProviderError> {
        let _claim = self.claim()?;
        let events = &*self.shared.events;
        self.resource
            .reported(events, self.resource.pull(self))
            .await?;
        Ok(())
    }

    pub async fn side_load(
        &self,
        data: impl AsRef<[u8]> + Into<Vec<u8>>,
    ) -> Result<(), ProviderError> {
        let _claim = self.claim()?;
        self.resource.side_load(self, data).await
    }

    fn claim(&self) -> Result<Claim, ProviderError> {
        self.resource.claim().ok_or(ProviderError::Updating)
    }

    pub(crate) async fn definition_at(
        &self,
        snapshot: Arc<ProviderNodes>,
        index: usize,
    ) -> Result<Map<String, Value>, ProviderError> {
        let digest = {
            let gate = self.resource.gate.lock().await;
            if !Arc::ptr_eq(&snapshot, &self.current_nodes()) {
                return Err(ProviderError::Updating);
            }
            *gate
        };
        let node = snapshot.nodes().get(index).ok_or(ProviderError::NotFound)?;
        let wanted = node.name().clone();
        let def = self.def.clone();
        let limit = self.def.limit();
        let home = self.shared.home.clone();
        let path = self.resource.path.clone();
        blocking(move || {
            let maps = if let Some(digest) = digest {
                let path = path.ok_or(ProviderError::NotFound)?;
                let source = Payload::Read(
                    home.read_bounded(&path, limit)
                        .map_err(ProviderError::from_io)?,
                );
                if source.sha256() != digest {
                    return Err(ProviderError::Updating);
                }
                let key = Some(def.age_secret_key.as_str()).filter(|key| !key.is_empty());
                source
                    .with_bytes(limit, |bytes| {
                        parse_provider_content_bounded(bytes, key, limit)
                    })
                    .map_err(ProviderError::from_io)??
            } else {
                def.initial_payload().to_vec()
            };
            def.select_proxies(maps)?
                .into_iter()
                .nth(index)
                .filter(|map| map.get("name").and_then(Value::as_str) == Some(&wanted))
                .ok_or(ProviderError::NotFound)
        })
        .await?
    }
}

impl Contents for ProxyProvider {
    type Parsed = Content;
    type Error = ProviderError;

    fn context(&self) -> Context<'_> {
        Context {
            events: &*self.shared.events,
            home: &self.shared.home,
            fetcher: &*self.shared.fetcher,
            etag_support: self.shared.etag_support,
            http: match &self.def.source {
                ProxySource::Http(http) => Some(http),
                _ => None,
            },
        }
    }

    fn network_left(&self) -> impl Future<Output = ()> + Send {
        let network = &self.shared.network;
        network.left(network.current())
    }

    async fn initial(&self) -> Result<bool, ProviderError> {
        self.resource
            .load_first(self, |_| self.restore_info())
            .await
    }

    fn responded(&self, head: &FetchHead) {
        let userinfo = head.header("subscription-userinfo");
        if let Some(userinfo) = userinfo.filter(|text| !text.is_empty()) {
            self.save_info(userinfo);
        }
    }

    async fn parse(&self, body: Arc<Payload>, _: [u8; 32]) -> Result<Content, ProviderError> {
        let (def, factory, home, name, limit) = (
            self.def.clone(),
            self.shared.factory.clone(),
            self.shared.home.clone(),
            self.name().clone(),
            self.def.limit(),
        );
        blocking(move || parse_provider_source(&body, &def, factory.as_ref(), &home, &name, limit))
            .await?
    }

    fn publish(&self, _: [u8; 32], parsed: Option<Content>) {
        let Some(content) = parsed else {
            return;
        };
        let version = self.nodes.load().version().wrapping_add(1);
        self.nodes
            .store(Arc::new(ProviderNodes::new(version, content)));
        if let Some(owner) = self.shared.outbounds() {
            for group in owner.groups() {
                group.refresh_provider(self);
            }
        }
        self.check.nodes_loaded();
        self.shared.route.moved();
        self.shared.request_refresh();
    }
}
