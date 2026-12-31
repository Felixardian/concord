use std::sync::{Arc, Weak};
use std::time::Duration;

use concord_common::{Change, Excerpt, Origin};
use concord_group::{
    DelayTarget, DelayTest, NodeStateView, NodeView, ProxyView, ProxyViews, SelectError,
    SelectionStore, StatusRanges, TestUrl,
};
use serde_json::Value;
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;

use super::config::Picked;
use super::events::Changes;
use super::{Engine, NOT_INITIALIZED, selected_file};
use crate::accepted::Target;
use crate::error::Failure;
use crate::ops;
use crate::views::Selected;

const DEFAULT_DELAY_TIMEOUT: Duration = Duration::from_secs(5);

/// Why a pick did not take effect.
#[derive(Debug)]
pub enum SelectFailure {
    Refused(SelectError),
    /// It could not be saved with the config in force, so it is not in force either.
    Unsaved(Failure),
}

impl From<SelectError> for SelectFailure {
    fn from(err: SelectError) -> Self {
        SelectFailure::Refused(err)
    }
}

impl From<Failure> for SelectFailure {
    fn from(failure: Failure) -> Self {
        SelectFailure::Unsaved(failure)
    }
}

impl Engine {
    pub fn node_states(&self, names: Option<&[String]>) -> Vec<NodeStateView> {
        self.outbounds()
            .map(|outbounds| outbounds.node_states(names))
            .unwrap_or_default()
    }

    pub fn proxy_views(&self) -> ProxyViews {
        self.proxy_views_of(&Excerpt::default(), None)
    }

    pub fn proxy_views_of(&self, of: &Excerpt, only: Option<&str>) -> ProxyViews {
        self.outbounds()
            .map(|outbounds| outbounds.views(of, only))
            .unwrap_or_default()
    }

    /// Under a host, the pick is saved with the config it was made on before it is in force,
    /// whichever caller made it; a core that owns its profile keeps it in its selection file.
    pub async fn select_as(
        self: &Arc<Self>,
        origin: Origin,
        group: &str,
        proxy: &str,
    ) -> Result<Selected, SelectFailure> {
        let engine = Arc::clone(self);
        let (group, proxy) = (group.to_owned(), proxy.to_owned());
        // Saved and put in force by a task that outlives its caller, so no pick is saved
        // without being in force.
        let picked = self
            .hand_over(async move {
                let tunnel = &engine.env.tunnel;
                Ok(engine.config.pick(tunnel, origin, &group, &proxy).await)
            })
            .await??;
        let Picked {
            outbounds,
            staged,
            file,
            made,
        } = picked;
        tokio::join!(
            outbounds.probe_selection(&staged),
            selected_file::flush(file)
        );
        let changed = outbounds.settle_selection(staged);
        Ok(Selected { changed, seq: made })
    }

    pub async fn proxy_definition(&self, name: String) -> Result<Option<Value>, Failure> {
        let home = self.home().ok_or_else(|| Failure::core(NOT_INITIALIZED))?;
        if let Some(outbounds) = self.outbounds()
            && let Some(definition) = outbounds.definition(&name).await
        {
            return Ok(definition.ok().map(Value::Object));
        }
        if !self.config.is_standalone() {
            let Some(target) = self.config.target.lock().await.clone() else {
                return Ok(None);
            };
            return ops::on_parse_stack(move || target.proxy_named(&name))
                .await?
                .map(|mapping| mapping.map(Value::Object));
        }
        let path = home.join(ops::PROFILE_FILE);
        ops::on_parse_stack(move || ops::configured_proxy(&home, &path, &name))
            .await?
            .map(|mapping| mapping.map(Value::Object))
    }

    pub fn provider_members(&self, provider: &str) -> Vec<(NodeView, NodeStateView)> {
        self.outbounds()
            .map(|outbounds| outbounds.provider_members(provider))
            .unwrap_or_default()
    }

    pub fn profile_members(&self) -> Vec<(ProxyView, NodeStateView)> {
        self.outbounds()
            .map(|outbounds| outbounds.profile_members())
            .unwrap_or_default()
    }

    pub fn profile_target(&self, name: &str) -> Option<DelayTarget> {
        self.outbounds()?.profile_target(name)
    }

    pub fn group_targets(&self, group: &str) -> Vec<(String, DelayTarget)> {
        self.outbounds()
            .map(|outbounds| outbounds.group_targets(group))
            .unwrap_or_default()
    }

    pub fn prepare_delay(&self, url: &str, expected: StatusRanges, timeout_ms: u64) -> DelayTest {
        let url =
            TestUrl::new(url).unwrap_or_else(|| self.env.options.current.load().default_test_url());
        let timeout = match timeout_ms {
            0 => DEFAULT_DELAY_TIMEOUT,
            millis => Duration::from_millis(millis),
        };
        DelayTest::new(self.outbounds(), url, expected, timeout)
    }
}

/// A manual change may already have superseded a core-originated pick while its notification waited.
/// What `outbounds` made after another config was installed is not reported: `stop` is cancelled
/// only once the saver has been handed over, so it no longer says which config is in force.
pub(super) async fn report_selection_changes(
    selections: Arc<SelectionStore>,
    outbounds: Weak<concord_group::Outbounds>,
    tunnel: concord_tunnel::Tunnel,
    target: Arc<Mutex<Option<Target>>>,
    changes: Changes,
    stop: CancellationToken,
) {
    loop {
        let picks = tokio::select! {
            () = stop.cancelled() => return,
            picks = selections.take_changes() => picks,
        };
        // Held as a pick holds it, so no apply replaces the runtime in between.
        let mut target = target.lock().await;
        if !tunnel.runtime().is_some_and(|installed| {
            std::ptr::eq(Arc::as_ptr(&installed.outbounds), outbounds.as_ptr())
        }) {
            return;
        }
        for (group, pick) in picks {
            if selections.get(&group) != pick {
                continue;
            }
            let proxy = pick.as_deref().unwrap_or_default();
            if let Some(target) = &mut *target
                && let Err(failure) = target.pick(&group, proxy).await
            {
                tracing::warn!("what is picked in {group} now is not saved: {failure}");
            }
            let change = Change::Selected {
                group: group.to_string(),
                proxy: proxy.to_owned(),
                picks: target.as_ref().map(|target| Box::new(target.picks())),
            };
            changes.lock().await.publish(Origin::Core, change);
        }
    }
}
