//! A setup's commit. Each stage takes the one before it, config guard included, and `save` is
//! the last that can fail: once what a config is accepted as is saved, it goes in force.

use std::sync::Arc;

use concord_common::sync::lock;
use concord_common::{Change, CoreOptions, Origin, Picks};
use concord_group::SelectionStore;
use concord_platform::HomeDir;
use concord_tunnel::{Runtime, TunnelStatus};
use tokio::sync::OwnedMutexGuard;
use tokio_util::sync::CancellationToken;

use super::mitm::{PostCommitWork, PreparedApply};
use super::setup::{HeldTarget, Save};
use super::{Engine, Exclusive, OnCommitted, Outcome};
use crate::accepted::{Durable, Header, Target};
use crate::apply::Built;
use crate::error::Failure;
use crate::oom::WatchdogPlan;

/// What a setup saves and puts in force, made under the config guard. Dropped, it changes nothing.
pub(super) struct Prepared {
    pub(super) state: OwnedMutexGuard<Exclusive>,
    pub(super) home: Arc<HomeDir>,
    pub(super) origin: Origin,
    pub(super) options: CoreOptions,
    pub(super) selections: Arc<SelectionStore>,
    pub(super) built: Built,
    pub(super) mitm: PreparedApply,
    pub(super) save: Save,
    pub(super) target: Option<Target>,
    /// A replay's hold on the target, taken before it read the header it installs.
    pub(super) held: Option<HeldTarget>,
    /// The number of the last pick the ones it was asked with reflect.
    pub(super) selection_seq: Option<u64>,
    pub(super) host_credential: Option<String>,
    pub(super) on_committed: Option<OnCommitted>,
}

struct Saved {
    setup: Prepared,
    steps: Steps,
}

struct Steps {
    mesh: concord_mesh::MeshPlan,
    watchdog: WatchdogPlan,
    /// Held until the config is announced, so no pick is saved onto the target it replaces.
    accepted: HeldTarget,
    durable: Option<(Durable, Header)>,
}

struct Live {
    state: OwnedMutexGuard<Exclusive>,
    home: Arc<HomeDir>,
    selections: Arc<SelectionStore>,
    runtime: Arc<Runtime>,
    outbounds: Arc<concord_group::Outbounds>,
    rule_providers: Arc<crate::resources::RuleProviders>,
    deferred_geo: Vec<concord_rules::geo::GeoFile>,
    durable: Option<(Durable, Header)>,
    replaced: Option<Picks>,
    retiring: Option<CancellationToken>,
    mitm: PostCommitWork,
}

impl Prepared {
    async fn save(mut self, engine: &Engine) -> Result<Saved, Failure> {
        match self.steps(engine).await {
            Ok(steps) => Ok(Saved { setup: self, steps }),
            Err(failure) => {
                if let Some(on_committed) = self.on_committed.take() {
                    on_committed(Outcome::Failed(&failure));
                }
                Err(failure)
            }
        }
    }

    async fn steps(&mut self, engine: &Engine) -> Result<Steps, Failure> {
        let applied = &self.built.applied;
        let mesh = engine
            .plan_mesh_for_setup(applied)
            .await
            .map_err(|concord_mesh::Stale| Failure::core("mesh candidate is stale"))?;
        let memory = &engine.memory;
        let watchdog =
            memory.prepare(memory.wanted(engine.is_running(), &self.options, &applied.general));
        let accepted = match self.held.take() {
            Some(held) => held,
            None => engine.config.target.clone().lock_owned().await,
        };
        let mut save = std::mem::replace(&mut self.save, Save::Nothing);
        if let (Some(target), Save::Header(header)) = (&mut self.target, &mut save) {
            target.go_on_from(accepted.as_ref(), self.selection_seq);
            self.selections.replace_all(target.header.selection.clone());
            **header = target.header.clone();
        }
        let durable = write_save(&self.home, save).await?;
        Ok(Steps {
            mesh,
            watchdog,
            accepted,
            durable,
        })
    }
}

impl Saved {
    async fn install(self, engine: &Engine) -> Live {
        let Saved { setup, mut steps } = self;
        let (mut state, built) = (setup.state, setup.built);
        let selected = if built.restore_selections {
            engine.config.selected_file.open(&setup.home).await
        } else {
            None
        };
        let mut changes = engine.config.changes.lock().await;
        Engine::note_mesh(steps.mesh.apply());
        // Goes first, so it neither samples nor sheds a runtime it was not configured for.
        engine.memory.retire(&steps.watchdog);
        let trusted_ca = setup.options.mitm_trusted_ca.clone();
        let mitm = setup.mitm.commit(trusted_ca);
        engine.install_merged_options(setup.options);
        let retiring = state.applied.as_ref().map(|old| old.stop.clone());
        built.globals.put_in_force(&engine.env, &engine.resources);
        if let Some(old) = &state.applied {
            old.carried.retire_untaken(&built.applied.carried);
        }
        engine
            .config
            .put_in_force(built.warnings, selected, &built.outbounds);
        let refuses_all = built.applied.fell_back;
        engine.install_runtime(&built.runtime);
        engine.set_applied(&mut state.applied, Some(built.applied));
        if refuses_all {
            engine.close_all_connections();
        }
        let replaced = std::mem::replace(&mut *steps.accepted, setup.target);
        engine.memory.start(steps.watchdog);
        let Exclusive {
            applied, listeners, ..
        } = &mut *state;
        if let Some(line) = &setup.host_credential {
            listeners.set_credential(line);
        }
        let applied = applied.as_ref().expect("applied installed in commit");
        // Before the announcement, after which a credential or port it drops admits no one.
        engine.env.tunnel.set_status(TunnelStatus::Running);
        engine.hand_over_listeners(listeners, applied).await;
        if let Some(on_committed) = setup.on_committed {
            on_committed(Outcome::Installed {
                general: &applied.general,
                external_ui: applied.external_ui.as_ref(),
            });
            engine.publish_standing();
        }
        changes.publish(setup.origin, Change::Applied);
        drop(changes);
        drop(steps.accepted);
        Live {
            state,
            home: setup.home,
            selections: setup.selections,
            runtime: built.runtime,
            outbounds: built.outbounds,
            rule_providers: built.rule_providers,
            deferred_geo: built.deferred_geo,
            durable: steps.durable,
            replaced: replaced.map(|target| target.picks()),
            retiring,
            mitm,
        }
    }
}

impl Live {
    async fn settle(mut self, engine: &Engine) {
        // Only a header known to outlast a power loss lets what it replaced go.
        if let Some((Durable::Yes, header)) = self.durable {
            sweep_replaced(&self.home, header).await;
        }
        let state = &mut *self.state;
        let applied = state.applied.as_ref().expect("applied installed in commit");
        let env = &engine.env;
        // Before the TUN is reconciled: its route address sets are resolved against these.
        let in_force = Arc::clone(&self.rule_providers);
        engine.resources.take_rule_providers(in_force);
        // Before the old saver is told to stop: a query the old resolver took after the last
        // snapshot would hand out an address no file holds.
        let (address, mark) = (&applied.dns_listen, applied.dns_listen_mark);
        state.dns.sync(address, mark, &self.runtime).await;
        if engine.is_running() {
            engine.reconcile_tun(&mut state.tun, applied).await;
        }
        engine.mitm.finish_post_commit(self.mitm).await;
        if let Some(old) = self.retiring {
            old.cancel();
        }
        env.fake_ip_store.retire().await;
        env.smart_store.retire().await;
        self.outbounds
            .begin_network(engine.network_name().as_deref());
        env.smart_store.start(
            &engine.own,
            self.home.clone(),
            self.outbounds.clone(),
            applied.stop.clone(),
        );
        if applied.store_fake_ip {
            crate::fake_ip_store::start(
                env.fake_ip_store.clone(),
                &engine.own,
                self.home,
                self.runtime.dns.clone(),
                applied.stop.clone(),
            );
        }
        engine.start_ntp(applied, &self.outbounds);
        let answered = engine.resources.answered();
        self.outbounds
            .start_background(applied.stop.clone(), answered.clone());
        engine.own.spawn_to_end(crate::references::follow(
            self.runtime.clone(),
            engine.route.changes(),
            applied.stop.clone(),
        ));
        engine
            .own
            .spawn_to_end(super::proxies::report_selection_changes(
                self.selections,
                Arc::downgrade(&self.outbounds),
                env.tunnel.clone(),
                engine.config.target.clone(),
                engine.config.changes.clone(),
                applied.stop.clone(),
            ));
        engine.resources.start_first_loads(
            &self.rule_providers,
            &self.deferred_geo,
            &applied.stop,
            answered,
            &engine.tasks,
        );
        engine.route.rule_sets_changed();
        engine.route.reset();
        engine.resources.sync_auto(&applied.general);
    }
}

/// A saved header comes back with whether it outlasts a power loss.
async fn write_save(home: &Arc<HomeDir>, save: Save) -> Result<Option<(Durable, Header)>, Failure> {
    match save {
        Save::Nothing => Ok(None),
        Save::Working(bytes) => {
            crate::apply::save_profile(home, bytes).await?;
            Ok(None)
        }
        Save::Header(header) => {
            let home = home.clone();
            let saved = crate::ops::blocking(move || {
                crate::accepted::save_header(&home, &header).map(|durable| (durable, *header))
            })
            .await??;
            Ok(Some(saved))
        }
    }
}

/// The caller holds the config guard: a body the next apply has just written has no header yet.
async fn sweep_replaced(home: &Arc<HomeDir>, header: Header) {
    let home = home.clone();
    let swept = crate::ops::blocking(move || {
        crate::accepted::sweep(&home, header.body.as_ref());
    });
    if let Err(err) = swept.await {
        tracing::warn!("the config is applied, but the bodies it replaced were not removed: {err}");
    }
}

impl Engine {
    /// Answers the picks of the config it replaced.
    pub(super) async fn commit_setup(&self, prepared: Prepared) -> Result<Option<Picks>, Failure> {
        let committed = match prepared.save(self).await {
            Ok(saved) => {
                let mut live = saved.install(self).await;
                let replaced = live.replaced.take();
                live.settle(self).await;
                Ok(replaced)
            }
            Err(failure) => Err(failure),
        };
        self.own
            .spawn_blocking(concord_platform::release_free_memory);
        committed
    }

    pub(super) fn install_runtime(&self, runtime: &Arc<Runtime>) {
        let settings = lock(&self.runtime_settings);
        if let Some(servers) = settings.system_dns.clone() {
            runtime.dns.set_system_servers(servers);
        }
        runtime.program.set_stats_enabled(settings.rule_stats);
        // Before the first flow, so none finds the node it takes about to close its connection.
        runtime.keep_referenced();
        self.env.tunnel.install(runtime.clone());
    }
}
