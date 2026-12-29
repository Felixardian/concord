use super::source::Requested;
use super::*;
use crate::accepted::GeneralPatch;

/// What an apply installs, settled under the config guard.
struct Plan {
    input: candidate::Input,
    selected: BTreeMap<String, String>,
    options: CoreOptions,
    inbound: concord_common::mesh::InboundPorts,
    /// What patches set over the profile since it was accepted.
    patch: GeneralPatch,
    accept: Accept,
}

/// How an apply's config is accepted.
enum Accept {
    /// A core that owns its profile accepts it as its working profile.
    Own,
    /// A host's own profile, saved as `header` once the candidate says what was accepted;
    /// a fallback keeps `controller`, the one in force.
    Fresh {
        header: crate::accepted::Header,
        controller: crate::accepted::SavedController,
    },
    /// What the home saved, installed again with the resources it pinned, or a host's legacy
    /// setup over the home's `config.yaml`, which pins none.
    Replay(crate::accepted::Target, Arc<concord_mitm::Pins>),
}

impl Accept {
    /// Puts where a host's controller listens in `applied`: a fresh header's, or `kept`'s when it
    /// fell back; nowhere for a replay that fell back, whose header keeps what restores it.
    fn listen(&mut self, applied: &mut Applied, fell_back: bool, kept: Option<&Applied>) {
        let live = match self {
            Accept::Own => return,
            Accept::Fresh { header, controller } if fell_back => {
                header.settings.controller = controller.clone();
                keep_controller(applied, kept);
                return;
            }
            Accept::Fresh { header, .. } => header.settings.controller.clone(),
            Accept::Replay(_, _) if fell_back => crate::accepted::SavedController::closed(),
            Accept::Replay(target, _) => target.header.settings.controller.clone(),
        };
        live.listen_in(&mut applied.general);
    }
}

impl Plan {
    /// Accepted as the target the request and the controller `current` has in force make.
    fn hosted(
        mut self,
        admission: &PeerAdmission,
        current: Option<&crate::accepted::Target>,
    ) -> Self {
        let in_force = current
            .map(|target| target.header.settings.controller.clone())
            .unwrap_or_default();
        let mut next = in_force.clone();
        admission.host_controller.fold(&mut next);
        let (selected, inbound) = (self.selected.clone(), self.inbound.clone());
        let mut header = crate::accepted::Header::new(&self.options, next, selected, inbound);
        header.label.clone_from(&admission.label);
        self.accept = Accept::Fresh {
            header,
            controller: in_force,
        };
        self
    }
}

/// The target's lock, held by a replay from the header it reads to its commit.
pub(super) type HeldTarget = tokio::sync::OwnedMutexGuard<Option<crate::accepted::Target>>;

/// What an apply asks for once its source is read.
struct Asked<'a> {
    requested: Requested,
    selected: BTreeMap<String, String>,
    options: &'a CoreOptions,
    admission: &'a PeerAdmission,
}

/// What a commit writes before its config is in force.
pub(crate) enum Save {
    Nothing,
    /// The working profile of a core that owns it.
    Working(Vec<u8>),
    /// A host's apply, its body already durable.
    Header(Box<crate::accepted::Header>),
}

struct Saving {
    save: Save,
    target: Option<crate::accepted::Target>,
    pins: Arc<concord_mitm::Pins>,
}

impl Engine {
    pub fn home(&self) -> Option<Arc<HomeDir>> {
        self.life.home()
    }

    pub fn host(&self) -> &crate::HostProfile {
        &self.env.host
    }

    /// Returns the warnings of the profile it installed. `host_credential` takes effect with
    /// the request's own profile, before its listeners start.
    pub async fn setup(
        self: &Arc<Self>,
        ticket: LifeTicket,
        origin: Origin,
        request: SetupRequest,
        host_credential: Option<String>,
        on_committed: Option<OnCommitted>,
        admission: PeerAdmission,
    ) -> Result<Installed, Failure> {
        let SetupRequest {
            source,
            selected,
            options,
        } = request;
        let loads_controller = loads_its_profile(origin, &source);
        let (requested, read_in) = self.read_source(ticket, source).await?;
        let state = self.admitted(ticket).await?;
        let mitm_term = self.mitm.snapshot_active()?;
        let home = self.home().ok_or_else(|| Failure::core(NOT_INITIALIZED))?;
        if read_in.is_some_and(|read_in| !Arc::ptr_eq(&read_in, &home)) {
            return Err(Failure::core("the home changed after the profile was read"));
        }
        let standalone = self.config.is_standalone();
        let previous = state.applied.as_ref();
        let replay = matches!(requested, Requested::Replay(_));
        let asked = Asked {
            requested,
            selected,
            options: &options,
            admission: &admission,
        };
        let (mut plan, held) = self.plan_held(&home, standalone, asked).await?;
        let selections = Arc::new(SelectionStore::new());
        if !standalone {
            selections.replace_all(plan.selected.clone());
        }
        let ports = peer_ports::Source::of(standalone, &plan.inbound);
        let base = candidate::Base {
            standalone,
            patch: &plan.patch,
            selections: &selections,
            options: &plan.options,
            previous,
        };
        crate::oom::release_shared_pools();
        let candidate::Candidate {
            mut built,
            limits: mitm_limits,
            save,
            fallback,
        } = self.candidate(&home, plan.input, &ports, base).await?;
        let accepted = fallback.is_none();
        // A replay replaces the loopback credential whatever it installs; a request's own
        // credential takes effect only with its own profile.
        let host_credential = host_credential.filter(|_| replay || accepted);
        let keep = Keep {
            listeners: admission.keep_listener_settings && accepted,
            controller: standalone && !loads_controller,
        };
        shape(&mut built, standalone, previous, keep);
        plan.accept.listen(&mut built.applied, !accepted, previous);
        let applied = &built.applied;
        let controller = &applied.general.external_controller;
        peer_ports::refuse_own_ports(applied, controller, state.listeners.system_proxy())?;
        #[cfg(any(test, feature = "test-support"))]
        self.pause_after_setup_read().await;
        let Saving { save, target, pins } = self
            .saving(
                &home,
                &mitm_term,
                &built,
                save,
                fallback.as_ref(),
                plan.accept,
            )
            .await?;
        let prepared_mitm = self
            .mitm
            .prepare_apply(
                mitm_term,
                &built.mitm,
                std::mem::take(&mut built.modules),
                mitm_limits,
                built.trust.clone(),
                pins,
                self.env.proxy_tasks.tasks(),
                built.applied.general.etag_support,
            )
            .await?;

        let engine = Arc::clone(self);
        let warnings = built.warnings.read();
        let prepared = install::Prepared {
            state,
            home,
            origin,
            options: plan.options,
            selections,
            built,
            mitm: prepared_mitm,
            save,
            target,
            held,
            selection_seq: admission.selection_seq,
            host_credential,
            on_committed,
        };
        let replaced = self
            .hand_over(async move {
                let committed = engine.commit_setup(prepared).await;
                engine.publish_standing();
                committed
            })
            .await?;
        match fallback.and_then(|fallback| fallback.rejected) {
            Some(rejected) => Err(rejected),
            None => Ok(Installed { warnings, replaced }),
        }
    }

    /// [`Self::plan`] against the target in force. A replay reads the saved header and installs
    /// it under the target's lock, held from here, so no pick is saved between the two; another
    /// apply takes the lock only to commit.
    async fn plan_held(
        &self,
        home: &Arc<HomeDir>,
        standalone: bool,
        asked: Asked<'_>,
    ) -> Result<(Plan, Option<HeldTarget>), Failure> {
        if let Requested::Replay(_) = asked.requested {
            let held = self.config.target.clone().lock_owned().await;
            let plan = self.plan(home, standalone, asked, &held).await?;
            return Ok((plan, Some(held)));
        }
        let current = self.config.target.lock().await.clone();
        Ok((self.plan(home, standalone, asked, &current).await?, None))
    }

    /// What an apply installs and how it is accepted, settled under the config guard against
    /// `current`, the target in force.
    async fn plan(
        &self,
        home: &Arc<HomeDir>,
        standalone: bool,
        asked: Asked<'_>,
        current: &Option<crate::accepted::Target>,
    ) -> Result<Plan, Failure> {
        let Asked {
            requested,
            selected,
            options,
            admission,
        } = asked;
        match requested {
            Requested::Profile(candidate::Input::Default(_)) if standalone => {
                Err(Failure::InvalidArguments(
                    "a core that owns its profile falls back on its own".into(),
                ))
            }
            Requested::Replay(_) if standalone => Err(Failure::InvalidArguments(
                "a core that owns its profile saves no apply to replay".into(),
            )),
            Requested::Profile(input) => {
                let plan = Plan {
                    input,
                    selected,
                    options: self.merge_options(options),
                    inbound: admission.host_ports.clone(),
                    patch: GeneralPatch::default(),
                    accept: Accept::Own,
                };
                Ok(match standalone {
                    true => plan,
                    false => plan.hosted(admission, current.as_ref()),
                })
            }
            Requested::Replay(legacy) => {
                let secret = admission.host_controller.secret.clone();
                self.plan_replay(home, legacy, options, secret).await
            }
        }
    }

    /// The home's saved apply, or `legacy` while the home holds none that reads.
    async fn plan_replay(
        &self,
        home: &Arc<HomeDir>,
        legacy: Option<Box<Legacy>>,
        options: &CoreOptions,
        secret: Option<String>,
    ) -> Result<Plan, Failure> {
        use crate::accepted::{Kept, Saved, Target};
        let reader = home.clone();
        let read = ops::on_parse_stack(move || -> Result<_, crate::accepted::Unreadable> {
            let header = crate::accepted::read_header(&reader)?;
            let body = match &header.body {
                Some(body) => Some(crate::accepted::read_body(&reader, body)?),
                None => None,
            };
            Ok((header, body))
        })
        .await?;
        let (header, body) = match read {
            Ok(read) => read,
            Err(unreadable) => {
                let Some(legacy) = legacy else {
                    return Err(unreadable.failure());
                };
                return self.plan_legacy(home, *legacy, unreadable, secret).await;
            }
        };
        let mut header = header;
        header.settings.controller.secret = secret;
        let (input, pins) = match (&header.outcome, body) {
            (_, Some(loaded)) => (
                candidate::Input::Profile(Box::new(apply::Source::Saved {
                    profile: loaded.profile,
                    modules: loaded.modules,
                })),
                loaded.pins,
            ),
            (Saved::Fallback { reason }, None) => (
                candidate::Input::Default(reason.clone()),
                Default::default(),
            ),
            (Saved::Accepted, None) => unreachable!("a checked header has a body"),
        };
        let settings = &header.settings;
        Ok(Plan {
            input,
            selected: header.selection.clone(),
            options: CoreOptions {
                mitm_trusted_ca: options.mitm_trusted_ca.clone(),
                ..settings.options.clone()
            },
            inbound: header.inbound.clone(),
            patch: settings.general.clone(),
            accept: Accept::Replay(
                Target::new(header, Kept::Saved(home.clone())),
                Arc::new(pins),
            ),
        })
    }

    /// The working profile with the parameters a host kept for it, saved nowhere; only while
    /// the home's `config.yaml` opens, and refused as `unreadable` otherwise.
    async fn plan_legacy(
        &self,
        home: &Arc<HomeDir>,
        legacy: Legacy,
        unreadable: crate::accepted::Unreadable,
        secret: Option<String>,
    ) -> Result<Plan, Failure> {
        use crate::accepted::{Header, Kept, SavedController};
        let opener = home.clone();
        let opens = ops::blocking(move || opener.open_read("config.yaml").is_ok()).await?;
        if !opens {
            return Err(unreadable.failure());
        }
        let (tcp, udp) = &legacy.tailscale_inbound;
        let inbound = crate::inbound_table("legacy.tailscaleInbound", tcp, udp)
            .map_err(|err| Failure::InvalidArguments(err.to_string()))?;
        if let crate::accepted::Unreadable::Damaged(reason) = unreadable {
            tracing::warn!("the saved apply cannot be read, so the legacy setup runs: {reason}");
        }
        let options = self.merge_options(&legacy.options);
        let mut controller = SavedController::default();
        legacy.controller.fold(&mut controller);
        controller.secret = secret;
        let selected = legacy.selected.clone();
        let header = Header::new(&options, controller, selected, inbound.clone());
        Ok(Plan {
            input: candidate::Input::Profile(Box::new(apply::Source::Working)),
            selected: legacy.selected,
            options,
            inbound,
            patch: Default::default(),
            accept: Accept::Replay(
                crate::accepted::Target::new(header, Kept::Legacy(home.clone())),
                Arc::default(),
            ),
        })
    }

    /// What the commit saves. A host's own profile is saved with every file it read, in a
    /// body made durable here; the header the commit writes names it. A replay and a legacy
    /// setup save nothing.
    async fn saving(
        &self,
        home: &Arc<HomeDir>,
        mitm_term: &mitm::ActiveTerm,
        built: &apply::Built,
        save: Option<apply::ToSave>,
        fallback: Option<&candidate::Fallback>,
        accept: Accept,
    ) -> Result<Saving, Failure> {
        use crate::accepted::{Kept, Saved, Target};
        let mut header = match accept {
            Accept::Own => {
                let save = save.map_or(Save::Nothing, |(text, _)| Save::Working(text));
                return Ok(Saving {
                    save,
                    target: None,
                    pins: Arc::default(),
                });
            }
            Accept::Replay(target, pins) => {
                return Ok(Saving {
                    save: Save::Nothing,
                    target: Some(target),
                    pins,
                });
            }
            Accept::Fresh { header, .. } => header,
        };
        let pins = match (fallback, save) {
            (Some(fallback), _) => {
                header.outcome = Saved::Fallback {
                    reason: fallback.reason.clone(),
                };
                header.label = None;
                Arc::default()
            }
            (None, Some((profile, modules))) => {
                let read = mitm_term.pin_reader(&built.mitm, &built.modules);
                let home = home.clone();
                let (body, pins) = ops::on_parse_stack(move || {
                    let content = crate::accepted::Content {
                        profile,
                        modules,
                        resources: read(),
                    };
                    crate::accepted::write_body(&home, content)
                })
                .await??;
                header.body = Some(body);
                Arc::new(pins)
            }
            (None, None) => return Err(Failure::core("a host's profile left nothing to save")),
        };
        let save = Save::Header(Box::new(header.clone()));
        let target = Target::new(header, Kept::Saved(home.clone()));
        Ok(Saving {
            save,
            target: Some(target),
            pins,
        })
    }
}

fn loads_its_profile(origin: Origin, source: &ProfileSource) -> bool {
    let reload = matches!(
        source,
        ProfileSource::Started | ProfileSource::Text(_) | ProfileSource::File(_)
    );
    origin == Origin::Host && reload
}

/// Keeps the controller `current` listens with, as mihomo's `ApplyConfig` does, or none.
fn keep_controller(next: &mut Applied, current: Option<&Applied>) {
    let general = &mut next.general;
    let Some(current) = current else {
        general.external_controller.clear();
        general.secret.clear();
        general.external_controller_cors = Default::default();
        next.external_ui = None;
        return;
    };
    let kept = &current.general;
    general
        .external_controller
        .clone_from(&kept.external_controller);
    general.secret.clone_from(&kept.secret);
    general
        .external_controller_cors
        .clone_from(&kept.external_controller_cors);
    next.external_ui.clone_from(&current.external_ui);
}

/// What an apply keeps of the config in force.
struct Keep {
    listeners: bool,
    controller: bool,
}

/// Settles what `built` takes from the core's mode, and from `previous`.
fn shape(built: &mut apply::Built, standalone: bool, previous: Option<&Applied>, keep: Keep) {
    built.restore_selections &= standalone;
    built.applied.inbound_tls = reconcile::InboundTls::from_trust(built.trust.clone());
    if keep.listeners
        && let Some(previous) = previous
    {
        built
            .applied
            .general
            .listen
            .clone_from(&previous.general.listen);
    }
    if keep.controller {
        keep_controller(&mut built.applied, previous);
    }
    if !standalone {
        let settled = &mut built.warnings.settled;
        crate::views::host_owns_controller(&mut built.applied.general, settled);
    }
}
