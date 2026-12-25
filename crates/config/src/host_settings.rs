//! The settings an app's VPN extension cannot carry out: what each asks of the system takes a
//! privilege the extension lacks or a call this core does not make there. They are emptied as the
//! profile or a provider's node is read, each with a warning, and the rest applies as written.

use crate::lenient::Ignored;
use crate::profile::Profile;
use crate::proxy::CommonOpts;
use crate::report::{Cause, Kind, Platform};

#[derive(Clone, Copy)]
pub(crate) struct HostSettings {
    platform: Platform,
    interface_name: bool,
    routing_mark: bool,
    transparent: bool,
}

impl HostSettings {
    pub fn of(platform: Platform) -> Self {
        let (interface_name, routing_mark, transparent) = match platform {
            Platform::Linux | Platform::Android | Platform::Macos | Platform::Windows => {
                (true, true, true)
            }
            Platform::Ios => (true, false, false),
            Platform::Ohos => (false, false, false),
        };
        HostSettings {
            platform,
            interface_name,
            routing_mark,
            transparent,
        }
    }

    fn interface(self, name: &mut String, cause: Cause, key: &str) -> Option<Ignored> {
        let why = "this core does not bind to an interface on {}, so connections leave through \
                   the system's default network";
        self.emptied(self.interface_name, name, cause, key, why)
    }

    pub fn mark(self, mark: &mut u32, cause: Cause, key: &str) -> Option<Ignored> {
        let why = "sockets cannot be marked on {}";
        self.emptied(self.routing_mark, mark, cause, key, why)
    }

    fn port(self, port: &mut u16, key: &str) -> Option<Ignored> {
        let why = "transparent proxying does not work on {}, so the port is not opened";
        self.emptied(self.transparent, port, Cause::HostSetting, key, why)
    }

    fn emptied<T: Default + PartialEq>(
        self,
        supported: bool,
        value: &mut T,
        cause: Cause,
        key: &str,
        why: &str,
    ) -> Option<Ignored> {
        (!supported && std::mem::take(value) != T::default()).then(|| Ignored {
            kind: Kind::Warn(cause),
            key: key.to_string(),
            why: why.replace("{}", self.platform.name()),
        })
    }

    pub fn node(self, common: &mut CommonOpts) -> impl Iterator<Item = Ignored> {
        let cause = Cause::HostNodeOption;
        let interface = self.interface(&mut common.interface_name, cause, "interface-name");
        let mark = self.mark(&mut common.routing_mark, cause, "routing-mark");
        interface.into_iter().chain(mark)
    }

    /// Why a listener of `type_name` stays closed on this host.
    pub fn closes(self, type_name: &str) -> Option<String> {
        (!self.transparent && matches!(type_name, "redir" | "tproxy")).then(|| {
            format!(
                "listener type '{type_name}' does not work on {}",
                self.platform.name()
            )
        })
    }
}

/// The settings of the profile itself; a node's and a listener's are emptied as each is read.
pub(crate) fn empty_in(mut profile: Profile) -> Profile {
    let settings = HostSettings::of(profile.platform);
    let cause = Cause::HostSetting;
    let general = &mut profile.general;
    let mut notes = vec![
        settings.interface(&mut general.interface_name, cause, "interface-name"),
        settings.mark(&mut general.routing_mark, cause, "routing-mark"),
        settings.port(&mut general.listen.redir_port, "redir-port"),
        settings.port(&mut general.listen.tproxy_port, "tproxy-port"),
        settings.mark(
            &mut profile.dns.listen_routing_mark,
            cause,
            "dns.listen-routing-mark",
        ),
    ];
    if let Some(mesh) = &mut profile.mesh.tailscale {
        notes.push(settings.interface(
            &mut mesh.interface_name,
            cause,
            "mesh.tailscale.interface-name",
        ));
        notes.push(settings.mark(&mut mesh.routing_mark, cause, "mesh.tailscale.routing-mark"));
    }
    let notes: Vec<Ignored> = notes.into_iter().flatten().collect();
    profile.report.report_ignored("", &notes);
    profile
}
