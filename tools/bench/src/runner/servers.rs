//! Starts what serves `listeners:`: one mihomo for every core, or under `--server` each arm's own Concord or mihomo.

use std::io;
use std::net::IpAddr;
use std::path::Path;
use std::time::Duration;

use tokio::process::{Child, Command};

use super::Rig;
use crate::cases::{self, Case, Server};
use crate::core::{CoreSpec, Kind, Running};
use crate::isolate::{self, Placement, Role};
use crate::load::{self, Ctx, MIB, Metrics, Workload};
use crate::plan::Plan;
use crate::probe;
use crate::procs::Proc;

/// One arm per server, each with a copy of the one client, for the cores given to `--core`.
pub fn arms(
    cores: Vec<CoreSpec>,
    servers: &[String],
    plan: &mut Plan,
    out: &Path,
) -> io::Result<Vec<CoreSpec>> {
    if servers.is_empty() {
        return Ok(cores);
    }
    let [client] = cores.as_slice() else {
        return Err(io::Error::other(
            "--server compares servers behind one client: give exactly one --core",
        ));
    };
    let core_only = [Workload::Startup, Workload::Quiet, Workload::Large];
    if let Some(workload) = plan.workloads.iter().find(|w| core_only.contains(w)) {
        return Err(io::Error::other(format!(
            "--server: {} measures only the core",
            workload.name()
        )));
    }
    plan.fresh_cores = true;
    let mut arms = Vec::new();
    for text in servers {
        let server = CoreSpec::parse(text, &out.join("bin/servers"));
        let server = server.map_err(io::Error::other)?;
        if !matches!(server.kind, Kind::Concord | Kind::Mihomo) {
            return Err(io::Error::other(format!(
                "--server {text}: only concord and mihomo read `listeners:`"
            )));
        }
        arms.push(CoreSpec {
            name: server.name.clone(),
            server: Some(Box::new(server)),
            ..client.clone()
        });
    }
    Ok(arms)
}

impl Rig {
    pub(super) fn compares_servers(&self) -> bool {
        self.cores.iter().any(|core| core.server.is_some())
    }

    /// Runs `server/config.yaml` from the directory that holds its certificates: Concord reads no file outside its home.
    fn listener_server(&self, kind: Kind, binary: &Path, placement: &Placement) -> Command {
        let mut command = isolate::command(binary, placement);
        if kind == Kind::Concord {
            command.arg("run");
        }
        let home = self.dir.join("server");
        command
            .arg("-d")
            .arg(&home)
            .arg("-f")
            .arg(home.join("config.yaml"))
            .env("DISABLE_LOOPBACK_DETECTOR", "true");
        command
    }

    /// Everything that serves `built` for the whole run, which leaves out the arms' own servers of `--server`.
    pub(super) async fn start_servers(
        &self,
        built: &mut [Case],
        ip: IpAddr,
    ) -> io::Result<Vec<Proc>> {
        let far = self.placement(Role::Server);
        let served = |by: fn(&Case) -> bool| -> Vec<&'static str> {
            built.iter().filter(|c| by(c)).map(Case::name).collect()
        };
        let home = self.dir.join("server");
        let log = |name: &str| self.dir.join(format!("logs/{name}.log"));
        let mut servers = Vec::new();

        let by_mihomo = served(|c| c.listener().is_some());
        if !by_mihomo.is_empty() {
            std::fs::write(home.join("config.yaml"), cases::server_config(built))?;
        }
        if !by_mihomo.is_empty() && !self.compares_servers() {
            let mut command = self.listener_server(Kind::Mihomo, &self.mihomo, &far);
            let log = log("server");
            servers.push(Proc::start(
                "mihomo server",
                by_mihomo,
                &mut command,
                log,
                &far,
            )?);
        }
        let by_singbox = served(|c| matches!(c.server, Server::SingBox(_)));
        if !by_singbox.is_empty() {
            let binary = self
                .sing_box
                .as_ref()
                .ok_or_else(|| io::Error::other("a case served by sing-box needs --sing-box"))?;
            let config = home.join("singbox.json");
            let text = cases::singbox::config(built, ip).map_err(io::Error::other)?;
            std::fs::write(&config, text.to_string())?;
            let mut command = isolate::command(binary, &far);
            command.args(["run", "-c"]).arg(config);
            let log = log("singbox");
            servers.push(Proc::start(
                "sing-box server",
                by_singbox,
                &mut command,
                log,
                &far,
            )?);
        }
        let by_xray = served(|c| matches!(c.server, Server::Xray(_)));
        if !by_xray.is_empty() {
            let binary = std::env::var_os("CONCORD_XRAY")
                .ok_or_else(|| io::Error::other("xhttp HTTP/3 needs CONCORD_XRAY"))?;
            let config = home.join("xray.json");
            std::fs::write(&config, cases::xray_config(built).to_string())?;
            let mut command = isolate::command(Path::new(&binary), &far);
            command.args(["run", "-config"]).arg(config);
            let log = log("xray");
            servers.push(Proc::start(
                "Xray server",
                by_xray,
                &mut command,
                log,
                &far,
            )?);
        }
        if let Some(case) = built.iter().find(|c| matches!(c.server, Server::Masque)) {
            let address = case.proxy.as_ref().and_then(|proxy| {
                let (host, port) = (proxy["server"].as_str()?, proxy["port"].as_u64()?);
                Some(format!("{host}:{port}"))
            });
            let address = address.ok_or_else(|| io::Error::other("MASQUE case has no address"))?;
            let mut command = isolate::command(&std::env::current_exe()?, &far);
            command.args(["masque-server", "--listen", &address]);
            let (name, log) = (vec![case.name()], log("masque"));
            servers.push(Proc::start("MASQUE peer", name, &mut command, log, &far)?);
        }
        servers.extend(crate::gost::start(built, &self.dir, &far)?);
        let openvpn = self.openvpn.as_deref();
        servers.extend(crate::openvpn::start(built, ip, openvpn, &self.dir, &far).await?);
        servers.extend(crate::peers::start(built, ip, &self.peers, &self.dir, &far).await?);
        Ok(servers)
    }

    /// The arm's own server, for the arms of `--server`.
    pub(super) fn arm_server(
        &self,
        arm: &CoreSpec,
        case: &str,
        tag: &str,
    ) -> io::Result<Option<Child>> {
        let Some(server) = &arm.server else {
            return Ok(None);
        };
        let log = format!("logs/server-{}-{case}-{tag}.log", server.name);
        let far = self.placement(Role::Server);
        let mut command = self.listener_server(server.kind, &server.binary, &far);
        isolate::spawn_logged(&mut command, &self.dir.join(log), &far)
            .map(Some)
            .map_err(|e| io::Error::other(format!("spawn {:?} server: {e}", server.kind)))
    }

    /// As `load::run`, with the server's peak memory for the arms of `--server`.
    pub(super) async fn load(&self, workload: Workload, ctx: &Ctx) -> load::Io<Metrics> {
        let Some(server) = ctx.pids.server.filter(|_| self.compares_servers()) else {
            return load::run(workload, ctx).await;
        };
        let sampler = probe::Sampler::start(server, Duration::from_millis(50));
        let outcome = load::run(workload, ctx).await;
        let peak = sampler.finish().footprint as f64 / MIB;
        outcome.map(|mut metrics| {
            metrics.insert("server_peak_mib".into(), peak);
            metrics
        })
    }
}

/// Hands the arm's server to the core it started with, or ends it when that core did not start.
pub(super) async fn attach<E>(
    started: Result<Running, E>,
    mut server: Option<Child>,
) -> Result<Running, E> {
    if let (Err(_), Some(server)) = (&started, server.as_mut()) {
        let _ = server.kill().await;
    }
    started.map(|mut running| {
        running.server = server;
        running
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plan::Tier;

    fn core(name: &str) -> CoreSpec {
        CoreSpec {
            name: name.into(),
            kind: Kind::Concord,
            source: String::new(),
            binary: name.into(),
            sha256: name.into(),
            size: 0,
            version: None,
            server: None,
        }
    }

    #[test]
    fn arms_take_one_client_and_only_servers_that_read_listeners() {
        let own = std::env::current_exe().unwrap();
        let out = std::env::temp_dir().join(format!("bench-servers-{}", std::process::id()));
        let server = |kind: &str| vec![format!("{kind}={kind}:{}", own.display())];
        let mut plan = Plan::tier(Tier::Quick);
        let mut make = |cores: Vec<CoreSpec>, servers: &[String], workloads: &[Workload]| {
            plan.workloads = workloads.to_vec();
            arms(cores, servers, &mut plan, &out).map(|arms| (arms, plan.fresh_cores))
        };
        let down = [Workload::TcpDown];
        let (kept, fresh) = make(vec![core("a"), core("b")], &[], &[Workload::Startup]).unwrap();
        assert_eq!((kept.len(), fresh), (2, false));
        assert!(make(vec![core("a"), core("b")], &server("concord"), &down).is_err());
        assert!(make(vec![core("a")], &server("singbox"), &down).is_err());
        assert!(make(vec![core("a")], &server("concord"), &[Workload::Startup]).is_err());
        let (arms, fresh) = make(vec![core("a")], &server("concord"), &down).unwrap();
        assert_eq!(
            (arms[0].name.as_str(), arms[0].sha256.as_str()),
            ("concord", "a")
        );
        assert!(arms[0].server.is_some() && fresh);
        std::fs::remove_dir_all(&out).unwrap();
    }
}
