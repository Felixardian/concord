//! Starts what serves `listeners:`: one mihomo for every core, or under `--server` each arm's own Concord or mihomo.

use std::io;
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use tokio::process::Child;

use super::Rig;
use crate::core::{CoreSpec, Kind, Running};
use crate::isolate::{self, Role};
use crate::load::{self, Ctx, MIB, Metrics, Workload};
use crate::plan::Plan;
use crate::probe;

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
        let server = CoreSpec::parse(text, &out.join("bin/servers"), false);
        let server = server.map_err(io::Error::other)?;
        if !matches!(server.kind, Kind::Concord | Kind::Mihomo) {
            return Err(io::Error::other(format!(
                "--server {text}: only concord and mihomo read `listeners:`"
            )));
        }
        arms.push(CoreSpec {
            name: server.name.clone(),
            role: server.role,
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
    pub(super) fn spawn_server(&self, kind: Kind, binary: &Path, log: &str) -> io::Result<Child> {
        let log = std::fs::File::create(self.dir.join(format!("logs/{log}.log")))?;
        let placement = self.placement(Role::Server);
        let mut command = isolate::command(binary, &placement);
        if kind == Kind::Concord {
            command.arg("run");
        }
        let home = self.dir.join("server");
        command
            .arg("-d")
            .arg(&home)
            .arg("-f")
            .arg(home.join("config.yaml"))
            .env("DISABLE_LOOPBACK_DETECTOR", "true")
            .stdin(Stdio::null())
            .stdout(log.try_clone()?)
            .stderr(log);
        isolate::spawn(&mut command, &placement)
            .map_err(|e| io::Error::other(format!("spawn {kind:?} server: {e}")))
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
        let name = format!("server-{}-{case}-{tag}", server.name);
        self.spawn_server(server.kind, &server.binary, &name)
            .map(Some)
    }

    /// As `load::run`, with the server's peak memory for the arms of `--server`.
    pub(super) async fn load(&self, workload: Workload, ctx: &Ctx) -> load::Io<Metrics> {
        let Some(server) = ctx.pids.server.filter(|_| self.compares_servers()) else {
            return load::run(workload, ctx).await;
        };
        let sampler = probe::Sampler::start(server, Duration::from_millis(50));
        let outcome = load::run(workload, ctx).await;
        let peak = probe::peak(&sampler.finish()).footprint as f64 / MIB;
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
    use crate::core::Role;
    use crate::plan::Tier;

    fn core(name: &str) -> CoreSpec {
        CoreSpec {
            name: name.into(),
            kind: Kind::Concord,
            role: Role::Subject,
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
