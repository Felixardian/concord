//! The servers a run's cases are measured against, started once and up for the whole run.

use std::io;
use std::path::{Path, PathBuf};

use tokio::process::{Child, Command};

use crate::isolate::{self, Placement};

pub struct Proc {
    what: String,
    cases: Vec<&'static str>,
    log: PathBuf,
    child: Child,
}

impl Proc {
    /// `cases` are those measured against this process; its output goes to `log`.
    pub fn start(
        what: impl Into<String>,
        cases: Vec<&'static str>,
        command: &mut Command,
        log: PathBuf,
        placement: &Placement,
    ) -> io::Result<Proc> {
        let what = what.into();
        let child = isolate::spawn_logged(command, &log, placement)
            .map_err(|e| io::Error::other(format!("start the {what}: {e}")))?;
        Ok(Proc {
            what,
            cases,
            log,
            child,
        })
    }

    pub fn log(&self) -> &Path {
        &self.log
    }

    pub fn exited(&mut self) -> Option<String> {
        let status = self.child.try_wait().ok()??;
        Some(format!(
            "the {} exited: {status}; see {}",
            self.what,
            self.log.display()
        ))
    }
}

pub fn pid_for(procs: &[Proc], case: &str) -> Option<u32> {
    let proc = procs.iter().find(|p| p.cases.contains(&case))?;
    proc.child.id()
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_server_that_exits_is_named_with_its_own_log() {
        let log = std::env::temp_dir().join(format!("bench-proc-{}.log", std::process::id()));
        let mut server = Proc::start(
            "EasyTier peer",
            vec!["easytier"],
            Command::new("sh").args(["-c", "exit 3"]),
            log.clone(),
            &Placement::default(),
        )
        .unwrap();
        let exited = loop {
            match server.exited() {
                Some(exited) => break exited,
                None => tokio::time::sleep(std::time::Duration::from_millis(5)).await,
            }
        };
        let _ = std::fs::remove_file(&log);
        assert!(exited.starts_with("the EasyTier peer exited: "), "{exited}");
        assert!(
            exited.ends_with(&format!("see {}", log.display())),
            "{exited}"
        );
    }
}
