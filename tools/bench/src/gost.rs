use std::io;
use std::path::Path;

use crate::cases::{Case, Server};
use crate::isolate::{self, Placement};
use crate::procs::Proc;

pub fn start(cases: &[Case], dir: &Path, placement: &Placement) -> io::Result<Vec<Proc>> {
    let mut servers = Vec::new();
    for case in cases {
        let Server::Gost { variable, listen } = &case.server else {
            continue;
        };
        let name = case.name();
        let binary = std::env::var_os(variable).ok_or_else(|| {
            io::Error::other(format!(
                "{name} needs {variable} pointing to the gost server binary"
            ))
        })?;
        servers.push(Proc::start(
            format!("gost server for {name}"),
            vec![name],
            isolate::command(Path::new(&binary), placement).args(["-L", listen]),
            dir.join(format!("logs/{name}-gost.log")),
            placement,
        )?);
    }
    Ok(servers)
}
