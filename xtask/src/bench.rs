//! `xtask bench`: builds the release core and `concord-bench`, then measures the
//! working tree against a baseline build and the Go cores it is given.

use std::path::Path;
use std::process::Command;

#[derive(Default)]
struct Options {
    full: bool,
    baseline: Option<String>,
    no_baseline: bool,
    /// What `concord-bench run` reads itself.
    rest: Vec<String>,
}

fn parse(args: Vec<String>) -> Result<Options, String> {
    let mut given = Options::default();
    let mut args = args.into_iter();
    let value = |flag: &str, args: &mut std::vec::IntoIter<String>| {
        args.next().ok_or(format!("{flag} needs a value"))
    };
    while let Some(arg) = args.next() {
        let rest = &mut given.rest;
        match arg.as_str() {
            "--quick" => given.full = false,
            "--full" => given.full = true,
            "--base" | "--baseline" => given.baseline = Some(value(&arg, &mut args)?),
            "--no-baseline" => given.no_baseline = true,
            "--only" => rest.extend(["--cases".to_string(), value(&arg, &mut args)?]),
            "--secs" => rest.extend(["--duration".to_string(), value(&arg, &mut args)?]),
            "--" => rest.extend(args.by_ref()),
            _ => rest.push(arg),
        }
    }
    Ok(given)
}

pub fn run(args: Vec<String>) -> Result<(), String> {
    let mut given = parse(args)?;
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .ok_or("no workspace root")?;
    let status = Command::new(env!("CARGO"))
        .args(["build", "--release", "-p", "concord-desktop", "-p", "bench"])
        .current_dir(root)
        .status()
        .map_err(|e| format!("cargo: {e}"))?;
    if !status.success() {
        return Err("release build failed".into());
    }
    if given.baseline.is_none() && !given.no_baseline && dirty(root) {
        given.baseline = Some("HEAD".into());
    }
    let tier = if given.full { "full" } else { "quick" };
    let mut command = Command::new(root.join("target/release/concord-bench"));
    command
        .current_dir(root)
        .args(["run", "--tier", tier, "--default-cores"]);
    if let Some(mihomo) = std::env::var_os("CONCORD_BENCH_MIHOMO") {
        command.env("MIHOMO", mihomo);
    }
    match &given.baseline {
        // A clean tree against its own HEAD is a noise-floor run, which is worth keeping.
        Some(rev) => {
            command.args(["--core", &format!("base=rev:{rev}")]);
        }
        None if !given.no_baseline => eprintln!(
            "the tree is clean, so there is no pre-change build to compare with; pass --base <rev>"
        ),
        None => {}
    }
    let status = command
        .args(given.rest)
        .status()
        .map_err(|e| format!("concord-bench: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("concord-bench exited with {status}"))
    }
}
fn dirty(root: &Path) -> bool {
    Command::new("git")
        .args(["status", "--porcelain", "--untracked-files=no"])
        .current_dir(root)
        .output()
        .map(|o| !o.stdout.is_empty())
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_go_cores_reach_the_bench_as_they_were_written() {
        let rest = |line: &str| {
            parse(line.split(' ').map(String::from).collect())
                .unwrap()
                .rest
        };
        assert_eq!(rest("--quick --sing-box S"), ["--sing-box", "S"]);
        assert_eq!(rest("--base main --sing-box=S"), ["--sing-box=S"]);
        assert_eq!(
            rest("--only direct -- --sing-box S"),
            ["--cases", "direct", "--sing-box", "S"]
        );
    }
}
