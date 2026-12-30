//! `xtask dist`: a release core for a target, with the `dist.json` a host reads. A run that fails leaves no `dist.json`.

mod environment;
mod inputs;

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const MANIFEST: &str = "dist.json";
const USAGE: &str = "usage: xtask dist --target <triple> --out <dir> \
     [--macos-info-plist <file>] [--remap <dir>=<name>]...";

#[derive(Debug)]
struct Options {
    target: String,
    out: PathBuf,
    plist: Option<PathBuf>,
    remaps: Vec<(PathBuf, String)>,
}

#[derive(Debug)]
struct Built {
    core: PathBuf,
    version: String,
    inputs: inputs::Inputs,
}

/// `--out` belongs to this run: the manifest goes first and comes back last, so it never
/// describes files a failed run left behind.
pub fn run(args: Vec<String>) -> Result<(), String> {
    let options = parse(args)?;
    let manifest = options.out.join(MANIFEST);
    fs::create_dir_all(&options.out).map_err(at(&options.out))?;
    absent(fs::remove_file(&manifest)).map_err(at(&manifest))?;
    let workspace = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .ok_or("xtask has no workspace")?;
    publish(&options, &build(workspace, &options)?)
}

fn at(path: &Path) -> impl FnOnce(io::Error) -> String {
    let path = path.display().to_string();
    move |err| format!("{path}: {err}")
}

fn parse(args: Vec<String>) -> Result<Options, String> {
    let absolute =
        |path: String| std::path::absolute(&path).map_err(|err| format!("{path}: {err}"));
    let (mut target, mut out, mut plist, mut remaps) = (None, None, None, Vec::new());
    let mut args = args.into_iter();
    while let Some(flag) = args.next() {
        let value = args.next().ok_or(USAGE)?;
        match flag.as_str() {
            "--target" => target = Some(value),
            "--out" => out = Some(absolute(value)?),
            "--macos-info-plist" => plist = Some(absolute(value)?),
            "--remap" => {
                let (directory, name) = value.rsplit_once('=').ok_or(USAGE)?;
                // C compilers take their flags split on whitespace, which no quoting undoes, and
                // encoded rustflags are split at U+001F.
                if name.contains(char::is_whitespace) || value.contains('\x1f') {
                    return Err(format!(
                        "--remap {value:?}: the name has whitespace, or U+001F"
                    ));
                }
                remaps.push((absolute(directory.to_string())?, name.to_string()));
            }
            _ => return Err(USAGE.to_string()),
        }
    }
    Ok(Options {
        target: target.ok_or(USAGE)?,
        out: out.ok_or(USAGE)?,
        plist,
        remaps,
    })
}

fn build(workspace: &Path, options: &Options) -> Result<Built, String> {
    let package = package(&options.target)?;
    let deployment =
        environment::deployment_target(&options.target, |name| std::env::var(name).ok());
    let deployment = deployment.as_deref();
    let metadata = metadata(workspace, &options.target, deployment)?;
    let request = environment::Request {
        workspace,
        target: &options.target,
        remaps: &options.remaps,
        build_dirs: &metadata.build_dirs,
        plist: options.plist.as_deref(),
    };
    let toolchain = environment::Toolchain::of(workspace, deployment)?;
    let changes = environment::release(&request, &toolchain, |name| std::env::var(name).ok())?;

    let sdk = macos_sdk(&options.target)?;
    let mut cargo = build_command(workspace, &options.target, package, &changes, deployment);
    if let Some(sdk) = sdk {
        cargo.env("SDKROOT", sdk);
    }
    let output = cargo
        .stderr(Stdio::inherit())
        .stdout(Stdio::piped())
        .output()
        .map_err(|err| format!("cargo build: {err}"))?;
    if !output.status.success() {
        return Err("the release build failed".to_string());
    }
    let manifest = workspace.join("bins").join(package).join("Cargo.toml");
    let artifacts = artifacts(&String::from_utf8_lossy(&output.stdout), &manifest)?;

    // A binary's dep-info names every local source and every path a build script watches.
    let this = std::env::current_exe().map_err(|err| format!("xtask's own path: {err}"))?;
    let mut listed = Vec::new();
    for artifact in [&artifacts.core, &this] {
        let path = artifact.with_extension("d");
        let text = fs::read_to_string(&path).map_err(|err| format!("{}: {err}", path.display()))?;
        listed.extend(inputs::dep_info(&text).map_err(|err| format!("{}: {err}", path.display()))?);
    }
    let cargo_home = environment::cargo_home(|name| std::env::var(name).ok());
    let inputs = watched(workspace, &metadata, listed, cargo_home.as_deref())
        .map_err(|err| format!("collecting inputs: {err}"))?;
    Ok(Built {
        core: artifacts.core,
        version: artifacts.version,
        inputs,
    })
}

/// The package under `bins` a host of `target` takes.
fn package(target: &str) -> Result<&'static str, String> {
    const DESKTOP: [&str; 4] = ["-apple-darwin", "-pc-windows-", "-linux-gnu", "-linux-musl"];
    if target.contains("-linux-android") {
        Ok("android")
    } else if target.ends_with("-linux-ohos") {
        Ok("ohos")
    } else if target.ends_with("-apple-ios") || target.ends_with("-apple-ios-sim") {
        Ok("ios")
    } else if DESKTOP.iter().any(|system| target.contains(system)) {
        Ok("desktop")
    } else {
        Err(format!("no core is released for {target}"))
    }
}

fn build_command(
    workspace: &Path,
    target: &str,
    package: &str,
    changes: &[(String, OsString)],
    deployment: Option<&str>,
) -> Command {
    let mut cargo = Command::new(env!("CARGO"));
    environment::pin_deployment_target(&mut cargo, deployment)
        .current_dir(workspace)
        .args(["build", "--release", "--locked", "--target", target])
        .args(["-p", &format!("concord-{package}")])
        .arg("--message-format=json-render-diagnostics")
        .envs(changes.iter().map(|(name, value)| (name, value)));
    if target.ends_with("-linux-musl") {
        cargo.args(["--features", "jemalloc"]);
    }
    cargo
}

/// Xcode's build phases put the toolchain's clang, which has no default SDK, ahead of
/// `/usr/bin/clang` on PATH, and Flutter's hook runner drops `SDKROOT`.
fn macos_sdk(target: &str) -> Result<Option<OsString>, String> {
    let wanted = target.ends_with("-apple-darwin") && cfg!(target_os = "macos");
    if !wanted || std::env::var_os("SDKROOT").is_some() {
        return Ok(None);
    }
    let output = Command::new("xcrun")
        .args(["--sdk", "macosx", "--show-sdk-path"])
        .output()
        .map_err(|err| format!("xcrun: {err}"))?;
    if !output.status.success() {
        return Err("xcrun found no macOS SDK".to_string());
    }
    Ok(Some(String::from_utf8_lossy(&output.stdout).trim().into()))
}

#[derive(Debug)]
struct Artifacts {
    core: PathBuf,
    version: String,
}

fn artifacts(messages: &str, manifest: &Path) -> Result<Artifacts, String> {
    let (mut core, mut version) = (None, None);
    for line in messages.lines() {
        let Ok(message) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        let text = |value: &Value| value.as_str().unwrap_or_default().to_string();
        let id = text(&message["package_id"]);
        let value = |name: &str| {
            let pairs = message["env"].as_array()?;
            let found = pairs.iter().find(|pair| pair[0] == name)?;
            found[1].as_str().map(str::to_string)
        };
        match message["reason"].as_str() {
            Some("compiler-artifact")
                if Path::new(&text(&message["manifest_path"])) == manifest =>
            {
                // The Android package is also an rlib; the host takes the shared object.
                let path = message["executable"].as_str().or_else(|| {
                    let files = message["filenames"].as_array()?;
                    files
                        .iter()
                        .filter_map(Value::as_str)
                        .find(|file| file.ends_with(".so") || file.ends_with(".a"))
                });
                if let Some(path) = path {
                    core = Some(PathBuf::from(path));
                }
            }
            Some("build-script-executed") if id.contains("#concord-common@") => {
                version = value("CONCORD_VERSION");
            }
            _ => {}
        }
    }
    let core = core.ok_or("cargo reported no core")?;
    let version = version.ok_or("the build script of concord-common reported no version")?;
    Ok(Artifacts { core, version })
}

/// What dep-info lists, with what cargo reads besides: its configuration and the manifests of
/// local packages, whose features and dependencies change the build; `collect` decides which
/// lie outside the workspace.
fn watched(
    workspace: &Path,
    metadata: &Metadata,
    mut listed: Vec<PathBuf>,
    cargo_home: Option<&Path>,
) -> io::Result<inputs::Inputs> {
    listed.extend(cargo_configs(workspace, cargo_home));
    listed.extend(metadata.local_manifests.iter().cloned());
    inputs::collect(workspace, &metadata.build_dirs, &listed)
}

/// Every place cargo reads configuration from for a build run in `workspace`.
fn cargo_configs(workspace: &Path, cargo_home: Option<&Path>) -> Vec<PathBuf> {
    workspace
        .ancestors()
        .map(|dir| dir.join(".cargo"))
        .chain(cargo_home.map(Path::to_path_buf))
        .flat_map(|dir| [dir.join("config.toml"), dir.join("config")])
        .collect()
}

struct Metadata {
    /// Where cargo writes, which a workspace walk must not take for sources.
    build_dirs: Vec<PathBuf>,
    local_manifests: Vec<PathBuf>,
}

/// Resolved for `target` alone, so a host that fetched only that target's dependencies can
/// run it offline.
fn metadata_command(workspace: &Path, target: &str, deployment: Option<&str>) -> Command {
    let mut cargo = Command::new(env!("CARGO"));
    environment::pin_deployment_target(&mut cargo, deployment)
        .current_dir(workspace)
        .args(["metadata", "--format-version", "1", "--locked"])
        .args(["--filter-platform", target]);
    cargo
}

fn metadata(workspace: &Path, target: &str, deployment: Option<&str>) -> Result<Metadata, String> {
    let output = metadata_command(workspace, target, deployment)
        .stderr(Stdio::inherit())
        .stdout(Stdio::piped())
        .output()
        .map_err(|err| format!("cargo metadata: {err}"))?;
    if !output.status.success() {
        return Err("cargo metadata failed".to_string());
    }
    let metadata: Value =
        serde_json::from_slice(&output.stdout).map_err(|err| format!("cargo metadata: {err}"))?;
    Ok(read_metadata(&metadata))
}

fn read_metadata(metadata: &Value) -> Metadata {
    let path = |value: &Value| value.as_str().map(PathBuf::from);
    let mut build_dirs: Vec<PathBuf> = ["target_directory", "build_directory"]
        .iter()
        .filter_map(|key| path(&metadata[key]))
        .collect();
    build_dirs.dedup();
    let local_manifests = metadata["packages"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|package| package["source"].is_null())
        .filter_map(|package| path(&package["manifest_path"]))
        .collect();
    Metadata {
        build_dirs,
        local_manifests,
    }
}

fn publish(options: &Options, built: &Built) -> Result<(), String> {
    let out = &options.out;
    let manifest = out.join(MANIFEST);
    let staging = out.join(".staging");
    absent(fs::remove_dir_all(&staging)).map_err(at(&staging))?;
    fs::create_dir_all(&staging).map_err(at(&staging))?;
    let name = built.core.file_name().ok_or("an artifact without a name")?;
    let staged = staging.join(name);
    fs::copy(&built.core, &staged).map_err(at(&built.core))?;
    let bytes = fs::read(&staged).map_err(at(&staged))?;
    let hash: String = Sha256::digest(&bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let destination = out.join(name);
    if !published(&destination, &staged, &bytes) {
        fs::rename(&staged, &destination).map_err(at(&destination))?;
    }

    let content = json!({
        "schema": 1,
        "target": options.target,
        "version": built.version,
        "core": { "file": name.to_string_lossy(), "sha256": hash },
        "inputs": {
            "files": listed(&built.inputs.files)?,
            "directories": listed(&built.inputs.directories)?,
        },
    });
    let partial = staging.join(MANIFEST);
    fs::write(&partial, format!("{content:#}\n")).map_err(at(&partial))?;
    fs::rename(&partial, &manifest).map_err(at(&manifest))?;
    // The next run clears what is left, so a failure here does not undo the manifest.
    let _ = fs::remove_dir_all(&staging);
    println!("{}", manifest.display());
    Ok(())
}

/// What is there already is the staged file: a regular file, not a link to one, with its bytes
/// and, on Unix, its permissions: an archive that dropped the execute bit gave back a core that
/// does not start.
fn published(destination: &Path, staged: &Path, bytes: &[u8]) -> bool {
    let (Ok(found), Ok(wanted)) = (fs::symlink_metadata(destination), fs::metadata(staged)) else {
        return false;
    };
    found.file_type().is_file()
        && same_permissions(&found, &wanted)
        && fs::read(destination).is_ok_and(|read| read == bytes)
}

#[cfg(unix)]
fn same_permissions(a: &fs::Metadata, b: &fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;
    a.permissions().mode() == b.permissions().mode()
}

#[cfg(not(unix))]
fn same_permissions(_: &fs::Metadata, _: &fs::Metadata) -> bool {
    true
}

fn listed(paths: &BTreeSet<PathBuf>) -> Result<Vec<&str>, String> {
    paths
        .iter()
        .map(|path| {
            path.to_str()
                .ok_or_else(|| format!("{} is not UTF-8", path.display()))
        })
        .collect()
}

fn absent(result: io::Result<()>) -> io::Result<()> {
    match result {
        Err(err) if err.kind() != io::ErrorKind::NotFound => Err(err),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests;
