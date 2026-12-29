//! Builds the Tailscale node library (`go/`) into `OUT_DIR`. Without what that takes it warns
//! and lets Concord build; `CONCORD_TSNET_REQUIRED=1` makes that a failure. Cargo runs this again
//! only when an input changes, and go's own cache makes the work then incremental.
//!
//! Outside `OUT_DIR`, go writes its module and build caches and its local telemetry files.

mod build_plan;

use std::env;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;

use build_plan::Refusal;

struct Cargo {
    target: String,
    host: String,
    os: String,
    env: String,
    arch: String,
    out: PathBuf,
    sources: PathBuf,
}

struct Built {
    name: &'static str,
    pin: Option<String>,
}

fn main() {
    let cargo = Cargo {
        target: var("TARGET"),
        host: var("HOST"),
        os: var("CARGO_CFG_TARGET_OS"),
        env: var("CARGO_CFG_TARGET_ENV"),
        arch: var("CARGO_CFG_TARGET_ARCH"),
        out: PathBuf::from(var("OUT_DIR")),
        sources: PathBuf::from(var("CARGO_MANIFEST_DIR")).join("go"),
    };
    let required = build_plan::required(
        env::var_os("CONCORD_DIST_RELEASE").as_deref(),
        env::var_os("CONCORD_TSNET_REQUIRED").as_deref(),
    );
    watch(&cargo);
    let given = env::var_os("CONCORD_TSNET_SHA256");
    if let Err(why) = build_plan::host_pin(required, given.as_deref()) {
        fail(&why.to_string());
    }
    let library = cargo.out.join(build_plan::library_name(&cargo.os));
    if let Err(err) = remove(fs::remove_file(&library)) {
        fail(&format!("{}: {err}", library.display()));
    }
    match build(&cargo, required) {
        Ok(built) => {
            println!("cargo:rustc-env=CONCORD_TSNET_LIBRARY={}", built.name);
            if required {
                // Empty where the build pins nothing, which also overrides a pin the caller set.
                println!(
                    "cargo:rustc-env=CONCORD_TSNET_SHA256={}",
                    built.pin.unwrap_or_default()
                );
            }
        }
        Err(Refusal(why)) => {
            println!("cargo:rerun-if-env-changed=PATH");
            if required {
                fail(&format!("the Tailscale library was not built: {why}"));
            }
            for line in format!("the Tailscale library was not built: {why}").lines() {
                println!("cargo:warning={line}");
            }
            println!("cargo:warning=once that is fixed, `touch crates/tsnet/build.rs`");
        }
    }
}

fn fail(message: &str) -> ! {
    eprintln!("{message}");
    std::process::exit(1);
}

fn var(name: &str) -> String {
    env::var(name).unwrap_or_else(|err| panic!("{name}: {err}"))
}

fn watch(cargo: &Cargo) {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=build_plan.rs");
    println!("cargo:rerun-if-changed=go");
    for name in build_plan::watched_variables(&cargo.target) {
        println!("cargo:rerun-if-env-changed={name}");
    }
}

/// Cargo reruns a script on every build that watches a path that does not exist.
fn watch_file(path: &Path) {
    let text = build_plan::cargo_path(path).unwrap_or_else(|why| fail(&why.to_string()));
    if path.exists() {
        println!("cargo:rerun-if-changed={text}");
    }
}

fn build(cargo: &Cargo, required: bool) -> Result<Built, Refusal> {
    let name = build_plan::library_name(&cargo.os);
    let work = cargo.out.join("work");
    remove(fs::remove_dir_all(&work))?;
    fs::create_dir_all(&work)?;

    let target = build_plan::go_target(&cargo.os, &cargo.env, &cargo.arch)
        .ok_or_else(|| Refusal(format!("it is not built for {}", cargo.target)))?;
    let go_name = env::var_os("GO").unwrap_or_else(|| "go".into());
    let go = build_plan::find(Path::new(&go_name), env::var_os("PATH").as_deref())
        .ok_or_else(|| Refusal("no Go toolchain (go on PATH, or GO)".to_string()))?;
    watch_file(&go);
    let (compiler, link) = if target.os == "ios" {
        ios_compiler(cargo, &work)?
    } else {
        (compiler(cargo, &target)?, Vec::new())
    };

    let environment = build_plan::go_environment(
        |name| env::var_os(name),
        &fetch_settings(&go, cargo, &work)?,
        &target,
        &compiler,
        &work,
    );
    let module = run(
        "go mod edit",
        build_plan::go_command(&go, &cargo.sources, &environment).args(["mod", "edit", "-json"]),
    )?;
    let module = build_plan::module(&module, &cargo.sources)?;
    for replaced in &module.local_replacements {
        watch_file(replaced);
    }
    // The library's bytes, which a packaged Concord pins, depend on the compiler.
    let wanted = module
        .toolchain
        .ok_or_else(|| Refusal("go.mod names no toolchain".to_string()))?;
    let found = run(
        "go env",
        build_plan::go_command(&go, &cargo.sources, &environment).args(["env", "GOVERSION"]),
    )?;
    if found.trim() != wanted {
        return Err(Refusal(format!(
            "it is built with {wanted}, and {} is {}",
            go.display(),
            found.trim()
        )));
    }

    let tags = fs::read_to_string(cargo.sources.join("omit-tags.txt"))?;
    let tags = tags.split_whitespace().collect::<Vec<_>>().join(" ");
    let staged = work.join(name);
    // Go links no c-shared library for iOS, so the C compiler links its c-archive.
    let (mode, built) = if target.os == "ios" {
        ("-buildmode=c-archive", work.join("libconcord_tsnet.a"))
    } else {
        ("-buildmode=c-shared", staged.clone())
    };
    let mut command = build_plan::go_command(&go, &cargo.sources, &environment);
    command.args(["build", mode, "-trimpath", "-buildvcs=false"]);
    if target.ohos {
        command
            .arg("-overlay")
            .arg(ohos_overlay(&go, cargo, &environment, &work)?);
    }
    run(
        "go build",
        command
            .args(["-tags", &tags, "-ldflags", "-s -w -buildid=", "-o"])
            .arg(&built)
            .arg("."),
    )?;
    if target.os == "ios" {
        link_framework(&compiler, &link, &built, &staged, &work)?;
    }
    // The Core pins these bytes, so a host copies them without signing again.
    if target.os == "darwin" {
        run(
            "codesign",
            Command::new("codesign")
                .args(["--force", "--sign", "-"])
                .arg(&staged)
                .envs(build_plan::TEMPORARY.iter().map(|name| (name, &work))),
        )?;
    }
    let pin = if build_plan::pins(required, &cargo.os, &cargo.env) {
        Some(build_plan::sha256(&fs::read(&staged)?))
    } else {
        None
    };
    fs::rename(&staged, cargo.out.join(name))?;
    Ok(Built { name, pin })
}

fn remove(result: io::Result<()>) -> io::Result<()> {
    match result {
        Err(err) if err.kind() != io::ErrorKind::NotFound => Err(err),
        _ => Ok(()),
    }
}

fn compiler(cargo: &Cargo, target: &build_plan::GoTarget) -> Result<build_plan::Compiler, Refusal> {
    let variable = build_plan::compiler_variable(&cargo.target);
    let named = env::var_os(&variable).filter(|value| !value.is_empty());
    let minimum = env::var("MACOSX_DEPLOYMENT_TARGET").ok();
    let compiler = build_plan::c_compiler(
        target,
        cargo.target == cargo.host,
        named.as_deref(),
        minimum.as_deref(),
        env::var_os("PATH").as_deref(),
    )
    .map_err(|why| Refusal(format!("{variable}: {why}")))?;
    watch_file(&compiler.program);
    Ok(compiler)
}

/// The compiler of an iPhone's or a simulator's library, with the SDK `xcrun` names.
fn ios_compiler(
    cargo: &Cargo,
    work: &Path,
) -> Result<(build_plan::Compiler, Vec<String>), Refusal> {
    let simulator = var("CARGO_CFG_TARGET_ABI") == "sim";
    let sdk = run(
        "xcrun",
        Command::new("xcrun")
            .args(["--sdk"])
            .arg(if simulator {
                "iphonesimulator"
            } else {
                "iphoneos"
            })
            .arg("--show-sdk-path")
            .envs(build_plan::TEMPORARY.iter().map(|name| (name, work))),
    )?;
    let minimum = env::var("IPHONEOS_DEPLOYMENT_TARGET").ok();
    let (compiler, flags) = build_plan::ios_compiler(
        simulator,
        sdk.trim(),
        minimum.as_deref(),
        env::var_os("PATH").as_deref(),
    )
    .map_err(|why| Refusal(format!("{}: {why}", cargo.target)))?;
    watch_file(&compiler.program);
    Ok((compiler, flags))
}

fn link_framework(
    compiler: &build_plan::Compiler,
    flags: &[String],
    archive: &Path,
    out: &Path,
    work: &Path,
) -> Result<(), Refusal> {
    run(
        "clang",
        Command::new(&compiler.program)
            .args(flags)
            .args(["-dynamiclib", "-Wl,-all_load"])
            .arg(archive)
            .args(["-framework", "CoreFoundation", "-framework", "Security"])
            .arg("-lresolv")
            .args(["-install_name"])
            .arg(format!("@rpath/{}", build_plan::IOS_FRAMEWORK))
            .arg("-o")
            .arg(out)
            .envs(build_plan::TEMPORARY.iter().map(|name| (name, work))),
    )?;
    Ok(())
}

/// Writes the changed runtime files of `OHOS_OVERLAY` and names the file `go build` reads them
/// from.
fn ohos_overlay(
    go: &Path,
    cargo: &Cargo,
    environment: &[(String, std::ffi::OsString)],
    work: &Path,
) -> Result<PathBuf, Refusal> {
    let goroot = run(
        "go env",
        build_plan::go_command(go, &cargo.sources, environment).args(["env", "GOROOT"]),
    )?;
    let runtime = Path::new(goroot.trim()).join("src").join("runtime");
    let mut replace = serde_json::Map::new();
    for (file, checked, old, new) in build_plan::OHOS_OVERLAY {
        let original = runtime.join(file);
        watch_file(&original);
        let changed = work.join(file);
        let source = fs::read_to_string(&original)?;
        fs::write(
            &changed,
            build_plan::overlaid(file, &source, checked, old, new)?,
        )?;
        replace.insert(
            build_plan::cargo_path(&original)?.to_string(),
            build_plan::cargo_path(&changed)?.into(),
        );
    }
    let overlay = work.join("overlay.json");
    fs::write(
        &overlay,
        serde_json::json!({ "Replace": replace }).to_string(),
    )?;
    Ok(overlay)
}

fn fetch_settings(
    go: &Path,
    cargo: &Cargo,
    work: &Path,
) -> Result<Vec<(&'static str, String)>, Refusal> {
    let answer = run(
        "go env",
        &mut build_plan::settings_command(go, &cargo.sources, work),
    )?;
    build_plan::settings(&answer)
}

/// What a failed command says goes into the build log, where go's own words could carry a
/// private module proxy's credentials.
fn run(step: &str, command: &mut Command) -> Result<String, Refusal> {
    let output = command
        .output()
        .map_err(|err| Refusal(format!("{step}: {err}")))?;
    if output.status.success() {
        return Ok(String::from_utf8_lossy(&output.stdout).into_owned());
    }
    Err(Refusal(format!("{step} {}", output.status)))
}
