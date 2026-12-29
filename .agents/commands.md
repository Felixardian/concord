# Commands

Run everything from the workspace root. `cargo xtask` is an alias for `cargo run -p xtask --` (`.cargo/config.toml`).

## Build

```sh
cargo build --release -p concord-desktop   # target/release/concord
```

Release uses fat LTO over BoringSSL and aws-lc and takes minutes; build it only when the release binary is what you
need (size, speed, a bench). A host takes a release build, Android's `libconcord.so` included, from
`cargo xtask dist` (below); the variables it sets are in `embedding.md`.

### The Tailscale Library

`crates/tsnet/build.rs` builds `crates/tsnet/go` into its `OUT_DIR` whenever cargo runs it, for `check` and `clippy`
too. It takes the Go release go.mod's `toolchain` line names (`GO`, else `go` on PATH) and a C compiler for cgo:
clang on macOS, MinGW on Windows (`gcc`, or `aarch64-w64-mingw32-clang` on Arm), `CC_<target>` (one program, by path
or on PATH, with no arguments) or the host's `cc` elsewhere. On macOS the compiler is always `clang`, whatever
`CC_<target>` says. A `CC_<target>` whose path is not UTF-8 is refused, since cgo's `CC` cannot carry it. Without them it warns and Concord builds without the
library; after installing one, `touch crates/tsnet/build.rs`, as cargo does not see an outside change.
`CONCORD_TSNET_REQUIRED=1` makes that a failure.
Cargo reruns it when `crates/tsnet/go` or a directory go.mod replaces a module with changes; go's cache does the
rest. A changed `PATH` alone does not rerun a successful build: name another compiler with `CC_<target>` (not on
Windows, where cgo's MinGW compiler is fixed: after changing it, `touch crates/tsnet/build.rs`).

For iOS and the simulator (arm64), Go links no shared library, so its c-archive is linked by `clang` with the SDK
`xcrun` names, for `IPHONEOS_DEPLOYMENT_TARGET`, into what a framework named `ConcordTSNet` holds. HarmonyOS (arm64,
`CC_aarch64_unknown_linux_ohos` the SDK's clang) takes Go's Linux port with the files of `crates/tsnet/ohos` laid over
Go's `src` by `-overlay` (`OHOS_OVERLAY` in `build_plan.rs`), and the `ohos` build tag, since `GOOS` is `linux` there.
The same overlay gives it two files of the vendored Tailscale with one expression changed in each (`OHOS_TAILSCALE`):
the build script checks the file's SHA-256 and writes the edited copy under `OUT_DIR`, so the vendored tree and every
other platform's library stay as they are. A Tailscale upgrade rechecks both and their digests.

Go has no HarmonyOS port, and a c-shared library of its Linux one needs glibc (golang/go#13492): HarmonyOS's musl
refuses to `dlopen` initial-exec TLS and gives a library's constructors no arguments. golang/go#75048 or an equivalent
ends the overlay:

- `tls_arm64.s` and `cgo/`: Go's `g` lives in a thread-local variable that C assembly defines and reaches through
  TLSDESC. No word near the thread pointer is free for it: on a phone 36 of 37 threads held another value at thread
  pointer + 8, which musl's source leaves unused.
- `rt0_linux_arm64.s`: the library's entry gives its own `argv`, with no environment, so `os.Getenv` finds nothing in
  the Go runtime.

The build refuses a Go release whose own two files differ from the ones checked, by their SHA-256, and a library that
holds any TLS relocation but `R_AARCH64_TLSDESC`. A new Go release rechecks:

- that `load_g` and `save_g` are still the only code that reaches `runtime·tls_g`, and that their callers still expect
  R0 and R27 alone to change;
- that the deepest nosplit chain down to either (`-ldflags=-debugnosplit`) and the helpers' 48 bytes, which it does not
  count, stay within 792: 560 and 48 in Go 1.27.5;
- in the disassembly, that both helpers move the stack pointer before they store.

Cargo asks a build script to write only under `OUT_DIR`. This one also lets go use the user's own caches and
telemetry files: `GOCACHE` and `GOMODCACHE`, which are content addressed (go.sum verifies modules), safe to share
and costly to repeat (each build unit with its own caches compiles for about 20 s more and writes about 0.8 GB), and
the local counter files of `go telemetry`, in the mode the user chose. Everything temporary stays in `OUT_DIR`.

A development build leaves the library in `OUT_DIR`. To run with it, take the path from cargo and restart the core
after replacing it, since it is loaded once per process:

```sh
lib=$(cargo build -p concord-desktop --message-format=json | jq -r 'select(.reason == "build-script-executed"
  and (.package_id | contains("#concord-tsnet@")))
  | .out_dir + "/" + (.env[] | select(.[0] == "CONCORD_TSNET_LIBRARY") | .[1])')
CONCORD_TSNET_LIB="$lib" target/debug/concord <arguments>
```

### Release Builds For A Host

```sh
cargo run --locked --target <host triple> -p xtask -- dist --target <triple> --out <dir>
```

builds the core for `<triple>` in the release profile with the library required, and puts both in `<dir>` with
`dist.json`: the target, the core's version, each file's name and SHA-256, whether the core pins the library
(everywhere but Android, whose package nothing can be swapped into), and the files and directories to watch: what
the build read, plus the cargo configuration from the workspace up and in `$CARGO_HOME` and the manifest of every local
package, with a file outside the workspace (`go`, `clang`, a path dependency kept elsewhere)
listed by its absolute name; a directory outside it, such
as a Go `replace` pointing elsewhere, fails the run, since its listing is not dist's to walk. `<dir>`
belongs to one run at a time, and a run whose old manifest was removed leaves no `dist.json` unless it completes (the manifest is renamed into
place last). A file already in `<dir>` is kept, with its modification time, only if it is a regular file with the staged file's bytes and, on Unix, its permissions; otherwise it is replaced. It remaps the home, workspace, cargo, target
(`cargo metadata`'s target and build directories, as `/target`) and toolchain paths out of the binaries (`--remap <dir>=<name>` adds the host's own), defines `NDEBUG` for the C
dependencies, and links the file `--macos-info-plist` names into the macOS executable. It tells the two build
scripts what it asks for through one variable, `CONCORD_DIST_RELEASE`: set (to the plist's absolute path, or empty for
none), the build is a release one that requires the library, and the host's own `CONCORD_TSNET_REQUIRED` and
`CONCORD_MACOS_INFO_PLIST` are not read, in whatever form a cargo config gives them. Hosts do not set it themselves. The host passes what is its
own: `CONCORD_PRODUCT_NAME`, `MACOSX_DEPLOYMENT_TARGET`, and for Android the NDK compiler variables. Two runs that
share a cargo target directory and a triple, with different product names or plists, must not overlap: one could
take the other's executable. `boring-sys` does not rebuild when `MACOSX_DEPLOYMENT_TARGET` changes, so before switching
it in a target directory that already holds a build, run `cargo clean -p boring-sys --target <triple>`.

Windows compiles BoringSSL from source with CMake, the MSVC build tools and LLVM (`libclang` for bindgen), plus NASM
for `x86_64-pc-windows-msvc`, or `clang-cl` and Ninja for `aarch64-pc-windows-msvc` (its assembly is `.S`, which the
Visual Studio generator cannot build). `.cargo/config.toml` points `boring-sys` at `cmake/boring-*-windows.cmake`,
so run cargo from the workspace root. Do not set `OPENSSL_NO_ASM` or your own `CMAKE_TOOLCHAIN_FILE`: without
assembly AES-GCM is about 150 times slower, and BoringSSL sees no AES hardware and offers ChaCha20 first, unlike a
browser. `BUILD_TESTING` is off because BoringSSL's benchmark feature check fails under `/W4 /WX` once `cmake-rs`
drops `/EHsc`.

## Test Scope

Size every run to the change; none of the steps below runs the full gate.

- While editing and for each review round, run `cargo fmt --check`, then `cargo check` and clippy with `-p` for the
  crates you changed; never `--workspace`. Write no new test and run none, except one or two related ones
  (`cargo test -p <crate>` with `--test <file>` or a test name) where reading the code cannot settle a question. Make
  an existing test that the change stops from compiling compile again in the same round.
- A migration, or any other change that rewrites data a user already has, is tested as it is written.
- Write the tests once the review has accepted the change, on the change's own base; do not sync with the target branch
  for it. Landing merges once and compiles, and reruns tests only in the crates where the merge conflicted. So run, once,
  on the final commit, `cargo fmt --check`, then clippy and `cargo test` with `-p` for every changed crate, every crate
  that depends on one, and `xtask`, whose source checks hold every change. Add each `cargo xtask` check the change
  touches: `schema --check` for config or the API, `check-layers` and `cargo deny check` for a `Cargo.toml`. This run
  also takes `cargo xtask check-commits <base>..HEAD` and `cargo xtask check-comments <base>...HEAD`; the latter diffs
  `dev...HEAD` when given no range (`rules.md`, Comments And Docs).
  A changed crate with default features also runs both with `--no-default-features`: the workspace build turns
  those features on, so only a crate built alone shows what they gate. xtask's `default_features` test holds this
  loop to the members that have them:

  ```sh
  for crate in concord-common concord-engine concord-mitm; do
    cargo clippy -p "$crate" --no-default-features --all-targets -- -D warnings
    cargo test -p "$crate" --no-default-features
  done
  ```
- When that run fails, a repair that touches only tests reruns those tests. One that touches product code goes back to
  review, and once accepted reruns only the tests it affects.
- A test holds behaviour a user would notice, or a severe outcome: traffic that bypasses the proxy or takes the wrong
  node, lost or damaged data, a leak, a crash or a hang. One behaviour gets one test, not one for each input, and no
  test holds an internal detail.
- The final run is not the full gate, not even for a change to a shared base: the root `Cargo.toml` and `Cargo.lock`,
  `rust-toolchain.toml`, `vendor/`, `crates/common`, `crates/platform` and `crates/test-support`. Most of the workspace
  depends on those three crates, so `-p` names it anyway.
- The full gate guards `main`: CI runs it on every push to `main` and on every pull request, and a failure is repaired
  by a further change.
- For code only another platform compiles, the final run adds `cargo check --target <triple>` for the changed crates on
  the host. Start no virtual machine to learn that something compiles: the scheduled and hosted workflows build the
  other platforms, and a failure there is repaired by a further change.
- Exercise a change on one platform, the one it affects most, and name the platforms it was not tried on in the report.
  Use every affected platform only where a fault is hard for a user to undo: lost data, traffic that bypasses the proxy
  or takes the wrong node, a network left broken after exit, or an install that does not start. That is also when a
  test that only runs on another platform (a `cfg(target_os = ...)` test, the Windows tests) is run on a machine of
  that platform before a merge.
- When a Linux container or VM gets the tree as an archive made on macOS, create it with `COPYFILE_DISABLE=1 tar` and
  extract with `tar -xm`. Otherwise the AppleDouble `._*` files break the golden tests and old mtimes make cargo reuse
  stale artifacts.

## The Full Gate

`main` takes a commit only when the jobs of `.github/workflows/ci.yaml` pass; Test Scope says what a change runs before
that. Those jobs are the gate's command list: each runs with `--locked` and fails if it changed a tracked file, and
`cargo xtask <command>` runs locally what a job runs as `cargo run --locked -p xtask -- <command>`. The weekly workflows
beside it run what is too slow or too noisy for every change, and each can be started by hand; a `toolchain-drift.yaml`
failure means bump `rust-toolchain.toml`, and `bench-smoke.yaml`'s numbers are not read. Run the clippy of every
platform whose code the change touches.

- `cargo test --workspace` also runs xtask's source checks, which `rules.md` describes where each rule lives; a
  failure says what to do. After adding or changing a tunable,
  `cargo test -p xtask tunables::tests::list_unregistered -- --ignored --nocapture` prints what is missing; after a
  change that moves a ratchet, `cargo test -p xtask ratchets::tests::regenerate -- --ignored` rewrites the file,
  keeping raise notes and marking a new growth `raised from <old>: ?` for you to replace with the reason.
- `cargo xtask test-vendor [crate…]` runs each listed crate's lib tests `--locked` on a copy in a fresh temporary
  directory, with `vendor/test-locks/<crate>/Cargo.lock` as its lockfile and the vendored crates in its graph patched
  in, building into the shared target. It skips, by full name, only the upstream tests `vendor/PATCHES.md` lists as
  known failures, and fails if one of them, or one of the Concord tests its suite in `xtask/src/test_vendor.rs` names
  as gated by a feature or platform, is not in the crate's test list. `test-h2` runs vendored h2's unit and doc tests
  on such a copy too, with its own skip list. After upgrading a vendored crate, regenerate its lockfile on a copy:
  `cargo generate-lockfile --manifest-path <copy>/Cargo.toml` with one
  `--config 'patch.crates-io.<name>.path="vendor/<name>"'` per crate its suite patches (the crate itself pointing at
  the copy), and store the `Cargo.lock` it writes as `vendor/test-locks/<crate>/Cargo.lock`.
- `cargo xtask schema` rewrites `schema/config-schema.json` and `schema/api.json`; commit them with the change.
- `cargo xtask mihomo-keys <mihomo checkout>` rewrites `schema/mihomo-keys.json`, the keys mihomo's
  `config/config.go` decodes per section, from the reference commit it names. Rerun it when the reference moves;
  `schema::tests::every_key_mihomo_decodes_has_a_tier` then fails on each new key until it has a tier.
- `cargo xtask public-suffix` rewrites the public suffix table in `crates/group/data/public-suffix/` from the
  `public_suffix_list.dat` beside it; xtask's `public_suffix` test fails when the table, the list or the sha256 in
  `VERSION` disagree. To move the list, take `public_suffix_list.dat` from a publicsuffix/list commit, record that
  commit and the file's sha256 in `VERSION`, run the command, and pin `psl` in `Cargo.toml` to the release built
  from the same list (its `data/rules.txt` holds the same rules) and record that version in `VERSION`:
  `concord-group`'s `public_suffix` tests compare every rule against it. One commit, apart from code changes.
- A change to config parsing that changes output: `CONCORD_BLESS=1 cargo test -p concord-config --test golden`
  rewrites the golden files, and the diff is reviewed like code.
- The MITM module tests read the samples in `crates/config/tests/data/modules`, written for the test on reserved
  hosts. Published third-party modules stay out of the repository in a corpus of their own: a directory of modules, each
  with its `<module>.expect.json`, and a `remote.json` of `{name, url, sha256}` for the ones fetched on demand.
  `CONCORD_MODULE_CORPUS=<dir> cargo test -p concord-config --test module_corpus` reads it as well (without the variable
  the test reads the samples alone and says so), `cargo xtask module-corpus` fetches its `remote.json` entries into it,
  `corpus_lookups` (`concord-mitm`, ignored) measures it, and the bench's `mitm-modules` case embeds it when it is set
  at build time. `CONCORD_BLESS=1` rewrites the expectations of both.
- Clippy for Android (`--target aarch64-linux-android`, `armv7-linux-androideabi`, `x86_64-linux-android`) runs with
  `-A clippy::missing_const_for_thread_local`. On those targets the lint fires on every `thread_local!` whose
  initializer is already `const { … }`; macOS and Linux do not report it. Seen with toolchain 1.100.0: when the
  toolchain moves, recheck whether the flag can go.
- `#[ignore]`d tests need an external peer named by an environment variable. An interop test run without its peer
  fails rather than passing silently. mihomo's Snell listener can lose a frame when its peek deadline falls between
  the two reads of that frame, so the Snell interop cases retry TCP once. Run the ones a change touches, for example
  `CONCORD_MIHOMO=<mihomo> cargo test -p concord-proxy --test interop -- --ignored`.
  CI's `interop` job fetches each peer through an action in `.github/actions/` and skips a test only with a comment
  that names it; `cargo xtask check-interop-peers` (in the lint job and `cargo test -p xtask`) holds the two together.

  | Variable | Peer |
  |---|---|
  | `CONCORD_MIHOMO` | An upstream mihomo binary, for protocol interop |
  | `CONCORD_GOST2`, `CONCORD_GOST3` | gost v2 and v3, for the gost plugin and relay interop tests and the `ss-gost` and `gost-relay` bench cases |
  | `CONCORD_SINGBOX` | sing-box, for its REALITY and ECH clients against Concord's servers (`--test singbox_interop`) |
  | `CONCORD_XRAY` | Xray-core for xhttp over HTTP/3 interop (`--test interop xhttp_h3_talks_to_xray -- --ignored`) and `vless-xhttp-h3-*` bench cases |
  | `CONCORD_WGSERVER` | A WireGuard test server |
  | `CONCORD_SSHD`, `CONCORD_SSH_KEYGEN` | OpenSSH |
  | `CONCORD_SSRCLIENT` | A ShadowsocksR test client |
  | `CONCORD_HY1_SERVER` | A Hysteria v1 server |
  | `CONCORD_LARGE_PROFILE` | A large YAML profile; reports heap per stage |

- `fuzz/` is a separate workspace of libFuzzer targets for config parsing, profile loading, share links, rule
  parsing, as `tls_record_read` the read side of the TLS record engine (`concord_tls::fuzzing`), and as
  `netstack_tcp` and `netstack_frag` the TCP stack driven through segment, clock and application sequences and the IP
  fragment reassembler checked against a byte-map model (`concord_netstack::fuzzing`). The network-facing parsers
  each have one: the HTTP, TLS and QUIC sniffers and the HPACK decoder (`sniff_stream`, `sniff_quic`,
  `hpack_decode`), the ClientHello parsers checked against each other with REALITY's and JLS's authentication
  (`client_hello`) and their record reads (`hello_records`), the sing-mux session (`mux_session`), the SOCKS and HTTP
  inbound heads (`inbound_head`), and the proxy servers' request heads in the clear (`server_head`, Trojan, VLESS
  with Mux.Cool, AnyTLS, Hysteria2) and sealed by the harness as their clients would (`server_head_sealed`, VMess,
  Shadowsocks, Snell). Each is behind its crate's `fuzzing` feature, and most compare what arrives whole with what
  arrives cut at points the fuzzer picks, on a paused clock. A target's seeds are the files in
  `fuzz/seeds/<target>/`, written from scripts in its crate's tests that also check each seed reaches its point;
  `CONCORD_BLESS=1` rewrites them. An input a run once failed on is kept in `fuzz/findings/<target>/`, named for
  what it found, and its target's tests replay it. With nightly and `cargo-fuzz` they
  build as usual; point `CARGO_TARGET_DIR` at the main `target`. It depends on `libfuzzer-sys`, which is partly `NCSA`-licensed, so `cargo deny` does not check it.
  On the pinned stable toolchain they build with coverage instrumentation and no sanitizer (the fuzz workspace's
  dependencies are fetched first, `cargo fetch --locked --manifest-path fuzz/Cargo.toml`, as its lockfile is separate):

  ```sh
  RUSTFLAGS="-Cpasses=sancov-module -Cllvm-args=-sanitizer-coverage-level=4 \
    -Cllvm-args=-sanitizer-coverage-inline-8bit-counters -Cllvm-args=-sanitizer-coverage-pc-table \
    -Cllvm-args=-sanitizer-coverage-trace-compares -Cdebug-assertions -Coverflow-checks -Ccodegen-units=1" \
    cargo build --manifest-path fuzz/Cargo.toml --release --target aarch64-unknown-linux-gnu --bin tls_record_read
  ```

  The explicit `--target` keeps the flags off build scripts. `--cfg fuzzing` is left out: it compiles the vendored
  h2's `fuzz_bridge`, which fails that crate's `missing_docs` lint.
- `deny.toml`'s advisory exceptions each carry the reason the advisory does not reach Concord; keep that true when
  adding one.
- When a check cannot run (no `cargo-deny`, no peer binary, no Windows), say which and why instead of dropping it.

## Benchmarks

```sh
cargo xtask bench --quick --base <ref before the change> --mihomo <mihomo> --sing-box <sing-box>   # while changing code
cargo xtask bench --full  --base <ref before the change> --mihomo <mihomo> --sing-box <sing-box>   # only when the user asks
```

The quick tier is the SOCKS part of the representative set (`direct`, `ss-aes128`, `trojan-tls`, `vmess-grpc-tls`,
`hysteria2`; `performance.md` has the rest); `concord-bench list` prints what the full tier covers. The tier lists live
in `tools/bench/src/plan.rs` so a tier always measures the same thing. `--only`, `--workloads`, `--rounds` and `--secs`
narrow or tighten a run; `concord-bench list` prints cases, workloads and tiers;
`concord-bench compare <base.json> <new.json>` compares two runs. `--sing-box` gives the arm most cases are judged
against; `--mihomo` gives the server, and the arm for the cases sing-box cannot run. Use an upstream mihomo; a fork that
leaves listeners to its host app cannot serve. Running it, Windows and Android, and how the two sides' settings match:
`.agents/benchmarking.md`. The core a result is judged against,
what it must show and the pitfalls: `.agents/performance.md`.

Run nothing else on the machine while a bench measures, and a full run only on a quiet host.

## Target Directory And Disk

- Every worktree of this repository on one machine builds into the main checkout's `target/`: set `CARGO_TARGET_DIR`
  to that one path in every worktree, never to a directory of the worktree's own, so dependencies compile once. A
  worktree that builds while another may sets its own cfg for its whole run,
  `RUSTFLAGS="--cfg concord_<name>_gate"`: cargo gives a path crate the same unit hash in every worktree and decides
  freshness by mtime, so without a distinct cfg one worktree links another's artifacts, and `xtask` tests then read
  the other tree through `CARGO_MANIFEST_DIR`. Touching the changed sources alone does not prevent it while another
  worktree builds. Before a gate, also touch `xtask/**/*.rs`, and confirm by name that the new tests ran.
- A comparison whose arms must not share artifacts builds each arm under a cfg no other build uses; `xtask bench
  --base` builds the base into `target/bench/rev-target`.
- Do not give a worktree, a crate or an agent a target of its own: every dependency compiles again, in a tree that
  already passes 10 GB.
- Build only what the step needs: `-p` the packages it uses, and for a release measurement `-p concord-desktop` or the
  binary measured. Clippy for another platform (the Android ABIs, Windows) covers the crates the change touches and
  runs once, on the final commit.
- Keep debug builds small: `CARGO_INCREMENTAL=0` and `CARGO_PROFILE_DEV_DEBUG=line-tables-only`.
- Check `du -sh target` before and after a round. Cargo keeps each compiled unit whole in
  `target/debug/build/<package>/<hash>/`, and a round of tests leaves several hashes of the same package; keep the
  two most recent per package and delete the rest, and clear `target/debug/incremental`. Find a binary through
  cargo's JSON messages or the copy cargo places in `target/debug/`, not by its path under `build/`.
  First check that no one else is building in this checkout (`pgrep -f "cargo (test|build|clippy|check)"`).
- Keep that target warm between builds, also on a measurement VM: prune hashes no recent build used rather than
  deleting the tree. Delete the whole target when the toolchain changes or the disk is short.
- Delete scratch worktrees, extracted trees and probe binaries when they are no longer needed, and stop any process you
  started by its pid.
- Errors that name a symbol the source plainly has (stale metadata after parallel edits in one target): confirm the
  tree is clean, `find crates -name '*.rs' -exec touch {} +`, and rebuild. `cargo clean -p` on one crate is not enough.
  Any test or bench result taken in that state is rerun.

### Preparing A Release

Use Python 3.11 or newer and a clean checkout of the public `main` branch. Rehearse in a separate clone
with its own tags and the candidate checked out as `main`. Keep development history on `dev` separate.
Review the handwritten `## Unreleased` section, then run `tool/release.sh 0.1.2` with the next version.
It archives those notes in CHANGELOG.md, commits that file and creates an annotated local tag. Inspect
the commit and tag before using the printed atomic push command. If a Git operation fails, inspect the
worktree and refs before retrying. The script never resets changes. Carry the changelog back to dev.

A push of `vX.Y.Z` publishes after all builds and checksums pass. Each version needs its own nonempty
changelog section. For a rebuild, create an annotated tag such as `v0.1.1+2` on a commit with the
same notes. The product and title keep the base version. The attachment names add `.2` and the body
adds `Build 2.`. Manual dispatch requires
`X.Y.Z` and only builds. Both set `CONCORD_VERSION` for the build. With it unset the core uses the
fixed Cargo package version. Leave the manifests and locks alone when preparing a release.
Rerun a failed publish job to resume its draft. A public release is left alone. Run
`python3 tool/test_release.py` with Bash, jq and tar available for offline simulations and `actionlint .github/workflows/release.yaml`
to check the workflow.
