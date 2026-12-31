# AGENTS.md

Entry point for coding agents working in Concord. Keep it small: detailed guidance lives under `.agents/`.

## Start Here

Read the part your change touches, not every file:

| Change | Read |
| --- | --- |
| Any code | Layering And Ownership, Shaping A Fix, Comments And Docs in [rules.md](.agents/rules.md); Test Scope in [commands.md](.agents/commands.md) |
| Behaviour, wire format, config handling | Behaviour Against mihomo, Invalid Configuration in [rules.md](.agents/rules.md); Scope in [project.md](.agents/project.md) |
| How state is cached, watched, owned or retried; a size, timer, queue, buffer or limit | Structure And Tuning, Tunables in [rules.md](.agents/rules.md) |
| The API or what a host does | Boundary With The Host in [project.md](.agents/project.md) |
| Building, the full gate, benchmarks, disk, releases | the matching section of [commands.md](.agents/commands.md) |
| `vendor/` | Vendored Crates in [rules.md](.agents/rules.md) |
| Committing | Commits in [rules.md](.agents/rules.md) |

Also on demand:

- [.agents/architecture.md](.agents/architecture.md): crate layers, the data path, and the control plane.
- [.agents/performance.md](.agents/performance.md): the reference core and the bar against it, the landing gate,
  gaps left open, how to measure, and measurement pitfalls. Required before any change to the data path.
- [.agents/reference-choices.md](.agents/reference-choices.md): what sing-box, sing and mihomo chose for sizes, flush
  points, windows and timers, and where Concord still deviates. It links the entries by area and the tunables by crate.
- [.agents/embedding.md](.agents/embedding.md): how a host runs Concord, the session handshake, the C ABI, and the
  build- and run-time variables.
- [.agents/behaviour-checklist.md](.agents/behaviour-checklist.md): behaviour a host relies on beyond the method
  signatures, and the test that holds each item.
- [.agents/benchmarking.md](.agents/benchmarking.md): running `concord-bench` and reading its report.
- [docs/compatibility.md](docs/compatibility.md): user-facing differences from mihomo; keep it current with scope.
- [vendor/PATCHES.md](vendor/PATCHES.md): what the vendored crates change against their releases.

`README.md` and `docs/` (`usage.md`, `compatibility.md`, `performance.md`) are public
and describe the product only: features, platforms, building and running, compatibility, and the published benchmark
results. Development detail (build internals, the embedding protocol, how to benchmark a change, tests, layout) belongs
in `.agents/`.

## Highest Priority Rules

- Every bench item is to beat or tie the reference core: sing-box, or mihomo in the two cases `performance.md` allows. A
  change lands when its target metric improves against `main` in the same run and nothing it measures gets worse; gaps
  `main` already had do not block it. The full standard is in `performance.md`.
- Fix causes with the idiomatic Rust and tokio mechanism. Forced yields, spinning or busy loops, extra copies or
  allocations that only shift timing, arbitrary socket-buffer caps, and global timer or sysctl changes are not fixes,
  even when a benchmark improves. An experiment that moves a number is evidence until its cause is known.
- When Concord behaves differently from mihomo (what a key means or defaults to, wire format, padding, framing, edge
  cases), align it to mihomo unless the deviation is a clear improvement with no compatibility risk. Structure and the
  values Concord picks for itself follow sing-box first (Structure And Tuning in `rules.md`).
- Whether a profile key takes effect is what `concord -t` reports and what `crates/config/tests/tiers.rs` proves for
  its tier, never what a search for the field name suggests. A key joins the inert tier in `keys.rs` only when mihomo's
  results ignore it too or the host owns it, with that reason beside its list and an entry in `docs/compatibility.md`.
- Keep the layering: `cargo xtask check-layers` holds each crate to its exact dependencies and release `opt-level`.
  Every outbound socket goes through `concord_net::Sockets`; `clippy.toml` rejects the bypasses.
- Run the checks Test Scope in `commands.md` gives for what you changed, never the full gate. Name any check you could
  not run and why.
- Worktrees share the main checkout's `target/`, each build under its own `--cfg` (Target Directory And Disk in
  `commands.md`); clean what you build when you are done with it.
- Comments carry only what the code cannot say; see `rules.md`. No agent trailers in commits, and no machine-local
  paths, user names, host names or personal emails anywhere in the repository. Write only what a contributor who does
  not know the maintainers can use to change the code: who decided something, how the work was divided or reviewed, and
  the maintainers' own machines, accounts and private notes stay out.
