# Rules

## Layering And Ownership

- `xtask/src/layers.rs` is the source of truth for which workspace crate may depend on which, exactly (an unused
  entry fails too), and for each crate's release `opt-level`. A new crate gets an entry; a new edge is a design
  decision, not a fix for a compile error. `concord-config`, `concord-compose` and `concord-rules` must not reach
  tokio, and nothing depends on a binary.
- Cycles are broken by traits in `concord-common` (or the lower crate) that the engine injects: `FlowHandler` hands
  inbound flows to the tunnel, `SocketFactory`, `HostResolver` and `NodeDialer` reach sockets, DNS and named nodes
  from `proxy`, `dns::UpstreamDialer` lets DNS dial through the tunnel, `download::Fetcher` lets providers download through
  it, and `common::intercept` connects MITM. Add a trait at the lower layer rather than an upward dependency.
- Each concern has one owner, and a change lands there: socket creation and `protect` in `concord-net::Sockets` and
  `concord-platform`; starting a child process in `concord_platform::run_quiet`; platform `cfg` in `concord-platform`
  and `concord-tun`; traffic metering in the tunnel's connection table; config parsing in `concord-config`, which
  produces typed definitions and no runtime objects; lifecycle and apply in `concord-engine`; wire types in
  `concord-proto`. Do not add a second source of truth elsewhere.
- `clippy.toml`'s `disallowed-methods` sends every outbound socket and lookup through `Sockets` and every std lock
  through `concord_common::sync`, each with its reason.
- A `Stream` impl over another stream declares every capability with `concord_common::stream_policy!`, which xtask's
  `stream_policy` test enforces. A wrapper that frames or meters must not forward `tcp` or `direct`, which let the
  relay bypass it. A new `Stream` method gets a forwarding arm in the macro and a decision in every policy.
- A data-path crate is built at `opt-level = 3` in the release profile and declared `Speed` in the layer table; the
  rest inherit `z` or use `s`. Moving a third-party crate to 3 needs a measurement that shows it.
- `unsafe` is denied in the workspace; xtask's `unsafe_policy` test holds `allow(unsafe_code)` to the crates in its
  `ALLOWED` and test files and every member to `[lints] workspace = true`, and clippy's `undocumented_unsafe_blocks`
  holds each block to a `// SAFETY:` comment. A file outside those crates that must call FFI is listed here with its
  reason and in the test's `EXEMPT`. One is today: `crates/mitm/src/quickjs/bytecode.rs` compiles a script to QuickJS
  bytecode once and runs it in each run's fresh context, and copies a script's `Uint8Array`, which rquickjs 0.15
  offers only as raw or `unsafe` calls; it reads only bytecode the same process compiled.
  `concord-tls` reads records through safe methods in `vendor/boring`.
- `#[allow]` always carries a `reason` (clippy's `allow_attributes_without_reason`).
- An error a caller branches on, or that reaches the host as a code, is a typed enum (`thiserror`) that keeps its
  cause as the source. An error that only joins a list of diagnostics shown to a person (a config line that does not
  parse, a script's message) may stay a `String`.
- xtask's `ratchets` test holds non-test files under `crates/`, `bins/` and `tools/` to 800 lines and functions to 120,
  and counts `Result<_, String>` and code only a test build compiles (`cfg(test)` fields, methods or statements in a
  non-test file; a helper that needs private state lives in a test module beside it). Counts in `xtask/ratchets.txt`
  only go down and nothing new joins it. A listed entry grows only when a change needs it, with
  `raised from <old>: <reason>`; a reason that names its condition (`back down when X`) binds the change that lands X.
- `panic = "unwind"`: a malformed packet may end one connection's task, never the process. Infrastructure tasks whose
  failure would leave a VPN that only looks alive are the exception.

## Shaping A Fix

- Design with Rust and tokio's own mechanisms: cooperative budgets, split ownership of the two directions, zero-copy
  and vectored I/O, forwarding a trait's capabilities faithfully through wrappers. sing-box and mihomo are references
  for behaviour, for data and for language-neutral structure ("Behaviour Against mihomo", "Structure And Tuning"); their
  runtime-bound shape is not one to copy: tokio schedules cooperatively and owns differently, so a port of it is rarely
  the best Rust.
- Not acceptable as a fix, even when a bench improves: forced or periodic yields, spinning or busy loops (including to
  keep a CPU awake for someone else's timers), copies or allocations added to shift timing, arbitrary socket-buffer
  caps or locks, raising the system timer resolution, global sysctl or kernel feature changes, and swapping a crypto
  library for one micro-benchmark. These may be used as isolation experiments; the fix addresses the cause they
  isolate.
- Secondary metrics count. A fix that wins its headline but costs server CPU, fairness, RR p99 or memory against
  `main` is not done; fix the side effect or show why it is not Concord's. Diagnostics such as context switches and
  p999 are reported and explained in the review entry, not a veto on their own (`performance.md`).
- A change that makes the implementation more idiomatic (fewer copies, faithful trait forwarding, plain tokio) is worth
  landing for a small gain, as long as it meets the landing gate in `performance.md`.

## Invalid Configuration

`docs/compatibility.md` (How Unsupported Input Is Handled) says when a mistake rejects the profile, when a node is
unavailable, and when a value is ignored with a warning. In all three, name the entry and what is wrong with it,
without printing a password or private key, and use a default only when the user chose it or that section says so.
Never silently substitute, drop, or keep running something other than what the UI shows.

A key added to the parser, or a default that changes, goes into `docs/config.yaml` in the same change.

## Behaviour Against mihomo

- What a configuration key means and defaults to, wire formats (padding and framing included) and edge behaviour
  (half-close, malformed input) follow mihomo, because it is mihomo's configuration Concord reads. Where Concord
  differs, align it in the same pass. Keep a deviation only when it is a clear improvement with no compatibility risk
  (per-destination UDP sessions), and say so where it lives.
- A key's default is mihomo's even when the key sets a size, a timer or a count. A value no key sets belongs to
  "Structure And Tuning".
- A protocol or feature mihomo does not have and sing-box does follows sing-box, its options and wire included. MITM and
  modules follow Surge's public documentation ("Tunables").
- Deliberate differences and settings whose meaning follows the fork of mihomo that FlClash shipped are part of the
  design; check before "fixing" one.

## Structure And Tuning

- How something is built and the values Concord picks for itself (caches, monitors, timers and timeouts, sizes, batch
  and flush points, thresholds, buffers, queue depths) follow sing-box, with sing and the libraries it pins. Where it
  has no counterpart they follow mihomo. Where the two differ, sing-box's choice is the one adopted, and the entry in
  `reference-choices.md` records how mihomo does it; mihomo's mechanism may stay only as a fallback.
- Read the choice and its reason in their code, record it in the review entry, and adopt it. Where neither has a
  counterpart, start from the kernel, the RFC or the defaults of rustls, quinn or tokio. Deviate only where Concord's
  model changes the trade-off (async tasks instead of goroutines, a different ownership split), argued from the code and
  confirmed by a run. Reasoning out a new value or sweeping measurements does not replace reading them.
  `reference-choices.md` keeps what has been read; extend it rather than searching again.
- A choice is runtime-bound when the reference made it for a reason specific to Go's runtime (cheap goroutines, the
  garbage collector, the netpoller, IOCP completion I/O), and language-neutral otherwise. Language-neutral choices
  (whether state is cached or queried on every use, whether a monitor or a timer invalidates it, which layer owns it and
  when it is refreshed, how failure and retry are structured) adopt the reference's structure; a deviation needs what a
  tuning deviation needs, an argument from the code that Concord's model changes the trade-off, and a run. Runtime-bound
  choices (I/O scheduling, wakeups, task structure, ownership splits, synchronisation primitives) may follow Rust and
  tokio as "Shaping A Fix" and `performance.md` (Concurrency-model trade-offs) set out.
- For system-level edge cases (signals, fd limits, quotas, platform differences), first read how sing-box and sing, then
  mihomo and meow-rs, handle the same thing, and adopt a guard that costs nothing rather than rediscovering the failure.
- Compare with the reference at the same position. Where Concord's host supplies something a standalone reference
  finds for itself (Android reports network changes through `network_update`), the reference is the path it takes
  when its own host supplies it (sing-box's platform interface), not its standalone path. `reference-choices.md`
  names the path for each area.

## Citing A Reference

- Entries in `reference-choices.md` and the files it links follow its Entry Shape, which xtask's `reference_choices`
  test holds. It checks form, not the design; the reviewer still opens a citation.
- A plan or review entry that says what a reference does cites `file:line` in the version `reference-choices.md`
  pins, from the reference that table names for the area, and says whether that path is the one the reference takes
  by default. A claim without a citation, or about a fallback or optional variant, does not justify a change; the
  reviewer opens at least one citation before accepting.

## Tunables

- A tunable is any value Concord chooses that sets scheduling, yielding, batching, buffering, a window, a queue or
  pool capacity, concurrency, a timeout, an interval, retries and backoff, a cache's size or lifetime, or an
  input-size or work budget, on any path. A wire or format constant fixed by a protocol, a file format or a platform
  API is not one.
- Every tunable has one of four bases, written down:
  - (A) a spec, cited: an RFC or draft, a `file:line`, or a published specification's URL and section name
    (the Surge manual is the specification of the script behaviour MITM ports).
  - (B) the value of the same knob in the reference that "Behaviour Against mihomo" (a configuration key's default) or
    "Structure And Tuning" (any other value) gives, cited to `file:line` with the value. Where neither sing-box nor
    mihomo has the knob, B may cite the default of the Rust library Concord uses at that place, or whose part Concord
    implements there, as `Rust <crate> <version>` with `file:line`. A knob only Concord has may take the nearest
    analogue in the same family of references, and its row says it is an analogue.
  - (C) a derivation from a runtime mechanism (Tokio, the kernel, the platform API), with the mechanism cited to
    source or documentation and the number following from it.
  - (O) for a feature only Concord has, a derivation from a written requirement (a host constant, a host API
    limit, a user-visible time limit the docs state), with the requirement cited to `file:line`.
  - MITM and modules follow Surge's public documentation, which grounds (A) where it gives the value; where it
    says nothing, the product decides and the decision, with its reason, goes into `reference-choices.md` as (O).
    "No requirement: knob removed" below does not apply to them.
- When no requirement and no analogue fixes a value of Concord's own, the simple choice is to remove the knob: no
  cap, no timer, or a depth of one with backpressure. A row for what remains says "no requirement: knob removed".
  Picking an integer is not a basis; such an item stays in the ratchet.
- A number chosen because a screen or a benchmark on our machines liked it is not a basis, and neither is "Concord's
  own" or a comment that names only a direction. A measurement tests a prediction written before the run; it does
  not pick a constant.
- A value that differs by platform or shape follows from a condition derived from the mechanism and written where
  the value is registered. If no condition can be derived, use one value.
- xtask's `tunables` test holds every numeric or `Duration` `const` and `static` in non-test code to this: a row for
  its crate in `.agents/reference-choices/tunables/` with its value, basis and citation, or a line in
  `.agents/reference-choices/wire.md` with its spec. B, C and O need a `file:line`. A row's value must equal the code's, so a changed
  value updates its row and basis in the same commit. `xtask/tunables.txt` lists the tunables still without a basis;
  it only shrinks, except when retracting an unsupported basis (values unchanged, naming the retracted items in the
  same change), and a new tunable without a basis fails at once. A literal inside an expression is not gated; the
  rule covers it and review enforces it.

## Vendored Crates

`vendor/` holds crates.io releases, and one git revision (`easytier-proto`), with listed changes, wired through
`[patch]`. Every source change carries
a `Concord:` comment, and a change to a vendored crate updates `vendor/PATCHES.md` in the same commit. An upgrade
replays the list on the new release.

## Comments And Docs

- A comment carries what the code cannot say: a non-obvious constraint, an upstream or platform behaviour being worked
  around, a coupling to a value defined elsewhere, a reason the next reader would get wrong. Never restate the code,
  narrate the change, record what the code used to be, or annotate step by step; a block that seems to need a comment
  per line needs better names or smaller functions. No line-by-line `upstream: file.go` mappings.
- Keep standalone comment lines, doc comments included, well under 5% of the lines a change adds:
  `cargo xtask check-comments <range>` fails a Rust file past 5% once it adds 20 lines. Delete commented-out code and
  stale notes in files you touch. Lint directives, license headers and vendored upstream comments are exempt.
- Docs in this repository hold rules and facts, not narratives: no session history, conversation dates or agent names.
  A measured number carries its platform, case and the commit or run it came from.
- Nothing tracked and no commit message names the project's own coordination (working directories and notes, run or
  branch names, work-line codes); a test vector says which upstream, version and call produced it. No tracked file
  carries a published third-party module or names its author or channel, and MITM samples are written for the test on
  reserved hosts. The `public_tree` and `mitm_fixtures` tests and `check-commits` hold these and name the allowlists.

## Commits

- `cargo xtask check-commits <range>` holds each message to a Conventional Commits subject with a scope
  (`docs(agents): …`) and no trailer that credits or links a coding agent. One concern per commit.
- No machine-local identifiers in anything committed: home directories, user names, absolute checkout paths, host
  names, personal emails. Use a path relative to the repository, `$HOME` or a placeholder.
- Never push. Pushing Concord, and FlClash's pointer to it, is the user's step.
