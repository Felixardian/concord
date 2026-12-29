# Performance

How to run `concord-bench` and read its report is in `benchmarking.md`. This file is the standard a result is
held to and what goes wrong when measuring.

## The Standard

- **The reference core.** Performance (throughput, CPU per GB, latency, memory and wakeups) is compared with sing-box as
  the client, alike through SOCKS and over TUN, for inbounds and for outbounds. On TUN it runs sing-tun's default stack
  (`""` or `"go"`). mihomo takes its place in two cases only: sing-box does not have the feature, or Concord's and
  sing-box's models of the item differ so far that their figures do not compare. A comparison with mihomo says which of
  the two it is and shows it with `file:line`; trailing sing-box is not a reason. A mihomo figure may stand beside
  sing-box's, labelled as mihomo's, and decides nothing. An item neither has is compared with `main` alone. In these
  documents "the reference core" is the core this rule gives for the item, at the version `reference-choices.md` pins,
  and "the reference arm" is that core's arm in a run.
- **End goal.** Every bench item beats or ties the reference core. A tie needs a reason shown by data, such as the peer
  server, the origin or the kernel being the limit.
- **CPU efficiency against the reference core is read at 1 Gbit/s.** Whether Concord's core or the server costs more CPU
  per GB than with the reference core is decided with both arms held to the same rate (`benchmarking.md`, The 1 Gbit/s
  group), for `tcp-down` and `tcp-up`. Throughput, `tcp-multi` and fairness against it are read at full speed on the
  three-server-CPU plan, and so are RR, CRR and `udp-stream`. Regressions against `main` are read at full speed, CPU per
  GB included.
- **Landing gate for a change.** A change lands when it is, taken as a whole, no worse than the reference core, or no
  worse than `main` built from the same tree and run in the same session. As a whole means that what it gains is worth
  what it gives up: correctness first, then CPU, then throughput, then memory, and what a user notices before a peak
  figure. A trade is stated in one line of the review entry and recorded as a known gap. A change that is worse than
  both does not land. The maintainers decide when it is unclear, or when the change itself leaves a metric clearly
  behind the reference core, by about 10% or more. A functional error, lost data, a lost connection or memory that
  keeps growing is fixed first.
  - Metrics: throughput, core and server CPU per GB, RR p99, fairness (Jain and the slowest flow) and memory.
    Diagnostics (context switches, p999 and other tail extremes, busy-core share, interval variance) only explain them.
    One slow round is recorded and decides nothing.
  - A change that only removes copies lands on its review and tests, and is measured together with others like it.
  - The checks Test Scope in `commands.md` gives its final commit pass, and the bench tier the change's reach calls for
    ran (below).
- **Bench tier by reach.** What the changed code can execute decides the tier, not the size of the diff:
  - *Local*: one protocol, transport or workload path. The quick tier on the cases that run the changed code is the
    last layer; no full tier and no other case. Reach comes from the call paths, not file names: a "VMess-only"
    change that edits a shared helper reaches every caller of it. A change to one protocol also moves the code of
    the others in the binary and can shift their numbers by a few percent; that is not its regression, and it is
    not measured for. A change on one side of the relay (an inbound such as the TUN stack, or one outbound) runs
    under every protocol on the other side, but those protocols are not separate reach: measure DIRECT plus one
    case per behaviour the prediction depends on (one encrypted stream protocol when the other side's drain rate
    matters, say), not every protocol.
  - *Global*: code or settings every case runs through, such as the runtime, relay, engine, buffers, allocator, a
    dependency or a build setting all protocols link. Write the predicted side effects (which cases, which metrics,
    which direction) before measuring. When each is predictable, sound in theory and in line with mainstream
    practice (argued in the review entry; matching one reference is not the test), the quick workloads on the cases the
    predictions name are enough; otherwise the standard quick tier as well. When those runs have no unexplained
    regression, the change lands before the full tier, marked as such: the mark names the change, what it reaches, the
    runs, and the side effects it could still have.
- **Heaviest cell first, widen on a surprise.** Within its reach, a plan first measures, for each code path the change
  reaches, the one workload that loads that path hardest (full rate, the most bytes or operations through the changed
  code), plus one control case that does not run it. Other load modes (rate-limited, keep-awake), other cases on the
  same path and repeat runs are added only when those first cells show an unpredicted change, or when the cost the
  change adds does not grow with the load the heaviest cell applies (timers, wakeups, idle work). The plan names its
  first cells and the triggers for adding more before measuring; the review entry lists the cells not run and why, and
  Known Gaps records the conditions left unmeasured when the change lands.
- **Each change measures its own reach, the same way on every platform.** Reach is the cases and
  workloads its code paths execute, on each platform those paths run on, and nothing beyond it; a branch behind a
  condition reaches only the cases that can meet it (next rule). A path the change
  touches (TUN, a BoringSSL fingerprint, a mux, UDP over a stream, WireGuard) is part of its reach and measured by
  the change itself. The review entry lists the reach as platform × case × workload; a Global change lists the
  representative set.
- **A gated branch is measured where it can fire.** When a change adds behaviour behind a condition (a size, a
  count, a mode) and a case's workload provably never meets it, that case is outside the new behaviour's reach: a
  test, or a counter from a diagnostic run, shows the branch is not taken there, and the review entry names the
  condition and that evidence in place of a bench run. The check itself still runs in that case; when it is a
  constant-time comparison with no allocation, lock, copy or dynamic dispatch, it needs no bench either. Cases
  where the branch can fire are measured as usual, and so is any case where the evidence is missing or the check
  costs more.
- **The representative set** is the quick tier (`direct`, `ss-aes128`, `trojan-tls`, `vmess-grpc-tls`, `hysteria2`
  through SOCKS) plus `direct` over TUN. Windows adds `hysteria2-brutal` and `mieru-tcp`: their Windows cells lag on
  their own (Brutal's loss and tail latency, mieru's download and multi-flow), which the five do not show. The set is
  run in three places only: on a platform that has gathered many landings since it was last measured, in place of the
  full tier; before a release, beta included; and for a toolchain upgrade, on Linux alone (below). A release ships
  when the set ties or beats the reference core on every platform's current `main` and each confirmed known issue is
  fixed or recorded with its reason (Gaps left open, below). Windows has no TUN arm in the bench yet, so its TUN cell is not measured.
- **Android is measured on the Linux VM with an Android-shaped build**: its TUN device takes the shape a VpnService
  descriptor has (one queue, no offload), against the same reference arm as Linux. A phone is used only for a path the
  VM cannot run, and the reference rule is the same there.
- **A toolchain upgrade** (`rust-toolchain.toml` and `rust-version`) is Global and measures the representative set on
  Linux only: one job builds the same commit with the old and the new toolchain as two arms and runs them in the same
  rounds. Windows, macOS and Android are not measured for it; the full gate still runs everywhere it runs for any
  change.
- **The full tier runs only when the maintainers ask for it**; neither a landing nor a release calls for
  it. A gate on it comes after the known gaps are cleared and the methods settled.
- **Clearing a mark**, whichever comes first:
  - each listed side effect is ruled out, by reasoning from the code in the review entry or by a run that measures
    that effect;
  - later runs on `main` from other work (baselines, landing runs) cover the listed effects with nothing pointing
    at the change.
  Time on `main` alone clears nothing. A full tier on `main`, when one is asked for, clears every mark. A
  regression found later is bisected over the marked commits first.
- **A result the code does not explain** is measured once more on that case alone: a regression where the change
  cannot run, or one nobody predicted. One that repeats is traced to its shared cause (binary layout, a shared crate,
  the build) or recorded as a known gap; one that does not is noted in the review entry.
- **A correctness fix** is judged on its regression test and an argument from the protocol specification or a
  mainstream implementation, not on a figure. What it costs is recorded as a known gap. A perf claim made for it still
  needs a run.
- **Gaps left open.** A gap against the reference core that is not closed now stays owed. Its known gap gives the
  reason, shown by data or by code.
- **Concurrency-model trade-offs.** Concord takes its wire behaviour from the reference `rules.md` gives for it and sets
  I/O scheduling (read and write sizes, batching, wakes, task structure) by Tokio's costs. A gap may stay for good when
  its cause is the difference between Go's runtime and Tokio's, shown in code and measured, and closing it costs more
  elsewhere, weighed as the landing gate does. It is a row under `.agents/reference-choices/deliberate/` and a known
  gap. A gap that is fixable but not yet fixed, or whose cause is unknown, is not such a trade-off.

## Known Gaps

A known gap is a gap against the reference core, or a regression against `main` accepted at landing, that is still owed.
Its record gives the numbers, the core, platform, case and workload that measured them, the reason and the evidence for
it, the next lead to try, and what would make it urgent. A change that adds or edits a known gap gives that text in its
review entry. A figure measured on an earlier `main` is measured again before it is read as a gap.

A recorded figure, here or in `reference-choices.md`, stays with the core it was measured against. Where that is not the
reference core for the item, the item is measured against the reference core when it is next worked on, or before the
next release if that comes first.

## Iterating On A Change

Reason first. From the code, write down what the change can affect and how (which cases execute it, what it changes
in work, waiting, memory or wire shape), then measure those effects. A case the changed code cannot execute is not
measured to show it did not change.

Measure in layers, cheapest first; only the last layer decides landing.

1. **Mechanism counts** (seconds, one run). Quantities fixed by the code path rather than by timing: syscalls,
   bytes read and written and their mean size (`/proc/<pid>/io`), allocations, copies and context switches per GB.
   Use them to check that a change does what it intends (fewer writes, larger reads) and touches nothing it should not
   (the other direction). They are not results on their own. System calls by name, and socket bytes per receive and
   send call, come from a separate `--count-syscalls` run (root; it slows every system call, so it is not a timing
   run). `vfs_*` misses socket `recv`, `send` and `splice`, which is all of Concord's socket I/O, so it says nothing
   about Concord's data path; `ctx_per_mb` is in every report. `benchmarking.md` has the details.
2. **Targeted signal** (minutes). Only the cases and workloads the change can affect, 2 to 3 rounds, fresh processes
   (`--fresh-cores`), with low-noise signals beside CPU: TCP segment size and non-data segments per wire MB from the
   sockets (the report's `far_*` and `near_*` metrics), read and write sizes. A state the server enters or not (small segments under `tcp-multi`) shows in one window per round;
   CPU averages need many. Put two or three variants in one run as separate `--core` arms instead of one run each.
3. **Landing gate** (the standard above). The Test Scope checks of a final commit and the bench tier its reach calls
   for, once, on the change that survived the first two layers.

Keep CPU rounds for the landing gate. A change that removes work the counts can see (a copy, a
system call, an allocation or a wake per MB) is screened by those counts, which settle in one or two rounds; its
CPU and throughput are read once, in the landing gate, not first in a CPU screen of ten or more rounds. A change
whose code path is shown equivalent, such as a refactor off the hot path, lands on that argument and its Test Scope
checks alone. Before a candidate is frozen, run a short smoke on every case its reach names, so a regression against
`main` shows while the candidate can still change rather than in the landing matrix. Several fixes the counts have
screened may share one landing gate. Latency tails, fairness and the slowest flow, and throughput set by kernel or
peer feedback have no count that stands in for them; they are measured. A count that does not track the cost the
change claims to remove settles nothing: batching ciphertext into fewer send calls did not lower CPU per GB.

Stopping is decided before a run: state the rounds to check at (for example 3, 6, 12) and the rule (stop when the
interval excludes zero by the minimum effect, or when its far end cannot reach the target). Adding rounds until one
run agrees is not a stopping rule.

Size the rounds from the effect sought, not by habit. Take the per-round spread `s` of the paired difference (candidate
minus `main`, same round) for that metric and case, from an earlier run or a short run of `main` against itself. With
minimum effect `d`, about `8 × (s / d)²` rounds give an 80% chance that a real effect of `d` shows with its interval
excluding zero. Plan that many, split by case when long. The minimum effect `d` is at least 5%: the known gaps are
mostly larger, and a smaller effect costs tens of rounds on the one measurement machine. A change worth less than that
lands on its argument (Landing gate, The Standard), not on a long run to prove it. A run of more than about 12
rounds is argued for before it starts. When a run's interval spans zero and its point is at or beyond the target, the
run was too small, not a finding of no effect. Record it as underpowered. The next step is a new run sized for it and
planned before it starts, not more rounds on the same run.

## Evidence

- Compare only within one run: the harness rotates cores per round, so drift hits each alike. Absolute numbers from
  different runs, windows or machines are not comparable.
- A difference counts when its 95% interval excludes zero. A run that decides landing or a verdict against the reference
  core has at least 5 rounds; 4 rounds is a targeted signal only (`benchmarking.md`, Reading the report). For a close
  call, raise `--rounds` (6 to 12) rather than repeating until one run agrees.
- Two release builds of the same commit can differ by about 1.5% in CPU per GB. A change smaller than that is not a
  result on its own.
- Use `server_cores`, `origin_cores` and `client_cores` before blaming Concord: a role at its CPU limit is the limit.
- `tcp-multi` runs all rounds of an arm in one core process, so its interval covers connections, not process starts.
  A result that depends on a process's early state needs fresh processes per round (`--fresh-cores`) to be believed.
- Tracing (BPF, heavy perf) changes timing and can change the state being studied. Use it to find a mechanism, and
  decide on untraced runs.

## Pitfalls

**Builds.**

- Two Concord checkouts that build into one target without distinct cfgs link each other's artifacts, and the
  "baseline" is then your change; Target Directory And Disk in `commands.md` gives the cause and the rule. Confirm
  with a symbol or test count when in doubt. A tree extracted from an archive keeps old mtimes: extract with `tar -m`.
- In build scripts, `cargo build | tail` hides failures; use `set -o pipefail`.
- Stale metadata in a shared target produces "missing symbol" errors; see `commands.md`. Results taken in that state
  are rerun.

**Linux and VMs.**

- Peak memory varies by about 2 MiB per process at random: glibc advises the brk heap for transparent huge pages once
  it crosses 2 MiB. Compare peaks as a median over several processes; a single 2 MiB step is not a regression. The
  harness samples a core by its executable path, since it copies the binary it measures.
- A VM's numbers drift between runs, and the host's other load (another VM, a build) moves them a lot. Run on a quiet
  host and compare Concord with `main` only within one run. The reference arm may be left out only for a case listed
  under "Fixed references" in `benchmarking.md`, read as that section says; everywhere else trust same-run ratios only.
  A link-bound run on a second machine (`benchmarking.md`) is not such load: in the calibration it moved neither the
  VM's arm ratios nor its single arms. A build on the host is: at nice 19 with two jobs it moved both arms by about
  4%, so builds never overlap a measurement.

- WAN `tuic` `tcp-up`: when a mihomo arm runs after a Concord arm in the round, its throughput falls to about 0.035
  Gbit/s and the server's CPU per GB to about 45, in all eleven such rounds over three runs on the Linux VM; run first,
  mihomo held 0.285 Gbit/s in six of seven. Cause not examined. Read a mihomo arm in this cell on the rounds where it
  runs first, and add rounds when they are too few.
- `hysteria2` `tcp-crr`: the arm run second in a round costs 7.6% to 8.9% more CPU per connection, whichever arm it
  is (two runs of 12 and 20 fresh 10 s rounds on the Linux VM). A per-round ratio carries that on top of the arm
  effect: twenty rounds read +2.2% [-3.8%, +9.9%]. Alternate the order and take the mean log ratio of each pair of
  opposite-order rounds; six pairs read +1.7% [-2.8%, +4.9%]. Cause not examined.
- A netem rate cap needs a 30 s window before CPU per GB settles; 10 s windows range over tens of percent between
  rounds with nothing wrong in either arm (`benchmarking.md`, The 1 Gbit/s group).
- Multi-flow cases over loopback, and a single `trojan-tls`, `vless-tls` or `vmess-ws-tls` download, can lock each
  connection into a small-segment regime that follows the client's read speed, not its cost (`benchmarking.md`, `--link
  ts=usec`). For the cases checked there the landing gate reads the `ts=usec` run; the loopback far-leg state table is a
  diagnostic, and how often a candidate enters the small state is not a landing condition. Correctness, fairness, the
  slowest flow and RR p99 are not exempt on either topology.
- `tcp-multi` decides landing with three server CPUs (`benchmarking.md`, Isolation). With two, a core
  that outruns mihomo's server makes the server the limit and the run measures the server; that run is still
  reported, as a diagnostic. Fairness and the slowest flow are judged on the three-CPU plan and are not exempt.

**Windows.**

- Protocols whose mihomo server paces itself with short timers (mieru over TCP, the QUIC servers) are measured partly
  on how promptly Windows fires the server's timers, which depends on whether the client keeps vCPU 0 awake; see
  `benchmarking.md`. Read such a gap with the idle-priority busy loop control first. Raising the timer resolution
  (`timeBeginPeriod`) was measured and changes nothing.
- A socket-buffer change that helps on a quiet host can look like a regression on a loaded one; confirm on a quiet one.

**Android.**

- Run the bench's server from an upstream mihomo built for the device; a fork that leaves listeners to its host app can
  be neither the server nor a client arm.
- `tcp-crr` depends on `netd` state: the same binary moves between two plateaus. Compare only interleaved results.
- Throughput on a phone often measures the origin, pinned to a little core, not the proxy. Compare `cycles_per_byte`;
  `cpu_s_per_gb` is masked by frequency scaling (a lightly loaded core is clocked down), unless the policy is set to
  `performance` for the run. Under `schedutil` a core that sleeps between packets was clocked near 0.83 GHz while one
  that spins stayed near 1.4 GHz, so CPU per GB favoured the one that spins. Read `cycles_per_byte` beside it, or fix
  the policy, before comparing two cores on a phone.
- `core_ctl` can isolate big cores, and binding only to isolated cores fails with `EINVAL`; pick cores that stay
  online (on a Snapdragon 888, `--cpus core=4-5,server=6-7,origin=0,client=1-3`).
- `libconcord.so` is a `cdylib`, so SIGPIPE is not ignored by a Rust runtime; `concord_start` ignores it, and splice is
  refused while SIGPIPE would still be fatal.
- The VPN path needs root, `--load-uid` of an app allowed background network, and an origin off the device's subnet;
  see `benchmarking.md`.

**External TUN comparisons.** When comparing the TUN path with sing-box in another harness, make every
implementation take the same relay path; sing-box's route override goes direct by default. A single run there can vary
by ±40%: run at least twice and compare CPU per Gbit/s. With iperf, its cookie makes the connection a peeked stream,
so check that the direct attach actually happened. Confirm it with `perf`, and compare kernel copy cost as the absolute
sample count from `perf report -f -n` divided by throughput, not as a percentage.

## Crypto Backends

rustls and the ss AEAD ciphers use aws-lc. On ARM big cores BoringSSL's newer AES-GCM kernel is about 20% faster for
the cipher alone (aws-lc is faster on little cores), and aws-lc's 8-way kernel requires SHA3 and specific cores. The
cipher is a small share of per-byte CPU, so this does not justify switching libraries. Recheck when aws-lc is
upgraded and on a phone with SHA3 (Cortex-X2 or later).
