# Architecture

This describes the tree as it is. Where this file and the code disagree, the code wins; fix this file.

## Principles

- **Config is data.** `concord-config` parses YAML into typed definitions with no sockets, no tokio and no runtime
  objects, so parsing, validation, share links and dumps work on their own.
- **No global mutable state.** Everything hangs off an `Engine` instance; tests run several at once. The exceptions
  belong to the process as its memory does: the pools of packet, stream and netstack buffers and of splice pipes, and
  the memory pressure a host reports (`common::pressure`).
- **Capabilities are types.** Closed enums and explicit `Stream` methods (`tcp`, `into_tcp`, `peer_addr`,
  `needs_handshake`, `direct`, `into_split`, the buffer requirements and `poll_*_buffer`), never `Any` and downcasts.
- **Abstraction cost follows frequency.** Per connection may box (`async_trait`, `Box<dyn Stream>`); per packet may
  not allocate (`PacketSession` is `poll_*`, `PacketBuf` keeps headroom so headers are written in place); TUN uses
  concrete types.
- **One entry for outbound sockets** (`concord_net::Sockets`), enforced by `clippy.toml`.
- **A config snapshot is separate from state that outlives it.** Selections, the connection table and counters are
  not part of the config.
- **Platform differences stay in `concord-platform` and `concord-tun`** where an interface can carry them. A socket
  option, a file permission, a packet path one system lacks, a limit for a system that gives less memory or the name
  of the system itself is `cfg` in the crate that uses it (`config`, `net`, `tls`, `netstack`, `quic`, `proxy`,
  `tailscale`, `mesh`, `inbound`, `engine`, `api`, `ipc`, `ffi`, `embed`).

## Crate Layers

The exact edges are in `xtask/src/layers.rs`. From the bottom up:

| Layer | Crates | Role |
|---|---|---|
| Base | `common` | Addresses, flow metadata, `Stream`, `Outbound`, `PacketSession`, events, errors, and the injected traits (`FlowHandler`, `SocketFactory`, `HostResolver`, `NodeDialer`, `EventSink`, `intercept`) |
| Pure | `config`, `compose`, `rules` | Profile parsing and validation; making a profile from a source, a script and a patch, for a host that brings its own files; the rule compiler and route program. No tokio |
| OS | `platform` | The `Platform` trait a host implements (`protect`, process lookup, default interface) and native system calls (sockopts, splice, tproxy, rlimits, owned mmap buffers) |
| Sockets and crypto | `net`, `tls`, `netstack` | Socket factory, dialing, loopback guard, the relay, and the server of files from a folder; rustls and BoringSSL backends, fingerprints, REALITY, ECH; the user-space TCP/IP stack shared by TUN and WireGuard |
| Links | `transport`, `quic`, `proxy` | ws, gRPC, h2, xhttp, obfs, ShadowTLS, sing-mux; QUIC for the outbounds and DNS: the quinn runtime on the engine's tasks, QUIC over a `PacketSession`, socket obfuscation and port hopping, congestion controllers, shared connections and streams; the outbound protocols and how a node's link is composed; behind `server`, the protocol servers a listener runs |
| Mesh | `tailscale`, `mesh` | A Tailscale node on the caller's packet stack and sockets: its control client, its paths to peers and its packet filter; the networks a device joins, their names, addresses and dials, over `proxy`'s stack |
| Services | `download`, `dns`, `group` | HTTP client and bounded resource downloads; resolver, upstreams, fake-ip, cache; groups, providers, health checks |
| Pipeline | `tunnel` | Pre-handle, sniff, route, dial, track, relay; UDP NAT; connection table |
| Edges | `inbound`, `tun`, `mitm` | mixed/http/socks/redir/tproxy listeners, a profile's named listeners and tunnels, and the sockets protocol servers run on; TUN device, routes and stack driver; MITM, scripts, capture |
| Root | `engine` | Composition, lifecycle, apply, background tasks, state that outlives a config |
| Control | `proto`, `api`, `controller`, `message`, `rpc`, `ipc`, `ffi` | Wire types and registry; one typed function per method; the Clash REST and WebSocket API for dashboards; JSON-RPC sessions; the core's methods over them; socket framing and handshake; the C ABI |
| Embedding | `embed` | Runtime, engine and control assembled for a host's process, and the once-per-process start the in-process binaries share |
| Binaries | `bins/desktop`, `bins/android`, `bins/ios`, `bins/ohos` | The `concord` executable, the C ABI `cdylib`s shipped as `libconcord.so` and the C ABI `staticlib` `libconcord_ios.a` |

`proto` is data alone and depends on no other crate here, so a layer below Control may use it: `config` turns a listing
into its wire form with it, for the core and for a host that lists a config itself.

Inversions that keep it acyclic: inbound and tun hand flows to the tunnel through `FlowHandler`; proxy dials named
nodes (`dialer-proxy` may name a group) through `NodeDialer`; DNS dials through the tunnel with `dns::UpstreamTunnel`,
which the tunnel implements over the runtime of the resolver's config and guards against loops; providers download through `download::Fetcher`; MITM is offered
flows through `common::intercept`, and the engine links both MITM and the protocol servers.

The MITM crate uses the leaf crate `proto` for validation views and script output. Capture records and module state
remain with their producers until `api` converts the snapshots.

The control crates take what they need below `api` from the crate that owns it: `common`'s `sync`, `Tasks` and the
`ConnRecord`s the controller writes `/connections` from, and the platform's clock for the controller's timestamps.
`api` re-exports a lower type only where its own signatures carry it (`Origin`, `ControllerCors`), not to route around
`check-layers`.

## TCP Data Path

`tunnel/src/tcp.rs` `handle`, in mihomo's order, which apps depend on:

1. An inbound or the TUN stack produces `FlowMeta` and a `BoxStream` and calls `FlowHandler::handle_tcp`.
2. Pre-handle: fake-ip reverse lookup, hosts; an unmapped fake-ip is dropped.
3. Sniff: a bounded peek (TLS SNI, HTTP Host); the bytes are kept and replayed with `PeekedStream`.
4. MITM offer, when an interceptor is installed: it takes the flow, one its rules reject by the server name included, or
   hands it back. One whose client is still silent is dialed meanwhile, unless the rules reject it, and offered again if
   the client speaks before the server (`tunnel/src/tcp/silent.rs`); that dial is then used only if the flow is handed
   back after it connected.
5. Route and dial, overlapped with reading the client's first bytes: the route program resolves IP and process lazily,
   groups resolve to a leaf, the leaf's `Outbound::connect` dials through `Sockets`. The flow is dialed once, except
   where step 4 says otherwise, under a 5 s deadline. Within it, `net/src/dial.rs` tries each resolved address of the
   target or server (in order, all at once with `tcp-concurrent`; with both families the preferred one has 300 ms to
   win) and stops at a `no_retry` error or descriptor exhaustion. A failed dial is not retried; it is reported to the
   url-test, fallback and load-balance groups on the chain. MITM (`mitm/src/session/connect.rs`) dials again for a
   client it is to decrypt, and only its first try may report a failed dial. A chain through a smart group is the
   exception (`tunnel/src/smart.rs` connects, `group/src/outbounds/smart/dial.rs` says through which member and for how
   long): after a node-level failure (a timeout, a refused connect or another node error, not a target refusal) the
   group's next member is dialed, at most four more within the same 5 s, ejected members last. An attempt that a member
   not yet tried, not ejected and with a route could still follow is bounded by what its member's connects usually take,
   never above their RTO (at least 1 s); a member that ran out of that bound while another then connected in its usual
   time is reported as failed. What a member left of its RTO is kept for it: the last other member gets the time beyond
   that, and then the dial goes back to those it left early (`group/src/smart/redial.rs`). Two of a dial that ran out,
   one of them before its RTO, mean a slow local network: none is reported, and those left early get a longer bound next
   time. A group a selection holds on one member is not redialed.
6. Track: the connection is registered in `ConnTable`, which owns metering and cancellation; dropping the
   registration removes it.
7. Relay: `net/src/relay.rs` drives both directions in one task. Each ordinary read borrows a pooled buffer with a
   32 KiB fallback, reader/writer MTU sizing and writer headroom; the owner returns after the write. A bare TCP sink
   can batch eight owned reads without copying their payloads, draining on source Pending, EOF or error. Two bare
   TCP sockets use `splice` from the first byte on Linux, and on Windows move batches of up to 512 KiB once a
   direction has carried 512,000 bytes (`net/src/relay/gather.rs`); a netstack connection to a direct socket is attached so the
   stack moves bytes itself with no relay task. A layer that only puts a header in front (`HeadFirst`, `Kick`, a
   `HeadRead` over `ReplyHead`) gives up the socket under it through `Stream::tcp`, each direction once its own header
   is done, so plain VLESS over TCP then moves like a direct connection. After one side's EOF the relay shuts the
   other's write side and runs until the open direction ends on its own, with no timer. A first stream that reports
   `Stream::write_closed` (an HTTP/2 request whose client left before the answer) leaves no open direction to wait for.

A config apply builds a new `tunnel::Runtime` and swaps it in. A TCP flow routes, dials and retries with its original
runtime. After setting up the smart group tap, if any, the flow releases the runtime before relaying. DNS
messages, dynamic ECH lookups and new XHTTP uploads that need a dial use the current runtime. Internal flows
keep a weak reference to their original restricted resolver. When MITM takes
over, the flow releases its runtime before driving the session in the same task. The session keeps the section's
`Core`, so a replaced `MitmEngine` can drop before the session ends. An upstream route holds its own runtime
while it can still dial, including a possible retry on a reused connection.

## UDP

The route decision and the outbound socket are two tables (`tunnel/src/udp/`): flows keyed by (source,
destination) are routed once, and sessions keyed by (source, outbound) are shared, so each destination follows its
own rule while the external mapping stays endpoint-independent. A protocol that can reach only one destination per
session (plain vmess) adds the destination to the session key. One connection record per session. A task that runs
only while there are flows or sessions sleeps until the first of them may have expired, sweeps the tables, and sleeps
until the next may; a new flow with an earlier end wakes it (`udp/sweep.rs`). Activity is kept in whole seconds, so an
entry goes within a second after its limit. A
flow's idle limit comes from its first datagram or else its destination port (`udp/idle.rs`); a session keeps the
longest limit of any flow bound to it since it was made. An association (`udp/assoc.rs`), which every SOCKS5 relay and
proxy-server UDP session opens, ends its sessions when it is closed, or once it is dropped and neither a flow being set
up nor a drain of waiting datagrams holds its scope. A full flow table evicts the least recently active entry on
each insert (as sing-tun's freelru does) from queues kept per second, moving the flows found active since to their newer second, so a port scan does not rescan it for every
new flow. One eviction can move every entry first, under the queues' lock.

The TUN driver hands each receive round to the tunnel as one batch (`udp/batch.rs`). Inside a `BatchRound`, datagrams
for sessions that send in batches stay in the driver's read buffer (`RoundPayload::keep`), chained per session, and each
session's run is sent from there when the round ends; the driver reads the rest of the round behind them. IP fragments
are gathered in a packet buffer, which is handed over whole; the round then pauses (`UdpRound::read`) to send that
datagram behind those already held and give its buffer back. A session that rewrites the payload (Shadowsocks, SSR) names the front room it needs
(`PacketSession::batch_room`): its datagrams are copied into packet buffers instead, framed there, and turned back
into the payload when the socket is not ready. A batch carries no admission, so a session that tells `UdpTarget::exit`
apart does not report `PacketSession::batches`. The round also keeps its last flow, so a run of datagrams to one flow skips the flow table,
as sing-tun's `packetFlows` does; a flow this thread removes is forgotten at once, and another thread's removal
reaches the round at the next round. Outside a round, sending tries the borrowed datagram inline and copies it into a
bounded per-session queue when the session is not ready. Each session has one receive task, which writes a reply back
from the session's own buffer (`PacketSession::poll_lend`) and leaves it there while the client is not ready, unless
its reply writer adopts it (`UdpReply::adopt`): the TUN driver then polls the session's replies in its own rounds, and
a task only waits for the session to be closed.

`poll_lend` hands its callback one datagram. A borrowed one the callback refuses stays with the session, which returns
`Pending` and lends it again on the next call; the callback arranges that wake, and may close the session but not
receive from it. `poll_target_slice` admits by `exit` alone, so a session whose admission checks more overrides it along
with `poll_target_with`.

UDP inbound loops charge tokio's cooperative budget per receive (`consume_budget`), because a socket that reports
spurious readiness (Windows AFD) would otherwise hold a worker indefinitely.

## Outbounds

`Outbound` is the one trait a leaf implements; groups are not outbounds. `proxy/src/build.rs` maps each
`ProxyKind` to its builder, wrapped in sing-mux when configured. A node's `Link` composes dial, TLS and a
`TransportStack` of closed `Layer` variants; QUIC protocols (hysteria, hysteria2, tuic, shadowquic) use quinn through
`proxy/src/quic.rs`, which resolves the node, opens its socket and runs the handshake, and `concord-quic`, which holds
what needs no node: socket obfuscation and port hopping, the congestion controllers, shared connections, the
stream type, the quinn runtime whose drivers run on the engine's tasks and the socket over a `PacketSession` that
carries a `dialer-proxy`. DoQ and DoH3 take the runtime and that socket from it too. `concord-quic` depends on
`concord-common` alone. Dependencies arrive through `DialEnv`
(`SocketFactory`, `HostResolver`, `NodeDialer`, `EventSink`). Datagram protocols share `dgram`: an `Encoder` frames a
datagram in front of its payload for either carrier. Over a byte stream (trojan, VLESS, VMess, UDP-over-TCP, mieru,
gost relay) `StreamSession` pairs it with a `Decoder` that reassembles frames; over UDP to a relay (SOCKS5,
Shadowsocks, ShadowsocksR) `UdpRelay` pairs it with an `Opener` that unframes each whole datagram in place.

TLS has two backends: rustls with aws-lc-rs by default, BoringSSL where a `client-fingerprint` needs a browser
ClientHello; REALITY and ECH are implemented in `concord-tls`.
rustls runs on the native record engine as soon as the handshake ends. A node's own TLS (`Link::open`) and the
HTTP/2 carriers (Gun, XHTTP) use `connect_whole_dialing`: a read takes the rest of the current record and up to a copy
buffer of the next off the socket. `connect`, for Vision and the handshakes that hand the transport back, reads to
record boundaries. `into_split` hands each half its direction's keys, sequences, KeyUpdate schedule and what was
read ahead. BoringSSL keeps its own object and moves to the engine at a quiescent `into_split` when the suite
allows it; a buffered, previously read or closing connection keeps its original object behind the plain-lock
fallback. Vision's explicit record-boundary connection and REALITY already own their records.

A new outbound protocol is led by the compiler through `ProxyKind`, its builder and the notes of
`config/src/proxy/warn.rs`. These places say nothing when it is left out:

- its name in `T0_PROXY_TYPES` or `T1_PROXY_TYPES` and its arm in `parse_typed` (`config/src/proxy/parse.rs`), without
  which the node is one of an unknown type;
- `share_link/encode.rs` and `share_link/decode.rs` in `config`, when the protocol has a share link;
- the defaults of `Outbound` (`common/src/outbound.rs`): `idle` when it keeps a connection open for later streams, or that
  connection never closes on a node nothing leads to any more; `reset_sessions` and `link_changed` when it holds
  sessions that a change of network breaks.

## TUN

`concord-tun` opens the device (Linux with offload and one queue per worker, utun, wintun), installs routes and runs
the stack driver over `concord-netstack`, Concord's own TCP stack. Flows go to the tunnel through `FlowHandler`
like any inbound. The read buffer is an owned mmap that opts out of transparent huge pages; once a round has read more
than one slot into it, it is replaced after the device has been quiet for `RX_IDLE`, or as soon as the driver has
nothing to do under memory pressure. Transmit slots that grew to hold a segmented frame go back to the MTU then too.

The driver is one Tokio task per queue (`tun/src/stack/driver.rs`). Each poll runs rounds of device reads, stack
input, timers and transmit until nothing is left or Tokio's cooperative budget, which every device read and write
draws on, is spent, and a poll that still has work wakes itself, which puts it behind the worker's other tasks. A
round reads at most `RX_BATCH` packets; on macOS, the one device that returns more than one packet per read, a read
asks for `RX_BATCH_START` at first, twice as many after a full read and half as many after one under half full. A TCP
segment goes to the device straight from its send queue while nothing waits ahead of it, except on macOS where a batch
would carry it. Such a write draws on the budget but does not stop at its end, since a refused segment would only be
copied into the transmit pool; without offload a round instead ends after as many packets as the pool holds. Before each pass it drains its own poller under `OwnWake`
(`stack/own_wake.rs`), so the wakes that drain raises for the driver itself do not send it back through the
scheduler. On Linux and Android the device and the sockets of adopted sessions sit on a queue poller
(`tun/src/reactor.rs`): while the driver is busy they stay there, and when it goes idle `Reactor::set_busy` parks on
that poller until the waits have cost what moving each descriptor back to Tokio would, then moves them. The
trade-offs against sing-tun's engine goroutine are under "TUN driver scheduling" in
`.agents/reference-choices/deliberate/tun.md`.

## Engine And Control Plane

`concord-engine` owns home, platform, the event hub, `ConnTable`, selections, route counters, options, listeners and
the current runtime. An apply is serialized: load the profile, compile the route program, build the runtime, swap it,
then reconcile listeners, TUN and DNS; providers load afterwards and report `loaded`. A rejected profile falls back to
the built-in empty config and says so, except that a core running its own profile keeps the config it runs.
Background tasks belong to the engine's `TaskTracker` and are awaited on shutdown, up to a bound. Every other crate
registers its tasks there through `concord_common::Tasks`. A config's
nodes, resolver and groups get one whose tasks end when that part is dropped or the engine stops; the tunnel and the
connection table get one the stop leaves alone, because closing every connection ends their flows. The listeners,
the TUN stack and MITM outlive a shutdown, so they take the config's `Tasks` each time they start or apply, not once:
the stop is replaced at shutdown, and what they leave running (accepted connections, DNS answers, sessions) ends with
it. The engine's own work runs on its `Tasks` too. xtask's `task_owner` test finds each path and import of
`tokio::spawn`, runtime handles, `JoinSet` and `TokioExecutor` in every crate but `test-support`, and fails on one its list
does not give a reason for; it does not recognise a method call, such as a spawn on a handle a listed import brought in,
nor look inside the macros it lists as spawning nothing.
`controller`'s sessions run on a `Tasks` over its listener's own tracker and have ended before `serve` moves the
listener or returns. No tracker holds a `std::thread`, and shutdown does not
wait for one. Those there are, each for its stack size or because it blocks: a profile's parse (`engine/src/ops.rs`);
in MITM a script's run, the modules' compile, the script store's flush and a jq body rewrite, which owns its body
budget and jq slot until it exits, so a rewrite that times out only stops being waited for; the first load of the
system roots; the network watch; and on Windows the watch over the TUN's binding.

What the engine runs has one of three lifetimes, and a new service picks one:

- The core's, from `core.init` to shutdown: the control plane, the external controller, MITM's CA, scripts and
  captures, the geo store and its auto-update.
- A config's, from one apply to the next: the runtime (rules, nodes, resolver, groups), health checks, provider and
  rule-set updates, NTP, the fake-ip store and `dns.listen`, which a health check may resolve through. They run
  whether or not the core runs.
- A run's, from `engine.start` to `engine.stop`: what takes traffic in, the inbound listeners and the desktop TUN, and
  MITM's scheduled scripts. An apply opens them only while the core runs. Android's TUN comes and
  goes with `tun.start` and `tun.stop` instead, and its stop ends the run.

A stop leaves established connections relaying. A new service starts and stops where mihomo's counterpart does; a
departure needs a reason mihomo's behaviour is wrong for the host and an entry in `reference-choices.md`, as
`dns.listen` has. `engine::lifecycle_tests` walks apply, start, stop and start again and fails when a port or a
task begun by a start outlives the stop.

The control plane is layered: `proto` (types, errors, the method registry with execution class `inline`, `serial` or
`concurrent`, stream policies `latest`, `drop_oldest` or `resync`) → `api` (one async function per method) → `rpc`
(dispatch by name, `core.hello`) → `message` (JSON-RPC 2.0, cancellation, credit-based subscriptions) → `ipc` (length-prefixed frames and the token handshake over
a Unix socket, named pipe or loopback port) or `ffi` (C ABI for in-process hosts). Core work never blocks on event
delivery.

### The config's locks

`engine/config.rs` owns three async locks and MITM a fourth. They are taken in this order: `turn`, then `target` and
MITM `gate`, then `changes`.

| Lock | Guards | Taken by |
| --- | --- | --- |
| `turn` | The applied config, the listeners, the TUN and `dns.listen` | Every apply, patch, start, stop, init and shutdown, one at a time as under mihomo's `configMu`; reads of the applied config. Never by a pick |
| `target` | What the config in force was accepted as, under a host | A pick and a patch while they save; an apply to copy it for its plan, then from its save until its announcement; a replay from its plan until then; a node's definition to copy it; a shutdown |
| MITM `gate` | The module resources in force | An apply from its MITM preparation until it has written the modules' index, after `dns.listen` and the TUN are handed over; a module refresh while it publishes; a home switch and a shutdown |
| `changes` | The number of the last change a host keeps | Whoever sets such a value, to publish it: only its guard can; `general` to read the number; a shutdown while it clears the runtime. Never held across a probe or a load |

A replay takes `target` before `gate` and any other apply `gate` before `target`. Both hold `turn`, so they never meet;
a task without `turn` holds one of the two at most. A pick takes `target` and `changes` alone, so it is answered while an
apply other than a replay prepares.

## Settled Decisions

`quic/src/congestion.rs` and `quic/src/socket.rs` already use `concord_common::sync::lock`.
mieru's and AmneziaWG's `invalid` add a protocol prefix and stay local.

`ss::crypto::CryptoIo` and `SsKey` stay in `ss`, because Trojan's `ss` option is the Shadowsocks
AEAD stream itself, not a general AEAD layer. The per-protocol counting nonces stay separate: mieru increments
big-endian (`proxy/src/mieru/cipher.rs`), Snell little-endian (`proxy/src/snell/frame.rs`), VMess writes a 16-bit
count over the first two IV bytes (`proxy/src/vmess/crypto.rs`), and REALITY XORs the TLS 1.3 sequence into the last
eight (`tls/src/tls13/schedule.rs`, which REALITY uses); each follows its protocol, so one helper would need a mode per caller.
`net::relay`'s `Half` asks its streams for `tcp` and `direct` at each use rather than once per turn:
`PeekedStream::tcp` and `direct` (`common/src/stream.rs`) turn from `None` to `Some` once the replayed head has been
read inside the same `Half::poll` loop, and `RecordIo`'s `RecordReader::tcp` (`tls/src/record/recv.rs`) follows record
alignment, so a snapshot would hold back the switch to splice or direct I/O by a turn.

`proxy/src/lazy.rs` keeps two state machines on purpose. `HeadFirst` holds one enum for its own header (held,
staged, open). `Kick` watches any inner stream that sends its header on a zero-length write, vmess, smux, shadowsocks
and VLESS streams as well as `HeadFirst`, and records whether a read or a write started it, which only the layer
above the inner stream can see once the halves split. Merging them needs a `Stream` method that reports the header
phase, a decision in every `stream_policy!`.

The tunnel first-byte window and sniff waits, h2io ping timeout and xhttp keepalive period are registered in
`reference-choices.md`. `tunnel::metered::Metered` forwards both owned reads and writes and meters their bytes.
