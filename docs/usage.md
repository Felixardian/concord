# Using Concord

## Building

Concord is built from source. The Rust toolchain is pinned in `rust-toolchain.toml` and installed by `rustup` on
first use. Run cargo from the repository root:

```sh
cargo build --release -p concord-desktop
```

The executable is written to `target/release/concord` (`concord.exe` on Windows). A release build uses link-time
optimisation and takes several minutes. Run `concord --version` to print the product version. To set it,
export `CONCORD_VERSION` as `X.Y.Z` before building. Local builds default to the Cargo package version.

On Windows the build compiles BoringSSL from source and also needs:

- CMake, the MSVC build tools and LLVM (for `libclang`);
- NASM on x86_64;
- `clang-cl` and Ninja on ARM64.

Android's `libconcord.so` is built by the embedding application with the Android NDK.

## Running

```sh
concord run -c config.yaml
```

Concord loads the profile, opens the listeners it declares (`mixed-port`, `port`, `socks-port`, `redir-port`,
`tproxy-port`, `tun`, `listeners`, `tunnels`, `ss-config`, `vmess-config`) and logs to standard error at the profile's
`log-level`. Ctrl-C or SIGTERM stops it. `-f` is accepted for `-c`, as mihomo spells it. [config.yaml](config.yaml)
explains every key a profile can hold.

TUN needs the privileges the platform requires to create a device and change routes.

On Windows the TUN adapter's GUID is derived from its name, as in mihomo and sing-box, so Windows keeps one network
profile for it across restarts. Profiles that older Concord builds left behind with a random GUID each time
(`Network 2`, `Network 3`, and so on) are not removed.

### Running As A Server

A profile whose `listeners` declare protocol servers runs as a server with the same command; there is no separate
mode. A minimal Shadowsocks and VMess server:

```yaml
log-level: info
listeners:
  - name: ss-in
    type: shadowsocks
    port: 8388
    cipher: 2022-blake3-aes-128-gcm
    password: <base64 key of 16 bytes>
  - name: vmess-in
    type: vmess
    port: 10086
    certificate: certs/server.crt
    private-key: certs/server.key
    users:
      - username: alice
        uuid: <uuid>
rules:
  - MATCH,DIRECT
```

`listen` defaults to every address, as in mihomo, and `allow-lan` does not narrow a named listener. `certificate`,
`private-key` and `ech-key` take inline PEM or a path inside the home directory (watched and reloaded automatically
when the file changes); a path that leaves it or goes through a
symbolic link is refused, as provider paths are. Compatible `ECH KEYS` PEM keypairs for `ech-key` can be generated
with `mihomo generate ech-keypair <public_name>`. For automatic ECH retry (`retry_configs`) to work on clients that
consume `retry_configs` (such as Concord and sing-box; mihomo does not consume `retry_configs`) when holding a stale
ECH config, the listener's `certificate` must also cover that `public_name` (for example as a Subject Alternative
Name), because the client verifies the outer handshake certificate against `public_name` before accepting the
server's `retry_configs`. Rules see each connection's listener as `IN-NAME` and its user as
`IN-USER`; a listener's `proxy` or `rule` sends its connections to that node or sub-rule. A port that cannot be bound
is logged and tried again on the next reload while the other ports serve. [compatibility.md](compatibility.md)
lists the types and options served.

The server is the `concord` executable built as in [Building](#building); no separate server package is released.
`-d` sets the home directory the certificate paths and provider files are read from, and SIGHUP reloads the profile
as below. Ports below 1024 need the privilege the platform asks for, `CAP_NET_BIND_SERVICE` on Linux.

### Checking A Profile

```sh
concord -t -c config.yaml
```

Loads the profile without running it and prints what applying it would report as JSON,
`{"warnings": [{"level", "code", "path", "message"}]}`, where `level` is `warning` for what changes behaviour and
`info` for the rest, or `{"error": "..."}` with exit status 1 when it does not load. An entry about one profile key
also names it in `key`, which for a DNS upstream carries its index. One about a node or listener has `subject`
(`{"kind", "name"}`), whose name opens `message`; any other entry has none. `--android` checks it as the Android build
loads it. [compatibility.md](compatibility.md#how-unsupported-input-is-handled) says what is rejected, which nodes
are unavailable, and what is ignored with a warning. An ignored `mitm` line (`mitm_line`) comes with its line in the
profile; jq and cron expressions, scripts and the files a line names are checked when the section is applied.

### Reloading

On macOS and Linux, SIGHUP reads the profile again. A profile that fails validation leaves the running configuration
in place, and the error is logged.

## Smart Groups

Use a `smart` group to pick a member for new connections from both URL tests and recent traffic. For example,
this group prefers `East` by dividing its delay by 1.5. Replace the member names and test URL with your own.

```yaml
proxy-groups:
  - name: Auto
    type: smart
    proxies: [East, West]
    url: https://example.org/
    interval: 300
    tolerance: 20
    policy-priority: '^East$:1.5'
```

The dashboard's `now` shows the first choice for a new site. Lower scores win. The group starts with the median
successful probe delay, applies the priority factor and adds a penalty for failures. Failed dials, failed UDP
associations, proxy errors before the first response and requests without a response count as failures. It keeps the
previous choice while it is within `tolerance` milliseconds of the best. Selecting a member manually pins it until you
clear the selection or the member is ejected. The dashboard shows the pin as `fixed`.

- **What is measured.** For TLS and HTTP/3 the group times the dial and the first response together, for each site
  and member. Other connections only show whether a member works. The group opens no connections of its own for
  this, and transfer speed after the first byte has no effect.
- **One slow site.** The group remembers which member carries a site, by registrable domain or destination IP.
  Faster tests elsewhere leave it there. The site moves for its next connection when its last two waits were both
  clearly longer than another member needs: at least 1.5 times what the site usually waited through that member, or
  what the member's other sites and its tests suggest when the site never used it. The gain must also exceed
  `tolerance`. A new member that turns out no faster keeps the site, so a slow server does not send its site around
  the group.
- **A slow member.** Once a member has carried three sites, the median wait of its last ten also counts. When that is
  clearly longer than its tests suggest, it raises the member's score. When it is clearly longer than it was within
  the last hour, one slow wait is enough to move a site away. The first test the member passes after an hour without a
  measured wait puts it back to its tests alone; without tests the older waits keep counting. When at least three of
  its last ten tests are slow against its usual one, the third slowest replaces the median, unless the waits of its
  last ten sites are as short as its usual tests suggest.
- **A member that stops answering.** A dial that could still go to another member is cut short soon after the time
  that member usually needs. A dial tries up to five different members. When the others did not connect either, it
  goes back to those it left early for the rest of the second or more that each has, unless the five seconds of the
  whole dial are over. A member that says the target refused the connection ends the search for others, but not that
  return. When two members run out of time in one dial and at least one of them was left early, or when the one that
  connects takes longer than usual too, the group treats the local network as slow and blames none, but waits longer
  for the ones it left early until they connect as usual again. Two members that each had their full time still count
  as failed once another connects. If all others time out, a member that turned slow can miss a connection or two
  before that, and one whose connect time is not known yet gets one second.
- **HTTP/3.** UDP to port 443 has its own history, so a member that is good for TCP and drops UDP loses only HTTP/3,
  and one that is slow for TCP keeps its HTTP/3 sites. Only a flow whose first packet opens a QUIC connection is
  measured. A site's first HTTP/3 connection uses the member that carries the site over TCP while both would start
  from the same first choice. No reply for three seconds counts as a failure. Other UDP is never judged by its
  replies.
- **Networks and restarts.** The group keeps what it learned for each network apart. It tells networks by the router's
  address, or by the DNS servers where the system does not show the router, so two networks whose routers share an
  address share a history. On a network that neither identifies it starts empty and saves nothing. After a restart, an
  hour without use or a return to a network, a remembered member is only the place to start: it must not have failed
  its latest test, so until its first test ends it is used as before, and the first real wait replaces the old ones.
  What was remembered of a member across its sites stays until three sites have waited through it and their median
  differs by an eighth or more.

Learned times are saved in `smart.cache` in the home directory. It holds no names in plain text, but whoever has the
file can test a guessed site name against it. The file holds at most 1 MiB: networks are kept from the one used last
on, and one that no longer fits is left out while a smaller, older one can stay. A damaged file or one of another
version is dropped. One that cannot be read when Concord starts is left as it is, and nothing is saved in that run. To
forget everything, stop Concord and delete the file.

A pin or a retry can send a connection through a member other than the site's own; its time then counts for that
member. A site first visited while a member is pinned is not remembered. When the user-space TUN stack takes over a
connection, its byte totals confirm a response without giving the group a first-response time. Existing connections
keep running when a site moves. While two providers use the same member name, the group judges that name by its tests
alone and takes back nothing saved for it, but it still records waits under the name. Once the name is unique again,
they can count for the other member until new ones replace them. Give members unique names to let the group learn from
each one. See [compatibility](compatibility.md) for unsupported model and data collection options.

## The Home Directory

The home directory (`-d`, default `~/.config/concord`) holds:

- `config.yaml`, the working copy of the profile, which Concord replaces with the `-c` file on every start and
  reload. Edit the `-c` file, not this copy;
- provider caches;
- `smart.cache`, what the [smart groups](#smart-groups) learned;
- geodata.

### Geodata

`GEOIP` reads `Country.mmdb` (or `geoip.metadb`), `IP-ASN` reads `ASN.mmdb` and `GEOSITE` reads `GeoSite.dat` from
the home directory. A file that a rule needs and the directory lacks is downloaded from the profile's `geox-url`,
which defaults to the `MetaCubeX/meta-rules-dat` releases. Files placed there beforehand are used as they are.

## Dashboards

The profile's `external-controller` and `secret` serve the Clash REST API, so dashboards such as metacubexd, zashboard
and yacd connect as they do to other Clash cores. The controller moves with each profile the core loads, except one a
dashboard asks it to reload, which leaves the controller where it is, as mihomo does. [compatibility.md](compatibility.md) lists the endpoints that differ.

`concord run` can serve the dashboard itself. Unpack a dashboard's static build into a directory inside the home
directory and point `external-ui` at it:

```yaml
external-controller: 127.0.0.1:9090
secret: change-me
external-ui: ui
```

With the files in `~/.config/concord/ui`, open `http://127.0.0.1:9090/ui/`. Concord does not download a dashboard.
Everything in the directory is readable without the `secret`, so keep nothing else in it: pointing `external-ui` at
the home directory itself serves `config.yaml`, with the `secret` in it. The API still requires the `secret`. The
directory cannot pass through a symlink.

## Embedding

An application can run Concord as a child process on desktop or load `libconcord.so` on Android, and drive it through
the JSON-RPC 2.0 API described in [`schema/api.json`](../schema/api.json): configuration, connections, traffic, logs
and DNS queries, with cancellation and live streams.

## MITM Resource Limits

When `mitm.enable` is true, Concord uses the defaults below on every platform but iOS (see MITM In An iOS Packet
Tunnel). Any field set to a positive value under `mitm.limits` overrides the default; zero or less keeps it.

| Setting | Default | Notes |
| --- | --- | --- |
| `script-concurrency` | `4` | Engine-wide script concurrency shared by HTTP, task, and hook scripts |
| `max-body-size` (`B`) | `10 MiB` | Surge's macOS `max-size` default; responses over `max-size` pass through untouched (original encoding and bytes) unless a module sets `max-size`. A request body rewrite follows Surge instead: it reads up to 32 MiB and the exchange fails past that, and a chunked or `Expect: 100-continue` request is not rewritten |
| `body-buffer` | `80 MiB` (`2 * C * B`) | Shared request/response body permit pool |
| `script-memory` | `480 MiB` (`12 * C * B`) | Total live QuickJS heap pool; per-slot runtime limit is `script-memory / script-concurrency` (`12 * B`, `120 MiB`). Scripts are compiled to bytecode as a config loads, outside this pool, at most two compile runtimes at a time (each capped at the candidate single-slot size, from trusted user-installed modules) |
| `capture-entries` | `2000` | Maximum retained HTTP capture records |
| `capture-bytes` | `64 MiB` | Capture body byte cap |
| `certificate-cache` | `1024` | Forged leaf certificate LRU capacity |
| `max-sessions` | `0` (unbounded) | Maximum concurrent decrypted connections, plain HTTP included |

A script or body rewrite that a limit, memory pressure, its place in the queue or its time leaves undone passes the
message on as it came, as does a body that does not decode as its `Content-Encoding` says. The log names the script or the module of the rewrite and why, once a minute at most for each,
with how many more there were; the exchange lists it in a capture as `skipped`. A body over `max-body-size`, or in an
encoding Concord does not decode, is only an `info` line and not in the capture, except on iOS.

Fixed MITM script and UI product limits across both platforms:

- Persistent script store total cap (`$persistentStore`): `8 MiB` of live keys and values, `1 MiB` in an iOS packet tunnel; the JSON file that holds them can be larger.
- Persistent script store per-value cap (`$persistentStore.write`): `4 MiB` on both desktop and Android; in an iOS packet tunnel a value has to fit the `1 MiB` of the whole store (Surge documents `4 MB` on iOS and `32 MB` on Mac).
- Maximum per-request/response script timeout: `60 s` (default `5 s`).
- Maximum cron/event/generic task script timeout: `3600 s`.
- Maximum `console.log` lines retained for manual script run output: `200`.

Body buffering and jq:

- Body buffering and rewriting: wire bytes are copied into one buffer, decoded once the wire body is all in, and
  rewritten into a bounded replacement. An engine-wide FIFO `BodyPool` shared across MITM reloads enforces `body-buffer` (`2 * C * B`) dynamically without per-generation overlap; each admitted body reserves `Content-Length` (when known and unencoded) or `max-body-size` at admission and tops up incrementally via `BodyLease::ensure` to the largest sum of the buffers alive at once (wire frames, decoded text, rewrite input and output). A body that already holds budget never queues for more; when the pool cannot give it at once, the body passes on as it came. The body of an uncompressed message is one copy that the rewrite, the script and the wire share. A script takes its body as a value in its own heap, which `script-memory` bounds, and a `$httpClient` response stays charged until the script engine has it. Text that is not UTF-8 is repaired in a copy charged to the pool; when the pool has no room the script is skipped, and, as after any script failure, a message whose body was decoded for it goes on compressed as it came, under its `Content-Encoding`. The buffers a TLS ClientHello is read into are outside the pool: up to 64 KiB read, and as much again when it spans records. Request-phase permits release once the outbound request finishes sending instead of lingering across a streaming response, a prefix collected from a body that turns out not to fit keeps its permits until it has been handed on or dropped, and rewrite `Overflow`/`Timeout` fallbacks retain raw-frame permits until both the worker and wire transmission complete (discarding partial rewrites, bypassing downstream body processing in that direction, and forwarding the original wire bytes, `Content-Encoding`, length or chunked framing, and trailers untouched, though DATA frames already collected may be joined, hop-by-hop fields go as on any message, a `Content-Encoding` that `Connection` names among them, and a `Trailer` declaring fields that never came goes). The optional gzip header fields are held outside the pool, each below 64 KiB: the extra field is allocated at its declared length as soon as that length is read, before its bytes arrive. Transport `Bytes` retention after `poll_frame`, backing-capacity headroom and enlarged script outputs are outside the pool's account.
- jq evaluation:
  - Remote JSON nesting depth is pre-scanned in `O(n)` time and `O(1)` stack on every JSON parse entry point (outer body input and native `fromjson`), matching `serde_json`'s default depth boundary (`128`: up to `127` nested containers accepted, `128` rejected). Native `fromjson` streams lazily and stops on the first parse error. A filter's output nested `128` deep or more passes the body on as it came, since `jaq-json` serializes by recursion.
  - jq runs on a dedicated `"mitm-jq"` thread with an explicit `8 MiB` stack (analogue to the Linux/macOS default main-thread stack) so Tokio worker stack configuration cannot cause recursion overflow. Concurrent jq threads (including timed-out evaluations still unwinding) are bounded engine-wide to `script-concurrency` (`C`), and their parse trees share `128 MiB`, estimated from the body before a thread starts (its bytes, plus `80 B` a value, `128 B` an object and `48 B` a member); a body whose estimate is larger than the whole share runs alone. Requests unable to get a slot and room within the body wait window bypass untouched.
  - Untrusted remote JSON input is bounded by `max-body-size` (`B`, matching Surge's `body-json-jq` over full `max-size`), with no separate jq input cap; the process memory watchdog provides the backstop. The `128 MiB` share covers the parse tree of the body as it arrives (`jaq-json 2.0.3`). Outside it are what `fromjson` parses out of a string, the spare room a long string with escapes can keep (as much again as its text), the spare room of arrays and objects that have just grown, a body an earlier rule of the same chain grew, serialization into the capped output (`jaq-json` formats a `BigInt` into a temporary string before the cap can refuse it), and allocator-size-class / full-concurrency whole-process bounds.
  - Filter-constructed intermediates come from trusted user-installed module configurations (`jaq-core 3.1.2` provides no memory hook). The rewrite timeout (`5 s`) only abandons waiting and forwards the original body immediately; the evaluation thread runs to completion and holds its `BodyLease` permits, its `jq` concurrency slot and its share of the `128 MiB` until it exits.

Fixed MITM certificate and connection limits:

- Forged leaf certificates are valid for `45` days from issue, or until the CA expires if that is sooner, backdated `1 h` so a client whose clock runs up to an hour slow still accepts them, and are reissued once `15` days old or when the device clock is set back before their issue. That is short enough for apps built on Chromium or Cronet, YouTube among them, which hold a CA in Android's system store to the lifetime limit of public certificates. A generated CA is valid for `10` years. A client that connects again may resume its TLS session with MITM, which keeps up to `256` such sessions for each CA; a replaced CA or a reissued certificate takes a full handshake, and whether the connection is decrypted is decided anew each time. Applying a profile (a module update that changes content included), turning MITM off and replacing the CA drop those sessions; stopping and starting the proxy, or a change of `mitmTrustedCa` alone, keeps them. A client that has stopped trusting the CA may go on resuming until then: apply the profile again or restart the Concord process to have it check a certificate, or turn MITM off to stop decrypting.
- A connection to port `443` whose client says nothing for `300 ms`, as an app may just after its device wakes, is dialed while its first bytes are awaited, for as long as it takes, and is decrypted or not by the same rules once they arrive; a server that speaks first is relayed as is, and the log names it. Until either side speaks the connection is not listed. A client that begins late may cost its server one more connection: the one to decrypt is routed by the server name, and one still being dialed when the client begins is given up. One the rules reject is not dialed, and is refused only once its client begins, since the server name or a request may still let it through.
- A connection MITM covers on another port is relayed as is, undecrypted, when its first byte takes over `5 s` to arrive. On any port the rest of a TLS ClientHello that has begun, or of the start of an HTTP request, has another `10 s`.
- A connection to port `443` is matched against `hostname` by the name it is made to and, when that is not listed, by the server name in its TLS ClientHello, which is not always the same: an app may connect to the alias (CNAME) its host resolves to. One listed by its server name is decrypted as that server: its certificate is checked against the server name, rules match the server name, a connection they reject by it is closed, and any other still goes to the name it was made to. A connection made to a name that an entry with `-` leaves out is not decrypted whatever server name its client sends, unless `hosts` has already put another name in its place, or sniffing with `override-destination` the server name; one that sends a server name left out is not either. A connection made to an address goes by its server name, and by the address when it sends none: an entry that leaves out an address does not keep a client that sends a listed server name from being decrypted. QUIC to port `443` is blocked by the same two names, unless `auto-quic-block` is off; one whose ClientHello is not whole within `300 ms` goes on.
- Connecting to the upstream and completing its TLS handshake is given `15 s`. A server that cannot be reached is dialed up to `4` times in that time, at once and then after `1 s` and `2 s`, each time routed and resolved again; if none succeeds the client's connection is closed, so that the app connects again and is decrypted, and it is listed as failed if the rules had chosen where it goes. A server that is reached but does not finish its TLS handshake, the first time within `5 s`, is tried once more, and then the connection is relayed as is. So is one whose certificate or TLS is not accepted, at once. The dials stop when the client leaves, unless it had sent more after its ClientHello.
- The client's TLS handshake that follows, including signing its leaf, is given another `15 s`, past which the connection is closed.
- A decrypted HTTP/1.1 or HTTP/2 client connection is closed after `30 s` with no request under way; a request head still arriving counts as idle, so a client sending one slowly is closed too. HTTP/2 connections used to stay open up to `5 min` idle; a client opens a new one when it next sends a request.
- A decrypted connection with a request under way is not closed for lack of progress, since a silent long poll or event stream looks the same as a stalled one. It holds its `max-sessions` slot until either side or MITM ends it; connections past the limit are relayed undecrypted. A connection still waiting for its server holds no slot.
- A connection to a host under `hostname` that is not decrypted, one whose client sends a server name that is not listed included, is logged with the host and the reason, once a minute for each pair, with how many more there were; with `256` pairs remembered, a new one may have the others logged again sooner. A client that refuses the certificate is logged each time. One that the rules reject is logged by the rules alone, and one left out by `sources`, or with decryption off, is not logged.
- `connection.watch` and `connection.list` give a decrypted connection, and one logged as above, a `decryption`: `decrypted`, `relayed` when it was passed on as it came, or `failed` when it was closed instead. The last two have a `reason`: `pressure`, `sessions`, `untrusted`, `silent`, `server_first`, `foreign`, `malformed`, `protocol`, `unlisted`, `cut` or `unaccepted` for one passed on, `refused`, `unfinished`, `unsigned` or `untrusted` for one closed; more may be added. `decrypted` also takes in the plain HTTP connections MITM serves and one the rules reject once its request is read. A connection whose server could not be reached has only its `failure`. A decrypted connection whose client leaves, or sits idle for `30 s`, without sending a request ends with `noRequest`, as one an app opened ahead of need does and one an app gave up on; one that a new profile, a replaced CA or the core itself closes does not. Two are not told of: QUIC that `auto-quic-block: false` lets through has no `decryption`, and where the rules must read a request to choose a route, a connection that sends none is never dialed and so not listed.
- `$httpClient` follows up to `20` redirects, as browsers do, turning only a `POST` into a `GET` on `301` and `302`; its `timeout` (default `5 s`) bounds the whole request, the upstream TLS handshake included. A `timeout` below `300` is in seconds, as in Surge; `300` or more is in milliseconds, as in Loon.

### MITM In An iOS Packet Tunnel

The system ends a Packet Tunnel extension at 50 MiB, so decryption, rewrites and scripts run there with less. A value
under `mitm.limits` may lower a limit and never raises it: a higher one is held to the limit, with a warning that names
the field.

| Limit | iOS | Past it |
| --- | --- | --- |
| `max-body-size`, and the `max-size` of a script line | `1 MiB` | The body passes on as it came |
| `body-buffer` | `2 MiB` | The body passes on as it came |
| `script-concurrency`, shared with jq | `1` | A script or jq rewrite waits its turn, within its own time limit |
| `script-memory` | `12 MiB` | The script fails and the message passes on as it came |
| `max-sessions` | `256` | The connection is relayed undecrypted |
| `certificate-cache` | `128` | The certificate is signed again |
| `capture-entries`, `capture-bytes` | `500`, `2 MiB` | The oldest records go |
| `$persistentStore` | `1 MiB` | The write fails |
| Upstream HTTP/2 receive window, for each stream and connection | `512 KiB`, `1 MiB` | The server waits |
| An HTTP/1.1 connection's read and its write buffer, and so the header of a message | `64 KiB` | The sender waits; a request whose header, or whose answer's, does not fit can fail, and does from twice that on |
| An app's HTTP/2 connection: receive window for each stream and for all, streams at once, unsent answer for each stream | `128 KiB`, `512 KiB`, `32`, `128 KiB` | The app or the server waits |

A script given a body gets at most the memory left below 45 MiB, and a jq rewrite runs only while the estimate of what
it needs stays below that; where it does not suffice the message passes on as it came, and the work is reported as left
undone for want of memory. A script given no body always gets at least 4 MiB. Never held back for memory are `SCRIPT`
rules, `dns` scripts and, on a decrypted connection, rules that reject, redirect or answer without reading a body; the
scripts among them still wait for the one slot, and a `SCRIPT` rule that gets none within its `timeout`, because a long
`cron` script holds it, does not match. A body over a limit is logged as a warning here and listed in the capture as
well.

What the process takes as a whole is held in two steps:

| Memory in use | What happens | Until |
| --- | --- | --- |
| `40 MiB` | Caches are released, and new connections are relayed as they came, with a warning that names the host. Those decrypted already go on, with their rewrites and scripts | Below `40 MiB` |
| `45 MiB` | The memory watchdog closes every connection and raises pressure level `2` below | Below `40 MiB` |

Both follow from the 50 MiB and the watchdog's safety margin of 5 MiB. A connection relayed in either step, or past
`max-sessions`, stays so for as long as it lasts: no rewrite, mock or HTTP script acts on it, those that reject
included. The pressure the system reports through `core.setPressure` releases caches and has the watchdog sample every
100 ms, but does neither of the two. Memory growing fast enough to reach 50 MiB within 0.2 s has the watchdog close the
connections sooner. It acts on a sample, though: before 40 MiB samples can be 10 s apart unless a new connection or the
system's pressure asks for one, so connections decrypted already can take memory past 45 MiB before it acts. A
connection past both `max-sessions` and `40 MiB` is reported as undecrypted for want of memory.

MITM memory pressure levels, reported by the host through `core.setPressure` or raised by the memory watchdog (in an iOS
Packet Tunnel only level `2`, and only by the watchdog); the second adds to the first, and new work runs again once the
level is back down. A level the host reports holds for 60 s from the last such report; a lower one, `0` included, does
not lift it sooner. Anything above `2` is taken as `2`.

- `1`: no HTTP, cron or event script starts, nor one run by hand. An HTTP request or response goes on unchanged, a
  cron or event run is skipped rather than put off, and a script run by hand answers with the reason. `SCRIPT` rules
  and `dns` scripts run at every level, since skipping one could route around what it rejects. Bodies are still
  rewritten and captured, within `body-buffer` and `capture-bytes`.
- `2`: new connections are not intercepted, so nothing is rewritten or rejected on them. A level the host reports closes
  no connection: those decrypted already go on without body rewrites. Capture keeps no bodies, dropping those it holds.
  The compiled patterns of the rules are let go, and each is compiled again for every match until the level is back
  down.

Either level releases the free buffers in the shared pools, and buffers done with while it lasts do not go back to them.
A watchdog with `memory-limit` set raises level `1` where it arms, two margins below the limit, and `2` where it
triggers, one below. Triggering also closes every connection, unless `memory-report-only` is set.
