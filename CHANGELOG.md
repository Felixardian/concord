# Changelog

## Unreleased

### Compatibility changes

- Recipes are gone. Concord rejects a config file with a `compose` key, and `concord run --compose` is an unknown
  argument. Write an ordinary profile instead.
- `config.compose`, `profile.preview` and the `compose` source of `config.apply` are gone, and `config.apply` no longer
  returns `compose`. Hosts now make the profile themselves, with the `concord-compose` crate or their own code, and
  apply the file with `source.whole`. Use `config.validate` to check a file. Concord still replays an apply that 0.1.1
  saved from a recipe.
- `profile.clearEffect` is gone. Hosts that keep files in `profiles/providers/<id>` under Concord's home delete them
  themselves.
- `profile.inspect`, `convert.subscription`, `ruleSet.compile`, `delay.run` and `provider.healthCheck` are gone. Use
  `ruleSet.inspect` to learn what a rule set holds and `delay.test` to test a proxy. The Clash API still tests groups and
  proxy providers.
- `mesh.setExitNode` is gone. Set `exit-node` under `mesh.tailscale` and apply the config again.
- `config.apply` no longer returns `digest`.
- `config.decrypt` is gone. Encrypted profiles load as before, and the `age` tool decrypts one to plain text.
- A reload that changes a listener's settings or its users now cuts off the clients that connected before it. They went
  on under the old settings.
- A host's apply is now saved in `accepted/` as the file the host gave, not rewritten.
  `external-controller`, `secret`, `external-controller-cors`, `external-ui` and `external-ui-name` were taken out of
  the saved copy before. They still have no effect in a host's profile, but a file that has them is saved with them, so
  take them out before the apply.
- `mitm.query` filters by `hosts` and `text` only, and no longer counts by status, method, kind, app or second. Its
  `statuses`, `methods`, `kinds`, `apps`, `rewritten`, `slowMs`, `from` and `to` filters, its `facets` and `rateFrom`,
  and `facets`, `rate` and `median-duration` in its answer are gone. A request that still sends one is answered as if
  it had not.
- Connections no longer have `mitmRefused`. Read `decryption` instead, whose `outcome` is `failed` and whose `reason` is
  `refused` in that case.
- `ConcordIosOptions` no longer has `in_app`.
- EasyTier is part of every build, which makes the core larger. The separate EasyTier library and
  `cargo xtask dist --easytier` are gone, and a library left beside the core is not read.
- Tailscale is built into the core. The separate Tailscale library is gone, and one left beside the core is not read.
- `core.stats` no longer returns `tailscale`, and `mesh.ping` no longer answers with the path `peer`: Concord does not
  reach a Tailscale peer through a peer relay.
- On iOS and HarmonyOS, Concord ignores routing marks and does not open redirect or TProxy ports and listeners.
  HarmonyOS also ignores `interface-name`. Each is reported with a warning, and the rest of the profile applies.
- A module requirement no longer reads `SYSTEM_VERSION`, `DEVICE_MODEL` or `DEVICE_NAME` as empty text when Concord does
  not know the value. A line or module whose requirement turns on one, such as `SYSTEM_VERSION != ''`, is now left out
  as `requirementUnreadable`, so some that applied before no longer do. A requirement the rest of which decides it,
  such as `SYSTEM = 'macOS' || SYSTEM_VERSION >= 15` on macOS, reads as before. Where a macOS or iOS host gives the
  version, the requirement goes by it: a line for `SYSTEM_VERSION < 18` always applied before, and now stops on 18
  and later.
- A `mitm` section with a value that cannot be read now turns its modules off too, with the rules, hosts and DNS they
  bring. Only MITM itself was off before. The warning says so.
- A Stash override can no longer rewrite `Content-Length` or `Transfer-Encoding`, or mock a response with a status under
  200. Such a line is left out with the reason, as in other module formats.
- A Stash script whose `max-size` or `timeout` cannot be read is left out; the setting alone was dropped before. So is a
  module line whose `#!REQUIREMENT` is incomplete, and a Surge `[Argument]` line whose requirement does not hold.
- A Loon rewrite in the old form of a pattern and a target is left out as an unknown action when the target has no
  `://`, such as one made of `$1` alone.
- Concord rejects a profile when a value under `nameserver-policy` or `hosts` is a map or empty, when a list under
  `hosts` has an empty item next to an address, or when a sniffer's `ports` is a map, as mihomo does. These were
  ignored before.
- A Shadowsocks or TUIC node with a UDP over TCP version above 255 is an error, as in mihomo: one under `proxies` fails
  the profile, and one in a subscription fails that subscription's load. Concord used the default version before.
- With no exit node set, a name that Tailscale resolves to addresses outside the tailnet now follows the mode and the
  rules, and is dialed at the address Tailscale answered. Such connections were refused before.
- `external-controller: :9090`, with no address before the port, now listens on IPv6 as well as IPv4. Set a `secret` if
  other machines can reach the port.
- An XHTTP node with an unknown placement value fails the profile, and a listener with one stays closed, with a
  warning that names the key. They loaded before, and what the key places was missing from every request. Set
  `session-placement` and `seq-placement` to `path`, `query`, `header` or `cookie`, `uplink-data-placement` to `body`,
  `auto`, `header` or `cookie`, and `x-padding-placement` to `queryInHeader`, `header`, `cookie` or `query`, or remove
  the key to use its default.
- After a restart, a select group whose saved node Concord cannot run refuses connections until another node is picked.
  A standalone core sent them through another node before.
- With no `exit-node` set under `mesh.tailscale`, the `GLOBAL` group that Concord adds no longer lists `TAILSCALE`,
  which could not reach the Internet. In global mode with `TAILSCALE` selected, clearing the exit node now sends
  traffic `DIRECT`, where connections outside the tailnet were refused before; setting one again brings the selection
  back. Rules and groups that name `TAILSCALE` are not affected.
- `core.setPressure` has two levels instead of three. `1` stops scripts as before, and now also releases caches. `2` now
  does what `3` did: new connections are not decrypted, so MITM rules do not act on them. Before, it left out body
  rewrites and captured bodies, and let go of compiled patterns, but still decrypted new connections. `3` is still
  accepted and taken as `2`.
- When the memory watchdog of `memory-limit` arms, two margins below the limit, only scripts stop. Body rewrites and
  captured bodies stopped there too, and now go on until it triggers.
- A node that Concord cannot run, of a type it does not know, or written wrong in a way mihomo only meets when it
  connects, now stays in its groups as unavailable. Everything sent through it fails with the reason. It was taken out
  of its groups before, and traffic could go direct instead.
- Node, listener and `tun` values that mihomo rejects while loading now fail the profile, such as a malformed
  `fingerprint` on a Hysteria 2 node, a `mieru` listener without users or an unknown `tun.stack`. Before, the node or
  listener was left out, or the value ignored. `docs/compatibility.md` lists them.
- `dns.query` fails with the kind `timeout` instead of `internal` when the query ran out of time.

### Features

- `smart` groups move a site only when connections through its member wait clearly longer than through another, judge
  HTTP/3 apart from TCP, give up sooner on a member that does not answer, and keep what they learned for each network
  in `smart.cache` across restarts.
- `trusttunnel` nodes and listeners carry TCP and UDP over HTTP/2 and HTTP/3. Listeners serve mihomo's client and the
  official one. They do not serve sing-mux, so leave `smux` off for the node.
- `naive` listeners serve CONNECT over HTTP/2, HTTP/1.1 and, with `network: [udp]`, HTTP/3. Without a certificate,
  HTTP/2 and HTTP/1.1 are served in cleartext for a reverse proxy to encrypt.
- EasyTier nodes work without a separate library, in the release archives too.
- iOS packet tunnels can decrypt traffic and run rewrites and scripts, within lower limits than other platforms.
  `docs/usage.md` lists them. Concord lowers a higher value under `mitm.limits` and warns.
- `masque` nodes with `protocol: connect-ip` connect to a server of standard CONNECT-IP (RFC 9484), and `masque`
  listeners serve it, over HTTP/3, HTTP/2 and HTTP/1.1.
- `docs/config.yaml` shows every key Concord reads, with its default and what it does.
- When a limit, memory pressure or a timeout leaves a script or body rewrite undone, the log names it and gives the
  reason, and the capture lists it as `skipped`.
- Gost relay nodes can use WebSocket with `ws` and `ws-opts`.
- XHTTP nodes accept `max-receive-buffer-per-stream`, which `download-settings` can override.
- DNS supports `fake-ip-disable-mapping`.
- Tailscale Services are reachable without `accept-routes`.
- The Tailscale node asks the home router for a port by NAT-PMP, PCP or UPnP, so more devices reach it without a relay,
  and answers for the names below a device whose tailnet policy gives it `dns-subdomain-resolve`.
- The connection of a node that rules, groups, DNS and listeners no longer lead to closes with its last stream, so nodes
  that a delay test reached stop sending keepalives.
- `url-test` and `fallback` groups test their members again as soon as the device is on another network.
- With MITM on, a connection made to an alias of a listed host is decrypted by the server name its client sends, and
  QUIC to such an alias is blocked, so that the app falls back to HTTPS. The log names each listed host whose connection
  was not decrypted, with the reason.
- A module can name the User-Agent of its downloads with `user-agent`.
- Hosts can give `source.whole` a `sha256` in `config.apply`. A file without that digest is refused, and the config in
  force stays.
- With MITM on, a connection says in `decryption` whether it was decrypted, passed on undecrypted or closed, and why.
  One that was decrypted and ended before its client sent a request ends with `noRequest`.
- `provider.list` and `provider.get` say in `loadError` why a rule set has never loaded, and in `fromModule` that a MITM
  module brought it.
- `provider.get`, `provider.update` and `provider.sideLoad` take a `type` of `proxy` or `rule`. With it, only a provider
  of that kind is found, so hosts can reach either of two that share a name.
- Hosts can set `refuseEmpty` in `ruleSet.inspect`. A stored file without rules is then refused with `rule_set_empty`,
  as a download is.
- Hosts can give a `*.watch` a long `maxBatchMs` and still get what the core holds at once with a `$/credit` whose `n`
  is 0. A `connection.watch` also sends once its queue is half full, before it would have to start over.
- Android hosts can pass `systemProxy` to `engine.start`, the loopback address they gave the system as the VPN's HTTP
  proxy. Concord listens there until it stops and serves only apps inside the VPN.
- When Windows cannot create the TUN adapter with the GUID of its name, Concord tries once more with one the system
  picks. The log now includes Wintun's own messages and the step that failed.
- On macOS and iOS, hosts can give the system's version for module requirements to read as `SYSTEM_VERSION`, in
  `mitm.module-system-version` and as `systemVersion` in `mitm.readModule`. `<` and `>` compare it by its numbers.
- `mitm.body` takes `offset` and `length` to return a part of a body, with the `size` of the whole.
- `rule.match` tells hosts which rule a new connection would match, without making one. `network.closeIdle` closes the
  connections of nodes that nothing uses.
- `rule.list` and `proxy.groups` take `search` and `limit`, `rule.list` also an `offset`, `proxy.groups` also the name of
  one group, and `connection.watch` a `limit` for its first list.
- `mesh.login` takes `by: authKey` to sign in with the configured Tailscale `auth-key`, also after a logout, which keeps
  the key from being sent by itself.
- `NodeInfo.dialerProxy` names the proxy a node goes out through.
- `mitm.fetchModule` takes the `url` of one file, and asks for a file only if it changed.
- Hosts can give `selectionSeq` and `label` in `config.apply`, so that a node picked while a config is on its way is
  kept.
- `tun.start` takes `refuseIpv6`, for a host whose system lets apps go around a tunnel over IPv6. IPv6 that reaches the
  inherited device is refused at once, so that apps can go on over IPv4. It is off unless the host sets it.
- `proxy.list` and `/proxies` give the reason a node cannot work in `unavailable`.
- `dns.query` names the response code and the record types beside their numbers, and `dns.watch` marks a query that
  ran out of time with `timedOut`.

### Fixes

- Provider downloads send the user name and password of a URL as basic authorization, as mihomo does. They replace
  an `Authorization` set in `header`, and a redirect to another origin drops them.
- `ruleSet.inspect` can download a rule set before the first `config.apply`.
- Domain rules and rule sets match names without regard to case.
- Rules after `MATCH` that UDP can still reach are no longer reported as unreachable.
- Whole numbers written as `30.0` or `1e3` are read as integers. `hysteria2` links keep escaped passwords and the port
  list of an IPv6 server.
- A group that lists another group is tested again as soon as that group's provider first loads. It could stay on the
  result of the empty group until the next interval.
- When a proxy client ends the stream that carried its UDP, the outbound UDP session ends with it. TUIC and ShadowQUIC
  still send what they had taken before the close.
- Subnet routes of expired Tailscale peers are no longer claimed.
- After a network change, a DNS query no longer waits on one still pending on the old network.
- Smux sessions survive a suspended device. Gost relay sessions with smux are kept alive, and one whose server went
  silent ends. XHTTP connections past their reuse time take no new requests.
- VLESS Vision connections no longer fail when a direct cut falls on a byte that looks like a TLS alert.
- Mieru nodes deliver UDP data that arrives just before a close and resend lost packets sooner.
- WebSocket listeners answer a request that asks for no upgrade with 400.
- Listeners accept a self-signed client certificate flagged as a CA when `client-auth-cert` names it.
- On macOS, `ping` through TUN no longer prints replies twice, an IPv6 UDP socket no longer takes replies meant for an
  IPv4 one, and process rules match a program replaced while it was running.
- On Windows, looking up the process of a connection stays fast with thousands of connections open.
- Connections that `tun.auto-redirect` accepts are probed when idle.
- An apply no longer fails halfway when the files it replaced cannot be removed.
- `mitm.certificate` reads the CA again when another process has written a new one.
- A log or DNS stream with a long batch window no longer drops entries while the client keeps up.
- A profile or module that nests aliases or conditions without end, or repeats itself into gigabytes, no longer crashes
  Concord or takes its memory. Aliases nest at most 255 levels and a module's conditions 32, and what a module expands
  to is limited to 64 MiB, or 8 MiB on iOS. What goes past is refused or left out with the reason.
- An empty `module-policy` or `module-language` no longer turns every module off. `no-resolve` inside a module's logical
  rule is kept.
- A module no longer clears a DNS list the profile writes as a single value, and an empty list in a module changes
  nothing.
- A Stash override with a line in brackets is no longer read as a Surge module, and one that is not valid YAML names the
  line it breaks at. Loon rewrites in the old form accept a target address with a `-`.
- Module settings that cannot be read, such as `arguments` that is not a map or a wrong `interval`, are listed with the
  reason.
- Share links keep `skip-cert-verify` and other flags written as `1` or `"true"`.
- Concord warns of a `client-auth-type` it does not know, and notes an unknown congestion control or `bbr-profile`, a
  WireGuard keepalive out of range, and `sni` on a SOCKS5 node or `smux.statistic`, which have no effect.
- In `nameserver-policy` and `fake-ip-filter`, a `geosite:` or `rule-set:` list ends at a second colon, as in mihomo.
  Such an entry was refused before.
- With MITM on, a message whose body does not decode as its `Content-Encoding` says passes on as it came when a rewrite
  or script wants the body. The request failed with a 502 or the response broke off before. Rewrites and scripts can now
  read `deflate` bodies sent without the zlib wrapper.
- A MITM script that runs out of memory is always logged as such.
- When a certificate or key path in a node is refused, the error gives the actual reason. It always said that the path
  was outside the home directory.
- A select group whose saved node no longer exists uses `default-selected` when it is set. It always took its first
  member before.
- An outbound IP or service probe that ran out of time is reported as a timeout.
- A subscription whose `expire` is `Infinity` is shown without an end date.
- Hosts hear of a route change when Concord downloads a geo file that was missing or damaged.
- `dns.listen` with `:1053` or `[::]:1053` works on a machine without IPv6, and the listener no longer keeps a CPU core
  busy while its UDP socket cannot receive.
- When a DNS over HTTP/3 server closes a connection, queries it is still answering no longer fail.
- After a network change, a connection still being set up on the old network ends at once, and gRPC, XHTTP and `naive`
  streams no longer stay on the old network.
- Closing all connections and applying a profile also reach a connection that is just being set up, and those Concord
  opens for itself. One could go on over the old route before.
- When a UDP session that Concord opens for itself fails, the groups it went through test their members again.
- XHTTP nodes and listeners with `x-padding-obfs-mode` use Xray's defaults for the placement, key and header left unset.
  They sent no padding before, which Xray refuses.
- An XHTTP upload over HTTP/1.1 no longer fails when the server has closed the idle connections, and a repeated upload
  no longer ends the stream.
- MASQUE nodes open a new connection when the server stops taking requests, and requests still running are not cut.
- TUIC nodes spread requests that arrive during a handshake over more connections instead of exceeding the limit of one.
- Nodes with `smux` that resolve names inside their own tunnel, such as EasyTier, do so for UDP and DNS queries too.
- Mieru sessions the server has closed end without waiting out the grace period.
- Connections through ShadowTLS, obfs and v2ray-plugin list the address that was dialed, not the server's name.
- WireGuard, OpenVPN and MASQUE nodes send UDP datagrams larger than the tunnel's MTU in fragments. They were refused
  before.
- With `remote-dns-resolve`, a name that has only IPv6 addresses resolves when the IPv4 query is slow or unanswered, and
  a failed IPv6 query no longer loses the IPv4 address. MASQUE nodes look up the names of UDP targets inside the tunnel.
- A WireGuard node whose server address could not be refreshed tries again on the next connection.
- WireGuard nodes with an MTU above about 4000 receive full-size packets. On Windows, one datagram that is too long no
  longer ends the tunnel.
- An OpenVPN node's `handshake-timeout` bounds the handshake on its own, so servers that wait for a second factor can be
  reached.
- A MASQUE node with `network: h3-l4proxy` and a `naive` node without `udp-over-tcp` are reported as carrying TCP only
  when they set `udp: true`.
- When Tailscale cannot look a name up, or turns its addresses away, the connection fails with the actual reason, and
  the lookup is not made a second time.
- With TCP through TUN, segments that also report lost data are no longer longer than the MTU allows, and a duplicate
  segment is always reported to the sender.
- On macOS, process rules match UDP that a dual-stack socket sends over IPv6.
- On Windows, Concord finds the index of an adapter that has only IPv6, and prefers an interface with an IPv4 default
  route when it picks the default interface.
- An HTTP message whose `Connection` header names thousands of headers no longer takes long to forward.
- REALITY and JLS listeners no longer drop a connection when part of its first data arrives with the end of the
  handshake.
- In an iOS Packet Tunnel, scripts, body rewrites and capture go on up to 45 MiB, where the connections are closed. They
  stopped at 38 MiB, sooner for a large body, and for a minute after any memory warning of the system.
- In an iOS Packet Tunnel, a burst of plain HTTP connections no longer keeps every new connection from being decrypted.
  Up to 256 are decrypted at once instead of 48, and new ones are passed on undecrypted only from 40 MiB in use, until
  it falls below.
- In an iOS Packet Tunnel, a decrypted connection whose client reads slowly holds much less memory. Its HTTP/1.1 buffers
  are 64 KiB instead of about 400, so a message whose header does not fit can now fail; its HTTP/2 connections take
  32 requests at once instead of 200.
- Once an app stops reading, the TUN stack takes 64 KiB more from its server, instead of 512 KiB.
- On every platform, a TLS connection opened while the bodies being rewritten fill `body-buffer` is decrypted. It was
  passed on undecrypted for as long as it lasted.
- With `tun.auto-route` on Linux, Concord puts its policy rules back when another program deletes them, as
  `systemd-networkd` does when it restarts. Traffic went around the TUN before.
- gRPC and SSH nodes open a new connection once the old one went silent. New streams joined the dead one before.
- A DNS query that times out no longer leaves its dead connection to the queries after it.
- A provider or GEO file whose first download failed offline is fetched as soon as the network changes.
- `system` DNS servers follow a change of the system's own within seconds.
- An upload whose client closes right after sending is delivered whole over sing-mux, gRPC, XHTTP and Mieru.
- Hysteria nodes join UDP datagrams whose pieces arrive interleaved. Over Hysteria, Hysteria 2 and TUIC, pieces that
  never complete no longer keep new datagrams out.
- OpenVPN nodes keep data that arrives with the end of the handshake.
- A provider's node no longer takes the place of a node, group or built-in policy of the profile that has its name.
- Share links keep a colon in a password and `packet-encoding`, and a node that a link cannot describe without losing
  its protection gets none.
- `config.validate` reports nodes that load but cannot be built, such as REALITY without a fingerprint.
- With MITM on, a connection whose server is out of reach for a moment is tried again instead of being passed on
  undecrypted.
- With MITM on, an HTTPS connection whose client begins its handshake late, as after the device wakes, is decrypted
  however long it takes. A server that speaks first on port 443 is no longer held back for up to 5 seconds.
- A connection that MITM has routed by its server name is closed when the rules reject that name, on every TLS port
  `hostname` covers. It used to be let through by the rule for the address or alias it was made to, as one that MITM
  leaves alone before that still is.
- The log no longer carries the values in the query of a URL, nor the debug lines of the libraries Concord uses.
- Applying a config takes less memory at its highest, and rule providers whose files did not change are not parsed
  again.
- On Android, iOS and HarmonyOS, a Tailscale subnet route that overlaps the Wi-Fi, Ethernet or hotspot network of the
  device no longer takes the traffic to it.
- When a device joins or leaves a network, Tailscale subnet routes are judged again, even if the host reported no
  change.
- A node picked while a standalone core reloads its profile is kept.
- A node picked by hand in a group that chooses by tests is no longer dropped, while it is still being tested, by the
  end of the test of an earlier pick.
- Port hopping works for nodes behind a `dialer-proxy`.
- An IP4P server address works for UDP over a SOCKS5 node behind a `dialer-proxy`.
- An IPv4 and an IPv6 UDP connection that share a port no longer disturb each other when they go out directly.
- A Hysteria v1 server that cannot reach a target no longer makes a `smart` group count it against the node.
- With `ntp.write-to-system`, the clock is set to the current time, and the offset is not added to it a second time.
- A module's DNS server that cannot be read is left out with the reason, and one written as `udp://1.1.1.1` works.
  Either failed the whole profile before.
- Of two modules with one name, the first runs with its own file. It ran the second one's text before.
- A cron step in a day field, such as `*/2`, together with a weekday runs only when both match.
- A regular expression with deeply nested brackets, a very large `ttl` from a DNS script and an XHTTP reuse time out
  of range no longer crash Concord.
- After every connection is closed, a SOCKS5 client whose connection was still being set up is no longer told that it
  succeeded.
- On Windows, an `external-ui` path that runs through a file is refused, as on other systems.

## 0.1.1

### Compatibility changes

- Hosts must replace the top-level `profile` and `overlay` in `config.apply` with a `source`. Use `source.whole.path`
  for a file or `source.compose.compose` for a recipe. Move `selection`, `options` and `host` inside that source.
  `config.read`, `profile.build` and `profile.outbounds` are gone. Use `profile.preview` to inspect a recipe's
  outbounds, selected sections or full document. See `schema/api.json` for the request and response formats.
- When a rejected profile triggers the built-in fallback, Concord closes existing client connections and refuses
  new ones. It still answers hijacked DNS queries and can run its own downloads and probes. A standalone core
  that already has a working profile keeps it on a rejected reload.
- DNS overrides and modules replace the entire nameserver list. To keep system DNS, include `system://` in
  `dns.nameserver`. Concord no longer reads `dns.append-system`.
- Tailscale's `dialer-proxy` carries only control and DERP traffic. UDP traffic, including direct peer connections,
  and port mapping requests leave from the device.
- Concord rejects more mistyped profile fields. WebSocket nodes with TLS ignore `reality-opts`. SOCKS5 nodes
  with a username offer only password authentication.

### Features

- Build a profile from a recipe (see `docs/usage.md`) with `concord run --compose`
  or a file whose only top-level key is `compose`. Scripts see the original profile. Concord then applies
  source permissions and conditional JSON Pointer patches. The `fill` operation supplies defaults for missing
  keys and preserves explicit nulls. Outbound references can name fallbacks.
- Set `host-effects: false` to disable TUN, the controller, custom listeners, tailnet inbound ports, DNS listening
  and system clock updates. Ordinary proxy ports remain available.
- Hosts can replay the last saved configuration with `source.replay` and update a recipe with `config.compose`.
  Saved profiles can contain credentials. With `document: true`, `profile.preview` returns the composed YAML.
  The optional `digest` in preview and apply results is the SHA-256 hash of the profile text alone.
- `concord run` serves a local `external-ui` directory under `/ui/`. Use a dedicated directory under Concord's
  home. Anyone who can reach the controller can read the files without the controller secret.
- On desktop Linux, enable `tun.auto-redirect` with `auto-route` to redirect TCP through nftables or iptables.
  Both support source MAC filters. Route address sets and automatic firewall rules for OpenWrt fw4 and Docker
  require nftables. Concord retries without the table owner flag on Linux 5.10.
- `mesh.tailscale.inbound` forwards selected TCP and UDP ports to loopback. No ports open by default.
  Embedded cores take the port list from the host's `tailscaleInbound` field instead.
- `smart` groups now weigh repeated slow URL tests, dials and TLS first responses when ranking members.
- Provider updates use ETags by default and recheck the cached file before accepting a 304 response.
  The `etag-cache/` directory under Concord's home is reserved for this purpose.
- Hosts can pass a previous `probe.outboundIp` result's `route` as `reuse` for up to 30 minutes. If Concord can
  confirm the route still matches, it returns `reused: true` with an empty body and skips querying the address source.
- Linux x86_64 and arm64 releases now include dynamically linked musl builds with jemalloc. On Alpine, install
  the runtime libraries with `apk add libstdc++ libgcc`.
- Source builds offer iOS and HarmonyOS libraries with Unix socket support for a separate host process.
  The EasyTier outbound requires a separate library built with `cargo xtask dist --easytier`. Default release
  archives omit EasyTier and the mobile libraries.

### Fixes

- Applying a profile over the control connection to `concord run` moves the external controller as SIGHUP does.
  A reload through the controller itself keeps its address.
- After a network change, stale delay checks no longer overwrite newer results. Network resets discard pooled
  gRPC and XHTTP connections. Manually releasing memory keeps active outbound sessions open.
- SOCKS5 listeners report dial failures before acknowledging CONNECT unless sniffing or interception needs
  the client's first bytes. UDP replies go to the latest accepted sender.
- OpenVPN accepts X.509 v1 and v2 client certificates. QUIC clients can retry with new ECH settings after
  verifying the server's certificate for the public name. The Firefox and Safari TLS fingerprints are updated.
- Intercepted connections use the sniffed hostname. QUIC blocking for interception happens after sniffing.
- System hosts entries and aliases match with or without a trailing dot. On macOS, Concord excludes its own
  TUN DNS servers from system upstreams. A DNS-over-HTTPS query on a pooled connection is retried only if unanswered.
- Linux `auto-route` works on kernels without IPv6. The Linux x86_64 binary and its Tailscale library run
  on CPUs without AVX again.
- Profile filters correctly parse literal characters in regular expression character classes.
- A download that fails while writing a temporary file closes it before reporting the error.

## 0.1.0

### Features

- First release. The [README](README.md) describes what Concord does, the platforms it runs on and how to download
  and verify it.
