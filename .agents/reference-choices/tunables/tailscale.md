## Tunables

| Item | Value | Basis | Citation or derivation |
|---|---|---|---|
| `tailscale::control::connect::MAX_EARLY_BYTES` | 10 MiB | B | sing-box's tailscale 1.106.3 refuses a longer early payload (`control/ts2021/conn.go:144`, `10<<20`). |
| `tailscale::control::connect::MAX_KEY_BYTES` | 64 KiB | B | sing-box's tailscale 1.106.3 limit on the `/key` answer (`control/controlclient/direct.go:1556`). |
| `tailscale::control::connect::MAX_TEXT_CHARS` | 200 | B | Analogue: sing-box's tailscale 1.106.3 quotes at most 200 bytes of a refusal's body (`control/controlclient/direct.go:842`, `%.200s`); Concord counts characters. |
| `tailscale::control::connect::FALLBACK_DELAY` | 500 ms | B | sing-box's tailscale 1.106.3 `httpsFallbackDelay` (`control/controlhttp/client.go:92`). |
| `tailscale::control::connect::PING_INTERVAL` | 30 s | B | Analogue: sing-box's tailscale 1.106.3 sets no HTTP/2 ping on the control connection (`control/ts2021/client.go:182-197`); mihomo pings an idle DoH connection after 30 s (`dns/doh.go:33`, set at `:445`). |
| `tailscale::control::connect::PING_TIMEOUT` | 15 s | B | Go 1.27.3 HTTP/2 `PingTimeout` default (`net/http/internal/http2/config.go:65`), which the control client of sing-box's tailscale leaves unset. |
| `tailscale::control::connect::STREAM_WINDOW` | 4 MiB | B | Go 1.27.3 `transportDefaultStreamFlow` (`net/http/internal/http2/transport.go:50`), which the control client of sing-box's tailscale leaves unset. |
| `tailscale::control::connect::CONNECTION_WINDOW` | 1 GiB | B | Go 1.27.3 `transportDefaultConnFlow` (`net/http/internal/http2/transport.go:45`), left unset the same way. |
| `tailscale::control::connect::RETRY_AFTER_MAX` | 3600 s | B | sing-box's tailscale 1.106.3 ignores a `Retry-After` above `time.Hour` (`control/controlclient/direct.go:625`). |
| `tailscale::control::connect::RETRY_AFTER_MIN`, `tailscale::control::connect::RETRY_AFTER_JITTER` | 5 s | B | Without a usable `Retry-After`, sing-box's tailscale 1.106.3 waits 5 s plus a random time under 5 s (`control/controlclient/direct.go:626`). |
| `tailscale::control::feed::BACKOFF_STEP` | 10 ms | B | sing-box's tailscale 1.106.3 `defaultInitialBackoff` (`util/backoff/backoff.go:39`). |
| `tailscale::control::feed::BACKOFF_CAP` | 30 s | B | sing-box's tailscale 1.106.3 `mapRoutine` backoff cap (`control/controlclient/auto.go:588`). |
| `tailscale::control::rules::HTTPS_HEAD_START` | 500 ms | B | sing-box's tailscale 1.106.3 `dohHeadStart` (`net/dns/resolver/forwarder.go:95`). |
| `tailscale::control::rules::BACKUP_DELAY` | 200 ms | B | sing-box's tailscale 1.106.3 `wellKnownHostBackupDelay` (`net/dns/resolver/forwarder.go:100`). |
| `tailscale::control::map::MAX_SLEEP` | 300 s | B | sing-box's tailscale 1.106.3 `maxSleep` on a server-requested sleep (`control/controlclient/direct.go:1700`). |
| `tailscale::control::map::SILENCE_LIMIT` | 120 s | B | sing-box's tailscale 1.106.3 `watchdogTimeout` (`control/controlclient/direct.go:1023`). |
| `tailscale::control::map::DECODED_LIMIT` | `if cfg!(target_os = "ios") { 16 << 20 } else { DEFAULT_RESOURCE_LIMIT }` | O | One decoded map message under Concord's memory limits, where sing-box's tailscale 1.106.3 allows 1 GiB (`control/controlclient/direct.go:1475`): the default resource cap (`crates/common/src/budget.rs:11`), and 16 MiB on iOS, chosen under the 50 MiB the extension is allowed (`crates/engine/src/host.rs:56`). |
| `tailscale::control::map::FRAME_LIMIT` | `DECODED_LIMIT as usize` | O | The compressed frame takes the decoded bound (`crates/common/src/budget.rs:11`, `crates/engine/src/host.rs:56`); sing-box's tailscale 1.106.3 bounds it separately at 256 MiB (`control/controlclient/direct.go:1470`). |
| `tailscale::control::map::MIN_CLOCK_SKEW` | `time::Duration::minutes(1)` | B | sing-box's tailscale 1.106.3 `minClockDelta` (`ipn/ipnlocal/expiry.go:28`). |
| `tailscale::control::netmap::EXPIRY_EPOCH` | 1673373066 | B | sing-box's tailscale 1.106.3 `flagExpiredPeersEpoch` (`ipn/ipnlocal/expiry.go:23`). |
| `tailscale::control::GOODBYE_TIMEOUT` | 5 s | B | sing-box's tailscale 1.106.3 bounds an ephemeral node's logout at shutdown (`ipn/ipnlocal/local.go:1405`). |
| `tailscale::control::REQUEST_TIMEOUT` | 30 s | B | Analogue: sing-box's tailscale 1.106.3 bounds a `set-device-attr` request to 30 s (`control/controlclient/direct.go:1911`); Concord applies it to each control request a caller waits for and as the pause after a login that could not be saved. |
| `tailscale::control::register::MAX_ANSWER_BYTES` | 1 MiB | B | sing-box's tailscale 1.106.3 `decode` reads at most `1<<20` (`control/controlclient/direct.go:1450`). |
| `tailscale::control::sign_in::LINK_TIMEOUT` | `CONTROL_TIMEOUT` | O | The bound a host puts on one control call to a node, 30 s (`crates/common/src/mesh.rs:236`). |
| `tailscale::data::filter::FLOW_CAPACITY` | 512 | B | sing-box's tailscale 1.106.3 `lruMax` (`wgengine/filter/filter.go:109`). |
| `tailscale::data::queue::PLACES` | 1024 | B | sing-box's wireguard-go (`sagernet/wireguard-go 20261126003404`) `DefaultQueueOutboundSize` and `DefaultQueueInboundSize` = 1024 (`device/queueconstants_default.go:14-15`, `device/queueconstants_ios.go:15-16`). A frame that finds a place goes in whole, so the queue to the peers can pass it by one frame, at most 127 packets. |
| `tailscale::data::queue::PLACE_BYTES` | 1280 | B | sing-box's tailscale 1.106.3 TUN MTU, `safeTUNMTU` (`net/tstun/mtu.go:79`): one place per MTU of packet, which bounds the bytes of the queue from the peers too. |
| `tailscale::data::queue::BATCH` | 128 | B | sing-box's wireguard-go (`sagernet/wireguard-go 20261126003404`) `IdealBatchSize` (`conn/conn.go:20`). |
| `tailscale::dns::TTL` | 5 s | B | sing-box's tailscale 1.106.3 `defaultTTL` (`net/dns/resolver/tsdns.go:59`). |
| `tailscale::dns::NEGATIVE_TTL` | 10 s | B | sing-box's tailscale 1.106.3 `negativeTTL` (`net/dns/resolver/tsdns.go:69`). |
| `tailscale::dns::doh::IDLE` | 10 s | B | sing-box's tailscale 1.106.3 `dohIdleConnTimeout` (`net/dns/resolver/forwarder.go:94`). |
| `tailscale::dns::forward::DIAL_STEP` | 300 ms | B | sing-box's tailscale 1.106.3 `fallbackDelay` between the addresses of one host (`net/dnscache/dnscache.go:680`). |
| `tailscale::dns::forward::TCP_TIMEOUT` | 5 s | B | sing-box's tailscale 1.106.3 `tcpQueryTimeout` (`net/dns/resolver/forwarder.go:115`). |
| `tailscale::dns::forward::RCODE_HOLD` | 2 s | B | sing-box's tailscale 1.106.3 `rcodeHoldGrace = udpRaceTimeout` (`net/dns/resolver/forwarder.go:123`). |
| `tailscale::dns::forward::MAX_UDP_BYTES` | 4095 | B | sing-box's tailscale 1.106.3 `maxResponseBytes` (`net/dns/resolver/tsdns.go:51`). |
| `tailscale::peerapi::MAX_PEER_QUERIES` | 256 | B | sing-box's tailscale 1.106.3 `maxActiveQueries` (`net/dns/manager.go:60`), the bound on local queries, taken for peers' queries. |
| `tailscale::peerapi::PEER_DNS_TIMEOUT` | 5 s | B | sing-box's tailscale 1.106.3 `arbitraryTimeout` of a peer's DNS query (`ipn/ipnlocal/peerapi.go:905`). |
| `tailscale::peerapi::MAX_QUERY_BYTES` | 256 KiB | B | sing-box's tailscale 1.106.3 `maxQueryLen` (`ipn/ipnlocal/peerapi.go:952`). |
| `tailscale::lock::chain::MAX_SCAN` | 2000 | B | sing-box's tailscale 1.106.3 `maxScanIterations` and `maxSyncIter` (`tka/limits.go:21,27`). |
| `tailscale::lock::chain::MAX_SYNC_HEAD_WALK` | 1000 | B | sing-box's tailscale 1.106.3 `maxSyncHeadIntersectionIter` (`tka/limits.go:24`). |
| `tailscale::magic::RECEIVE_IDLE` | 60 s | C | sing-box's tailscale 1.106.3 keeps its receive buffers while the socket is open. Released here as long after the last packet as an idle relay connection is closed (`crates/tailscale/src/magic/relays.rs` (`IDLE`)); the next packet makes them again. |
| `tailscale::magic::path::PING_TIMEOUT` | 5 s | B | sing-box's tailscale 1.106.3 `DefaultPingTimeout` (`tsconst/ping.go:11`). |
| `tailscale::magic::derp::MAX_FRAME` | 1 MiB | B | sing-box's tailscale 1.106.3 refuses a longer DERP frame (`derp/derp_client.go:620`). |
| `tailscale::magic::derp::MAX_GREETING` | 1 KiB | B | sing-box's tailscale 1.106.3 `recvServerKey` reads a frame of at most `1<<10` (`derp/derp_client.go:182`). |
| `tailscale::magic::derp::MAX_HEALTH_TEXT` | 1 KiB | B | Analogue: sing-box's tailscale 1.106.3 `maxErrBodyBytes`, what it keeps of a relay's error text (`derp/derphttp/derphttp_client.go:369`). |
| `tailscale::magic::direct::BIND_RETRY` | 5 s | B | Analogue: sing-box's tailscale 1.106.3 `errRebindInterval`, the least time between rebinds after socket errors (`wgengine/magicsock/magicsock.go:1837`). |
| `tailscale::magic::direct::ECHO_TIMEOUT` | 5 s | B | sing-box's tailscale 1.106.3 bounds the ICMP ping of a WireGuard-only address (`wgengine/magicsock/endpoint.go:1498`). |
| `tailscale::magic::direct::MAPPED_LIFETIME` | 310 s | B | sing-box's tailscale 1.106.3 `endpointTrackerLifetime`, 5 min + 10 s (`wgengine/magicsock/endpoint_tracker.go:22`). |
| `tailscale::magic::direct::MAPPED_PORTS` | 6 | B | sing-box's tailscale 1.106.3 `endpointTrackerMaxPerAddr` (`wgengine/magicsock/endpoint_tracker.go:37`). |
| `tailscale::magic::direct::FRESH` | 27 s | B | sing-box's tailscale 1.106.3 `endpointsFreshEnoughDuration` (`wgengine/magicsock/magicsock.go:4358`). |
| `tailscale::magic::netcheck::REPORT_TIMEOUT` | 5 s | B | sing-box's tailscale 1.106.3 `ReportTimeout`, which `httpsProbeTimeout` takes (`net/netcheck/netcheck.go:61,74`). |
| `tailscale::magic::netcheck::STUN_TIMEOUT` | 3 s | B | sing-box's tailscale 1.106.3 `stunProbeTimeout` (`net/netcheck/netcheck.go:66`). |
| `tailscale::magic::netcheck::ACTIVE_RETRANSMIT` | 200 ms | B | sing-box's tailscale 1.106.3 `defaultActiveRetransmitTime` (`net/netcheck/netcheck.go:81`). |
| `tailscale::magic::netcheck::INITIAL_RETRANSMIT` | 100 ms | B | sing-box's tailscale 1.106.3 `defaultInitialRetransmitTime` (`net/netcheck/netcheck.go:87`). |
| `tailscale::magic::netcheck::RETRY_SPREAD` | 50 ms | B | sing-box's tailscale 1.106.3 extra delay per later try (`net/netcheck/netcheck.go:547`). |
| `tailscale::magic::netcheck::FULL_INTERVAL` | 300 s | B | sing-box's tailscale 1.106.3 `fullReportInterval` (`net/netcheck/netcheck.go:1388`). |
| `tailscale::magic::netcheck::ABSOLUTE_DIFF` | 10 ms | B | sing-box's tailscale 1.106.3 `preferredDERPAbsoluteDiff` (`net/netcheck/netcheck.go:1396`). |
| `tailscale::magic::netcheck::FRAME_TIME` | 8 s | B | sing-box's tailscale 1.106.3 `PreferredDERPFrameTime` (`net/netcheck/netcheck.go:1401`). |
| `tailscale::magic::netcheck::KEEPALIVE_TIMEOUT` | 120 s | B | sing-box's tailscale 1.106.3 `PreferredDERPKeepAliveTimeout`, twice `derp.KeepAlive` = 60 s (`net/netcheck/netcheck.go:1410`, `derp/derp.go:44`). |
| `tailscale::magic::netcheck::RESTUN_MIN` | 20 s | B | sing-box's tailscale 1.106.3 lower bound of the periodic re-STUN delay (`wgengine/magicsock/magicsock.go:954`). |
| `tailscale::magic::netcheck::RESTUN_MAX` | 26 s | B | sing-box's tailscale 1.106.3 upper bound of the periodic re-STUN delay (`wgengine/magicsock/magicsock.go:954`). |
| `tailscale::magic::netcheck::ACTIVE_FOR`, `tailscale::magic::path::SESSION_IDLE` | 45 s | B | sing-box's tailscale 1.106.3 `sessionActiveTimeout` (`wgengine/magicsock/magicsock.go:4329`). |
| `tailscale::magic::netcheck::ENOUGH_REGIONS` | 3 | B | sing-box's tailscale 1.106.3 `enoughRegions` (`net/netcheck/netcheck.go:292`). |
| `tailscale::magic::netcheck::INCREMENTAL_REGIONS` | 3 | B | sing-box's tailscale 1.106.3 `numIncrementalRegions` (`net/netcheck/netcheck.go:448`). |
| `tailscale::magic::netcheck::FASTEST_REGIONS` | 2 | B | sing-box's tailscale 1.106.3 `isFastestTwo` (`net/netcheck/netcheck.go:509`). |
| `tailscale::magic::netcheck::FASTEST_TRIES` | 2 | B | sing-box's tailscale 1.106.3 tries for the fastest two and the home (`net/netcheck/netcheck.go:512`). |
| `tailscale::magic::netcheck::HOME_TRIES` | 4 | B | sing-box's tailscale 1.106.3 tries for the home region (`net/netcheck/netcheck.go:529`). |
| `tailscale::magic::netcheck::INITIAL_TRIES` | 3 | B | sing-box's tailscale 1.106.3 tries per region in the first plan (`net/netcheck/netcheck.go:576`). |
| `tailscale::magic::path::HEARTBEAT` | 3 s | B | sing-box's tailscale 1.106.3 `heartbeatInterval` (`wgengine/magicsock/magicsock.go:4345`). |
| `tailscale::magic::path::TRUST` | 6500 ms | B | sing-box's tailscale 1.106.3 `trustUDPAddrDuration` (`wgengine/magicsock/magicsock.go:4349`). |
| `tailscale::magic::path::UPGRADE_INTERVAL` | 60 s | B | sing-box's tailscale 1.106.3 `upgradeUDPDirectInterval` (`wgengine/magicsock/magicsock.go:4333`). |
| `tailscale::magic::path::GOOD_ENOUGH` | 5 ms | B | sing-box's tailscale 1.106.3 `goodEnoughLatency` (`wgengine/magicsock/magicsock.go:4353`). |
| `tailscale::magic::path::PING_INTERVAL` | 5 s | B | sing-box's tailscale 1.106.3 `DefaultPingInterval` (`tsconst/ping.go:15`). |
| `tailscale::magic::path::WIREGUARD_ROUND` | 10 s | B | sing-box's tailscale 1.106.3 least time between full pings of a WireGuard-only peer (`wgengine/magicsock/endpoint.go:1478`). |
| `tailscale::magic::path::WIREGUARD_PICK_TRUST` | 1 s | B | sing-box's tailscale 1.106.3 trust of a WireGuard-only address picked before it is heard (`wgengine/magicsock/endpoint.go:707`). |
| `tailscale::magic::path::WIREGUARD_HEARD_TRUST` | 5 s | B | sing-box's tailscale 1.106.3 trust of a WireGuard-only address that was heard from (`wgengine/magicsock/endpoint.go:586`). |
| `tailscale::magic::path::MAX_CANDIDATES` | 100 | B | Analogue: sing-box's tailscale 1.106.3 cleans up a peer's endpoints once they exceed 100 (`wgengine/magicsock/endpoint.go:1863`); Concord holds the list to it. |
| `tailscale::magic::path::MAX_SENT` | 200 | B | Analogue: sing-box's tailscale 1.106.3 keeps each ping in `sentPing` until its timeout, without a cap (`wgengine/magicsock/endpoint.go:97,1414`). Its timeout equals the ping interval (`tsconst/ping.go:11,15`), so twice `MAX_CANDIDATES` holds one ping a candidate and one round a user asked for. |
| `tailscale::magic::path::LOOPBACK_POINTS` | 50 | B | sing-box's tailscale 1.106.3 `betterAddr` preference for loopback (`wgengine/magicsock/endpoint.go:2137`). |
| `tailscale::magic::path::LINK_LOCAL_POINTS` | 30 | B | sing-box's tailscale 1.106.3 `betterAddr` preference for link-local (`wgengine/magicsock/endpoint.go:2139`). |
| `tailscale::magic::path::PRIVATE_POINTS` | 20 | B | sing-box's tailscale 1.106.3 `betterAddr` preference for a private address (`wgengine/magicsock/endpoint.go:2141`). |
| `tailscale::magic::path::V6_POINTS` | 10 | B | sing-box's tailscale 1.106.3 `betterAddr` preference for IPv6 (`wgengine/magicsock/endpoint.go:2154`). |
| `tailscale::magic::path::STICKY_POINTS` | 1 | B | sing-box's tailscale 1.106.3 `betterAddr` keeps the path for a gain of at most 1 point (`wgengine/magicsock/endpoint.go:2168`). |
| `tailscale::magic::portmap::ANSWER_TIMEOUT` | 250 ms | B | sing-box's tailscale 1.106.3 `portMapServiceTimeout` (`net/portmapper/portmapper.go:106`). |
| `tailscale::magic::portmap::TRUSTED_FOR` | 600 s | B | sing-box's tailscale 1.106.3 `trustServiceStillAvailableDuration` (`net/portmapper/portmapper.go:110`). |
| `tailscale::magic::portmap::MAP_TIMEOUT` | 5 s | B | sing-box's tailscale 1.106.3 bounds the making of a mapping (`net/portmapper/portmapper.go:510`). |
| `tailscale::magic::portmap::WITHDRAW_TIMEOUT` | 5 s | B | sing-box's tailscale 1.106.3 bounds the deletion of a UPnP mapping (`net/portmapper/upnp.go:163`). |
| `tailscale::magic::portmap::LIFETIME` | 7200 | B | sing-box's tailscale 1.106.3 `pmpMapLifetimeSec` and `pcpMapLifetimeSec` (`net/portmapper/portmapper.go:814`, `net/portmapper/pcp.go:30`). |
| `tailscale::magic::portmap::MAX_OFFERS` | 11 | B | sing-box's tailscale 1.106.3 takes no more discovery answers once it has over 10 (`net/portmapper/portmapper.go:1091`). |
| `tailscale::magic::portmap::MAX_PACKET_BYTES` | 1500 | B | sing-box's tailscale 1.106.3 receive buffer (`net/portmapper/portmapper.go:730,1047`). |
| `tailscale::magic::portmap::upnp::DESCRIPTION_TIMEOUT` | 3 s | B | sing-box's tailscale 1.106.3 bounds the reading of a device description (`net/portmapper/upnp.go:334`). |
| `tailscale::magic::portmap::upnp::MAX_HOPS` | 10 | B | Go 1.27.3 `net/http` stops after 10 requests (`net/http/client.go:846`), which sing-box's tailscale 1.106.3 leaves as it is. |
| `tailscale::magic::portmap::upnp::MAX_BODY_BYTES` | 1 MiB | C | sing-box's tailscale 1.106.3 reads an answer without a cap (`net/portmapper/upnp.go:334`). A description lists a few services and is some KiB; the cap only keeps a router from filling the memory of a phone's extension. |
| `tailscale::magic::portmap::upnp::FIRST_OPEN_PORT` | 1024 | B | sing-box's tailscale 1.106.3 asks for no external port below it (`net/portmapper/upnp.go:257`). |
| `tailscale::magic::relay::CONNECT_TIMEOUT` | 10 s | B | sing-box's tailscale 1.106.3 `derphttp` connect timeout (`derp/derphttp/derphttp_client.go:419`). |
| `tailscale::magic::relay::DIAL_TIMEOUT` | 1500 ms | B | sing-box's tailscale 1.106.3 `dialNodeTimeout` (`derp/derphttp/derphttp_client.go:836`). |
| `tailscale::magic::relay::V6_HEAD_START` | 200 ms | B | sing-box's tailscale 1.106.3 holds the IPv4 dial back while IPv6 works (`derp/derphttp/derphttp_client.go:888`). |
| `tailscale::magic::relay::IDLE_TIMEOUT` | 120 s | B | sing-box's tailscale 1.106.3 `derp.Client.Recv` read deadline (`derp/derp_client.go:587`). |
| `tailscale::magic::relay::MAX_WAITING` | 32 | B | sing-box's tailscale 1.106.3 `derpWriteQueueDepth` (`wgengine/magicsock/derp.go:328`). Concord's one channel from all relays takes the same depth, where magicsock's `derpRecvCh` holds 1 (`wgengine/magicsock/magicsock.go:612`). |
| `tailscale::magic::relay::BACKOFF_STEP` | 10 ms | B | sing-box's tailscale 1.106.3 `defaultInitialBackoff` (`util/backoff/backoff.go:39`). |
| `tailscale::magic::relay::BACKOFF_CAP` | 5 s | B | sing-box's tailscale 1.106.3 backoff cap of a DERP reader (`wgengine/magicsock/derp.go:557`). |
| `tailscale::magic::relays::IDLE` | 60 s | B | sing-box's tailscale 1.106.3 `derpInactiveCleanupTime` (`wgengine/magicsock/derp.go:1079`). |
| `tailscale::magic::socket::PER_V6_SUBNET` | 2 | B | sing-box's tailscale 1.106.3 takes at most two IPv6 addresses of one subnet (`net/netmon/state.go:123`). |
| `tailscale::control::tailnet_lock::MAX_ANSWER_BYTES` | 16 MiB | C | sing-box's tailscale 1.106.3 takes 512 MiB (`ipn/ipnlocal/tailnet-lock.go:59`), more than a phone's extension may hold. A chain is refused past `lock::chain::MAX_SCAN` = 2000 entries, and this leaves 8 KiB for each, where an entry adding a key is at most 512 bytes of metadata and a few keys and signatures. |
| `tailscale::magic::direct::RESULTS`, `tailscale::node::COMMANDS` | 1 | C | A sender that finds no room waits, and it is a task or a call with nothing else to do (`crates/tailscale/src/magic/direct.rs` (`Direct`), `crates/tailscale/src/node.rs` (`Node`)); a longer queue would only hold more behind the reader. |
| `tailscale::node::LEAVE_TIMEOUT` | 8 s | C | Longer than `control::GOODBYE_TIMEOUT` = 5 s, which bounds the logout inside it, and shorter than `mesh::STOP_TIMEOUT` = 10 s, after which the mesh waits no more (`crates/tailscale/src/control/mod.rs` (`GOODBYE_TIMEOUT`)); the write of the state stands between. |
