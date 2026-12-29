## Tunables

| Item | Value | Basis | Citation or derivation |
|---|---|---|---|
| `mesh::service::START_TIMEOUT` | 30 s | B | Analogue: mihomo `3f27ef39` bounds applying the node's preferences by context.WithTimeout 30 s (`adapter/outbound/tailscale.go:194`) and a dial's wait for the node only by the dial's own context (`:261-270`); Concord bounds that wait by the same 30 s as well. |
| `mesh::receipts::STOP_TIMEOUT` | 10 s | B | Analogue: sing-box bounds fatal service stop by `FatalStopTimeout` = 10 s (`824dbcf` `constant/timeout.go:18`, `cmd/sing-box/cmd_run.go:226`); Concord bounds per-directory node stop receipts and `Mesh::drained()` by the same 10 s. |
| `mesh::launch::SWAP_GRACE` | 5 s | B | Analogue: shared teardown deadline for a replaced Tailscale userspace stack to stop its outbound send task (aborting it on timeout) and return exclusive `DirectRx` ownership from its inbound driver before terminating the node for retry. sing-box bounds a service's close by `StopTimeout` = 5 s (`824dbcf` `constant/timeout.go:17`, `adapter/lifecycle.go:104`); same value. |
| `mesh::tunnel::DNS_TIMEOUT` | 5 s | B | mihomo DefaultDNSTimeout = time.Second * 5 (`component/resolver/resolver.go:38`) bounds its query through the node (`dns/tailscale.go:55`) as any DNS request, and the lookups its LookupHook makes of control and DERP hosts (`adapter/outbound/tailscale.go:181-186`); same value. |
| `mesh::tunnel::BATCH` | 128 | B | sing-box `824dbcf` pins `wireguard-go 5825d8004736` `conn/conn.go:19` IdealBatchSize = 128, the packets its device takes from a TUN at a time; same value. |
| `mesh::tailnet::env::OPEN_TIMEOUT` | 5 s | B | mihomo DefaultTCPTimeout = 5 * time.Second (`component/dialer/dialer.go:22`), for each address of a control or relay host and for a connection into the tailnet; same value. |
| `mesh::tailnet::env::PING_WAIT` | 5 s | B | sing-box's tailscale 1.106.3 `pingTimeoutDuration` (`wgengine/magicsock/magicsock.go:4365`), here for the echo that measures an exit node speaking WireGuard alone; same value. |
