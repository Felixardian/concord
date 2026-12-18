# Changelog

## Unreleased

### Features

- TUN `auto-redirect` works on Linux hosts without nftables, using iptables, and accepts the TUN in OpenWrt's fw4 and
  in Docker's forward chain.
- `probe.outboundIp` can keep an earlier answer: a host sends the answer's `route` back as `reuse`, and while the
  target still takes the same route the core answers `reused` without asking the address source again, for up to 30 minutes.

### Fixes

- Delay checks that finish after a network change no longer replace results measured on the new network.
- A download that fails while writing to disk closes its file before reporting the error.
- TUN `auto-redirect` starts on Linux 5.10, which refuses the nftables table owner flag.

## 0.1.0

### Features

- First release. The [README](README.md) describes what Concord does, the platforms it runs on and how to download
  and verify it.
