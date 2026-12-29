## Tunables

| Item | Value | Basis | Citation or derivation |
|---|---|---|---|
| `net::dial::FALLBACK_AFTER` | 300 ms | B | mihomo dualStackFallbackTimeout = 300 * time.Millisecond (`component/dialer/dialer.go:24`), the head start of the preferred family; same value. |
| `net::relay::ATTACHED_REPORT` | 1 s | B | mihomo's statistic manager samples traffic once a second (`tunnel/statistic/manager.go:116`); a report more often than the consumer's sample adds nothing. Same period. |
| `net::relay::TCP_BATCH_BUFFERS` | 8 | C | Linux UIO_FASTIOV = 8 (`include/uapi/linux/uio.h`, read as NDK sysroot `usr/include/linux/uio.h:26`): sendmsg/writev keep up to 8 imported iovecs on the stack, so 8 owned reads per write avoid a per-call iovec allocation. |
| `net::relay::gather::AFTER` | 512000 | B | sing `de294b3b5cc2` (sing-box `v1.15.0-alpha.17`) `DefaultIncreaseBufferAfter = 512 * 1000` (`common/bufio/copy.go:18`), the bytes one direction copies before `common/bufio/copy_direct.go:54` turns to vectorised reads and writes; same value. |
| `net::relay::gather::BUFFERS` | 16 | B | The same batch as sing `de294b3b5cc2`, in the pool's own buffers: sing reads into 8 (`DefaultBatchSize`, `common/bufio/copy.go:19`) of 65,535 bytes (`common/network/direct.go:59`), 524,280 bytes a call; 16 of `common::stream_buffer::COPY_BUFFER_SIZE` are 524,288. Larger buffers would double what the pool keeps, whose limits count buffers. |
| `net::file_server::reply::CHUNK` | 32 KiB | B | Go's `http.FileServer` sends a file with `io.CopyN` (metacubex/http v0.1.8 `fs.go:418`, the net/http backport mihomo's `masquerade: file://` and `external-ui` serve with), whose `io.Copy` buffer is 32 KiB (Go 1.27.3 `io/io.go:418`); same value. |
| `net::file_server::content_type::SNIFF_LEN` | 512 | B | Go's `serveContent` sniffs the first `sniffLen` = 512 bytes of a file without a known extension (metacubex/http v0.1.8, which mihomo serves its masquerade and `external-ui` with: `sniff.go:13`, read at `fs.go:280`); same value. |
