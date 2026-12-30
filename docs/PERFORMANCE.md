# Performance Notes & Optimization Roadmap

Measured on **Apple M5** (10 cores, 16 GB RAM, macOS `arm64`, `kqueue`), `wrk 4.2.0 --latency`
(1s warmup + 4s measured, zero socket or non-2xx errors). All 5 contenders served identical
endpoints (`/plain`, `/json`, `/users/:uid/posts/:pid`, `POST /echo` 1 KiB, `/big` 64 KiB,
`/static/1m.bin` 1 MiB from disk) with full release optimizations.

## 5-Language Shootout (1 Server Thread, `wrk -t2`)

Single-core runs isolate actual server efficiency (at 4 threads on macOS loopback `lo0`, all 5
contenders hit the same ~185k–189k req/s kernel loopback lock ceiling).

| Contender | Build | Binary | RSS (`plain`) | RSS (`static`, c=32) |
|---|---|---:|---:|---:|
| Pure C | `clang 21 -O3`, custom `kqueue` + `writev` | 50 KB | 1.7 MB | 34.7 MB |
| **`odin-http` v2** | `odin dev-2026-12 -o:speed` | **505 KB** | **3.4 MB** | **10.7 MB** |
| Blood | `blood 0.0.20 --release --opt=3 --lto=thin` (`pkg/http`) | 715 KB | 2.2 MB | 36.9 MB |
| Rust | `rustc 1.99.1`, `axum 0.8` + `tokio 1.55` + `hyper 1.13` (`lto=thin`) | 1.3 MB | 4.4 MB | 67.4 MB |
| Go | `go 1.27.5`, stdlib `net/http` | 8.0 MB | 16.6 MB | 17.4 MB |

| Workload | Pure C | Blood | Rust | **`odin-http` v2** | Go |
|---|---:|---:|---:|---:|---:|
| `plain` (c=64) | 274k (`p99 444µs`) | **285k** (`p99 438µs`) | 237k (`p99 425µs`) | 152k (`p99 685µs`) | 186k (`p99 631µs`) |
| `json` (c=64) | 275k (`p99 444µs`) | **289k** (`p99 418µs`) | 249k (`p99 290µs`) | 160k (`p99 641µs`) | 189k (`p99 616µs`) |
| `route` (c=64) | 271k (`p99 450µs`) | **288k** (`p99 421µs`) | 240k (`p99 314µs`) | **220k** (`p99 523µs`) | 183k (`p99 634µs`) |
| `echo` 1 KiB (c=64) | 265k (`p99 460µs`) | **282k** (`p99 429µs`) | 232k (`p99 294µs`) | 178k (`p99 667µs`) | 168k (`p99 701µs`) |
| `big` 64 KiB (c=64) | **169k** (`10.35 GB/s`) | 134k (`8.16 GB/s`) | 158k (`9.67 GB/s`) | 116k (`7.11 GB/s`) | 97k (`5.95 GB/s`) |
| `static` 1 MiB (c=32) | 11.5k (`11.23 GB/s`) | 10.0k (`9.77 GB/s`) | 11.4k (`11.16 GB/s`) | 9.7k (`9.44 GB/s`) | **17.9k** (`17.50 GB/s`) |
| `c256` (`/plain`, c=256) | 285k (`p50 0.89ms`) | **305k** (`p50 836µs`) | 251k (`p50 1.03ms`) | 189k (`p50 1.13ms`) | 182k (`p50 1.36ms`) |

### Key observations
- `odin-http` v2 beats Go `net/http` on parameterized routing (+20%), POST echo, 64 KiB responses (+20%), and 256-conn concurrency, with **5× lower RSS** and a **16× smaller binary**.
- `odin-http/static` has the **lowest RSS of all 5 servers** on 1 MiB static files (`10.7 MB` vs Rust `67.4 MB` and Blood `36.9 MB`) because it streams bounded 256 KiB chunks instead of loading files into memory.
- Go's `static` throughput (`17.50 GB/s`) comes from `http.ServeFile` calling macOS's zero-copy `sendfile(2)`.

---

## Profiler Breakdown (`sample` on `bench_odin /plain`, 2,649 samples)

| Hotspot | Samples | Share | Cause |
|---|---:|---:|---|
| `__recvmsg` (`core:nbio` `recv_exec`) | 1,141 | **43.1%** | `impl_posix.odin:877` loops `recv_exec` when `n < total` even with `all = false`, plus speculative read on idle keep-alive |
| `__sendmsg` (`core:nbio` `send_exec`) | 564 | **21.3%** | `msghdr` + 2-iovec `sendmsg` on every tiny response |
| `kevent` (`core:nbio` `__tick`) | 474 | **17.9%** | `EV_ONESHOT` re-arms `EVFILT_READ` on every single keep-alive request |
| **All `core:nbio` syscalls** | **2,179** | **82.3%** | **5 syscalls/req on macOS `kqueue` vs 2 (`read` + `writev`) in C/Blood** |
| `server::scan_lines` / `scanner_scan` | 90 | 3.4% | Line-by-line callback scanning per header |
| `http::headers_*` / `map[string]string` | ~55 | 2.1% | Fresh hash map allocation + hashing for `req.headers` and `res.headers` each request |
| `virtual.Arena` / `memset` / `_resize_dynamic_array` | ~45 | 1.7% | Re-allocating & zeroing `r._heading` and maps every request in `clean_request_loop` |
| Everything else in `odin-http` | ~280 | 10.5% | Request/URL/Host validation, routing, response framing |

> **Linux note:** `core:nbio`'s Linux `io_uring` backend (`impl_linux.odin`) does **not** run `impl_posix.odin`'s double-`recvmsg` loop or `EV_ONESHOT` re-arming. Benchmark on Linux `io_uring` before optimizing POSIX `kqueue` if Linux is the sole production target.

---

## Next Optimization Roadmap (Ordered by Expected Gain)

1. **Persistent `kqueue` reactor / direct non-blocking I/O fast path on macOS/BSD (+70–90% on macOS):**
   - Keep `EVFILT_READ` persistently registered once on `accept()`, call `posix.read` once per wakeup, and attempt inline `posix.write`/`writev` before ever registering `EVFILT_WRITE`.
   - Cuts macOS syscalls per keep-alive request from **5 → 2**, putting `odin-http` in the **280k–310k req/s** class alongside C and Blood.
2. **Zero-alloc request hot path (+20–30% on both Linux `io_uring` and macOS):**
   - **Single-pass head parser:** Scan once for `\r\n\r\n` and parse request line + headers in a tight loop instead of bouncing through `bufio.scan_lines` callbacks.
   - **Inline small headers + cached flags:** Store the first ~16 headers in a small inline array/slice on `Headers` (overflowing to a map only when needed) and cache `Host`/`Connection`/`Content-Length`/`Transfer-Encoding`/`Expect` during head parse.
   - **Reuse `r._heading` across keep-alive requests:** Keep the heading buffer capacity on `Connection` instead of zeroing/reallocating it in `clean_request_loop`.
   - **Coalesce heading + small body (`<= 4 KiB`):** Append tiny bodies directly onto `r._heading` for a single contiguous `write()`.
3. **Zero-copy `sendfile(2)` for plain-HTTP static files:**
   - Fast-path `respond_file_handle` when `conn.tls == nil` using `sendfile(2)` on macOS/Linux, pushing static throughput from ~9.4 GB/s toward ~17+ GB/s while keeping ~11 MB RSS.
