# Hardening work list

This file is the working checklist. Finding IDs (S/F/C) refer to [REPORT.md](REPORT.md); new work items have their own IDs (T = tests, P = performance, W = WebSocket, A = API).

**Definition of done for every item:**
- A regression test exists that failed before the fix and passes after.
- The full suite is green under the default build and under `-sanitize:address`.
- The item is ticked here with the commit that fixed it.

## Phase 0: Test infrastructure

- [x] **T1** `tests/server`: black-box harness that starts a real server on an ephemeral port and talks raw bytes. (5e1e7e4)
- [x] **T2** Unit tests for every parser: request line, version, header line, Content-Length, chunk size, Transfer-Encoding list, Connection list, cookies, dates, URL / percent-decoding, MIME lookup. (b10286d)
- [x] **T3** Fuzz drivers for the parsers (random + mutational from a seed corpus) with invariants: no panic, bounded allocation, round-trip where applicable. Run in CI for a fixed time budget. (cf81da8)
- [x] **T4** Pipelining / keep-alive tests: N requests on one connection with mixed bodies, verify exact response framing. (8625991)
- [x] **T5** Concurrency tests: many connections across threads, shutdown under load, no leaks (tracking allocator) and clean ASan.
  - `tests/server/stress_test.odin`: mixed HTTP (keep-alive, pipelining, chunked uploads, aborts mid-head/body, RSTs, unread responses, half-closes, garbage), WebSockets with cross-thread broadcasts and closes, shutdown under load. Off by default; `scripts/test-linux.sh --stress N [--asan]` (container capped at 2 CPUs / 2 GiB, per-step time and log limits).
  - All suites run with `ODIN_TEST_FAIL_ON_BAD_MEMORY`: leaks fail the test.
  - `Quarantine` allocator in the harness (zeroes freed memory, never reuses it) turns use-after-free into immediate failures; ASan can't see Odin heap frees.
  - `scripts/test-linux.sh --hunt [RUNS]`: repeat the stress tests until one fails or hangs, with a gdb thread dump on hangs.
- [x] **T6** Client test harness: crafted-response server (status, framing, TLS with a local CA, truncation, slow responses). (`canned_start` in `tests/server/client_test.odin`; TLS with Caddy's local CA in `scripts/interop.sh`.)
- [x] **T7** Interop: real curl / Python clients against the server; real servers against the client; Caddy in front of the server (docker) for the pooled-connection cases.
  - `scripts/interop.sh`: `tests/interop/server` with curl 8.5, Python's http.client and websockets 10.4, directly and through Caddy 2.11.6 (TLS with its internal CA, HTTP/2 to clients). 36 tests: keep-alive with mixed requests, chunked uploads, `Expect: 100-continue`, 10 MiB bodies, 413 from headers alone, chunked responses, files and ranges, HTTP/1.0, curl connection reuse, 64 concurrent clients, aborted downloads, pooled connections closed by the server's idle timeout, HTTP/2 with 40 parallel streams, WebSocket echo (compressed and not, 5 MiB messages, 2000 pipelined messages, origin check), and spoofed `X-Forwarded-For` against the rate limiter. The server must stay up and shut down cleanly afterwards.
  - Found: concurrent POSTs through Caddy failed about 1 in 50 ("aborting with incomplete response ... use of closed network connection"), with Ubuntu's Caddy 2.6.2 and with 2.11.6. Not the server: the server never closes these connections, and the failures go away with Caddy's `enable_full_duplex` or `request_buffers`. Go's HTTP/1 server drains and closes the request body when the response starts, and the proxy's last read of the request body (looking for EOF) then fails, which tears down the upstream connection mid-response. A fast upstream makes the window reachable. With `request_buffers` the body is wrapped in an `io.MultiReader`, which doesn't read again after EOF. The README's Caddy section recommends `request_buffers`.
  - Real servers against the clients: the WebSocket client passes Autobahn's fuzzingserver (W8); both clients run against Caddy over TLS (`tests/interop/client`).
- [x] **T8** CI: run all of the above on Linux, macOS and Windows; drop the non-compiling examples or fix them (S23). (4336bc3)
  - The GitHub Actions workflow was removed on 2026-10-03 (this copy is macOS/Linux only). Replaced by `scripts/test.sh [--asan]` (macOS/Linux) and `scripts/test-linux.sh [--asan]` (Linux arm64 in docker, io_uring). x86-64 Linux can't be tested on Apple silicon: Rosetta has no io_uring. Running the server in docker needs a seccomp profile that allows io_uring.

## Phase 1: Server crashes and framing (critical / high)

- [x] **S1** Trailers: parse into a separate `req.trailers` map with its own size limit (S13); never touch read-only headers. (5e1e7e4)
- [x] **S2** Chunk terminator: a missing CRLF after chunk data is a framing error → 400 + close, never an assert. (5e1e7e4)
- [x] **S3, S10** Strict `1*DIGIT` Content-Length parser with overflow check, validated at header time (not lazily in `body`). Same strictness for hex chunk sizes (no sign, prefix, `_`, overflow). (5e1e7e4)
- [x] **S4** HEAD: send heading only, keep Content-Length of the would-be body; don't read files for HEAD. (5e1e7e4)
- [x] **S6, S22** `Expect: 100-continue`: send `100 Continue` as an interim response *only when the handler starts reading the body*, then continue with the same request. Case-insensitive; ignore for HTTP/1.0. (5e1e7e4)
- [x] **S8** Transfer-Encoding: parse as a case-insensitive coding list; last coding must be exactly `chunked`; `chunked` only once; unknown codings → 501 + close. (5e1e7e4)
- [x] **S9** TE + CL present → process as chunked, drop CL, force `Connection: close` after the response. (5e1e7e4)
- [x] **S11** Header names must be RFC 9110 `token`; values must be `field-content` (no NUL, CR, LF, other CTLs except HTAB). Trim only SP/HTAB. (5e1e7e4)
- [x] **S12** Request line: exact `method SP request-target SP HTTP/DIGIT.DIGIT`; target must be non-empty, without CTL/SP/DEL; method a valid token (unknown → 501). (5e1e7e4)
- [x] **S16** `Connection` parsed as a case-insensitive token list. (5e1e7e4)
- [x] **S21** Header limit counts raw bytes incl. CRLF; cap header count; duplicate header combining in linear time. (5e1e7e4 / 8625991)

## Phase 2: Timeouts, limits, robustness

- [x] **S5** Timeouts in `Server_Opts`, all enforced with nbio per-op timeouts: (4336bc3)
  - `header_timeout`: whole request head.
  - `body_read_timeout`: per read.
  - `idle_timeout`: keep-alive wait for the next request.
  - `write_timeout`.

  Sensible non-zero defaults.
- [x] **S7** `max_body_size` in `Server_Opts` with a finite default (e.g. 8 MiB); per-call `max_length` can lower it, not raise it beyond the server cap unless explicitly allowed. (5e1e7e4)
- [x] **S14** Accept errors: retry transient ones (`Aborted`, `Interrupted`, `Would_Block`), back off on resource exhaustion, log and keep running otherwise. Never panic on network input. (4336bc3)
- [x] **S15** Response headers and cookies: reject (assert in debug, drop + log in release) names that aren't tokens and values containing CR/LF/NUL/CTLs. No silent "escaping". (4336bc3)
- [x] **S17** Signal handling: async-signal-safe (set an atomic flag + wake the loops), no thread-local access. (4336bc3)
- [x] **S18** Per-thread cached Date (each loop updates its own once per second). (4336bc3)
- [x] **S19** Shutdown: no busy loop; optional deadline after which active connections are force-closed. (4336bc3)
- [x] **S20** `max_connections` per server; accept pauses at the cap and resumes on close. (4336bc3)
- [x] **A1** Replace remaining `assert`s on input-dependent paths with errors. Audit every `#no_bounds_check`. (4336bc3)

## Phase 3: Static files, routing, cookies

- [x] **F1** Zero-length / non-regular files: Content-Length 0 without reading; 404 for non-regular files (dirs, FIFOs, devices). (c44734d)
- [x] **F2, F9, F12** `respond_dir`: (c44734d)
  - Component-wise prefix match.
  - Decode → clean → verify the result stays under the root.
  - Reject NUL/CTL.
  - Handle absolute targets.
  - Optional symlink policy.
- [x] **F3** Errors after the heading is written force `Connection: close`; short reads are errors. (c44734d)
- [x] **F5** Stream files (`nbio.sendfile` where available, bounded chunked reads otherwise); support `Range`/`If-Modified-Since`/`ETag` (P-phase). (c44734d)
- [x] **F4** Router: add a segment-based router (`/users/:id/edit`, `*rest`) as the default; keep Lua patterns opt-in with a max routed-path length and a documented `[^/]*` idiom. (b10286d)
- [x] **F8** Reject position captures `()` in `route_add`; bounds-check captures. (b10286d)
- [x] **F10** Proper origin-form / absolute-form target parsing, percent-decoding of path segments after routing, fragment stripping. (b10286d)
- [x] **F6, F14** Cookies: validate name (token) / value (cookie-octet) / domain / path on write; first-wins + tolerant parsing on read; ignore unknown attributes. (b10286d)
- [x] **F7, F13** Rate limiter: bounded table, IPv6 keyed by /64, exact limit, atomic sweep, Retry-After ≥ 1. (b10286d)
- [x] **F11** Invalid UTF-8 path → 400 once, not an error log per route. (b10286d)
- [x] **F15** MIME: case-insensitive, add common types, `charset=utf-8` for text, optional `X-Content-Type-Options: nosniff`. (c44734d)

## Phase 4: WebSockets (RFC 6455)

- [x] **W1** Upgrade API: inside a handler, `websocket.upgrade(req, res, opts, callbacks)` validates the handshake, sends 101, and takes the connection out of the HTTP loop. (2ca5a6f)
  - Validation: GET, `Upgrade: websocket`, `Connection: upgrade` token, `Sec-WebSocket-Version: 13`, 16-byte base64 key.
  - Origin check hook and subprotocol negotiation.
- [x] **W2** Frame codec (sans-I/O): (2ca5a6f)
  - FIN/RSV/opcode/length/mask parsing.
  - Reject unmasked client frames, non-zero RSV without extension, reserved opcodes, fragmented or >125-byte control frames, non-minimal lengths and 64-bit lengths with the MSB set.
- [x] **W3** Message assembly: fragmentation, interleaved control frames, incremental UTF-8 validation for text (fail fast), `max_message_size` and `max_frame_size`. (2ca5a6f)
- [x] **W4** Close handshake: status code validation, close-reason UTF-8, timeouts for the peer's close, TCP close ordering. (2ca5a6f)
- [x] **W5** Ping/pong: auto-pong, optional keepalive pings with a dead-peer timeout; idle timeout. (2ca5a6f)
- [x] **W6** Send path: bounded per-connection send queue with backpressure signal (`send` returns a full/queued status), zero-copy writes where possible, broadcast helper across threads (`nbio.exec` onto the owning loop).
  - `bench/ws` / `bench/ws.sh` (Linux container, one server thread, one load thread). Changes, 2026-10-03:
    - Queued frames go out in one vectored send (up to 64): echo-32 491k -> 1.87M msg/s (p50 2.1 -> 0.56ms), echo-4k 405k -> 650k msg/s.
    - Keepalive: one timer per connection instead of a timeout on every read (that cost ~5.5% on echo-4k).
    - `broadcast`: one mailbox entry and one copy per event loop, and one shared encoded frame for the uncompressed server connections on it (~30% less server CPU per message for 4KiB to 1000 subscribers). Fixes silent drops: a busy loop dropped everything past `MAILBOX_LIMIT` counted per handle (655/1000 of a 100KiB broadcast; `ws_broadcast_large_fanout`).
    - Compression defaults to zlib level 1 (echoz-4k 70k -> 110k msg/s vs level 6).
  - Not done: a per-connection frame allocation (and copy) remains for every send; zero-copy sends would need an ownership-taking API.
- [x] **W7** Client side (`websocket.dial`) over the hardened client, with masking from a CSPRNG.
  - Built on nbio directly (the HTTP client is blocking and not hardened yet), sharing the connection code with the server (`conn.odin`). `ws://` only at first; `wss://` since W12. Masks from `crypto.rand_bytes` in batches; the client waits for the server to close TCP after the close handshake (RFC 6455 7.1.1). Tests: `ws_client_echo` (quarantine allocator), `ws_client_handshake_failures`, compressed client sessions in `stress_websocket`.
- [x] **W8** Autobahn TestSuite (fuzzingclient against our server, fuzzingserver against our client) in docker: 100% pass on cases 1-11 (non-compression), informational cases reviewed.
  - Server side done: `tests/autobahn/run.sh`. 296 OK, 0 failed; 6.4.3/6.4.4 NON-STRICT (invalid UTF-8 is detected once the whole frame has arrived, not mid-frame); 7.1.6/7.13.x informational. Case 9 (performance) shows nothing slow. Fixed 2.10 (pongs were sent in reverse order). Client side: `tests/autobahn/run-client.sh`.
  - 2026-10-03, with compression: server 517/517 and client 517/517 (512 OK, 2 NON-STRICT, 3 informational, 0 failed on both sides).
- [x] **W9** `permessage-deflate` (RFC 7692) via `vendor:zlib`, with decompression-bomb limits; Autobahn 12-13.
  - Opt-in (`Opts.compression`, ~300KiB zlib state per connection). Offers asking for an 8-bit window are declined (zlib can't compress with 256 bytes). Decompression is capped at `max_message_size` (1009) and text is validated while it's decompressed. Messages under 32 bytes go uncompressed. Tests: negotiation unit tests, `ws_compression_bomb`.

## Found by the stress tests (2026-10-03)

- [x] **W10** Use-after-free: a WebSocket connection could be finalized (freed) inside frame processing, e.g. when the peer's close frame completed a close we started, or on a protocol error after our close was queued, and then used again by `process`/`on_recv`. Symptoms, depending on what reused the memory: an endless loop on the event loop thread (its connections starve), an `nbio` assertion (recv with an empty buffer) or nothing. Fix: connections are marked busy while an I/O completion runs and only finalized when it returns. Test: `ws_close_handshakes_dont_use_freed_conn` (quarantine allocator).
- [x] **W11** Cross-thread `send`/`close`/`broadcast` queued one `nbio` operation per message on the target loop: a busy or stalled loop filled its queue and the sending thread spun forever (logging every iteration, 11 GB in 5 minutes); after a server shutdown it targeted event loops that no longer exist. Fix: one mailbox per loop, at most one queued wake-up, closed with the loop's last connection (sends are dropped after that), capped at `MAILBOX_LIMIT`.
- [x] **W12** `wss://` in the client: TLS through the system OpenSSL over memory BIOs, nbio moving the ciphertext (`websocket/tls.odin`, one in-order ciphertext writer per connection). Verification can't be turned off: the chain against the system trust store (or `Dial_Opts.tls_ca_file`), the host name (`SSL_set1_host`) or IP address (`X509_VERIFY_PARAM_set1_ip_asc`, no SNI for addresses), TLS 1.2 minimum. Tested against Caddy in `scripts/interop.sh` (`tests/interop/client`): compressed and uncompressed echo up to 5 MiB, 2000 pipelined messages, 50 concurrent connections, an IP-address certificate, and refusals for an untrusted CA and for a valid certificate for another host name (mutation-checked: without the host name check that test fails). `ws_client_handshake_failures` covers wss:// to a non-TLS server and an unloadable CA file.
- [x] **S24** Shutdown abandoned connections (handler never responded) without closing their sockets: one leaked file descriptor each.
- [x] **S25** `listen` logged event loop errors as `%!(BAD ENUM VALUE=1)`; it logs the OS error number now, with an io_uring hint on Linux.
- [x] **T9** The server test suite hung forever when the server could not start (e.g. io_uring blocked in docker).
- Note: `core:net`'s `set_option(.Linger)` passes a `timeval` where the OS expects a `struct linger`; the stress client sets `SO_LINGER` through `core:sys/posix`.

## Phase 5: Client

The client was rewritten on nbio (`client/`): `request_async` on the calling thread's event loop (usable in handlers), `request`/`get` blocking on a thread of their own. Strictly sequential per request (connect or take a pooled connection, TLS, write, read), so at most one operation is in flight and cleanup happens in one place (`finish`).

- [x] **C1, C7** TLS:
  - Verify peer (`SSL_VERIFY_PEER`), default CA paths, hostname/IP check, SNI without the port.
  - TLS ≥ 1.2, shared `SSL_CTX`.
  - ~~Explicit `insecure_skip_verify` opt-out.~~ Deliberately not offered (like `wss://`); `Opts.tls_ca_file` covers private CAs. The setup is shared with the WebSocket client (`openssl/client.odin`).
- [x] **C2, C3, C4, C9** Parsing hardening:
  - Share the strict parsers from Phase 1 (Content-Length, chunk sizes, Transfer-Encoding, tokens, field values).
  - Trailers in a separate map (`Response.trailers`).
  - Default response size limit with overflow-safe checks (`Opts.max_body_size`, 16 MiB).
  - Header limits (`max_header_size` 64 KiB for the head and separately the trailers, `max_headers` 100).
  - ~~Fix urlencoded ownership or~~ drop auto-decoding: the body is a string.
  - Incremental parser (`client/parser.odin`), tested with every input split several ways (`tests/client`) and fuzzed (`fuzz_client_response`).
- [x] **C5, C13, C14, C17** Request construction:
  - Validate/percent-encode the target (bytes that can't appear in a request-target are encoded, existing escapes kept).
  - Validate header names and values and cookies: invalid ones are refused (`.Invalid_Request`), nothing is escaped. Framing and connection headers can't be set by the caller.
  - Case-insensitive scheme; reject unknown schemes; user info refused.
  - IP-literal default ports; strip the fragment.
- [x] **C6** Connect / read / write / total deadlines in a `Client_Opts`: `Opts.connect_timeout` and `Opts.timeout` (the whole request; every operation gets what's left of it).
- [x] **C8, C16** Correct EOF/error mapping for TLS (`SSL_get_error`) and TCP; reject truncated bodies (`.Truncated`), an incomplete head is `.Connection_Closed`.
  - A close-delimited body (no Content-Length, not chunked) over TLS is accepted at TCP EOF even without a close_notify, as browsers and Go do; such a body can be cut short by an attacker on the path without notice.
- [x] **C10, C11** Skip 1xx (at most 16; 101 is an error), no body for HEAD/204/304, accept any 3-digit status (100-999), tolerate unknown cookie attributes (unparseable Set-Cookie headers are skipped).
- [x] **C12, C15** Resource cleanup on every error path; correct `SSL_write`/`SSL_connect` handling; ~~`SSL_shutdown`~~ (no close_notify is sent when a connection is closed).
  - When sending fails (a server answering early, e.g. 413, and closing) the response is still read.
- [x] **A2** Non-blocking client on nbio, to be used by the WebSocket client and to stop blocking event-loop threads.
- [x] **C18** Keep-alive and connection pooling (`client/pool.odin`):
  - ~~One pool for the process, by origin (scheme, host, port, CA file), shared by all threads: a connection is only in the pool while nothing is in flight on it, and nbio keeps no per-socket state between operations (one-shot kqueue filters, io_uring), so any event loop can take it. The blocking `request` (a thread per call) benefits as much as `request_async`.~~ Wrong for kqueue, see B1 in Phase 7: one pool per thread, by origin (scheme, host, port, CA file), and the blocking calls share the client thread's.
  - Reused only after a complete HTTP/1.1 response framed by Content-Length or chunked, without `Connection: close`, with nothing (plaintext or TLS records) left over. LIFO; `Opts.idle_timeout` (30s), `Opts.max_idle_per_host` (4), 64 in total; `Opts.disable_keep_alive`; `close_idle_connections()`.
  - Before reuse a `poll` with zero timeout: a readable idle connection (closed by the server, or something unexpected arrived) is dropped. If a reused connection still fails before any of the response arrived (the server closed it as the request went out), an idempotent request (GET, HEAD, PUT, DELETE, OPTIONS, TRACE) is repeated once on a new connection; others (POST, PATCH) report the error, as the server may have acted on them.
  - Found on the way, in the server: shutting down with an idle keep-alive client that stays connected hung forever (the pending read for the next request never completed, and the event loop runs until nothing is pending). Idle connections are now shut down in both directions at shutdown. Test: `shutdown_with_idle_keepalive_client` (hangs without the fix).
  - Tests: `client_keep_alive` (consecutive and async requests on one connection, not reused after `Connection: close` or with keep-alive off, a connection closed by the server's idle timeout replaced without an error), `client_keep_alive_retry` (a server dropping the connection when the next request arrives: GET retried, POST reports it), and over TLS through Caddy in `scripts/interop.sh` (5 requests, 1 connection).
- [x] **C19** Streamed responses and Server-Sent Events, for streaming APIs (LLM replies) and large downloads:
  - `request_stream` / `request_stream_async` with a `Stream`: `on_head` gets the final status and headers before any body, `on_body` each decoded piece (Content-Length, chunked or close-delimited) instead of collecting it. Returning false cancels (`.Cancelled`, the connection is closed). The body isn't kept, so `max_body_size` limits a single chunk.
  - `Opts.stall_timeout` bounds each read (off by default, 60s when streaming). When streaming, `timeout` covers the request only until its head arrives, so a reply can stream for minutes while a server that goes quiet still fails.
  - `client.SSE` (sse.odin): an incremental `text/event-stream` parser per WHATWG HTML 9.2 (CR/LF/CRLF, multi-line data, event, id kept across events, retry, comments, a leading BOM, a 4 MiB line limit).
  - Tests: `tests/client/stream_test.odin` (the head before the body for every framing and split, the body limit per chunk, cancelling from either callback), `tests/client/sse_test.odin` (whole, byte by byte and random splits must agree), `stream_*` in `tests/server` (a server dripping a chunked body over 750ms against a 300ms `timeout`, arriving incrementally; a stall past `stall_timeout`; cancelling mid-stream; SSE end to end, split mid-line), and streaming mode in `fuzz_client_response` (the head once and first, nothing collected).
- Tests: `tests/client` (parser, URLs, request formatting), `client_*` in `tests/server` (against the server: large bodies, chunked, HEAD, 204, cookies, limits, 50 concurrent async requests, `request_async` inside a handler; canned truncated/malformed/slow responses; timeouts, refused connections, TLS to a non-TLS server), and `scripts/interop.sh` (https:// through Caddy: 5 MB downloads, 2 MB uploads, chunked, IP certificate, 30 concurrent requests, untrusted CA and wrong host name refused).

## Phase 7: Server TLS (2026-10-07)

- [x] **TLS1** HTTPS in the server: `Server_Opts.tls` (`TLS_Opts`: certificate chain and key files). OpenSSL over memory BIOs (`tls.odin`), nbio moves the ciphertext; `connection_recv`/`connection_send` are the only two data paths, plain or TLS, so the scanner, bodies, static files and responses are unchanged. One in-order ciphertext writer per connection (handshake records, responses, the close_notify). Deadlines are unchanged too: the sweeper shuts the socket down underneath, a stalled handshake counts against `header_timeout`.
- [x] **TLS2** Hardened defaults (`openssl/server.odin`): TLS 1.2 minimum; for 1.2 only ECDHE + AEAD (AES-GCM, ChaCha20-Poly1305), no CBC (testssl.sh flagged LUCKY13 with OpenSSL's defaults); server cipher preference; no renegotiation; no compression; ALPN `http/1.1` (clients that prefer h2 get HTTP/1.1, the fallback is tested); buffers released while idle.
- [x] **TLS3** Certificate reload: the files are checked every `reload_interval` (1 minute) and swapped for new connections when they changed (connections keep a reference to the context they started with). A file that can't be loaded keeps the current certificate.
- [x] **TLS4** WebSockets over the server's TLS: the hijack hands the TLS session to the `websocket` package (`Hijacked.tls`, `tls_adopt`).
- [x] **TLS5** Helpers: `redirect_to_https` (308) for the plain port, `TLS_Opts.hsts_max_age`, `Request.tls`. `listen`/`listen_and_serve` return `Listen_Error` (network error or `TLS_Error.Setup_Failed`, the reason logged).
- [x] **TLS6** Quiet failures: a client that doesn't speak TLS (plain HTTP on the port, scanners) is closed and logged at debug level, not as a warning.
- Tests: `tls_test.odin` (requests, keep-alive, 3 MB bodies, 30 concurrent clients, HSTS, `req.tls`, an untrusting client, wss:// echo up to 1 MB, plaintext/garbage/silence on the port, live certificate rotation incl. a half-written file, bad certificate files, the redirect), `stress_tls` and `stress_tls_shutdown_under_load` (concurrent HTTPS of every kind incl. downloads cancelled mid-body, aborted handshakes, garbage records, resets, wss:// sessions; also under ASan and in the hunt), and in `scripts/interop.sh` the whole Python suite against the server's TLS (`DirectTLS`), ALPN, TLS 1.0/1.1 refused, and `testssl.sh` (protocols, vulnerabilities, renegotiation; no finding LOW or worse).
- Not built in: ACME, several certificates by SNI, client certificates (mTLS), session ticket key rotation across restarts.
- Cost (`bench/http.sh`, scenarios `tls`, `tlsbig`, `tlsclose`): small keep-alive requests ~480-520k req/s (plain ~650k), a full handshake per request ~13k/s on 2 cores.

Found while doing it (all with regression tests or hunts):

- [x] **B1** Client: pooled connections were shared by all threads, so a socket opened on one event loop could be reused on another. nbio sockets belong to their event loop; on kqueue this hit an nbio assertion (`del != nil`) under concurrent loops. Pools are per thread now, and the blocking `request`/`get` run on one long-lived client thread (background.odin) instead of a thread per call, so they still share a pool.
- [x] **B2** Server, Linux: shutdown cancelled the pending accept with `nbio.remove`. With io_uring the kernel can already have accepted a connection; nbio then drops it without a callback, so the client waited on a socket nobody owned (and the descriptor leaked). Now the listening socket is shut down instead, pending accepts fail, and one that accepted in the meantime is closed. (kqueue accepts only on readiness, removing loses nothing there.) Found by the hunt with the TLS shutdown stress test (a client request that never finished).
- [x] **B3** Server: `server_shutdown` set `closing` and then woke every thread's event loop, but a thread could notice `closing` on its own, finish and release its loop first; the wake-up then wrote to freed memory (segfault, found by the hunt under gdb, about 1 in 10 runs with all stress tests at once). The wake-ups and a thread releasing its loop are now serialized (`Server.wake_mu`).
- [x] **B4** Client: `format_request` looked headers up with `headers_get`, which allocates a lowercased copy of the key each time: 3 small leaks per request with a heap allocator.
- [x] **B5** Bench: the no-keep-alive scenario measured keep-alive (see P6).

## Phase 8: Streaming uploads (2026-10-07)

- [x] **U1** Server: `body_stream` / `body_stream_next` (body_stream.odin), the body in pieces as it arrives. Pull-based: nothing more is read until the handler asks for the next piece, so TCP flow control paces the client, and the memory per connection is the 64 KiB read buffer (`STREAM_BUF_SIZE`) at any body size.
  - Content-Length and chunked (a chunk of any size is split, trailers at the end), `Expect: 100-continue` answered on the first call, `max_length` instead of `max_body_size`.
  - Pieces are handed out in a loop, not recursively, so thousands of tiny chunks buffered at once don't nest calls.
  - The handler may respond at any time: the rest is discarded up to `Max_Post_Handler_Discard_Bytes` (256 KiB) to keep the connection, or it's closed. A read in flight when it responds is waited for.
- [x] **U2** `Server_Opts.body_min_rate` (500 B/s): a body must arrive at an average of at least that, with `body_read_timeout` as grace and at most that much banked ahead; time a handler holds a streamed piece doesn't count. Applies to `body` too. Before, a client could hold a connection forever with one byte every 29 seconds.
- [x] **U3** Lingering close (RFC 9112 9.6): a closing connection reads and discards what the client still sends, for up to 2s (closing as soon as the client does). Before, closing with unread data made the kernel reset the connection, which can destroy the response before the client reads it: a 413 for an upload still being sent (also the old 413 for a Content-Length over `max_body_size`) reached curl as a reset. With lingering turned off, the interop test gets no response at all.
- [x] **U4** The scanner reuses the consumed part of its buffer before growing it (the old TODO), so a stream never grows it.
- [x] **U5** Client: `Request.source` (`Body_Source`: a read callback, the length or -1 for chunked, an optional rewind) and `body_from_file`. The body goes out in parts of 64 KiB, each once the previous one is written.
  - While the body is sent, each write gets `stall_timeout` (60s unless set) instead of the request's `timeout`, which counts again once the body is out.
  - Between parts, a zero-timeout poll checks for an early response. Over TLS, records that turn out to be only session tickets are processed and sending carries on. On a response, the client stops sending and returns it.
  - A source that can be rewound may use pooled connections and is retried (idempotent methods). One that can't always gets a new connection.
  - A source that fails, or doesn't produce exactly its length, fails the request (`.Body_Source_Failed`), checked before the last part goes out.
- [x] **U6** multipart/form-data (RFC 7578, multipart.odin): `multipart_stream` on top of `body_stream` (events `.Part`, `.Data` pieces, `.Part_End`, `.Done`, the same pull model), and `multipart_parse` for a body in memory.
  - Delimiters are found across pieces: the end of a piece that may start one is held back (at most 73 bytes).
  - Preamble, epilogue and transport padding are skipped. Part headers are parsed with the server's header rules and limited (`Multipart_Opts`: 1000 parts, 8 KiB and 32 fields per part).
  - Names and filenames are read as browsers send them (quotes percent-encoded, no backslash escapes).
- Tests:
  - `upload_test.odin`:
    - Server side: 32 MiB and 256 MiB uploads through the 64 KiB buffer; chunks of 1 byte to 1 MiB, also with the framing split at every byte; an async next; keep-alive and pipelining after streamed bodies; early responses (from the callback, from a timer, before the first read) that keep or close the connection; limits; bad framing; Expect; a client leaving mid-body; the minimum rate, and paused time not counting.
    - Client side: uploads from a file, sent twice on one connection; generators with and without a length, in parts of 1 byte and up; sources that fail or miss their length; rejected uploads that stop early; all of it over TLS too.
  - `client_keep_alive_retry`: a PUT from a file is repeated, and a source that can't rewind never goes out on a reused connection.
  - `multipart_test.odin`: browser-style forms with tricky content, streamed, paused and in memory; the body in pieces of 1 to 64 bytes; every error status; a 64 MiB file part.
  - Streamed uploads, also rejected and from client sources, in `stress_http` and `stress_tls`.
  - `scripts/interop.sh`: curl uploads of 64 MiB (with a length and chunked), a 413 for a 200 MiB upload (with and without `Expect`), and a `curl -F` form; directly, over the server's TLS and through Caddy.

Found while doing it:

- [x] **B6** The stress tests' pipelining client sends all its requests before reading any response. With uploads of up to 200 KB in a batch, the server's responses filled the socket buffers while the client was still blocked sending, until the server's write timeout closed the connection. Real pipelining clients read while they send; the pipelined batches now carry small uploads only.
- [x] **B7** In the hunt (all stress tests at once on 2 CPUs), POSTs failed with `.Connection_Closed`. A POST went out on a pooled connection just as the server's 2s idle timeout closed it, and a POST isn't retried (not idempotent; Go's client does the same). Each failure matched an idle close a few hundred ms earlier. The stress client kept idle connections for 30s (the default), and under that load a client got to a response more than a second after it was sent. Fixed in the test, and a rule for using the client: keep the client's `idle_timeout` well below the server's (the TLS stress now uses 1s against 10s).
- [x] **B8** Server: the lingering close (U3) left `Connection.lingering` set after the linger ended. Between the socket's close and the connection leaving the thread's map, the descriptor number can already belong to a new socket, and a shutdown starting then called `shutdown()` on it: it killed an unrelated connection (in the hunt, another server's fresh connection in the same process; in a program, any socket). Found by the hunt (a client's first request failing within microseconds), confirmed with a trace of every accept and close by descriptor. The flag is cleared before the socket is closed.
- [x] **B9** Stress test: request bodies were generated after dialing, byte by byte; with uploads of 200 KB that kept a fresh connection silent past the server's 2s header timeout under ASan and the hunt's load, and the server rightly closed it. Bodies come from a pre-generated pool now, and a keep-alive session tolerates the server closing the connection after the client was idle that long.

## Phase 9: Server streaming, client redirects & compression (2026-11-27)

- [x] **RS1** Server incremental response streaming (`response_stream.odin`): `response_stream` / `response_stream_write` / `response_stream_end` stream chunked HTTP/1.1 responses (and close-delimited HTTP/1.0 fallback) immediately over plain TCP or TLS, with bounded send queue backpressure (`max_buffer`, `.Queue_Full`, `on_drain`), `on_error`, graceful shutdown notification (`on_shutdown`), HEAD support, and keep-alive reuse after the stream ends.
- [x] **RS2** Server-Sent Events (`sse_start` / `sse_send` / `sse_comment`): zero-allocation-per-event WHATWG SSE formatting (multi-line `data`, `event`, `id`, `retry_ms`, keep-alive comments, line-break/NUL validation). Tested end-to-end against `client.SSE`, over TLS, with backpressure and graceful shutdown (`tests/server/response_stream_test.odin`).
- [x] **C20** Client redirect following (`client/url.odin`, `client/conn.odin`): automatic 301/302/303/307/308 following (`Opts.max_redirects`, default 10, `< 0` disables; `.Too_Many_Redirects`; `Response.final_url`), RFC 3986 relative `Location` resolution, method/body rules (303→GET, 301/302 POST→GET, 307/308 preserve body), cross-origin stripping of `Authorization`/`Proxy-Authorization`/`Cookie`, and suppressing intermediate 3xx heads/bodies when streaming.
- [x] **C21** Client transparent `gzip` / `deflate` response decompression (`client/decompress.odin`): automatically sends `Accept-Encoding: gzip, deflate` (unless `Opts.disable_compression`, caller set `Accept-Encoding`/`Range`, or `HEAD`), decodes gzip (including concatenated members) and zlib/raw deflate for both buffered and streamed responses, enforces `max_body_size` against decompression bombs, and catches truncated/corrupt streams.
- [x] **P4 (completed)** Static file conditional requests (`responses.odin`, `parse.odin`): `ETag` and `Last-Modified`, `If-None-Match` (weak list + `*`, takes precedence over `If-Modified-Since`), `If-Modified-Since` → `304 Not Modified` (without `Content-Length`), and `If-Range` (strong ETag / date matching).
- [x] **S26** Server gzip compression middleware (`compress.odin`): `http.compress` compresses buffered responses (`respond_plain`, `respond_html`, `respond_json`, `Response_Writer`, etc.) for compressible MIME types above `min_size` when `Accept-Encoding` allows `gzip` (respecting `q=0`), always setting `Vary: Accept-Encoding`.
- [x] **P2 (partial)** Zero-allocation case-insensitive header lookups (`headers_get`, `headers_has`, `headers_delete`) via a stack buffer instead of allocating on every call.

## Phase 10: Odin dev-2026-12, responses from other threads, TLS split out (2026-12-02)

- [x] **O1** Didn't compile on Odin `dev-2026-11` and later: `json.marshal_to_writer` takes `Marshal_Options` by value now (`respond_json`, `client.with_json`). Also fixed in 76919ab; the two landed independently and merged.
- [x] **O2** `multipart_parse` returned `list[:]` with the parser a local, which the compiler now flags as possibly returning stack memory. Checked: the fields never point into the parser (its `carry` only holds content when an input ran out mid-delimiter, which ends a one-input parse). The parser moved to the heap, freed on return, which silences the warning without a copy. An allocation failure there returns `io.Error.Unknown`, since `Multipart_Error` has no allocator error.
- [x] **X1** Responding from another thread. A handler takes `response_handle(res)` and returns; any thread answers with `respond_from_any_thread(handle, status, body, content_type)`, which copies the response into a mailbox per server thread (like the WebSocket one, W11: at most one queued wake-up, `RESPONSE_MAILBOX_LIMIT`), built and sent on the request's loop. Handles carry the loop, socket and a per-request id, never a pointer: a stale handle (answered already, a later request on the same connection, a closed connection) is dropped. The mailbox stays open while a shutdown drains connections, so answers in time go out, and closes before the loop is released, after which `respond_from_any_thread` returns false. For apps whose state lives on one thread (a game or editor main loop).
  - Tests: `tests/server/cross_thread_test.odin` (keep-alive, double answer, stale handle on the next request, client gone, during a graceful shutdown, after an abandoning shutdown, 64 requests from 8 clients answered by 4 threads over 2 server threads, a handle taken in a `body` callback answered with 4 MiB twice on one connection). All suites, ASan and the stress tests (10s each) pass on Linux (io_uring, `scripts/test-linux.sh --asan --stress 10`); on macOS the suites and ASan pass.
  - Cost on the hot path: one shared atomic increment per request (the id). Not benchmarked yet.
- [x] **O3** The Linux test image moved to Odin `709b1cf51` (`dev-2026-12`), the version used on macOS: the JSON fix (O1) doesn't compile on the previous pin `8412dc37a` (`dev-2026-08`). `test-linux.sh`, `interop.sh`, `linux.Dockerfile`.
- [ ] **O4** On macOS the WebSocket and shutdown stress tests fail within seconds, with or without these changes: they open connections faster than TIME_WAIT (30s) frees macOS's 16k ephemeral ports, and `core:net` reports the resulting `EADDRNOTAVAIL` as `Invalid_Argument`. Run them in the container; a macOS-friendly variant would reuse connections or cap the rate.
- [x] **X2** TLS split out: the root package, `client` and `websocket` no longer import `openssl`, so programs without TLS don't link OpenSSL (before, every program needed it on the linker's path, `-L$(brew --prefix openssl)/lib` on macOS). The TLS code works through `http.TLS_Engine` (contexts, sessions, `feed`/`drain` of ciphertext, read/write/peek/handshake/shutdown, errors), which `openssl/engine.odin` implements and installs when the package is imported (`import _ "odin-http/openssl"`). The nbio-driven TLS logic is unchanged. Without an engine, TLS fails with `TLS_Error.Unavailable` / `TLS_Unavailable` and a log line naming the import, never in plain text. Breaking: HTTPS users add the import.
  - Tests: `listen_tls_without_engine` (tests/unit), `https_without_engine` (tests/client), and `scripts/test.sh` step "plain HTTP, no OpenSSL" (builds `tests/no_openssl` with the server, client and WebSockets, without OpenSSL's linker path, and checks the binary's libraries). All suites with ASan and stress on Linux, the interop suite (68 tests, Caddy), and the suites with ASan on macOS pass.
  - Cost: an indirect call per TLS operation, and the error queue is cleared per read instead of per batch of reads. Not benchmarked yet: `bench/http.sh 5 f50502f 37dc5dc`, and with `SCENARIOS="tls tlsclose"` (needs OrbStack running).
  - Considered: Odin `dev-2026-12`'s `core:crypto/tls`. Not usable as an engine yet: client only, TLS 1.3 only, and it drives a blocking socket from two threads per connection instead of working on memory. An engine over it becomes possible once it has a server side and a memory (sans-I/O) interface.

## Phase 6: Performance

- [x] **P1** Benchmark harness (bench/: server + oha scripts; baseline recorded) (`wrk`/`oha` or a small Odin load generator): plaintext, JSON, 1 KB / 64 KB / 1 MB bodies, pipelined, many idle connections. Record a baseline against upstream `fac113f` before changing hot paths.
- [ ] **P2** Connection pooling (scanner buffer + arena reuse, the existing TODO), ~~avoid per-header allocations in `sanitize_key`~~ (lookups fixed via stack buffer), write responses directly from a fixed buffer (existing TODO).
- [ ] **P3** Zero-copy bodies where possible (Content-Length bodies sliced from the scanner buffer), vectored sends (heading + body).
- [x] **P4** Static files via `sendfile`, `Range` support, conditional requests. (c44734d, b61baa0)
  - Single byte ranges (206/416), `ETag`, `Last-Modified`, `If-None-Match`, `If-Modified-Since` (304), and `If-Range` are done. `sendfile` was replaced by read+send in 256 KiB chunks, because nbio's `sendfile` leaks a pipe per call; still about twice upstream's throughput for 1 MiB files.
- [ ] **P5** Track p50/p99 latency and RSS in CI-adjacent benchmark runs; no hardening change may regress throughput by more than 5% without a note here.
  - `bench/http.sh [SECS] [REV ...]` (wrk in the Linux container, pinned cores) reports req/s, p50 and p99 for any revisions side by side. RSS is not tracked yet.
- [x] **P6** Regression on new connections: no-keepalive throughput is ~33k req/s vs upstream's ~52k. Not caused by timeouts or TCP_NODELAY (A/B tested). Bisect: 5e1e7e4 is still ~53k, so it came in a later commit (8625991..f24233c).
  - ~~Re-measured with `bench/http.sh`: without keep-alive both versions range from 100k to 600k req/s, no difference can be seen.~~ That measurement was wrong: the scenario passed `-H Connection:close`, which wrk drops (no space after the colon), so it measured keep-alive. Found 2026-10-07 by counting TIME_WAIT sockets during a run. Fixed in `bench/http.sh` (a Lua script sets the header).
  - Measured properly (a new connection per request, 2 server threads): this version ~67k req/s with no errors, upstream 61-78k req/s with 300-400k socket read errors per 5s run (it drops connections instead of closing them). Comparable, so not a regression anymore; the per-op timeouts (P7) were the remaining cost.
- [x] **P7** Per-op timeouts cost ~3-13% on small keep-alive requests (io_uring linked timeouts). Plan: a per-thread sweeper with coarse (1s) deadlines instead of per-op timeouts.
  - Measured at 10-25% with wrk, plus 1-3ms p99 tails. Now reads and writes record a deadline on the connection, and a timer per thread (`server_sweep_conns`) shuts down the socket of a connection whose deadline passed (only the read side for read timeouts, so a 408 can still be sent). The pending operation then fails through the normal path, flagged as a timeout. Deadlines fire up to a quarter of the shortest timeout late (at most 1s). Keep-alive throughput is now level with upstream (plain ~600k, echo ~540-580k req/s).
