# odin-http

An HTTP/1.1 server, an HTTP(S) client and WebSockets for [Odin](https://odin-lang.org), on `core:nbio`
(io_uring on Linux, kqueue on macOS). macOS and Linux only.

> A personal, hardened copy of [laytan/odin-http](https://github.com/laytan/odin-http) by Laytan Laats,
> with its full history. Not affiliated with or endorsed by the original project; all credit for the
> original library goes to its author.

| Import | Package | What it is |
|---|---|---|
| `odin-http` | `http` | The server: routing, middleware, request bodies (also streamed, and multipart forms), cookies, static files, streaming responses, rate limiting |
| `odin-http/client` | `client` | HTTP/1.1 client for `http://` and `https://`, blocking or async, with connection reuse, streamed downloads and uploads |
| `odin-http/websocket` | `websocket` | WebSockets (RFC 6455 + permessage-deflate): server upgrade and `ws://`/`wss://` client |
| `odin-http/openssl` | `openssl` | The TLS engine: import it for HTTPS, `https://` and `wss://` (`import _ "libs:odin-http/openssl"`) |

The server speaks HTTP, and HTTPS with a certificate you give it ([HTTPS](#https)); or put
[Caddy](#running-behind-caddy) in front for automatic certificates and HTTP/2/3. The clients speak TLS
themselves and always verify certificates.

## State

- **Server**: strict HTTP/1.1 parsing and framing, limits and timeouts on everything a client controls,
  graceful shutdown. Fuzzed, stress-tested (also under the address sanitizer), and tested against curl,
  Python and Caddy. The audit it went through and what was fixed: [docs/REPORT.md](docs/REPORT.md),
  [docs/ISSUES.md](docs/ISSUES.md).
- **WebSockets**: server and client pass the full [Autobahn TestSuite](https://github.com/crossbario/autobahn-testsuite)
  (517/517 cases each, compression included).
- **Server TLS**: TLS 1.2/1.3 through the system's OpenSSL, certificates reloaded when they're renewed;
  `testssl.sh` reports nothing (no old protocols, no CBC, no renegotiation, no known vulnerabilities).
- **Uploads**: request bodies of any size stream through a 64 KiB buffer on both sides, multipart forms
  included, and an upload rejected midway gets its 413 to the client (checked with curl, also through Caddy).
- **Client**: verified TLS, strict response parsing with size limits, deadlines, keep-alive.
- **Performance**: plaintext ~600k req/s with keep-alive on 2 threads (Linux arm64), WebSocket echo
  ~1.9M small messages/s on one thread. See [Performance](#performance).
- Not here: HTTP/2, automatic certificates (ACME; Caddy does both for you), Windows.

## Installation

Needs Odin `dev-2026-12` or later (it follows Odin's latest release) and zlib. TLS (the server's HTTPS,
the client's `https://`, `wss://`) also needs OpenSSL 3 or later:

```sh
brew install openssl                    # macOS (zlib comes with the OS)
sudo apt install libssl-dev zlib1g-dev  # Debian/Ubuntu
```

**TLS is opt-in.** The server, the client and WebSockets don't link a TLS library; importing the OpenSSL
engine adds it:

```odin
import _ "libs:odin-http/openssl"
```

Without it, plain HTTP works and anything TLS fails with an error that names the missing import
(`TLS_Error.Unavailable`, `client.Error.TLS_Unavailable`, `ws.Dial_Error.TLS_Unavailable`), never in plain
text. Homebrew keeps OpenSSL in its own prefix, off the linker's path, so on macOS a build that imports
the engine adds it: `-extra-linker-flags:"-L$(brew --prefix openssl)/lib"` (`scripts/test.sh` does).
Behind [Caddy](#running-behind-caddy) the server needs no TLS at all.

Odin has no package manager: put the repository somewhere and import it, either through a collection or
by path.

**As a collection** (one checkout for all your projects):

```sh
git clone https://github.com/joekerenski/odin-http ~/odin-libs/odin-http
odin run . -collection:libs=$HOME/odin-libs
```

```odin
import http "libs:odin-http"
import "libs:odin-http/client"
import ws "libs:odin-http/websocket"
```

**Inside your project** (e.g. as a git submodule):

```sh
git submodule add https://github.com/joekerenski/odin-http deps/odin-http
```

```odin
import http "deps/odin-http"   // relative to the importing file
import "deps/odin-http/client"
```

For the language server, add the collection to your project's `ols.json`:
`"collections": [{"name": "libs", "path": "/Users/you/odin-libs"}]`.

Only the packages you import are compiled; the tests, benchmarks and tools in this repository are never
part of your build.

## Server

```odin
package main

import "core:encoding/json"
import "core:log"
import "core:net"
import "core:time"

import http "libs:odin-http"

Greeting :: struct {
	name: string,
}

main :: proc() {
	context.logger = log.create_console_logger(.Info)

	router: http.Router
	http.router_init(&router)
	defer http.router_destroy(&router)

	// ":name" matches one path segment, "*rest" the remainder of the path.
	http.route_get(&router, "/hello/:name", http.handler(proc(req: ^http.Request, res: ^http.Response) {
		name, _ := http.url_param(req, "name")
		http.respond_json(res, Greeting{name})
	}))

	// Request bodies arrive in a callback (the handler must not block, see below).
	http.route_post(&router, "/greet", http.handler(proc(req: ^http.Request, res: ^http.Response) {
		http.body(req, 64 * 1024, res, proc(res: rawptr, body: http.Body, err: http.Body_Error) {
			res := (^http.Response)(res)
			if err != nil {
				http.respond(res, http.body_error_status(err))
				return
			}
			g: Greeting
			if json.unmarshal_string(body, &g) != nil {
				http.respond(res, http.Status.Bad_Request)
				return
			}
			http.respond_plain(res, g.name)
		})
	}))

	// Files under ./public, with ranges and the right Content-Type; paths can't escape the directory.
	http.route_get(&router, "/static/*path", http.handler(proc(req: ^http.Request, res: ^http.Response) {
		http.respond_dir(res, "/static", "public", req.url.path)
	}))

	// Middleware: 100 requests per minute per client.
	routes := http.router_handler(&router)
	limit: http.Rate_Limit_Data
	limited := http.rate_limit(&limit, &routes, &http.Rate_Limit_Opts{window = time.Minute, max = 100, trusted_proxies = 1})

	s: http.Server
	http.server_shutdown_on_interrupt(&s) // Ctrl-C: finish what's in flight, then stop.

	opts := http.Default_Server_Opts
	opts.max_body_size = 16 * 1024 * 1024
	err := http.listen_and_serve(&s, limited, net.Endpoint{net.IP4_Loopback, 8080}, opts)
	if err != nil { log.error(err) }
}
```

**How handlers run.** The server runs one event loop per thread (`Server_Opts.thread_count`, defaults to
the core count). Handlers run on those threads and must not block: anything slow (reading the body, calling
another service with `client.request_async`, timers) continues in a callback, and the handler (or a
callback) calls `respond` exactly once. Work done on another thread (an app's main loop) answers with
`respond_from_any_thread`, using a `response_handle` the handler took. `context.temp_allocator` belongs
to the request and is freed after the response. Responses can also be built with `response_writer_init`,
streamed incrementally to the wire with `response_stream` / `response_stream_write` / `response_stream_end`,
or pushed as Server-Sent Events with `sse_start` / `sse_send` / `sse_comment`. Wrap a handler with
`http.compress` to gzip-compress responses when the client accepts it; `respond_file`/`respond_dir`
automatically handle `ETag`, `Last-Modified`, `If-None-Match`/`If-Modified-Since` (304), `Range`, and
`If-Range`.

**Limits and timeouts** (`Server_Opts`, defaults in `Default_Server_Opts`): request line and header section
8000 bytes, 100 header fields, bodies 8 MiB (in memory, see below), `max_connections`, 30s to send the
request head, 30s per body read and at least 500 bytes/s on average (`body_min_rate`), 30s per write,
3 minutes idle between keep-alive requests, 30s for in-flight requests at shutdown.

### Request bodies

- `body` reads the whole body into memory (up to `max_body_size`), for JSON, forms and the like.
- `body_stream` hands it over in pieces as it arrives, for uploads of any size. The server reads the next
  piece only when the handler asks for it with `body_stream_next`, so a slow disk or upstream slows the
  client down instead of filling memory. Each connection uses its 64 KiB read buffer, however large the
  body is.
- `multipart_stream` does the same for `multipart/form-data` (HTML forms with file inputs): each part's
  headers (`name`, `filename`, `content_type`), its content in pieces, then the next part.
  `multipart_parse` splits a form that's in memory already.
- A handler can respond before the body ended, e.g. to reject an upload (413). The server discards what
  follows if it's small (256 KiB) to keep the connection, and otherwise closes it. When closing, it reads
  for up to 2 more seconds before the socket goes away, so the client gets the 413 instead of a
  connection reset.

```odin
// An upload written to a file as it arrives. `nbio` writes asynchronously on Linux (io_uring);
// on macOS it's a plain write.
Upload :: struct { req: ^http.Request, res: ^http.Response, fd: nbio.Handle, offset: int }

upload :: proc(req: ^http.Request, res: ^http.Response) {
	fd, err := nbio.open_sync("/tmp/upload.bin", mode = {.Write, .Create, .Trunc})
	if err != nil { http.respond(res, http.Status.Internal_Server_Error); return }
	up := new(Upload, context.temp_allocator) // lives until the response is sent
	up^ = {req = req, res = res, fd = fd}
	http.body_stream(req, 10 * mem.Gigabyte, up, proc(up: rawptr, data: []byte, done: bool, err: http.Body_Error) {
		up := (^Upload)(up)
		if err != nil {
			nbio.close(up.fd)
			http.respond(up.res, http.body_error_status(err))
			return
		}
		nbio.write_poly2(up.fd, up.offset, data, up, done, proc(op: ^nbio.Operation, up: ^Upload, done: bool) {
			up.offset += op.write.written
			if op.write.err != nil || done {
				nbio.close(up.fd)
				http.respond(up.res, http.Status.Created if op.write.err == nil else http.Status.Internal_Server_Error)
				return
			}
			http.body_stream_next(up.req) // the next piece
		})
	})
}
```

More: [examples/](examples/) (`minimal`, `routing`, `complete` with cookies and static files, `client`,
`websocket` chat).

## Client

```odin
import "core:fmt"
import "core:time"

import http "libs:odin-http"
import "libs:odin-http/client"

fetch :: proc() {
	// Blocking (for programs and tools).
	res, err := client.get("https://example.com/")
	if err != nil {
		fmt.println("request failed:", err) // e.g. .Timeout, .TLS_Verification_Failed, .Truncated
		return
	}
	defer client.response_destroy(&res)
	fmt.println(res.status, res.headers, res.body)

	// With a method, headers, cookies and a JSON body.
	req: client.Request
	client.request_init(&req, .Post)
	defer client.request_destroy(&req)
	http.headers_set(&req.headers, "authorization", "Bearer ...")
	client.with_json(&req, struct{name: string}{"odin"})
	res2, err2 := client.request(&req, "https://example.com/api", {timeout = 10 * time.Second})
	if err2 == nil { client.response_destroy(&res2) }
}

// In a handler: async, on the handler's event loop; the callback runs on the same thread.
proxy :: proc(req: ^http.Request, res: ^http.Response) {
	r: client.Request
	client.request_init(&r, .Get, context.temp_allocator)
	err := client.request_async(&r, "https://example.com/", client.Default_Opts, res, proc(upstream: client.Response, err: client.Error, user_data: rawptr) {
		res := (^http.Response)(user_data)
		if err != nil {
			http.respond(res, http.Status.Bad_Gateway)
			return
		}
		upstream := upstream
		defer client.response_destroy(&upstream)
		http.respond_plain(res, upstream.body) // copies the body
	})
	if err != nil { http.respond(res, http.Status.Bad_Gateway) }
}
```

- TLS: certificate chain, host name (or IP address) and TLS ≥ 1.2 are always checked; there is no switch to
  turn that off. `Opts.tls_ca_file` trusts a private CA instead of the system store.
- Responses are read completely, within `Opts.max_body_size` (16 MiB), `max_header_size` (64 KiB) and
  `max_headers` (100), unless streamed (below). Chunked and Content-Length bodies, trailers in
  `res.trailers`, cookies in `res.cookies`. A body that's cut short is an error, not a short body.
- Deadlines: `connect_timeout` (10s) and `timeout` for the whole request (60s); `stall_timeout` (off,
  60s when streaming) bounds each wait for more of the response.
- Connections are kept alive and reused per origin (`idle_timeout` 30s, `max_idle_per_host` 4,
  `disable_keep_alive`). Each thread has its own pool (a socket stays on the event loop that opened
  it); the blocking calls all run on the client's own thread, so they share one. A dead pooled
  connection is replaced transparently; idempotent requests (GET, HEAD, PUT, DELETE) are retried once
  if the server closed it as the request went out (an upload only if its source can rewind; one that
  can't always gets a new connection). A POST isn't retried, so keep `idle_timeout` well below the
  server's idle timeout, then the client drops a connection before the server closes it.
- Uploads: `body_from_file(&req, path)`, or any `Body_Source` (a read callback, with a length or -1 for
  chunked, optionally rewindable). It sends 64 KiB at a time as the server takes it. While sending, each
  write has `stall_timeout` (60s) instead of `timeout`. If the server answers before the body is
  complete (a 413), the client stops and returns that answer.
- Redirects: 301/302/303/307/308 redirects are followed automatically (up to `Opts.max_redirects`,
  default 10; `< 0` disables), resolving relative `Location` URLs and stripping `Authorization` and
  `Cookie` headers on cross-origin hops. The final URL is in `res.final_url`.
- Compression: by default the client sends `Accept-Encoding: gzip, deflate` and transparently decompresses
  matching responses (enforcing `max_body_size` against decompression bombs); set
  `Opts.disable_compression = true` to opt out.
- Requests are validated, not escaped: a header value with a line break or an invalid cookie is refused
  with `.Invalid_Request`.
- Names are resolved with a blocking DNS lookup.

### Streaming

`request_stream` (blocking) and `request_stream_async` hand the body over as it arrives, for large
downloads and streaming APIs. `on_head` sees the status and headers first; `on_body` gets each piece,
its framing removed; either returning false cancels with `.Cancelled`. The body isn't kept, so
`max_body_size` only limits a single chunk. `timeout` covers the request until its head arrives, then
only `stall_timeout` applies: a reply may stream for minutes, a server that goes quiet still fails.

`client.SSE` parses Server-Sent Events (`text/event-stream`) incrementally:

```odin
import "core:bytes"
import "core:fmt"

import http "libs:odin-http"
import "libs:odin-http/client"

complete :: proc(body: string) -> client.Error {
	req: client.Request
	client.request_init(&req, .Post)
	defer client.request_destroy(&req)
	http.headers_set(&req.headers, "authorization", "Bearer ...")
	http.headers_set(&req.headers, "content-type", "application/json")
	bytes.buffer_write_string(&req.body, body) // or client.with_json

	sse: client.SSE
	client.sse_init(&sse, proc(ev: client.SSE_Event, user_data: rawptr) -> bool {
		if ev.data != "[DONE]" { fmt.println(ev.type, ev.data) } // one JSON delta per event
		return true // false would stop reading (the request then ends with .Cancelled)
	})
	defer client.sse_destroy(&sse)

	stream := client.Stream{
		// Anything but 200: cancel, the request ends with .Cancelled.
		on_head = proc(status: http.Status, headers: http.Headers, user_data: rawptr) -> bool {
			return status == .OK
		},
		on_body = proc(data: []byte, user_data: rawptr) -> bool {
			return client.sse_feed((^client.SSE)(user_data), data)
		},
	}
	res, err := client.request_stream(&req, "https://api.example.com/v1/chat/completions", stream, &sse)
	client.response_destroy(&res)
	return err
}
```

The callbacks run on the request's thread (`request_stream` runs it on the client's own thread and
blocks the caller), so share their results with other threads through a mutex or a queue, and don't
make blocking requests from them.

## WebSockets

```odin
import http "libs:odin-http"
import ws "libs:odin-http/websocket"

// Server: upgrade inside any handler.
chat :: proc(req: ^http.Request, res: ^http.Response) {
	ws.upgrade(req, res, {compression = true}, {
		on_open    = proc(c: ^ws.Conn) { ws.send_text(c, "welcome") },
		on_message = proc(c: ^ws.Conn, kind: ws.Message_Kind, data: []byte) {
			ws.send(c, kind, data) // echo
		},
		on_close   = proc(c: ^ws.Conn, code: u16, reason: string) {},
	})
}

// Client: on a thread with an nbio event loop (a server thread, or your own nbio.tick loop).
connect :: proc() {
	ws.dial("wss://example.com/socket", {opts = {compression = true}}, {
		on_open    = proc(c: ^ws.Conn) { ws.send_text(c, "hello") },
		on_message = proc(c: ^ws.Conn, kind: ws.Message_Kind, data: []byte) {},
		on_close   = proc(c: ^ws.Conn, code: u16, reason: string) {},
	})
}
```

- A connection lives on one event loop thread. From other threads use `ws.handle(c)` with
  `send_from_any_thread`, `close_from_any_thread` and `broadcast` (one copy per event loop, safe after the
  connection or the server is gone). See [examples/websocket](examples/websocket/main.odin).
- `Opts`: `max_message_size` (1 MiB; compressed messages are limited after decompression),
  `send_queue_limit` (4 MiB, `send` returns `.Queue_Full` beyond it, `on_drain` when it's empty again),
  keepalive pings every 30s, `subprotocols`, `compression` (permessage-deflate).
- The server accepts browser connections only from the same origin by default (`check_origin`, against
  cross-site WebSocket hijacking); `ws.allow_any_origin` turns that off.
- `wss://` verifies the server like the HTTP client does (`Dial_Opts.tls_ca_file` for a private CA).

## HTTPS

```odin
import _ "libs:odin-http/openssl" // the TLS engine, see Installation

opts := http.Default_Server_Opts
opts.tls = http.TLS_Opts{
	cert_file    = "/etc/letsencrypt/live/example.com/fullchain.pem",
	key_file     = "/etc/letsencrypt/live/example.com/privkey.pem",
	hsts_max_age = 365 * 24 * time.Hour, // optional
}
err := http.listen_and_serve(&s, handler, net.Endpoint{net.IP4_Any, 443}, opts)
// err is .Setup_Failed (http.TLS_Error) when the certificate or key can't be used; the reason is logged.

// Port 80: send everyone to HTTPS (308, method and body kept).
http.listen_and_serve(&plain, http.redirect_to_https(), net.Endpoint{net.IP4_Any, 80})
```

- TLS 1.2 and 1.3 only; for TLS 1.2 only ECDHE with AES-GCM or ChaCha20-Poly1305 (Mozilla's "intermediate"
  profile). No renegotiation, no compression, ALPN `http/1.1`.
- The certificate files are checked every minute (`reload_interval`) and loaded again when they change,
  so a certbot or lego renewal applies without a restart. A file that can't be loaded (half-written)
  keeps the current certificate.
- Everything else works the same over TLS: timeouts (a stalled handshake counts against
  `header_timeout`), limits, static files, streaming, and WebSockets (`wss://` to the same server).
  `req.tls` tells a handler the request came over TLS.
- Get certificates with certbot or lego (Let's Encrypt). Not built in: ACME, several certificates by
  host name (SNI), client certificates.

## Running behind Caddy

Instead of the server's own TLS, or for HTTP/2/3 and certificates that renew themselves:

The server speaks plain HTTP/1.1; [Caddy](https://caddyserver.com) in front gives you TLS (with automatic
certificates), HTTP/2 and HTTP/3. WebSockets go through as is. Tested with Caddy 2.11 (`scripts/interop.sh`).

```caddyfile
example.com {
	reverse_proxy 127.0.0.1:8080 {
		request_buffers 64KB
	}
}
```

- Listen on `127.0.0.1` (`net.IP4_Loopback`), so clients can't bypass Caddy.
- Keep `request_buffers` (any size): it works around a race in Go's HTTP/1 server that, with a fast
  upstream, aborts about 1 in 50 concurrent POST responses (Caddy logs "aborting with incomplete response
  ... use of closed network connection").
- Set `Rate_Limit_Opts.trusted_proxies = 1`, otherwise every client shares Caddy's address. Caddy replaces
  the `X-Forwarded-For` a client sends, so it can't be spoofed.
- Keep `Server_Opts.idle_timeout` (3 minutes) above Caddy's upstream keep-alive (2 minutes).
- The WebSocket origin check works unchanged: Caddy forwards the `Host` header.

In Docker, io_uring needs a seccomp profile that allows it (e.g. `--security-opt seccomp=unconfined`);
x86-64 emulation (Rosetta) doesn't implement io_uring.

Each event loop is an io_uring, about 216 KiB with nbio's default 2048 entries, and on recent kernels
that memory counts against the user's locked-memory limit (`ulimit -l`, often 8 MiB) unless the process
runs as root. With 8 MiB that's ~38 event loops for the user across processes: a server on a machine
with more cores than that starts fewer threads (it logs which couldn't get one). Raise the limit
(`LimitMEMLOCK=` in a systemd unit), set `Server_Opts.thread_count`, or build with
`-define:ODIN_NBIO_QUEUE_SIZE=256`. A destroyed ring's memory comes back only a while later, so don't
create and destroy event loops in quick succession either.

## Performance

Linux arm64 (OrbStack), server on 2 threads, wrk on 2 other cores (`bench/http.sh`):

| HTTP | req/s | p99 |
|---|---|---|
| plaintext, keep-alive, 64 connections | ~600k | 0.2-1.2ms |
| JSON | ~620k | 0.2-2.3ms |
| 64 KiB responses | ~220k | 0.8-2.4ms |
| 1 KiB POST echo | ~540-580k | 0.5-1.5ms |
| 1 MiB static file | ~14k (~14 GiB/s) | 5ms |
| plaintext over TLS (server's own) | ~480-520k | 0.2-1.2ms |
| a new connection per request | ~67k (upstream: about the same, with read errors) | 1-4ms |
| a new TLS connection per request (full handshake) | ~13k | 1ms |

WebSockets, one server thread (`bench/ws.sh`): ~1.9M echoes/s of 32 bytes (p50 0.56ms), ~650k of 4 KiB,
~110k compressed 4 KiB text, broadcasts to 1000 clients ~390k deliveries/s.

## Development

```
odin-http/
├── *.odin          package http (the server)
├── client/         package client
├── websocket/      package websocket
├── openssl/        package openssl (the TLS engine, imported for HTTPS)
├── examples/       runnable examples
├── tests/          unit, live-server, fuzz, client, interop and Autobahn suites
├── bench/          HTTP and WebSocket benchmarks
├── scripts/        test runners and the Linux test image
└── docs/           the audit report and work list
```

```sh
scripts/test.sh [--asan]                     # all suites, macOS or Linux
scripts/test-linux.sh [--asan] [--stress 5]  # Linux (io_uring) in docker, CPU and memory capped
scripts/test-linux.sh --hunt 40              # repeat the stress tests until one fails, with thread dumps
scripts/interop.sh                           # curl, Python and Caddy (TLS, HTTP/2) against the server and clients
tests/autobahn/run.sh                        # Autobahn TestSuite against the server (docker)
tests/autobahn/run-client.sh                 # ... against the WebSocket client
bench/http.sh 5 2fe913b .                    # HTTP benchmark, any revisions side by side
bench/ws.sh                                  # WebSocket benchmark
```

Every runner is capped (time, output, CPU, memory) so a hung test can't run away.

## License

MIT, see [LICENSE](LICENSE). Original work by Laytan Laats.
