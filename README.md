# odin-http

Hardened HTTP/1.1 protocol core, async server, client, WebSockets, and opt-in web packages for
[Odin](https://odin-lang.org) (`dev-2026-12+`), built on `core:nbio` (`io_uring` on Linux, `kqueue`
on macOS). macOS and Linux only (root protocol package also builds for `js_wasm32`).

> A hardened, restructured fork of [laytan/odin-http](https://github.com/laytan/odin-http) by Laytan
> Laats, with full history preserved.

## Packages

Import only what you need. Acyclic import boundaries are enforced by `scripts/check-imports.py`.

| Import | Package | Purpose |
|---|---|---|
| `odin-http` | `http` | Pure sans-I/O protocol core (headers, status, RFC 9110/9112 parsers, URL/query, cookies, MIME, SSE, `TLS_Engine` interface). Zero `nbio`/`net`/`os` imports; compiles to `js_wasm32`. |
| `odin-http/server` | `server` | Async HTTP/1.1 server: deferred `Response` + `writev`, `before_send`/`on_finish` hooks, body & response streaming, SSE, cross-thread handles, `Worker_Pool`, hijack, proxy helpers. |
| `odin-http/client` | `client` | Blocking & async HTTP(S) client: pooling, async DNS pool, streaming, uploads, redirects, retries, `Cancel_Token`, RFC 6265 `Cookie_Jar`, HTTP/`CONNECT` proxy. |
| `odin-http/openssl` | `openssl` | Opt-in OpenSSL 3 TLS engine (`import _ "libs:odin-http/openssl"`): TLS 1.2/1.3, hot cert reload, SNI multi-cert, mTLS, ALPN. Plain HTTP builds link zero OpenSSL. |
| `odin-http/websocket` | `websocket` | RFC 6455 + `permessage-deflate` server upgrade & `ws://`/`wss://` client, SIMD masking, O(1) ring queue, cross-thread broadcast. |
| `odin-http/router` | `router` | Segment trie router (static > `:param` > `*wildcard`), route groups, group middleware, canonical `405 Allow` + implicit `HEAD`. |
| `odin-http/middleware` | `middleware` | Hook-based `compress` (+ `Compress_Pool`), 16-shard `rate_limit`, `cors`, `security_headers`, Fetch-Metadata `csrf_protect`, `access_log`, `Chain`. |
| `odin-http/static` | `static` | Symlink-confined file & directory server: `ETag`/inode, `If-Match`/`If-Unmodified-Since` (412), `304`, `Range`, precompressed `.br`/`.gz`. |
| `odin-http/multipart` | `multipart` | Buffered & streaming `multipart/form-data` parser (RFC 5987 `filename*`) + `Writer` builder. |

## Installation

Requires Odin `dev-2026-12+` and `zlib`. OpenSSL 3 is only required if you import `odin-http/openssl`:

```sh
brew install openssl                    # macOS (pass -extra-linker-flags:"-L$(brew --prefix openssl)/lib")
sudo apt install libssl-dev zlib1g-dev  # Debian/Ubuntu
```

Clone into a collection directory or add as a git submodule:

```sh
git clone https://github.com/joekerenski/odin-http ~/odin-libs/odin-http
odin run . -collection:libs=$HOME/odin-libs
```

## Quick Start

### Server + Router + Middleware + Static

```odin
package main

import "core:log"
import "core:net"
import "core:time"

import http       "libs:odin-http"
import server     "libs:odin-http/server"
import router     "libs:odin-http/router"
import middleware "libs:odin-http/middleware"
import static_f   "libs:odin-http/static"

main :: proc() {
	context.logger = log.create_console_logger(.Info)

	r: router.Router
	router.router_init(&r)
	defer router.router_destroy(&r)

	router.route_get(&r, "/hello/:name", server.handler(proc(req: ^server.Request, res: ^server.Response) {
		name, _ := router.param(req, "name")
		server.respond_json(res, struct{ name: string }{name})
	}))

	router.route_post(&r, "/echo", server.handler(proc(req: ^server.Request, res: ^server.Response) {
		server.body(req, 64 * 1024, res, proc(res: rawptr, b: server.Body, err: server.Body_Error) {
			res := (^server.Response)(res)
			if err != nil { server.respond(res, server.body_error_status(err)); return }
			server.respond_plain(res, b)
		})
	}))

	router.route_get(&r, "/static/*path", server.handler(proc(req: ^server.Request, res: ^server.Response) {
		static_f.serve_dir(res, "/static", "public", req.url.raw)
	}))

	routes := router.router_handler(&r)
	rl: middleware.Rate_Limit_Data
	defer middleware.rate_limit_destroy(&rl)
	h := middleware.rate_limit(&rl, &routes, &middleware.Rate_Limit_Opts{window = time.Minute, max = 100})

	s: server.Server
	server.server_shutdown_on_interrupt(&s)
	if err := server.listen_and_serve(&s, h, net.Endpoint{net.IP4_Loopback, 8080}); err != nil {
		log.error(err)
	}
}
```

Handlers run on `nbio` event-loop threads (`Server_Opts.thread_count`, default = core count) and
must not block. Use `server.body` / `server.body_stream` for request bodies, `server.response_stream`
/ `server.sse_start` for streaming responses, `server.Worker_Pool` + `respond_from_any_thread` /
`stream_*_from_any_thread` for blocking work on background threads.

### Client

```odin
import http   "libs:odin-http"
import client "libs:odin-http/client"
import _      "libs:odin-http/openssl" // opt-in TLS

res, err := client.get("https://example.com/")
if err == nil {
	defer client.response_destroy(&res)
	// res.status, res.headers, res.body, res.cookies, res.final_url
}
```

Supports `request_async` (non-blocking on the server's event loop), `request_stream` + `http.SSE`,
`body_from_file` / `Body_Source` streaming uploads, `Cancel_Token`, `Cookie_Jar`, HTTP/`CONNECT`
proxy with `no_proxy`, configurable retries with backoff/`Retry-After`, and strict TLS verification.

### WebSockets & HTTPS

```odin
import server "libs:odin-http/server"
import ws     "libs:odin-http/websocket"
import _      "libs:odin-http/openssl"

// Inside any handler:
ws.upgrade(req, res, {compression = true}, {
	on_message = proc(c: ^ws.Conn, kind: ws.Message_Kind, data: []byte) { ws.send(c, kind, data) },
})

// HTTPS server:
opts := server.Default_Server_Opts
opts.tls = server.TLS_Opts{cert_file = "fullchain.pem", key_file = "privkey.pem"}
```

More runnable examples in [examples/](examples/) (`minimal`, `routing`, `complete`, `client`, `websocket`).

## Hardening, Tests & Performance

- **Protocol & security**: strict RFC 9110/9112 framing (`Host`, authority, `CONNECT`, CL/TE smuggling,
  hop-by-hop trailers), bounded headers/bodies/queues/mailboxes, symlink-confined static serving,
  RFC 6265bis `Cookie_Jar` protections, TLS 1.2/1.3 only (no renegotiation/compression), WebSockets
  517/517 Autobahn TestSuite.
- **Verification**: 300+ unit, live-server, router, middleware, static, multipart, WebSocket, client,
  fuzz, and adversarial IQA tests (`tests/iqa/`), all passing with tracking-allocator leak failure
  and AddressSanitizer on macOS (`kqueue`) and Linux (`io_uring`).
- **Performance**: see [docs/PERFORMANCE.md](docs/PERFORMANCE.md) for the 5-language shootout
  (C, Odin, Rust, Go, Blood), profiler breakdown, and optimization roadmap.
- **Not included**: HTTP/2, ACME (put Caddy in front if you need HTTP/2/3 or auto-TLS), Windows.

```sh
scripts/test.sh --asan                       # all suites + import checks + wasm32 + fuzz + IQA (normal & ASan)
scripts/test-linux.sh --asan --stress 10     # Linux io_uring container + stress tests
scripts/interop.sh                           # curl, Python, Caddy interop
```

## License

MIT — see [LICENSE](LICENSE). Original work by Laytan Laats.
