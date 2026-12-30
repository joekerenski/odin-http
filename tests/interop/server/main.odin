// Server for the interop tests (tests/interop/test_interop.py, run by scripts/interop.sh): real
// clients (curl, Python, Caddy as a reverse proxy) against the endpoints below.
//
//	interop <port> <file> [<tls port> <cert> <key>]
//
// <file> is served at /file (ranges). With a TLS port the same routes are also served over the
// server's own TLS (HSTS on), for testing it without Caddy.
package interop_server

import "core:crypto/sha2"
import "core:encoding/hex"
import "core:fmt"
import "core:log"
import "core:mem"
import "core:net"
import "core:os"
import "core:strconv"
import "core:strings"
import "core:thread"
import "core:time"

import http "../../.."
import "../../../middleware"
import "../../../multipart"
import "../../../router"
import "../../../server"
import "../../../static"
import ws "../../../websocket"
import _ "../../../openssl"

file_path: string

sha_hex :: proc(sha: ^sha2.Context_256) -> string {
	sum: [sha2.DIGEST_SIZE_256]byte
	sha2.final(sha, sum[:])
	return string(hex.encode(sum[:], context.temp_allocator))
}

main :: proc() {
	context.logger = log.create_console_logger(.Debug if os.get_env("DEBUG", context.temp_allocator) != "" else .Warning)
	if len(os.args) < 3 {
		fmt.eprintln("usage: interop <port> <file> [<tls port> <cert> <key>]")
		os.exit(2)
	}
	port, _ := strconv.parse_int(os.args[1])
	file_path = os.args[2]

	r: router.Router
	router.router_init(&r)

	// Plain response.
	_ = router.route_get(&r, "/hello", server.handler(proc(_: ^server.Request, res: ^server.Response) {
		server.respond_plain(res, "hello")
	}))

	// The request body (Content-Length or chunked, Expect: 100-continue honoured), back as is.
	_ = router.route_post(&r, "/echo", server.handler(proc(req: ^server.Request, res: ^server.Response) {
		server.body(req, -1, res, proc(res: rawptr, body: server.Body, err: server.Body_Error) {
			res := (^server.Response)(res)
			if err != nil {
				server.respond(res, server.body_error_status(err))
				return
			}
			http.headers_set_content_type(&res.headers, "application/octet-stream")
			server.body_set(res, body)
			server.respond(res, http.Status.OK)
		})
	}))

	// The body streamed (body_stream): "<bytes> <sha256 hex>".
	_ = router.route_post(&r, "/upload", server.handler(proc(req: ^server.Request, res: ^server.Response) {
		Up :: struct { req: ^server.Request, res: ^server.Response, n: int, sha: sha2.Context_256 }
		up := new(Up, context.temp_allocator)
		up^ = {req = req, res = res}
		sha2.init_256(&up.sha)
		server.body_stream(req, -1, up, proc(up: rawptr, data: []byte, done: bool, err: server.Body_Error) {
			up := (^Up)(up)
			if err != nil {
				server.respond(up.res, server.body_error_status(err))
				return
			}
			up.n += len(data)
			sha2.update(&up.sha, data)
			if !done {
				server.body_stream_next(up.req)
				return
			}
			server.respond_plain(up.res, fmt.tprintf("%i %s", up.n, sha_hex(&up.sha)))
		})
	}))

	// Rejects the upload after its first piece, 413.
	_ = router.route_post(&r, "/upload-reject", server.handler(proc(req: ^server.Request, res: ^server.Response) {
		server.body_stream(req, -1, res, proc(res: rawptr, _: []byte, _: bool, err: server.Body_Error) {
			server.respond((^server.Response)(res), http.Status.Payload_Too_Large)
		})
	}))

	// A multipart/form-data form, streamed: a line per part, "<name>|<filename>|<content type>|<bytes>|<sha256 hex>".
	_ = router.route_post(&r, "/form", server.handler(proc(req: ^server.Request, res: ^server.Response) {
		Form :: struct { req: ^server.Request, res: ^server.Response, out: strings.Builder, n: int, sha: sha2.Context_256 }
		f := new(Form, context.temp_allocator)
		f^ = {req = req, res = res, out = strings.builder_make(context.temp_allocator)}
		multipart.multipart_stream(req, -1, f, proc(f: rawptr, event: multipart.Multipart_Event, part: ^multipart.Multipart_Part, data: []byte, err: multipart.Multipart_Error) {
			f := (^Form)(f)
			switch event {
			case .Part:
				f.n = 0
				sha2.init_256(&f.sha)
			case .Data:
				f.n += len(data)
				sha2.update(&f.sha, data)
			case .Part_End:
				fmt.sbprintf(&f.out, "%s|%s|%s|%i|%s\n", part.name, part.filename, part.content_type, f.n, sha_hex(&f.sha))
			case .Done:
				if err != nil {
					server.respond(f.res, multipart.multipart_error_status(err))
				} else {
					server.respond_plain(f.res, strings.to_string(f.out))
				}
				return
			}
			multipart.multipart_next(f.req)
		})
	}))

	// ?size=N bytes of a known pattern (byte i is i % 251).
	_ = router.route_get(&r, "/big", server.handler(proc(req: ^server.Request, res: ^server.Response) {
		size_str, _ := http.query_get(req.url, "size")
		size, _ := strconv.parse_int(size_str)
		size = clamp(size, 0, 64 * mem.Megabyte)
		buf := make([]byte, size, context.temp_allocator)
		for &b, i in buf { b = byte(i % 251) }
		http.headers_set_content_type(&res.headers, "application/octet-stream")
		server.body_set(res, buf)
		server.respond(res, http.Status.OK)
	}))

	// ?n=N lines, sent with chunked Transfer-Encoding.
	_ = router.route_get(&r, "/stream", server.handler(proc(req: ^server.Request, res: ^server.Response) {
		n_str, _ := http.query_get(req.url, "n")
		n, _ := strconv.parse_int(n_str)
		stream := server.response_stream(res, .OK, {max_buffer = 16 * mem.Megabyte})
		line := strings.builder_make(context.temp_allocator)
		for i in 0 ..< clamp(n, 0, 100_000) {
			strings.builder_reset(&line)
			fmt.sbprintf(&line, "line %i\n", i)
			server.response_stream_write_string(stream, strings.to_string(line))
		}
		server.response_stream_end(stream)
	}))

	_ = router.route_get(&r, "/file", server.handler(proc(_: ^server.Request, res: ^server.Response) {
		static.serve_file(res, file_path)
	}))

	// The client address the server attributes the request to (what the rate limiter keys on),
	// assuming one trusted proxy.
	_ = router.route_get(&r, "/whoami", server.handler(proc(req: ^server.Request, res: ^server.Response) {
		server.respond_plain(res, net.to_string(middleware.request_client_key(req, 1), context.temp_allocator))
	}))

	// 3 requests per client per minute, behind one proxy.
	limited_inner := server.handler(proc(_: ^server.Request, res: ^server.Response) { server.respond_plain(res, "ok") })
	limit_opts := middleware.Rate_Limit_Opts{window = time.Minute, max = 3, trusted_proxies = 1}
	limit_data: middleware.Rate_Limit_Data
	_ = router.route_get(&r, "/limited", middleware.rate_limit(&limit_data, &limited_inner, &limit_opts))

	// WebSocket echo, compression offered, the default (same origin) check.
	_ = router.route_get(&r, "/ws", server.handler(proc(req: ^server.Request, res: ^server.Response) {
		ws.upgrade(req, res, {compression = true, max_message_size = 16 * mem.Megabyte, send_queue_limit = 64 * mem.Megabyte}, {
			on_message = proc(c: ^ws.Conn, kind: ws.Message_Kind, data: []byte) { ws.send(c, kind, data) },
		})
	}))

	s: server.Server
	server.server_shutdown_on_interrupt(&s)
	opts := server.Default_Server_Opts
	opts.thread_count = 2
	opts.max_body_size = 32 * mem.Megabyte
	// Shorter than Caddy's pool idle timeout (2 minutes), so the tests see the server closing pooled connections.
	opts.idle_timeout = 2 * time.Second

	handler := router.router_handler(&r)
	if len(os.args) >= 6 {
		tls_port, _ := strconv.parse_int(os.args[3])
		tls_opts := opts
		tls_opts.tls = server.TLS_Opts{cert_file = os.args[4], key_file = os.args[5], hsts_max_age = 24 * time.Hour}
		TLS_Server :: struct { s: server.Server, handler: server.Handler, port: int, opts: server.Server_Opts }
		ts := new(TLS_Server)
		ts^ = {handler = handler, port = tls_port, opts = tls_opts}
		thread.create_and_start_with_poly_data(ts, proc(ts: ^TLS_Server) {
			err := server.listen_and_serve(&ts.s, ts.handler, net.Endpoint{address = net.IP4_Loopback, port = ts.port}, ts.opts)
			if err != nil { fmt.eprintln("listen (TLS):", err) }
		}, context)
	}

	err := server.listen_and_serve(&s, handler, net.Endpoint{address = net.IP4_Loopback, port = port}, opts)
	if err != nil { fmt.eprintln("listen:", err) }
}
