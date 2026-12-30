// Benchmark server. Built against the v2 split packages; bench/http.sh copies the library into a
// collection as `lib:http` (with its subpackages at `lib:http/<pkg>`):
//
//	odin build bench/server -o:speed -collection:lib=<path containing the http package dir>
package bench_server

import "core:fmt"
import "core:log"
import "core:net"
import "core:os"
import "core:strconv"
import "core:strings"

import http "lib:http"
import server "lib:http/server"
import static_files "lib:http/static"
// The TLS engine, for -define:TLS_CERT=... runs.
import _ "lib:http/openssl"

BIG: string

// Server threads, 0: one per core.
THREADS :: #config(THREADS, 0)

// HTTPS with this certificate and key (current version only, older ones have no TLS).
TLS_CERT :: #config(TLS_CERT, "")
TLS_KEY  :: #config(TLS_KEY, "")

main :: proc() {
	context.logger = log.create_console_logger(.Error)
	BIG = strings.repeat("x", 64 * 1024)

	port := 8081
	if len(os.args) > 1 { port, _ = strconv.parse_int(os.args[1]) }

	s: server.Server
	handler := server.handler(proc(req: ^server.Request, res: ^server.Response) {
		switch req.url.path {
		case "/plain":
			server.respond_plain(res, "Hello, World!")
		case "/json":
			res.status = .OK
			http.headers_set_content_type(&res.headers, "application/json")
			server.body_set(res, `{"message":"Hello, World!"}`)
			server.respond(res)
		case "/big":
			server.respond_plain(res, BIG)
		case "/echo":
			server.body(req, -1, res, proc(res: rawptr, body: server.Body, err: server.Body_Error) {
				res := (^server.Response)(res)
				if err != nil {
					server.respond(res, server.body_error_status(err))
					return
				}
				server.respond_plain(res, body)
			})
		case:
			if strings.has_prefix(req.url.path, "/static/") {
				static_files.serve_dir(res, "/static", "bench/static", req.url.raw)
				return
			}
			server.respond(res, http.Status.Not_Found)
		}
	})

	opts := server.Default_Server_Opts
	when THREADS > 0 { opts.thread_count = THREADS }
	when TLS_CERT != "" { opts.tls = server.TLS_Opts{cert_file = TLS_CERT, key_file = TLS_KEY} }
	when #config(NO_TIMEOUTS, false) {
		opts.idle_timeout      = -1
		opts.header_timeout    = -1
		opts.body_read_timeout = -1
		opts.write_timeout     = -1
	}

	server.server_shutdown_on_interrupt(&s)
	fmt.println(server.listen_and_serve(&s, handler, net.Endpoint{address = net.IP4_Loopback, port = port}, opts))
}
