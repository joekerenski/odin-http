// Adversarial IQA red-team target server for odin-http v2.
//
// Runs both HTTP and HTTPS listeners bound strictly to the requested IP (default 127.0.0.1,
// pass --bind=100.122.48.34 on milo for Tailnet-only red-teaming). Exposes every v2 package:
// server, router, middleware (compress+pool, rate_limit, cors, security_headers, csrf_protect),
// static (precompressed + escaping symlink canary), multipart (buffered + streaming),
// websocket (plain + permessage-deflate), SSE, trailers, Worker_Pool, and handler_timeout.
package iqa_target_server

import "core:fmt"
import "core:log"
import "core:mem"
import "core:nbio"
import "core:net"
import "core:os"
import "core:strconv"
import "core:strings"
import "core:sync"
import "core:thread"
import "core:time"

import http "../../.."
import "../../../middleware"
import "../../../multipart"
import _ "../../../openssl"
import "../../../router"
import "../../../server"
import "../../../static"
import ws "../../../websocket"

App :: struct {
	static_root:  string,
	static_opts:  static.Opts,
	pool:         server.Worker_Pool,
	comp_pool:    middleware.Compress_Pool,
	comp_opts:    middleware.Compress_Opts,
	rl_data:      middleware.Rate_Limit_Data,
	rl_opts:      middleware.Rate_Limit_Opts,
	sec_opts:     middleware.Security_Headers_Opts,
	csrf_opts:    middleware.CSRF_Opts,
	cors_opts:    middleware.CORS_Opts,
	big_text:     string,
	reqs_handled: int,
}

g_app: App

setup_static_fixtures :: proc(base_dir: string) -> (www_dir: string, ok: bool) {
	_ = os.make_directory(base_dir)
	www_dir = strings.concatenate({base_dir, "/www"})
	_ = os.make_directory(www_dir)
	sub_dir := strings.concatenate({www_dir, "/sub"})
	defer delete(sub_dir)
	_ = os.make_directory(sub_dir)

	// Canary file OUTSIDE www_dir that an escaping symlink points to.
	secret_path := strings.concatenate({base_dir, "/secret.txt"})
	defer delete(secret_path)
	if os.write_entire_file(secret_path, transmute([]byte)string("TOP_SECRET_CANARY_999\n")) != nil {
		return "", false
	}

	write_f :: proc(dir, name, content: string) {
		p := strings.concatenate({dir, "/", name})
		defer delete(p)
		_ = os.write_entire_file(p, transmute([]byte)content)
	}

	write_f(www_dir, "index.html", "<!doctype html><h1>odin-http iqa</h1>\n")
	write_f(www_dir, "hello.txt", "hello from odin-http v2 static\n")
	write_f(www_dir, "hello.txt.gz", "FAKE_GZIP_PRECOMPRESSED_PAYLOAD")
	write_f(www_dir, "hello.txt.br", "FAKE_BROTLI_PRECOMPRESSED_PAYLOAD")
	write_f(sub_dir, "index.html", "subdir index\n")

	escape_link := strings.concatenate({www_dir, "/escape.txt"})
	defer delete(escape_link)
	_ = os.remove(escape_link)
	_ = os.symlink("../secret.txt", escape_link)

	escape_gz := strings.concatenate({www_dir, "/hello.txt.escape.gz"})
	defer delete(escape_gz)
	_ = os.remove(escape_gz)
	_ = os.symlink("../secret.txt", escape_gz)

	inside_link := strings.concatenate({www_dir, "/inside.txt"})
	defer delete(inside_link)
	_ = os.remove(inside_link)
	_ = os.symlink("hello.txt", inside_link)

	return www_dir, true
}

build_router :: proc(r: ^router.Router) {
	router.router_init(r)

	router.route_get(r, "/health", server.handler(proc(req: ^server.Request, res: ^server.Response) {
		sync.atomic_add(&g_app.reqs_handled, 1)
		server.respond_plain(res, fmt.tprintf("ok reqs=%d tls=%v", sync.atomic_load(&g_app.reqs_handled), req.tls))
	}))

	echo_h := server.handler(proc(req: ^server.Request, res: ^server.Response) {
		sync.atomic_add(&g_app.reqs_handled, 1)
		server.body(req, -1, res, proc(ud: rawptr, b: server.Body, err: server.Body_Error) {
			res := (^server.Response)(ud)
			if err != nil {
				server.respond_plain(res, fmt.tprintf("body_err=%v", err), server.body_error_status(err))
				return
			}
			req := server.response_request(res)
			sb := strings.builder_make(server.response_arena(res))
			fmt.sbprintf(&sb, "method=%s\npath=%s\nhost=%s\nscheme=%s\ncookie=%s\nbody_len=%d\nbody=%s\n",
				http.method_string(req.method),
				req.url.path,
				server.request_host(req),
				server.request_scheme(req),
				http.headers_get(req.headers, "cookie"),
				len(b),
				b,
			)
			for k, v in http.headers_entries(req.trailers) {
				fmt.sbprintf(&sb, "trailer:%s=%s\n", k, v)
			}
			server.respond_plain(res, strings.to_string(sb))
		})
	})
	router.route_get(r, "/echo", echo_h)
	router.route_post(r, "/echo", echo_h)
	router.route_put(r, "/echo", echo_h)

	router.route_post(r, "/stream-echo", server.handler(proc(req: ^server.Request, res: ^server.Response) {
		State :: struct {
			res:   ^server.Response,
			total: int,
		}
		st := new(State, server.request_arena(req))
		st.res = res
		server.body_stream(req, 4 * mem.Megabyte, st, proc(ud: rawptr, data: []byte, done: bool, err: server.Body_Error) {
			st := (^State)(ud)
			if err != nil {
				server.respond_plain(st.res, fmt.tprintf("stream_err=%v", err), server.body_error_status(err))
				return
			}
			st.total += len(data)
			if done {
				req := server.response_request(st.res)
				server.respond_plain(st.res, fmt.tprintf("stream_bytes=%d trailers=%d", st.total, http.headers_count(req.trailers)))
				return
			}
			server.body_stream_next(server.response_request(st.res))
		})
	}))

	router.route_post(r, "/multipart", server.handler(proc(req: ^server.Request, res: ^server.Response) {
		server.body(req, 2 * mem.Megabyte, res, proc(ud: rawptr, b: server.Body, err: server.Body_Error) {
			res := (^server.Response)(ud)
			if err != nil {
				server.respond_status(res, server.body_error_status(err))
				return
			}
			req := server.response_request(res)
			fields, merr := multipart.multipart_parse(req, b, allocator = server.response_arena(res))
			if merr != nil {
				server.respond_plain(res, fmt.tprintf("multipart_err=%v", merr), multipart.multipart_error_status(merr))
				return
			}
			sb := strings.builder_make(server.response_arena(res))
			for f in fields {
				fmt.sbprintf(&sb, "field:%s:%s:%d\n", f.name, f.filename, len(f.data))
			}
			server.respond_plain(res, strings.to_string(sb))
		})
	}))

	router.route_get(r, "/sse", server.handler(proc(req: ^server.Request, res: ^server.Response) {
		s := server.sse_start(res)
		for i in 1 ..= 3 {
			_ = server.sse_send(s, {event = "tick", id = fmt.tprint(i), data = fmt.tprintf("event-%d", i)})
		}
		_ = server.sse_comment(s, "done")
		server.response_stream_end(s)
	}))

	router.route_get(r, "/trailers", server.handler(proc(req: ^server.Request, res: ^server.Response) {
		http.headers_set(&res.headers, "trailer", "x-checksum")
		s := server.response_stream(res, .OK)
		_ = server.response_stream_write_string(s, "chunked-with-trailer")
		_ = server.response_stream_set_trailer(s, "x-checksum", "abc123")
		server.response_stream_end(s)
	}))

	router.route_get(r, "/204", server.handler(proc(req: ^server.Request, res: ^server.Response) {
		res.status = .No_Content
		server.body_set(res, "MUST_BE_STRIPPED")
		server.respond(res)
	}))
	router.route_get(r, "/304", server.handler(proc(req: ^server.Request, res: ^server.Response) {
		res.status = .Not_Modified
		server.body_set(res, "MUST_BE_STRIPPED")
		server.respond(res)
	}))

	router.route_get(r, "/compress", server.handler(proc(req: ^server.Request, res: ^server.Response) {
		server.respond_plain(res, g_app.big_text)
	}))

	router.route_get(r, "/users/me", server.handler(proc(req: ^server.Request, res: ^server.Response) {
		server.respond_plain(res, "static:me")
	}))
	router.route_get(r, "/users/:id", server.handler(proc(req: ^server.Request, res: ^server.Response) {
		id, _ := router.param_decoded(req, "id", server.response_arena(res))
		server.respond_plain(res, fmt.tprintf("param:%s", id))
	}))
	router.route_get(r, "/static/*rest", server.handler(proc(req: ^server.Request, res: ^server.Response) {
		static.serve_dir(res, "/static", g_app.static_root, req.url.raw, g_app.static_opts)
	}))

	// CSRF-protected POST route.
	csrf_inner := new(server.Handler)
	csrf_inner^ = server.handler(proc(req: ^server.Request, res: ^server.Response) {
		server.respond_plain(res, "csrf-ok")
	})
	router.route_post(r, "/csrf", middleware.csrf_protect(csrf_inner, &g_app.csrf_opts))

	// Tightly rate-limited route (5 req / 2s).
	rl_inner := new(server.Handler)
	rl_inner^ = server.handler(proc(req: ^server.Request, res: ^server.Response) {
		server.respond_plain(res, "rl-ok")
	})
	g_app.rl_opts = {window = 2 * time.Second, max = 5, max_clients = 1024}
	router.route_get(r, "/limited", middleware.rate_limit(&g_app.rl_data, rl_inner, &g_app.rl_opts))

	// Offload to Worker_Pool and reply cross-thread.
	router.route_get(r, "/worker", server.handler(proc(req: ^server.Request, res: ^server.Response) {
		Job :: struct { handle: server.Response_Handle }
		job := new(Job)
		job.handle = server.response_handle(res)
		ok := server.worker_pool_submit(&g_app.pool, proc(ud: rawptr) {
			j := (^Job)(ud)
			defer free(j)
			time.sleep(5 * time.Millisecond)
			_ = server.respond_from_any_thread(j.handle, .OK, transmute([]byte)string("from-worker"), "text/plain; charset=utf-8")
		}, job)
		if !ok {
			free(job)
			server.respond_status(res, .Service_Unavailable)
		}
	}))

	// Deliberately never responds, to exercise handler_timeout (3s).
	router.route_get(r, "/hang", server.handler(proc(req: ^server.Request, res: ^server.Response) {}))

	// WebSocket echo (plain & permessage-deflate).
	ws_echo_cb := ws.Callbacks{
		on_message = proc(c: ^ws.Conn, kind: ws.Message_Kind, data: []byte) {
			_ = ws.send(c, kind, data)
		},
	}
	router.route_get(r, "/ws", server.handler(proc(req: ^server.Request, res: ^server.Response) {
		cb := ws.Callbacks{
			on_message = proc(c: ^ws.Conn, kind: ws.Message_Kind, data: []byte) {
				_ = ws.send(c, kind, data)
			},
		}
		_ = ws.upgrade(req, res, {
			max_message_size = 1 * mem.Megabyte,
			send_queue_limit = 512 * mem.Kilobyte,
			check_origin     = ws.allow_any_origin,
		}, cb)
	}))
	_ = ws_echo_cb
	router.route_get(r, "/wsz", server.handler(proc(req: ^server.Request, res: ^server.Response) {
		cb := ws.Callbacks{
			on_message = proc(c: ^ws.Conn, kind: ws.Message_Kind, data: []byte) {
				_ = ws.send(c, kind, data)
			},
		}
		_ = ws.upgrade(req, res, {
			max_message_size = 1 * mem.Megabyte,
			send_queue_limit = 512 * mem.Kilobyte,
			compression      = true,
			check_origin     = ws.allow_any_origin,
		}, cb)
	}))
}

TLS_Thread_Args :: struct {
	srv:      ^server.Server,
	endpoint: net.Endpoint,
	opts:     server.Server_Opts,
	handler:  server.Handler,
}

main :: proc() {
	context.logger = log.create_console_logger(.Info)

	bind_ip := "127.0.0.1"
	http_port := 18080
	https_port := 18443
	cert_file := ""
	key_file := ""
	fixture_dir := "/tmp/odin-http-iqa-fixtures"

	for arg in os.args[1:] {
		switch {
		case strings.has_prefix(arg, "--bind="):
			bind_ip = arg[len("--bind="):]
		case strings.has_prefix(arg, "--port="):
			if p, ok := strconv.parse_int(arg[len("--port="):]); ok { http_port = p }
		case strings.has_prefix(arg, "--tls-port="):
			if p, ok := strconv.parse_int(arg[len("--tls-port="):]); ok { https_port = p }
		case strings.has_prefix(arg, "--cert="):
			cert_file = arg[len("--cert="):]
		case strings.has_prefix(arg, "--key="):
			key_file = arg[len("--key="):]
		case strings.has_prefix(arg, "--fixtures="):
			fixture_dir = arg[len("--fixtures="):]
		}
	}

	addr := net.parse_address(bind_ip)
	if addr == nil {
		fmt.eprintfln("invalid bind IP: %s", bind_ip)
		os.exit(1)
	}

	www_dir, ok := setup_static_fixtures(fixture_dir)
	if !ok {
		fmt.eprintln("failed to set up static fixtures")
		os.exit(1)
	}
	g_app.static_root = www_dir
	g_app.static_opts = {
		precompressed            = true,
		cache_control            = "public, max-age=60",
		index_file               = "index.html",
		redirect_dirs            = true,
		follow_external_symlinks = false,
	}
	g_app.big_text = strings.repeat("The quick brown fox jumps over the lazy dog. ", 100)
	middleware.compress_pool_init(&g_app.comp_pool)
	g_app.comp_opts = {level = 1, min_size = 256, pool = &g_app.comp_pool}
	g_app.sec_opts = middleware.Default_Security_Headers_Opts
	g_app.cors_opts = {allowed_origins = {"https://trusted.example"}}
	_ = server.worker_pool_init(&g_app.pool, 4, 256)

	r: router.Router
	build_router(&r)

	chain: middleware.Chain
	middleware.chain_init(&chain, router.router_handler(&r))
	middleware.chain_push(&chain, middleware.compress(middleware.chain_inner(&chain), &g_app.comp_opts))
	middleware.chain_push(&chain, middleware.security_headers(middleware.chain_inner(&chain), &g_app.sec_opts))
	middleware.chain_push(&chain, middleware.cors(middleware.chain_inner(&chain), &g_app.cors_opts))
	top := middleware.chain_handler(&chain)

	opts := server.Default_Server_Opts
	opts.thread_count = 2
	opts.max_body_size = 2 * mem.Megabyte
	opts.max_connections = 512
	opts.header_timeout = 5 * time.Second
	opts.body_read_timeout = 5 * time.Second
	opts.idle_timeout = 15 * time.Second
	opts.write_timeout = 5 * time.Second
	opts.handler_timeout = 3 * time.Second
	opts.shutdown_timeout = 5 * time.Second

	http_srv: server.Server
	if err := server.listen(&http_srv, {address = addr, port = http_port}, opts); err != nil {
		fmt.eprintfln("http listen failed: %v", err)
		os.exit(1)
	}
	server.server_shutdown_on_interrupt(&http_srv)

	// Optional HTTPS listener on a background thread when cert/key are provided.
	https_srv: server.Server
	https_thread: ^thread.Thread
	tls_args: TLS_Thread_Args
	if cert_file != "" && key_file != "" {
		tls_opts := opts
		tls_opts.tls = server.TLS_Opts{cert_file = cert_file, key_file = key_file, hsts_max_age = 3600 * time.Second}
		tls_args = {
			srv      = &https_srv,
			endpoint = {address = addr, port = https_port},
			opts     = tls_opts,
			handler  = top,
		}
		https_thread = thread.create_and_start_with_poly_data(&tls_args, proc(a: ^TLS_Thread_Args) {
			if err := server.listen_and_serve(a.srv, a.handler, a.endpoint, a.opts); err != nil {
				fmt.eprintfln("https listen_and_serve failed: %v", err)
			}
		})
		fmt.printfln("IQA target HTTPS listening on https://%s:%d", bind_ip, https_port)
	}

	fmt.printfln("IQA target HTTP  listening on http://%s:%d", bind_ip, http_port)
	_ = server.serve(&http_srv, top)

	if https_thread != nil {
		server.server_shutdown(&https_srv)
		thread.join(https_thread)
		thread.destroy(https_thread)
	}
	middleware.chain_destroy(&chain)
	router.router_destroy(&r)
	middleware.rate_limit_destroy(&g_app.rl_data)
	middleware.compress_pool_destroy(&g_app.comp_pool)
	server.worker_pool_destroy(&g_app.pool)
	_ = nbio.current_thread_event_loop()
}
