package tests_server

import "core:bytes"
import "core:fmt"
import "core:net"
import "core:strings"
import "core:sync"
import "core:sys/posix"
import "core:testing"
import "core:thread"
import "core:time"

import http "../.."
import "../../client"
import server "../../server"

STAGE3_TLS_DIR :: #directory + "/testdata/tls/"
STAGE3_CA_A :: STAGE3_TLS_DIR + "ca_a.pem"

@(private="file")
stage3_tls_opts :: proc() -> server.Server_Opts {
	opts := server.Default_Server_Opts
	opts.tls = server.TLS_Opts{
		cert_file = STAGE3_TLS_DIR + "server_a.pem",
		key_file  = STAGE3_TLS_DIR + "server_a.key",
	}
	return opts
}

@(private="file")
stage3_read_head_fixed :: proc(sock: net.TCP_Socket, buf: []byte) -> (head: string, ok: bool) {
	n := 0
	for n < len(buf) {
		got, err := tcp_recv(sock, buf[n:])
		if err != nil || got <= 0 { return "", false }
		n += got
		if idx := strings.index(string(buf[:n]), "\r\n\r\n"); idx >= 0 {
			return string(buf[:idx]), true
		}
	}
	return "", false
}

@(private="file")
stage3_header_value :: proc(head, name: string) -> (value: string, ok: bool) {
	rest := head
	if nl := strings.index(rest, "\r\n"); nl >= 0 {
		rest = rest[nl + 2:]
	} else {
		return "", false
	}
	for line in strings.split_iterator(&rest, "\r\n") {
		colon := strings.index_byte(line, ':')
		if colon <= 0 { continue }
		if http.ascii_equal_fold(line[:colon], name) {
			return http.trim_ows(line[colon + 1:]), true
		}
	}
	return "", false
}

@(private="file")
stage3_copy_fixed :: proc(dst: []byte, src: string) -> int {
	n := min(len(dst), len(src))
	copy(dst[:n], src[:n])
	return n
}

@(private="file")
stage3_send_all :: proc(sock: net.TCP_Socket, data: []byte) -> bool {
	sent := 0
	for sent < len(data) {
		n, err := tcp_send(sock, data[sent:])
		if err != nil || n <= 0 { return false }
		sent += n
	}
	return true
}

// --- Hung raw server (for cancellation tests) ---

@(private="file")
Stage3_Hang_Server :: struct {
	listen:    net.TCP_Socket,
	port:      int,
	thread:    ^thread.Thread,
	got:       sync.Sema,
	stop:      i32,
	read_head: bool,
}

@(private="file")
stage3_hang_thread :: proc(s: ^Stage3_Hang_Server) {
	conn, _, err := tcp_accept(s.listen)
	if err != nil {
		sync.sema_post(&s.got)
		return
	}
	if s.read_head {
		buf: [4096]byte
		_, _ = stage3_read_head_fixed(conn, buf[:])
	}
	sync.sema_post(&s.got)
	for sync.atomic_load(&s.stop) == 0 {
		time.sleep(5 * time.Millisecond)
	}
	net.close(conn)
}

@(private="file")
stage3_hang_start :: proc(read_head: bool) -> ^Stage3_Hang_Server {
	s := new(Stage3_Hang_Server)
	s.read_head = read_head
	err: net.Network_Error
	s.listen, err = net.listen_tcp({net.IP4_Loopback, 0})
	assert(err == nil)
	ep, _ := net.bound_endpoint(s.listen)
	s.port = ep.port
	net.set_option(s.listen, .Receive_Timeout, 5 * time.Second)
	s.thread = thread.create_and_start_with_poly_data(s, stage3_hang_thread, context)
	return s
}

@(private="file")
stage3_hang_stop :: proc(s: ^Stage3_Hang_Server) {
	sync.atomic_store(&s.stop, 1)
	net.close(s.listen)
	thread.join(s.thread)
	thread.destroy(s.thread)
	free(s)
}

@(private="file")
Stage3_Cancel_Job :: struct {
	url_buf: [256]byte,
	url_len: int,
	opts:    client.Opts,
	res:     client.Response,
	err:     client.Error,
	elapsed: time.Duration,
	done:    sync.Sema,
}

@(private="file")
stage3_cancel_job_thread :: proc(j: ^Stage3_Cancel_Job) {
	url := string(j.url_buf[:j.url_len])
	start := time.tick_now()
	j.res, j.err = client.get(url, j.opts)
	j.elapsed = time.tick_since(start)
	sync.sema_post(&j.done)
}

@(test)
stage3_client_cancel_in_flight :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)
	q: Quarantine
	context.allocator = quarantine_allocator(&q)
	defer client.close_idle_connections()

	srv := stage3_hang_start(true)
	defer stage3_hang_stop(srv)

	tok: client.Cancel_Token
	client.cancel_token_init(&tok)
	job: Stage3_Cancel_Job
	url := fmt.tprintf("http://127.0.0.1:%i/hang", srv.port)
	job.url_len = stage3_copy_fixed(job.url_buf[:], url)
	job.opts = client.Default_Opts
	job.opts.timeout = 10 * time.Second
	job.opts.cancel = &tok
	th := thread.create_and_start_with_poly_data(&job, stage3_cancel_job_thread, context)

	sync.sema_wait(&srv.got)
	time.sleep(30 * time.Millisecond)
	client.cancel_token_cancel(&tok)
	sync.sema_wait(&job.done)
	thread.join(th)
	thread.destroy(th)

	testing.expectf(t, job.err == .Cancelled, "in-flight cancel: got %v", job.err)
	testing.expectf(t, job.elapsed < 2 * time.Second, "cancel took %v", job.elapsed)
	client.response_destroy(&job.res)
}

@(test)
stage3_client_cancel_tls_handshake :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)
	q: Quarantine
	context.allocator = quarantine_allocator(&q)
	defer client.close_idle_connections()

	// Accepts the TCP connection but never answers the TLS ClientHello.
	srv := stage3_hang_start(false)
	defer stage3_hang_stop(srv)

	tok: client.Cancel_Token
	client.cancel_token_init(&tok)
	job: Stage3_Cancel_Job
	url := fmt.tprintf("https://127.0.0.1:%i/", srv.port)
	job.url_len = stage3_copy_fixed(job.url_buf[:], url)
	job.opts = client.Default_Opts
	job.opts.timeout = 10 * time.Second
	job.opts.tls_ca_file = STAGE3_CA_A
	job.opts.cancel = &tok
	th := thread.create_and_start_with_poly_data(&job, stage3_cancel_job_thread, context)

	sync.sema_wait(&srv.got)
	time.sleep(50 * time.Millisecond)
	client.cancel_token_cancel(&tok)
	sync.sema_wait(&job.done)
	thread.join(th)
	thread.destroy(th)

	testing.expectf(t, job.err == .Cancelled, "TLS handshake cancel: got %v", job.err)
	testing.expectf(t, job.elapsed < 2 * time.Second, "TLS cancel took %v", job.elapsed)
	client.response_destroy(&job.res)
}

// --- Cookie jar live ---

@(private="file")
stage3_cookie_live_handler :: proc() -> server.Handler {
	return server.Handler{
		handle = proc(_: ^server.Handler, req: ^server.Request, res: ^server.Response) {
			switch req.url.path {
			case "/set":
				append(&res.cookies,
					http.Cookie{name = "a", value = "1", path = "/"},
					http.Cookie{name = "b", value = "2", path = "/"},
				)
				server.respond_plain(res, "set")
			case "/redirect-set":
				append(&res.cookies, http.Cookie{name = "redirect", value = "yes", path = "/"})
				http.headers_set(&res.headers, "location", "/check")
				server.respond(res, http.Status.Found)
			case "/set-secure":
				append(&res.cookies, http.Cookie{name = "sec", value = "1", path = "/", secure = true})
				server.respond_plain(res, "secure")
			case "/delete":
				append(&res.cookies, http.Cookie{name = "a", value = "", path = "/", max_age_secs = 0})
				server.respond_plain(res, "deleted")
			case "/path/secret":
				append(&res.cookies, http.Cookie{name = "p", value = "secret", path = "/path"})
				server.respond_plain(res, "path-set")
			case "/path/check", "/check":
				cookie, has := http.headers_get(req.headers, "cookie")
				server.respond_plain(res, cookie if has else "<none>")
			case:
				server.respond(res, http.Status.Not_Found)
			}
		},
	}
}

@(test)
stage3_client_cookie_jar_live :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)
	q: Quarantine
	context.allocator = quarantine_allocator(&q)
	defer client.close_idle_connections()

	jar: client.Cookie_Jar
	client.jar_init(&jar, context.allocator)
	defer client.jar_destroy(&jar)

	ts := server_start(t, stage3_cookie_live_handler(), threads = 2)
	defer server_stop(ts)
	base := fmt.tprintf("http://127.0.0.1:%i", ts.port)
	opts := client.Default_Opts
	opts.jar = &jar

	// Cookies set on a redirect response are stored and sent on the redirect hop.
	res, err := client.get(fmt.tprintf("%s/redirect-set", base), opts)
	testing.expectf(t, err == nil && res.status == .OK && res.body == "redirect=yes", "redirect cookie: %v %v %q", err, res.status, res.body)
	client.response_destroy(&res)

	res, err = client.get(fmt.tprintf("%s/set", base), opts)
	testing.expectf(t, err == nil && res.body == "set", "set: %v %q", err, res.body)
	client.response_destroy(&res)

	res, err = client.get(fmt.tprintf("%s/check", base), opts)
	testing.expectf(t, err == nil && strings.contains(res.body, "a=1") && strings.contains(res.body, "b=2") && strings.contains(res.body, "redirect=yes"),
		"jar send: %v %q", err, res.body)
	client.response_destroy(&res)

	// Secure cookies are stored but not sent over http://.
	res, err = client.get(fmt.tprintf("%s/set-secure", base), opts)
	testing.expectf(t, err == nil && res.body == "secure", "set secure: %v %q", err, res.body)
	client.response_destroy(&res)
	res, err = client.get(fmt.tprintf("%s/check", base), opts)
	testing.expectf(t, err == nil && !strings.contains(res.body, "sec=1"), "secure leaked: %v %q", err, res.body)
	client.response_destroy(&res)

	// Max-Age=0 deletes just that cookie.
	res, err = client.get(fmt.tprintf("%s/delete", base), opts)
	testing.expectf(t, err == nil && res.body == "deleted", "delete: %v %q", err, res.body)
	client.response_destroy(&res)
	res, err = client.get(fmt.tprintf("%s/check", base), opts)
	testing.expectf(t, err == nil && !strings.contains(res.body, "a=1") && strings.contains(res.body, "b=2"), "delete result: %v %q", err, res.body)
	client.response_destroy(&res)

	// Path-scoped cookie only goes to matching paths.
	res, err = client.get(fmt.tprintf("%s/path/secret", base), opts)
	testing.expectf(t, err == nil && res.body == "path-set", "path set: %v %q", err, res.body)
	client.response_destroy(&res)
	res, err = client.get(fmt.tprintf("%s/path/check", base), opts)
	testing.expectf(t, err == nil && strings.contains(res.body, "p=secret"), "path check: %v %q", err, res.body)
	client.response_destroy(&res)
	res, err = client.get(fmt.tprintf("%s/check", base), opts)
	testing.expectf(t, err == nil && !strings.contains(res.body, "p=secret"), "path leak: %v %q", err, res.body)
	client.response_destroy(&res)
}

// --- Loopback mock proxy ---

@(private="file")
Stage3_Proxy_Mode :: enum {
	Forward,
	Connect,
}

@(private="file")
Stage3_Proxy :: struct {
	listen:      net.TCP_Socket,
	port:        int,
	thread:      ^thread.Thread,
	mode:        Stage3_Proxy_Mode,
	accepted:    i32,
	line_buf:    [512]byte,
	line_len:    int,
	auth_buf:    [256]byte,
	auth_len:    int,
	host_buf:    [256]byte,
	host_len:    int,
	target_buf:  [256]byte,
	target_len:  int,
	connect_ok:  bool,
}

@(private="file")
stage3_proxy_relay :: proc(a, b: net.TCP_Socket) {
	fds := [2]posix.pollfd{
		{fd = posix.FD(a), events = {.IN}},
		{fd = posix.FD(b), events = {.IN}},
	}
	open := [2]bool{true, true}
	buf: [8192]byte
	for open[0] || open[1] {
		if !open[0] { fds[0].events = {} }
		if !open[1] { fds[1].events = {} }
		n := posix.poll(&fds[0], 2, 5000)
		if n <= 0 { break }
		if open[0] && fds[0].revents != {} {
			got, err := tcp_recv(a, buf[:])
			if err != nil || got <= 0 {
				open[0] = false
				_ = net.shutdown(b, .Send)
			} else if !stage3_send_all(b, buf[:got]) {
				open[0] = false
				_ = net.shutdown(b, .Send)
			}
		}
		if open[1] && fds[1].revents != {} {
			got, err := tcp_recv(b, buf[:])
			if err != nil || got <= 0 {
				open[1] = false
				_ = net.shutdown(a, .Send)
			} else if !stage3_send_all(a, buf[:got]) {
				open[1] = false
				_ = net.shutdown(a, .Send)
			}
		}
	}
}

@(private="file")
stage3_proxy_thread :: proc(p: ^Stage3_Proxy) {
	conn, _, err := tcp_accept(p.listen)
	if err != nil { return }
	sync.atomic_add(&p.accepted, 1)

	head_buf: [8192]byte
	head, ok := stage3_read_head_fixed(conn, head_buf[:])
	if !ok {
		net.close(conn)
		return
	}
	line := head
	if nl := strings.index(line, "\r\n"); nl >= 0 { line = line[:nl] }
	p.line_len = stage3_copy_fixed(p.line_buf[:], line)
	if auth, has := stage3_header_value(head, "proxy-authorization"); has {
		p.auth_len = stage3_copy_fixed(p.auth_buf[:], auth)
	}
	if host, has := stage3_header_value(head, "host"); has {
		p.host_len = stage3_copy_fixed(p.host_buf[:], host)
	}

	switch p.mode {
	case .Forward:
		body_buf: [2048]byte
		body := fmt.bprintf(body_buf[:], "line=%s\nauth=%s\nhost=%s",
			string(p.line_buf[:p.line_len]), string(p.auth_buf[:p.auth_len]), string(p.host_buf[:p.host_len]))
		resp_buf: [256]byte
		resp := fmt.bprintf(resp_buf[:], "HTTP/1.1 200 OK\r\nContent-Length: %i\r\nConnection: close\r\n\r\n", len(body))
		_ = stage3_send_all(conn, transmute([]byte)resp)
		_ = stage3_send_all(conn, transmute([]byte)body)
		net.close(conn)

	case .Connect:
		if !strings.has_prefix(line, "CONNECT ") {
			_ = stage3_send_all(conn, transmute([]byte)string("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n"))
			net.close(conn)
			return
		}
		authority := line[8:]
		if sp := strings.index_byte(authority, ' '); sp >= 0 { authority = authority[:sp] }
		p.target_len = stage3_copy_fixed(p.target_buf[:], authority)
		colon := strings.last_index_byte(authority, ':')
		if colon <= 0 {
			_ = stage3_send_all(conn, transmute([]byte)string("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n"))
			net.close(conn)
			return
		}
		host := authority[:colon]
		port, pok := http.parse_decimal(authority[colon + 1:])
		addr, ip_ok := net.parse_ip4_address(host)
		if !pok || !ip_ok {
			_ = stage3_send_all(conn, transmute([]byte)string("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n"))
			net.close(conn)
			return
		}
		upstream, derr := net.dial_tcp(net.Endpoint{address = addr, port = port})
		if derr != nil {
			_ = stage3_send_all(conn, transmute([]byte)string("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n"))
			net.close(conn)
			return
		}
		p.connect_ok = true
		_ = stage3_send_all(conn, transmute([]byte)string("HTTP/1.1 200 Connection Established\r\n\r\n"))
		stage3_proxy_relay(conn, upstream)
		net.close(conn)
		net.close(upstream)
	}
}

@(private="file")
stage3_proxy_start :: proc(p: ^Stage3_Proxy, mode: Stage3_Proxy_Mode) {
	p^ = {}
	p.mode = mode
	err: net.Network_Error
	p.listen, err = net.listen_tcp({net.IP4_Loopback, 0})
	assert(err == nil)
	ep, _ := net.bound_endpoint(p.listen)
	p.port = ep.port
	net.set_option(p.listen, .Receive_Timeout, 500 * time.Millisecond)
	p.thread = thread.create_and_start_with_poly_data(p, stage3_proxy_thread, context)
}

@(private="file")
stage3_proxy_stop :: proc(p: ^Stage3_Proxy) {
	net.close(p.listen)
	thread.join(p.thread)
	thread.destroy(p.thread)
}

@(test)
stage3_client_proxy_forward_and_no_proxy :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)
	q: Quarantine
	context.allocator = quarantine_allocator(&q)
	defer client.close_idle_connections()

	// HTTP forward proxy: absolute-form request-target + Proxy-Authorization.
	proxy: Stage3_Proxy
	stage3_proxy_start(&proxy, .Forward)
	proxy_url := fmt.tprintf("http://user:pass@127.0.0.1:%i", proxy.port)
	opts := client.Default_Opts
	opts.proxy = proxy_url
	opts.disable_keep_alive = true
	res, err := client.get("http://example.test:8080/path?q=1", opts)
	stage3_proxy_stop(&proxy)
	testing.expectf(t, err == nil && res.status == .OK, "forward proxy: %v %v", err, res.status)
	testing.expect_value(t, res.body, "line=GET http://example.test:8080/path?q=1 HTTP/1.1\nauth=Basic dXNlcjpwYXNz\nhost=example.test:8080")
	client.response_destroy(&res)
	testing.expect_value(t, sync.atomic_load(&proxy.accepted), i32(1))

	// NO_PROXY bypass (CIDR, then `*`): the target is reached directly and the proxy is untouched.
	ts := server_start(t, server.handler(proc(_: ^server.Request, res: ^server.Response) {
		server.respond_plain(res, "direct")
	}))
	defer server_stop(ts)
	bypass_proxy: Stage3_Proxy
	stage3_proxy_start(&bypass_proxy, .Forward)
	direct_url := fmt.tprintf("http://127.0.0.1:%i/", ts.port)
	for no_proxy in ([]string{"127.0.0.0/8", "*"}) {
		o := client.Default_Opts
		o.proxy = fmt.tprintf("http://127.0.0.1:%i", bypass_proxy.port)
		o.no_proxy = no_proxy
		o.disable_keep_alive = true
		r, e := client.get(direct_url, o)
		testing.expectf(t, e == nil && r.body == "direct", "no_proxy %q: %v %q", no_proxy, e, r.body)
		client.response_destroy(&r)
	}
	stage3_proxy_stop(&bypass_proxy)
	testing.expect_value(t, sync.atomic_load(&bypass_proxy.accepted), i32(0))
}

@(test)
stage3_client_proxy_connect_tls :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)
	q: Quarantine
	context.allocator = quarantine_allocator(&q)
	defer client.close_idle_connections()

	ts := server_start(t, server.handler(proc(req: ^server.Request, res: ^server.Response) {
		server.respond_plain(res, fmt.tprintf("tls=%v path=%s", req.tls, req.url.path))
	}), stage3_tls_opts(), threads = 2)
	defer server_stop(ts)

	proxy: Stage3_Proxy
	stage3_proxy_start(&proxy, .Connect)
	opts := client.Default_Opts
	opts.proxy = fmt.tprintf("http://user:pass@127.0.0.1:%i", proxy.port)
	opts.tls_ca_file = STAGE3_CA_A
	opts.disable_keep_alive = true
	opts.timeout = 10 * time.Second

	url := fmt.tprintf("https://127.0.0.1:%i/secure", ts.port)
	res, err := client.get(url, opts)
	stage3_proxy_stop(&proxy)
	testing.expectf(t, err == nil && res.status == .OK && res.body == "tls=true path=/secure", "CONNECT tunnel: %v %v %q", err, res.status, res.body)
	client.response_destroy(&res)
	testing.expect_value(t, sync.atomic_load(&proxy.accepted), i32(1))
	testing.expect(t, proxy.connect_ok)
	testing.expectf(t, string(proxy.line_buf[:proxy.line_len]) == fmt.tprintf("CONNECT 127.0.0.1:%i HTTP/1.1", ts.port),
		"CONNECT line: %q", string(proxy.line_buf[:proxy.line_len]))
	testing.expectf(t, string(proxy.target_buf[:proxy.target_len]) == fmt.tprintf("127.0.0.1:%i", ts.port),
		"CONNECT target: %q", string(proxy.target_buf[:proxy.target_len]))
	testing.expectf(t, string(proxy.auth_buf[:proxy.auth_len]) == "Basic dXNlcjpwYXNz",
		"CONNECT auth: %q", string(proxy.auth_buf[:proxy.auth_len]))
}

// --- Retries live ---

@(private="file")
Stage3_Retry_State :: struct {
	n503: int,
	n429: int,
	n502: int,
	npost: int,
	nput: int,
}

@(private="file")
Stage3_Put_Ctx :: struct {
	st:  ^Stage3_Retry_State,
	res: ^server.Response,
}

@(private="file")
stage3_retry_handler :: proc(st: ^Stage3_Retry_State) -> server.Handler {
	return server.Handler{
		user_data = st,
		handle = proc(h: ^server.Handler, req: ^server.Request, res: ^server.Response) {
			st := (^Stage3_Retry_State)(h.user_data)
			switch req.url.path {
			case "/r503":
				n := sync.atomic_add(&st.n503, 1) + 1
				if n <= 2 {
					server.respond_plain(res, "busy", .Service_Unavailable)
				} else {
					server.respond_plain(res, "ok")
				}
			case "/r429":
				n := sync.atomic_add(&st.n429, 1) + 1
				if n == 1 {
					http.headers_set(&res.headers, "retry-after", "1")
					server.respond_plain(res, "slow down", .Too_Many_Requests)
				} else {
					server.respond_plain(res, "ok429")
				}
			case "/r429cap":
				http.headers_set(&res.headers, "retry-after", "5")
				server.respond_plain(res, "slow down", .Too_Many_Requests)
			case "/r502":
				n := sync.atomic_add(&st.n502, 1) + 1
				if n == 1 {
					server.respond_plain(res, "bad gateway", .Bad_Gateway)
				} else {
					server.respond_plain(res, "ok502")
				}
			case "/post503":
				sync.atomic_add(&st.npost, 1)
				server.body(req, -1, res, proc(res: rawptr, body: server.Body, err: server.Body_Error) {
					res := (^server.Response)(res)
					if err != nil {
						server.respond(res, server.body_error_status(err))
						return
					}
					server.respond_plain(res, "busy", .Service_Unavailable)
				})
			case "/put503":
				ctx := new(Stage3_Put_Ctx, context.temp_allocator)
				ctx^ = {st, res}
				server.body(req, -1, ctx, proc(ud: rawptr, body: server.Body, err: server.Body_Error) {
					ctx := (^Stage3_Put_Ctx)(ud)
					if err != nil {
						server.respond(ctx.res, server.body_error_status(err))
						return
					}
					n := sync.atomic_add(&ctx.st.nput, 1) + 1
					if n == 1 {
						server.respond_plain(ctx.res, "busy", .Service_Unavailable)
					} else {
						server.respond_plain(ctx.res, strings.concatenate({"put:", body}, context.temp_allocator))
					}
				})
			case:
				server.respond(res, http.Status.Not_Found)
			}
		},
	}
}

@(private="file")
Stage3_Raw_Retry_Server :: struct {
	listen: net.TCP_Socket,
	port:   int,
	thread: ^thread.Thread,
}

@(private="file")
stage3_raw_retry_thread :: proc(s: ^Stage3_Raw_Retry_Server) {
	for i in 0 ..< 2 {
		conn, _, err := tcp_accept(s.listen)
		if err != nil { return }
		buf: [4096]byte
		_, ok := stage3_read_head_fixed(conn, buf[:])
		if !ok {
			net.close(conn)
			continue
		}
		if i == 0 {
			// First attempt: close without answering (transient Connection_Closed).
			net.close(conn)
			continue
		}
		_ = stage3_send_all(conn, transmute([]byte)string("HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nsecond"))
		net.close(conn)
	}
}

@(test)
stage3_client_retries_live :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	q: Quarantine
	context.allocator = quarantine_allocator(&q)
	defer client.close_idle_connections()

	st: Stage3_Retry_State
	ts := server_start(t, stage3_retry_handler(&st), threads = 2)
	defer server_stop(ts)
	base := fmt.tprintf("http://127.0.0.1:%i", ts.port)

	// 503 retried with backoff until success.
	{
		o := client.Default_Opts
		o.max_retries = 3
		o.retry_backoff = 5 * time.Millisecond
		res, err := client.get(fmt.tprintf("%s/r503", base), o)
		testing.expectf(t, err == nil && res.status == .OK && res.body == "ok", "503: %v %v %q", err, res.status, res.body)
		client.response_destroy(&res)
		testing.expect_value(t, sync.atomic_load(&st.n503), 3)
	}

	// 429 honors numeric Retry-After (1 second).
	{
		o := client.Default_Opts
		o.max_retries = 2
		o.retry_backoff = 5 * time.Millisecond
		start := time.tick_now()
		res, err := client.get(fmt.tprintf("%s/r429", base), o)
		elapsed := time.tick_since(start)
		testing.expectf(t, err == nil && res.status == .OK && res.body == "ok429", "429: %v %v %q", err, res.status, res.body)
		client.response_destroy(&res)
		testing.expect_value(t, sync.atomic_load(&st.n429), 2)
		testing.expectf(t, elapsed >= 800 * time.Millisecond, "Retry-After not honored: %v", elapsed)
	}

	// Retry-After beyond the remaining timeout returns the 429 promptly instead of waiting.
	{
		o := client.Default_Opts
		o.max_retries = 2
		o.retry_backoff = 5 * time.Millisecond
		o.timeout = 400 * time.Millisecond
		start := time.tick_now()
		res, err := client.get(fmt.tprintf("%s/r429cap", base), o)
		elapsed := time.tick_since(start)
		testing.expectf(t, err == nil && res.status == .Too_Many_Requests, "429 cap: %v %v", err, res.status)
		client.response_destroy(&res)
		testing.expectf(t, elapsed < 2 * time.Second, "429 cap waited %v", elapsed)
	}

	// 502 is retried too.
	{
		o := client.Default_Opts
		o.max_retries = 2
		o.retry_backoff = 5 * time.Millisecond
		res, err := client.get(fmt.tprintf("%s/r502", base), o)
		testing.expectf(t, err == nil && res.status == .OK && res.body == "ok502", "502: %v %v %q", err, res.status, res.body)
		client.response_destroy(&res)
		testing.expect_value(t, sync.atomic_load(&st.n502), 2)
	}

	// POST is not idempotent: a 503 is returned directly.
	{
		req: client.Request
		client.request_init(&req, .Post, context.temp_allocator)
		defer client.request_destroy(&req)
		o := client.Default_Opts
		o.max_retries = 2
		o.retry_backoff = 5 * time.Millisecond
		res, err := client.request(&req, fmt.tprintf("%s/post503", base), o)
		testing.expectf(t, err == nil && res.status == .Service_Unavailable, "POST 503: %v %v", err, res.status)
		client.response_destroy(&res)
		testing.expect_value(t, sync.atomic_load(&st.npost), 1)
	}

	// PUT with a buffered body is retried and the body is sent again.
	{
		req: client.Request
		client.request_init(&req, .Put, context.temp_allocator)
		defer client.request_destroy(&req)
		bytes.buffer_write_string(&req.body, "payload")
		o := client.Default_Opts
		o.max_retries = 2
		o.retry_backoff = 5 * time.Millisecond
		res, err := client.request(&req, fmt.tprintf("%s/put503", base), o)
		testing.expectf(t, err == nil && res.status == .OK && res.body == "put:payload", "PUT retry: %v %v %q", err, res.status, res.body)
		client.response_destroy(&res)
		testing.expect_value(t, sync.atomic_load(&st.nput), 2)
	}
}

@(test)
stage3_client_retry_transient_network :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)
	q: Quarantine
	context.allocator = quarantine_allocator(&q)
	defer client.close_idle_connections()

	srv := new(Stage3_Raw_Retry_Server)
	err: net.Network_Error
	srv.listen, err = net.listen_tcp({net.IP4_Loopback, 0})
	assert(err == nil)
	ep, _ := net.bound_endpoint(srv.listen)
	srv.port = ep.port
	net.set_option(srv.listen, .Receive_Timeout, 5 * time.Second)
	srv.thread = thread.create_and_start_with_poly_data(srv, stage3_raw_retry_thread, context)
	defer {
		net.close(srv.listen)
		thread.join(srv.thread)
		thread.destroy(srv.thread)
		free(srv)
	}

	o := client.Default_Opts
	o.max_retries = 2
	o.retry_backoff = 5 * time.Millisecond
	o.disable_keep_alive = true
	res, rerr := client.get(fmt.tprintf("http://127.0.0.1:%i/", srv.port), o)
	testing.expectf(t, rerr == nil && res.status == .OK && res.body == "second", "network retry: %v %v %q", rerr, res.status, res.body)
	client.response_destroy(&res)
}

// --- Redirect hook & HTTPS downgrade protection ---

@(private="file")
Stage3_Redirect_Record :: struct {
	status:   http.Status,
	hop:      int,
	calls:    int,
	allow:    bool,
	from_buf: [256]byte,
	from_len: int,
	to_buf:   [256]byte,
	to_len:   int,
}

@(private="file")
stage3_on_redirect :: proc(status: http.Status, from_url, to_url: string, hop: int, user_data: rawptr) -> bool {
	r := (^Stage3_Redirect_Record)(user_data)
	r.status = status
	r.hop = hop
	r.calls += 1
	r.from_len = stage3_copy_fixed(r.from_buf[:], from_url)
	r.to_len = stage3_copy_fixed(r.to_buf[:], to_url)
	return r.allow
}

@(test)
stage3_client_redirect_hook_and_downgrade :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)
	q: Quarantine
	context.allocator = quarantine_allocator(&q)
	defer client.close_idle_connections()

	http_ts := server_start(t, server.handler(proc(_: ^server.Request, res: ^server.Response) {
		server.respond_plain(res, "landed")
	}))
	defer server_stop(http_ts)
	http_port := http_ts.port

	https_h := server.Handler{
		user_data = &http_port,
		handle = proc(h: ^server.Handler, req: ^server.Request, res: ^server.Response) {
			hp := (^int)(h.user_data)^
			switch req.url.path {
			case "/downgrade":
				http.headers_set(&res.headers, "location", fmt.tprintf("http://127.0.0.1:%i/landed", hp))
				server.respond(res, http.Status.Found)
			case "/relative":
				http.headers_set(&res.headers, "location", "/final")
				server.respond(res, http.Status.Found)
			case "/final":
				server.respond_plain(res, "final")
			case:
				server.respond(res, http.Status.Not_Found)
			}
		},
	}
	https_ts := server_start(t, https_h, stage3_tls_opts(), threads = 2)
	defer server_stop(https_ts)
	base := fmt.tprintf("https://127.0.0.1:%i", https_ts.port)

	// Default: https:// -> http:// is refused.
	{
		o := client.Default_Opts
		o.tls_ca_file = STAGE3_CA_A
		res, err := client.get(fmt.tprintf("%s/downgrade", base), o)
		testing.expectf(t, err == .Insecure_Redirect, "downgrade default: got %v", err)
		client.response_destroy(&res)
	}

	// A custom hook can allow the downgrade and sees the URLs/status/hop.
	{
		rec := Stage3_Redirect_Record{allow = true}
		o := client.Default_Opts
		o.tls_ca_file = STAGE3_CA_A
		o.on_redirect = stage3_on_redirect
		o.on_redirect_user_data = &rec
		res, err := client.get(fmt.tprintf("%s/downgrade", base), o)
		testing.expectf(t, err == nil && res.status == .OK && res.body == "landed", "hook allow downgrade: %v %v %q", err, res.status, res.body)
		client.response_destroy(&res)
		testing.expect_value(t, rec.calls, 1)
		testing.expect_value(t, rec.status, http.Status.Found)
		testing.expect_value(t, rec.hop, 1)
		testing.expect_value(t, string(rec.from_buf[:rec.from_len]), fmt.tprintf("%s/downgrade", base))
		testing.expect_value(t, string(rec.to_buf[:rec.to_len]), fmt.tprintf("http://127.0.0.1:%i/landed", http_port))
	}

	// Returning false stops the redirect and returns the 3xx response.
	{
		rec := Stage3_Redirect_Record{allow = false}
		o := client.Default_Opts
		o.tls_ca_file = STAGE3_CA_A
		o.on_redirect = stage3_on_redirect
		o.on_redirect_user_data = &rec
		res, err := client.get(fmt.tprintf("%s/relative", base), o)
		testing.expectf(t, err == nil && res.status == .Found, "hook block: %v %v", err, res.status)
		testing.expect_value(t, http.headers_get(res.headers, "location") or_else "", "/final")
		client.response_destroy(&res)
		testing.expect_value(t, rec.calls, 1)
		testing.expect_value(t, rec.hop, 1)
		testing.expect_value(t, string(rec.to_buf[:rec.to_len]), fmt.tprintf("%s/final", base))
	}

	// Allowing the same-origin redirect follows it normally.
	{
		rec := Stage3_Redirect_Record{allow = true}
		o := client.Default_Opts
		o.tls_ca_file = STAGE3_CA_A
		o.on_redirect = stage3_on_redirect
		o.on_redirect_user_data = &rec
		res, err := client.get(fmt.tprintf("%s/relative", base), o)
		testing.expectf(t, err == nil && res.status == .OK && res.body == "final", "hook allow relative: %v %v %q", err, res.status, res.body)
		testing.expect_value(t, res.final_url, fmt.tprintf("%s/final", base))
		client.response_destroy(&res)
		testing.expect_value(t, rec.calls, 1)
	}
}
