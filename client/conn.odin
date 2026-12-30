#+private
package client

import "core:bytes"
import "core:log"
import "core:mem"
import "core:mem/virtual"
import "core:nbio"
import "core:net"
import "core:strconv"
import "core:strings"
import "core:sys/posix"
import "core:time"

import http ".."

// Ciphertext / plaintext read at once.
READ_SIZE :: 32 * 1024

// A request body from a `Body_Source` is sent in parts of at most this.
SOURCE_PART :: 64 * 1024

@(private)
Pending_Kind :: enum u8 {
	None,
	Dial,
	Send,
	Recv,
	Timeout,
}

/*
One request in flight. Strictly sequential: connect (or take an idle connection from the pool),
TLS handshake, write the request (a body from a `Body_Source` part by part), read until the
response is complete. So at most one nbio operation is pending, and `finish` (which frees the
request's state) is only ever called from a completion with nothing else in flight.
*/
Conn :: struct {
	opts:        Opts,
	deadline:    time.Time,
	request:     []byte,
	method:      http.Method,
	socket:      net.TCP_Socket,
	tls:         bool,
	tls_host:    string,
	tls_is_ip:   bool,
	tls_ca_file: string,
	tls_ctx:     http.TLS_Context,
	port:        int,
	// Alternative resolved endpoint (the other address family), tried if dialing the first fails.
	alt_endpoint: net.Endpoint,
	// The deadline for establishing this connection (DNS + TCP), see `connect`.
	connect_deadline: time.Time,
	// The connection came from the pool (and may turn out to be closed already).
	reused:      bool,
	// Some of the response arrived.
	got_bytes:   bool,
	// The request couldn't be (fully) written: the server may still have answered (e.g. 413).
	send_failed: bool,
	// A request body from `source` is still being sent.
	uploading:   bool,
	// Number of source parts sent and when early responses were last checked.
	upload_parts:     int,
	last_early_check: time.Tick,

	// Routing: destination to dial (proxy or target) and proxy details.
	use_proxy:    bool,
	proxy_tunnel: bool,
	proxy_auth:   string,
	proxy_key:    string,
	dial_host:    string,
	dial_port:    int,
	dial_is_ip:   bool,
	proxy_req:    []byte,

	// Cancellation and the single pending nbio operation.
	cancel_token: ^Cancel_Token,
	cancel_link:  ^Cancel_Link,
	cancelled:    bool,
	pending:      ^nbio.Operation,
	pending_kind: Pending_Kind,
	dns_req:      ^DNS_Request,

	// Retry count for the current request.
	retries:      int,

	// TLS (`http.tls_engine`): ciphertext comes in through `cin`, goes out through `out`.
	session:     http.TLS_Session,
	cin:         []byte,
	out:         [dynamic]byte,
	// What to do once `out` is written.
	after_flush: proc(c: ^Conn),

	// Received plaintext not yet consumed by the parser.
	buf:         [dynamic]byte,
	parser:      Parser,
	res_arena:   ^virtual.Arena,

	cb:          Callback,
	user_data:   rawptr,
	allocator:   mem.Allocator,

	// A streamed response: the parser hands the head and body to these.
	stream:      Stream,
	stream_user: rawptr,

	// The request body comes from here (`read` is nil otherwise), through `src_buf`.
	source:          Body_Source,
	src_buf:         []byte,
	src_sent:        int,
	// The last part is being sent.
	src_done:        bool,

	// Current target (stored in `res_arena`) and redirect tracking (stored in `req_arena`).
	cur_target:      Target,
	auto_decompress: bool,
	suppress_stream: bool,
	redirects:       int,
	req_arena:       ^virtual.Arena,
	orig_headers:    [dynamic][2]string,
	orig_cookies:    [dynamic]http.Cookie,
	orig_body:       []byte,
	orig_ca_file:    string,
	orig_proxy:      string,
	orig_no_proxy:   string,
}


start :: proc(req: ^Request, url: string, opts: Opts, user_data: rawptr, cb: Callback, allocator: mem.Allocator, stream := Stream{}, stream_user: rawptr = nil) -> Error {
	if nbio.current_thread_event_loop() == nil { return .No_Event_Loop }
	if cancel_token_is_cancelled(opts.cancel) { return .Cancelled }
	t := parse_url(url, context.temp_allocator) or_return
	auto_dec := should_auto_decompress(req, opts)
	route, rerr := resolve_proxy_route(opts.proxy, opts.no_proxy, t, context.temp_allocator)
	if rerr != nil { return rerr }

	jar_cookies: []http.Cookie
	if opts.jar != nil {
		jar_cookies = jar_cookies_for(opts.jar, target_url(t, context.temp_allocator), context.temp_allocator)
	}
	request := format_request_with(
		req,
		t,
		jar_cookies,
		!opts.disable_keep_alive,
		allocator,
		auto_dec,
		absolute_target = route.use_proxy && !route.tunnel,
		proxy_auth = route.proxy_auth if route.use_proxy && !route.tunnel else "",
	) or_return

	c := new(Conn, allocator)
	c.opts            = opts
	c.deadline        = time.time_add(nbio.now(), opts.timeout)
	c.request         = request
	c.method          = req.method
	c.tls             = t.tls
	c.tls_is_ip       = t.is_ip
	c.port            = t.port
	c.cb              = cb
	c.user_data       = user_data
	c.allocator       = allocator
	c.stream          = stream
	c.stream_user     = stream_user
	c.source          = req.source
	c.auto_decompress = auto_dec
	// While the body is sent, `stall_timeout` bounds each write (see `Body_Source`).
	if c.source.read != nil && c.opts.stall_timeout <= 0 { c.opts.stall_timeout = 60 * time.Second }
	c.buf.allocator = allocator
	c.out.allocator = allocator

	// Snapshot the request so redirect hops and retries can rebuild it even after the caller
	// destroys `req`. Skipped for non-redirecting, non-retrying requests (no extra body copy).
	if opts.max_redirects >= 0 || opts.max_retries > 0 {
		if !snapshot_request(c, req, opts.tls_ca_file, opts.proxy, opts.no_proxy) {
			conn_free(c)
			return .Network_Error
		}
	}

	if !cancel_register(c, opts.cancel) {
		conn_free(c)
		return .Cancelled
	}

	if !init_res_state(c, t, route) {
		release_response_state(c)
		conn_free(c)
		return .Network_Error
	}

	// A body that can't be sent again isn't sent on a reused connection, which can turn out to be
	// closed (see `should_retry_stale`).
	if !c.opts.disable_keep_alive && (c.source.read == nil || c.source.rewind != nil) {
		key_buf: [2048]byte
		key := conn_pool_key(c, key_buf[:])
		if ic, ok := pool_get(key); ok {
			adopt(c, ic)
			send_request(c)
			return .None
		}
	}

	if err := connect(c); err != nil {
		release_response_state(c)
		conn_free(c)
		return err
	}
	return .None
}

@(private="file")
conn_pool_key :: proc(c: ^Conn, buf: []byte) -> string {
	proxy_key := c.proxy_key if c.use_proxy else ""
	key, ok := origin_key_into(buf, c.cur_target, c.tls_ca_file, proxy_key)
	if !ok { return origin_key_alloc(c.cur_target, c.tls_ca_file, proxy_key) }
	return key
}

init_res_state :: proc(c: ^Conn, t: Target, route: Proxy_Route) -> bool {
	c.res_arena = new(virtual.Arena, c.allocator)
	if virtual.arena_init_growing(c.res_arena) != nil {
		free(c.res_arena, c.allocator)
		c.res_arena = nil
		return false
	}
	arena := virtual.arena_allocator(c.res_arena)
	c.cur_target = Target{
		tls         = t.tls,
		host        = clone_string(t.host, arena),
		is_ip       = t.is_ip,
		port        = t.port,
		host_header = clone_string(t.host_header, arena),
		target      = clone_string(t.target, arena),
	}
	ca := c.orig_ca_file if c.req_arena != nil else c.opts.tls_ca_file
	c.tls         = t.tls
	c.tls_is_ip   = t.is_ip
	c.port        = t.port
	c.tls_host    = c.cur_target.host
	c.tls_ca_file = clone_string(ca, arena)

	c.use_proxy    = route.use_proxy
	c.proxy_tunnel = route.tunnel
	c.proxy_auth   = clone_string(route.proxy_auth, arena) if route.use_proxy else ""
	c.proxy_key    = clone_string(route.proxy_key, arena) if route.use_proxy else ""
	if route.use_proxy {
		c.dial_host  = clone_string(route.proxy_host, arena)
		c.dial_port  = route.proxy_port
		c.dial_is_ip = route.proxy_is_ip
	} else {
		c.dial_host  = c.cur_target.host
		c.dial_port  = c.cur_target.port
		c.dial_is_ip = c.cur_target.is_ip
	}
	if c.proxy_tunnel {
		c.proxy_req = build_connect_request(c)
		if c.proxy_req == nil { return false }
	}
	c.upload_parts = 0
	parser_init(&c.parser, c.opts, c.method == .Head, arena, c.allocator, c.auto_decompress)
	if c.stream.on_body != nil {
		c.parser.on_head = on_stream_head
		c.parser.on_body = on_stream_body
		c.parser.user_data = c
	}
	return true
}

@(private="file")
build_connect_request :: proc(c: ^Conn) -> []byte {
	host := c.cur_target.host
	sb := strings.builder_make(0, 128, c.allocator)
	defer strings.builder_destroy(&sb)
	if c.cur_target.is_ip && strings.index_byte(host, ':') >= 0 {
		strings.write_byte(&sb, '[')
		strings.write_string(&sb, host)
		strings.write_byte(&sb, ']')
	} else {
		strings.write_string(&sb, host)
	}
	strings.write_byte(&sb, ':')
	strings.write_int(&sb, c.cur_target.port)
	authority := strings.to_string(sb)

	sb2 := strings.builder_make(0, 128, c.allocator)
	defer strings.builder_destroy(&sb2)
	strings.write_string(&sb2, "CONNECT ")
	strings.write_string(&sb2, authority)
	strings.write_string(&sb2, " HTTP/1.1\r\nhost: ")
	strings.write_string(&sb2, authority)
	strings.write_string(&sb2, "\r\n")
	if c.proxy_auth != "" {
		strings.write_string(&sb2, "proxy-authorization: ")
		strings.write_string(&sb2, c.proxy_auth)
		strings.write_string(&sb2, "\r\n")
	}
	strings.write_string(&sb2, "\r\n")
	s := strings.to_string(sb2)
	out := make([]byte, len(s), c.allocator)
	copy(out, s)
	return out
}

snapshot_request :: proc(c: ^Conn, req: ^Request, ca_file, proxy_spec, no_proxy: string) -> bool {
	c.req_arena = new(virtual.Arena, c.allocator)
	if virtual.arena_init_growing(c.req_arena) != nil {
		free(c.req_arena, c.allocator)
		c.req_arena = nil
		return false
	}
	arena := virtual.arena_allocator(c.req_arena)
	c.orig_ca_file = clone_string(ca_file, arena)
	c.orig_proxy = clone_string(proxy_spec, arena)
	c.orig_no_proxy = clone_string(no_proxy, arena)
	c.orig_headers = make([dynamic][2]string, 0, len(req.headers._kv), arena)
	for k, v in req.headers._kv {
		append(&c.orig_headers, [2]string{clone_string(k, arena), clone_string(v, arena)})
	}
	c.orig_cookies = make([dynamic]http.Cookie, 0, len(req.cookies), arena)
	for ck in req.cookies {
		cc := ck
		cc.name  = clone_string(ck.name, arena)
		cc.value = clone_string(ck.value, arena)
		append(&c.orig_cookies, cc)
	}
	body_bytes := bytes.buffer_to_bytes(&req.body)
	if len(body_bytes) > 0 {
		c.orig_body = make([]byte, len(body_bytes), arena)
		copy(c.orig_body, body_bytes)
	}
	return true
}

// Resolves the dial host (on the resolver pool), sets up TLS and starts connecting.
connect :: proc(c: ^Conn) -> Error {
	c.alt_endpoint = {}
	if c.cancelled || cancel_token_is_cancelled(c.opts.cancel) { return .Cancelled }
	c.connect_deadline = time.time_add(nbio.now(), min(c.opts.connect_timeout, time_left(c)))
	if err := prepare_tls(c); err != nil { return err }
	if c.dial_is_ip {
		addr := net.parse_address(c.dial_host)
		if addr == nil { return .Invalid_URL }
		dial_endpoint(c, {addr, c.dial_port})
		return .None
	}
	if time.diff(nbio.now(), c.connect_deadline) <= 0 { return .Timeout }
	timeout := max(time.diff(nbio.now(), c.connect_deadline), time.Millisecond)
	req, ok := dns_resolve(c.dial_host, nbio.current_thread_event_loop(), c, timeout, on_dns_resolved)
	if !ok { return .Resolve_Failed }
	c.dns_req = req
	return .None
}

@(private="file")
on_dns_resolved :: proc(user_data: rawptr, res: DNS_Result) {
	c := (^Conn)(user_data)
	c.dns_req = nil
	if c.cancelled || cancel_token_is_cancelled(c.opts.cancel) {
		c.cancelled = true
		finish_final(c, .Cancelled)
		return
	}
	if res.err != nil {
		finish(c, res.err)
		return
	}
	if expired(c) || time.diff(nbio.now(), c.connect_deadline) <= 0 {
		finish(c, .Timeout)
		return
	}
	ep4, ep6 := res.ep4, res.ep6
	if ep4 != {} { ep4.port = c.dial_port }
	if ep6 != {} { ep6.port = c.dial_port }
	endpoint := ep4 if ep4 != {} else ep6
	if endpoint == {} {
		finish(c, .Resolve_Failed)
		return
	}
	c.alt_endpoint = ep6 if ep4 != {} && ep6 != {} else {}
	dial_endpoint(c, endpoint)
}

@(private="file")
prepare_tls :: proc(c: ^Conn) -> Error {
	if c.tls && c.tls_ctx == nil {
		if http.tls_engine == nil {
			log.errorf("client: https://: %s", http.TLS_ENGINE_HINT)
			return .TLS_Unavailable
		}
		why: string
		c.tls_ctx, why = http.tls_engine.client_context(c.tls_ca_file)
		if c.tls_ctx == nil {
			log.warnf("client: TLS setup failed: %s", why)
			return .TLS_Setup_Failed
		}
	}
	return .None
}

@(private="file")
dial_endpoint :: proc(c: ^Conn, endpoint: net.Endpoint) {
	pool_record_dial()
	left := min(c.opts.connect_timeout, time_left(c))
	if time.diff(nbio.now(), c.connect_deadline) > 0 {
		left = min(left, time.diff(nbio.now(), c.connect_deadline))
	}
	if left < time.Millisecond { left = time.Millisecond }
	op := nbio.dial_poly(endpoint, c, on_dialed, timeout = left)
	c.pending = op
	c.pending_kind = .Dial
}

// Takes over an idle connection from the pool.
adopt :: proc(c: ^Conn, ic: Idle_Conn) {
	c.reused = true
	c.socket = ic.socket
	c.session = ic.session
	if c.session != nil { c.cin = make([]byte, READ_SIZE, c.allocator) }
}

// Frees the request's state (not the connection's socket and TLS state, see `finish`).
conn_free :: proc(c: ^Conn) {
	if c.cancel_link != nil {
		cancel_unregister(c.cancel_link)
		c.cancel_link = nil
	}
	if c.tls_ctx != nil { http.tls_engine.context_free(c.tls_ctx) }
	if c.req_arena != nil {
		virtual.arena_destroy(c.req_arena)
		free(c.req_arena, c.allocator)
	}
	delete(c.cin, c.allocator)
	delete(c.src_buf, c.allocator)
	delete(c.out)
	delete(c.buf)
	delete(c.proxy_req, c.allocator)
	delete(c.request, c.allocator)
	free(c, c.allocator)
}

@(private="file")
clone_string :: proc(s: string, allocator: mem.Allocator) -> string {
	b := make([]byte, len(s), allocator)
	copy(b, s)
	return string(b)
}

time_left :: proc(c: ^Conn) -> time.Duration {
	return max(time.diff(nbio.now(), c.deadline), time.Millisecond)
}

// How long one read or write may wait: what's left of the deadline, at most `stall_timeout`.
io_timeout :: proc(c: ^Conn) -> time.Duration {
	t := time_left(c)
	if c.opts.stall_timeout > 0 { t = min(t, c.opts.stall_timeout) }
	return t
}

// Called at the start of every nbio callback: the operation is done, and if the request was
// cancelled meanwhile it finishes here with `.Cancelled`.
@(private="file")
io_done :: proc(c: ^Conn) -> bool {
	c.pending = nil
	c.pending_kind = .None
	if c.cancelled {
		finish_final(c, .Cancelled)
		return true
	}
	return false
}

// Cancels the connection from its event loop thread (see cancel.odin).
@(private)
cancel_active_conn :: proc(c: ^Conn) {
	if c.cancelled { return }
	c.cancelled = true
	if c.dns_req != nil {
		dns_cancel(c.dns_req)
		c.dns_req = nil
		finish_final(c, .Cancelled)
		return
	}
	#partial switch c.pending_kind {
	case .Dial, .Timeout:
		if c.pending != nil { nbio.remove(c.pending) }
		c.pending = nil
		c.pending_kind = .None
		finish_final(c, .Cancelled)
	case .Send, .Recv:
		// Shut the socket down so the pending operation completes promptly; its callback sees
		// `cancelled` and finishes with `.Cancelled`.
		if c.socket != 0 && net.shutdown(c.socket, .Both) == nil {
			return
		}
		if c.pending != nil { nbio.remove(c.pending) }
		c.pending = nil
		c.pending_kind = .None
		finish_final(c, .Cancelled)
	case .None:
		finish_final(c, .Cancelled)
	}
}

// The head of a streamed response is in. From here only `stall_timeout` bounds the wait: the body
// may keep coming for as long as it does. Intermediate redirect responses are suppressed so the
// caller only sees the final response's head and body.
on_stream_head :: proc(p: ^Parser) -> bool {
	c := (^Conn)(p.user_data)
	if _, will_redirect := redirect_location(c); will_redirect {
		c.suppress_stream = true
		return true
	}
	c.deadline = time.time_add(nbio.now(), 365 * 24 * time.Hour)
	if c.stream.on_head == nil { return true }
	p.headers.readonly = true
	if on_background_thread {
		saved := context.temp_allocator
		context.temp_allocator = background_user_temp
		ok := c.stream.on_head(http.Status(p.status), p.headers, c.stream_user)
		context.temp_allocator = saved
		return ok
	}
	return c.stream.on_head(http.Status(p.status), p.headers, c.stream_user)
}

on_stream_body :: proc(p: ^Parser, data: []byte) -> bool {
	c := (^Conn)(p.user_data)
	if c.suppress_stream { return true }
	if on_background_thread {
		saved := context.temp_allocator
		context.temp_allocator = background_user_temp
		ok := c.stream.on_body(data, c.stream_user)
		context.temp_allocator = saved
		return ok
	}
	return c.stream.on_body(data, c.stream_user)
}

expired :: proc(c: ^Conn) -> bool {
	return time.diff(nbio.now(), c.deadline) <= 0
}

on_dialed :: proc(op: ^nbio.Operation, c: ^Conn) {
	if io_done(c) { return }
	if op.dial.err != nil {
		if ep := c.alt_endpoint; ep != {} && op.dial.err != net.Dial_Error.Timeout && !expired(c) && time.diff(nbio.now(), c.connect_deadline) > 0 {
			c.alt_endpoint = {}
			log.debugf("client: connect failed: %v, trying other address family", op.dial.err)
			dial_endpoint(c, ep)
			return
		}
		c.alt_endpoint = {}
		log.debugf("client: connect failed: %v", op.dial.err)
		finish(c, .Timeout if op.dial.err == net.Dial_Error.Timeout || expired(c) else .Connect_Failed)
		return
	}
	c.alt_endpoint = {}
	c.socket = op.dial.socket

	if c.proxy_tunnel {
		send_connect(c)
		return
	}
	if !c.tls {
		send_request(c)
		return
	}
	start_tls(c)
}

@(private="file")
start_tls :: proc(c: ^Conn) {
	c.session = http.tls_engine.client_session(c.tls_ctx, c.tls_host, c.tls_is_ip)
	if c.session == nil {
		finish(c, .TLS_Setup_Failed)
		return
	}
	c.cin = make([]byte, READ_SIZE, c.allocator)
	if len(c.buf) > 0 {
		http.tls_engine.feed(c.session, c.buf[:])
		clear(&c.buf)
	}
	handshake(c)
}

// --- Proxy CONNECT tunnel ---

@(private="file")
send_connect :: proc(c: ^Conn) {
	if expired(c) { finish(c, .Timeout); return }
	op := nbio.send_poly(c.socket, {c.proxy_req}, c, on_connect_sent, all = true, timeout = time_left(c))
	c.pending = op
	c.pending_kind = .Send
}

@(private="file")
on_connect_sent :: proc(op: ^nbio.Operation, c: ^Conn) {
	if io_done(c) { return }
	if op.send.err != nil {
		if op.send.err == net.TCP_Send_Error.Timeout || expired(c) {
			finish(c, .Timeout)
			return
		}
		finish(c, .Connect_Failed)
		return
	}
	read_connect_response(c)
}

@(private="file")
read_connect_response :: proc(c: ^Conn) {
	if expired(c) { finish(c, .Timeout); return }
	if cap(c.buf) - len(c.buf) < READ_SIZE / 2 { reserve(&c.buf, len(c.buf) + READ_SIZE) }
	spare := ([^]byte)(raw_data(c.buf))[len(c.buf):cap(c.buf)]
	op := nbio.recv_poly(c.socket, {spare}, c, on_connect_recv, timeout = io_timeout(c))
	c.pending = op
	c.pending_kind = .Recv
}

@(private="file")
on_connect_recv :: proc(op: ^nbio.Operation, c: ^Conn) {
	if io_done(c) { return }
	if op.recv.err != nil {
		if op.recv.err == net.TCP_Recv_Error.Timeout || expired(c) {
			finish(c, .Timeout)
			return
		}
		finish(c, .Connect_Failed)
		return
	}
	if op.recv.received == 0 {
		finish(c, .Connection_Closed)
		return
	}
	non_zero_resize(&c.buf, len(c.buf) + op.recv.received)
	if len(c.buf) > c.opts.max_header_size {
		finish(c, .Connect_Failed)
		return
	}
	idx := bytes.index(c.buf[:], transmute([]byte)string("\r\n\r\n"))
	if idx < 0 {
		read_connect_response(c)
		return
	}
	if !connect_response_ok(string(c.buf[:idx])) {
		finish(c, .Connect_Failed)
		return
	}
	remove_range(&c.buf, 0, idx + 4)
	start_tls(c)
}

@(private="file")
connect_response_ok :: proc(head: string) -> bool {
	line := head
	if nl := strings.index(line, "\r\n"); nl >= 0 { line = line[:nl] }
	if len(line) < 12 || !strings.has_prefix(line, "HTTP/1.") || line[8] != ' ' { return false }
	code := 0
	for i in 9 ..< 12 {
		if line[i] < '0' || line[i] > '9' { return false }
		code = code * 10 + int(line[i] - '0')
	}
	return code >= 200 && code < 300
}

// --- TLS ---

handshake :: proc(c: ^Conn) {
	res := http.tls_engine.handshake(c.session)
	http.tls_engine.drain(c.session, &c.out)

	// Write what the handshake produced first, then carry on.
	if len(c.out) > 0 {
		flush(c, handshake)
		return
	}
	switch res {
	case .Ok:
		send_request(c)
	case .Want_Read:
		read_cipher(c, handshake)
	case .Closed, .Failed:
		if why := http.tls_engine.verify_error(c.session); why != "" {
			log.infof("client: certificate of %s rejected: %s", c.tls_host, why)
			finish(c, .TLS_Verification_Failed)
		} else {
			log.infof("client: TLS handshake with %s failed: %s", c.tls_host, http.tls_engine.error_string())
			finish(c, .TLS_Failed)
		}
	}
}

// Writes `out`, then calls `next`.
flush :: proc(c: ^Conn, next: proc(c: ^Conn)) {
	if expired(c) { finish(c, .Timeout); return }
	c.after_flush = next
	op := nbio.send_poly(c.socket, {c.out[:]}, c, proc(op: ^nbio.Operation, c: ^Conn) {
		if io_done(c) { return }
		clear(&c.out)
		if op.send.err != nil {
			on_send_error(c, op.send.err)
			return
		}
		c.after_flush(c)
	}, all = true, timeout = io_timeout(c))
	c.pending = op
	c.pending_kind = .Send
}

// Reads ciphertext into the TLS session, then calls `next`.
read_cipher :: proc(c: ^Conn, next: proc(c: ^Conn)) {
	if expired(c) { finish(c, .Timeout); return }
	c.after_flush = next
	op := nbio.recv_poly(c.socket, {c.cin}, c, proc(op: ^nbio.Operation, c: ^Conn) {
		if io_done(c) { return }
		if op.recv.err != nil {
			on_recv_error(c, op.recv.err)
			return
		}
		if op.recv.received == 0 {
			on_eof(c)
			return
		}
		http.tls_engine.feed(c.session, c.cin[:op.recv.received])
		c.after_flush(c)
	}, timeout = io_timeout(c))
	c.pending = op
	c.pending_kind = .Recv
}

// --- Request ---

send_request :: proc(c: ^Conn) {
	if c.session == nil {
		if expired(c) { finish(c, .Timeout); return }
		op := nbio.send_poly(c.socket, {c.request}, c, proc(op: ^nbio.Operation, c: ^Conn) {
			if io_done(c) { return }
			if op.send.err != nil {
				on_send_error(c, op.send.err)
				return
			}
			after_head(c)
		}, all = true, timeout = time_left(c))
		c.pending = op
		c.pending_kind = .Send
		return
	}

	// The engine takes everything at once.
	if len(c.request) > 0 && http.tls_engine.write(c.session, c.request) != .Ok {
		log.infof("client: TLS write failed: %s", http.tls_engine.error_string())
		finish(c, .TLS_Failed)
		return
	}
	http.tls_engine.drain(c.session, &c.out)
	flush(c, after_head)
}

// The request head (and a body from memory) is sent.
after_head :: proc(c: ^Conn) {
	if c.source.read == nil {
		read_response(c)
		return
	}
	// From the start (a request sent again, or retried).
	if c.source.rewind != nil && !source_rewind(c) {
		finish(c, .Body_Source_Failed)
		return
	}
	// From here each write has `stall_timeout`, however long the whole body takes.
	c.deadline = time.time_add(nbio.now(), 365 * 24 * time.Hour)
	c.uploading = true
	c.src_sent = 0
	c.src_done = false
	c.upload_parts = 0
	c.last_early_check = time.tick_now()
	if c.src_buf == nil { c.src_buf = make([]byte, SOURCE_PART, c.allocator) }
	send_part(c)
}

/*
Sends the next part of the body from the `Body_Source`. Chunked (the length isn't known) each part
is a chunk, the chunk header written in front of the data in `src_buf`, the last chunk behind it.
*/
send_part :: proc(c: ^Conn) {
	// Checking for an early response is a syscall: poll before the first part, then every 4th part
	// or 10ms instead of on every 64 KiB part.
	if c.upload_parts == 0 || c.upload_parts % 4 == 0 || time.tick_since(c.last_early_check) >= 10 * time.Millisecond {
		c.last_early_check = time.tick_now()
		if early_response(c) { return }
	}
	c.upload_parts += 1

	chunked := c.source.length == -1
	HEAD :: 8 // "ffff\r\n" for a part of up to 64 KiB, and room to spare.
	TAIL :: 7 // "\r\n" + "0\r\n\r\n"
	data := c.src_buf[HEAD:len(c.src_buf) - TAIL] if chunked else c.src_buf[:]

	n, done, ok := source_read(c, data)
	switch {
	case !ok:
		log.debug("client: the body source failed")
		finish(c, .Body_Source_Failed)
		return
	case n < 0 || n > len(data) || (n == 0 && !done):
		log.warnf("client: the body source returned %i bytes (done=%v) for a %i byte buffer", n, done, len(data))
		finish(c, .Body_Source_Failed)
		return
	}
	c.src_sent += n
	if !chunked && c.src_sent == c.source.length && !done {
		// All of `length` is there: make sure that's all, before the server has its complete body
		// (and answers) and the client never asks again.
		probe: [1]byte
		extra, probe_done, probe_ok := source_read(c, probe[:])
		if !probe_ok || extra < 0 || extra > 1 || (extra == 0 && !probe_done) {
			finish(c, .Body_Source_Failed)
			return
		}
		c.src_sent += extra
		done = true
	}
	c.src_done = done
	if !chunked && (c.src_sent > c.source.length || (done && c.src_sent != c.source.length)) {
		log.warnf("client: the body source produced %s bytes than its length %i", "more" if c.src_sent > c.source.length else "fewer", c.source.length)
		finish(c, .Body_Source_Failed)
		return
	}

	part := c.src_buf[:n]
	if chunked {
		start, end := HEAD, HEAD + n
		if n > 0 {
			hex: [16]byte
			size := strconv.write_int(hex[:], i64(n), 16)
			start -= len(size) + 2
			copy(c.src_buf[start:], size)
			copy(c.src_buf[start + len(size):], "\r\n")
			end += copy(c.src_buf[end:], "\r\n")
		}
		if done { end += copy(c.src_buf[end:], "0\r\n\r\n") }
		part = c.src_buf[start:end]
	}

	if c.session == nil {
		op := nbio.send_poly(c.socket, {part}, c, proc(op: ^nbio.Operation, c: ^Conn) {
			if io_done(c) { return }
			if op.send.err != nil {
				on_send_error(c, op.send.err)
				return
			}
			part_sent(c)
		}, all = true, timeout = io_timeout(c))
		c.pending = op
		c.pending_kind = .Send
		return
	}

	if len(part) > 0 && http.tls_engine.write(c.session, part) != .Ok {
		log.infof("client: TLS write failed: %s", http.tls_engine.error_string())
		finish(c, .TLS_Failed)
		return
	}
	http.tls_engine.drain(c.session, &c.out)
	flush(c, part_sent)
}

@(private="file")
source_read :: proc(c: ^Conn, buf: []byte) -> (n: int, done: bool, ok: bool) {
	if on_background_thread {
		saved := context.temp_allocator
		context.temp_allocator = background_user_temp
		n, done, ok = c.source.read(buf, c.source.user_data)
		context.temp_allocator = saved
		return
	}
	return c.source.read(buf, c.source.user_data)
}

@(private="file")
source_rewind :: proc(c: ^Conn) -> bool {
	if on_background_thread {
		saved := context.temp_allocator
		context.temp_allocator = background_user_temp
		ok := c.source.rewind(c.source.user_data)
		context.temp_allocator = saved
		return ok
	}
	return c.source.rewind(c.source.user_data)
}

part_sent :: proc(c: ^Conn) {
	if !c.src_done {
		send_part(c)
		return
	}
	// All sent: `timeout` counts for the response from now.
	c.uploading = false
	c.deadline = time.time_add(nbio.now(), c.opts.timeout)
	read_response(c)
}

/*
Whether the server sent something before the body is complete: an interim (1xx) response, the
final response (rejecting the upload, e.g. 413), or the connection closing. The data is parsed;
only a final response stops the upload, a 1xx response resumes sending. Over TLS, what arrived may
also be just a session ticket, then sending carries on.
*/
early_response :: proc(c: ^Conn) -> bool {
	if !socket_readable(c.socket) { return false }
	if c.session == nil {
		log.debug("client: data arrived before the body was sent, checking")
		read_response(c)
		return true
	}
	read_cipher(c, proc(c: ^Conn) {
		b: [1]byte
		if _, res := http.tls_engine.peek(c.session, b[:]); res == .Want_Read {
			log.debug("client: TLS records but no response while sending the body, carrying on")
			send_part(c)
			return
		}
		log.debug("client: data arrived before the body was sent, checking")
		read_tls(c)
	})
	return true
}

socket_readable :: proc(socket: net.TCP_Socket) -> bool {
	fds := [1]posix.pollfd{{fd = posix.FD(socket), events = {.IN}}}
	return posix.poll(&fds[0], 1, 0) > 0
}

/*
Sending failed. A server can answer and close before reading the whole request (e.g. 413), so
unless the connection is unusable we still read what it sent.
*/
on_send_error :: proc(c: ^Conn, err: net.Send_Error) {
	if err == net.TCP_Send_Error.Timeout || expired(c) {
		finish(c, .Timeout)
		return
	}
	log.debugf("client: send failed: %v", err)
	if c.send_failed {
		finish(c, .Network_Error)
		return
	}
	c.send_failed = true
	if c.uploading {
		// The upload is over; the response phase gets the full `timeout` again.
		c.uploading = false
		c.deadline = time.time_add(nbio.now(), c.opts.timeout)
	}
	read_response(c)
}

// --- Response ---

read_response :: proc(c: ^Conn) {
	if c.session != nil {
		read_tls(c)
		return
	}
	if expired(c) { finish(c, .Timeout); return }
	if cap(c.buf) - len(c.buf) < READ_SIZE / 2 { reserve(&c.buf, len(c.buf) + READ_SIZE) }
	spare := ([^]byte)(raw_data(c.buf))[len(c.buf):cap(c.buf)]
	op := nbio.recv_poly(c.socket, {spare}, c, proc(op: ^nbio.Operation, c: ^Conn) {
		if io_done(c) { return }
		if op.recv.err != nil {
			on_recv_error(c, op.recv.err)
			return
		}
		if op.recv.received == 0 {
			on_eof(c)
			return
		}
		non_zero_resize(&c.buf, len(c.buf) + op.recv.received)
		c.got_bytes = true
		feed(c)
	}, timeout = io_timeout(c))
	c.pending = op
	c.pending_kind = .Recv
}

read_tls :: proc(c: ^Conn) {
	if cap(c.buf) - len(c.buf) < READ_SIZE / 2 { reserve(&c.buf, len(c.buf) + READ_SIZE) }
	spare := ([^]byte)(raw_data(c.buf))[len(c.buf):cap(c.buf)]
	room := cap(c.buf) - len(c.buf)

	n := 0
	res := http.TLS_Result.Ok
	for n < room {
		r: int
		r, res = http.tls_engine.read(c.session, spare[n:room])
		if res != .Ok { break }
		n += r
	}
	if n > 0 { c.got_bytes = true }
	// Reading can make the engine answer (e.g. a key update): write that first.
	if http.tls_engine.drain(c.session, &c.out) > 0 && !c.send_failed {
		if n > 0 { non_zero_resize(&c.buf, len(c.buf) + n) }
		flush(c, proc(c: ^Conn) { feed(c) })
		return
	}
	if n > 0 {
		non_zero_resize(&c.buf, len(c.buf) + n)
		feed(c)
		return
	}

	switch res {
	case .Ok, .Want_Read:
		// .Ok: unreachable, the buffer has room.
		read_cipher(c, read_tls)
	case .Closed:
		// The server's close_notify: the end of the stream.
		on_eof(c)
	case .Failed:
		log.infof("client: TLS read failed: %s", http.tls_engine.error_string())
		finish(c, .TLS_Failed)
	}
}

// Parses what was received, then reads more, resumes an upload after interim responses, or finishes.
feed :: proc(c: ^Conn) {
	consumed, err := parser_feed(&c.parser, c.buf[:])
	remove_range(&c.buf, 0, consumed)
	if err != nil {
		finish(c, err)
		return
	}
	if c.parser.state == .Done {
		finish(c, .None)
		return
	}
	if c.uploading {
		if c.parser.status >= 200 {
			// Final response while the body was still being sent (e.g. 413): stop uploading
			// and restore the total `timeout` for reading the rest of the response.
			c.uploading = false
			c.send_failed = true
			c.deadline = time.time_add(nbio.now(), c.opts.timeout)
			read_response(c)
			return
		}
		// Only interim (1xx) response data so far: keep sending the body.
		send_part(c)
		return
	}
	read_response(c)
}

on_recv_error :: proc(c: ^Conn, err: net.Recv_Error) {
	if err == net.TCP_Recv_Error.Timeout || expired(c) {
		finish(c, .Timeout)
		return
	}
	log.debugf("client: receive failed: %v", err)
	finish(c, .Network_Error)
}

on_eof :: proc(c: ^Conn) {
	err := parser_eof(&c.parser)
	if err == .Connection_Closed && (c.send_failed || c.uploading) { err = .Network_Error }
	finish(c, err)
}

// Delivers the response or the error. Follows redirects when configured; otherwise the connection
// goes back to the pool when it can be reused.
finish :: proc(c: ^Conn, err: Error) {
	if c.cancelled || cancel_token_is_cancelled(c.opts.cancel) {
		c.cancelled = true
		finish_final(c, .Cancelled)
		return
	}
	if err != nil {
		if should_retry_stale(c, err) {
			retry_stale(c)
			return
		}
		if should_retry_error(c, err) {
			delay := retry_backoff_delay(c)
			if schedule_retry(c, delay) { return }
		}
		finish_final(c, err)
		return
	}

	store_response_cookies(c)
	if should_retry_status(c) {
		delay := retry_delay_for_response(c)
		if schedule_retry(c, delay) { return }
	}
	if loc, ok := redirect_location(c); ok {
		follow_redirect(c, loc)
		return
	}
	finish_final(c, nil)
}

@(private="file")
store_response_cookies :: proc(c: ^Conn) {
	if c.opts.jar == nil || len(c.parser.cookies) == 0 { return }
	url := target_url(c.cur_target, context.temp_allocator)
	for cookie in c.parser.cookies {
		jar_store(c.opts.jar, cookie, url)
	}
}

finish_final :: proc(c: ^Conn, err: Error) {
	p := &c.parser
	parser_destroy(p)

	res: Response
	if err == nil {
		p.headers.readonly = true
		p.trailers.readonly = true
		res = Response{
			status     = http.Status(p.status),
			headers    = p.headers,
			trailers   = p.trailers,
			cookies    = p.cookies[:],
			body       = string(p.body[:]),
			final_url  = target_url(c.cur_target, virtual.arena_allocator(c.res_arena)),
			_arena     = c.res_arena,
			_body      = p.body,
			_allocator = c.allocator,
		}
	}

	if err == nil && reusable(c) {
		key_buf: [2048]byte
		key := conn_pool_key(c, key_buf[:])
		pool_put(key, {
			socket  = c.socket,
			session = c.session,
			expires = time.tick_add(time.tick_now(), c.opts.idle_timeout),
		}, c.opts.max_idle_per_host)
	} else {
		close_connection(c)
	}

	if err != nil {
		if c.res_arena != nil {
			virtual.arena_destroy(c.res_arena)
			free(c.res_arena, c.allocator)
			c.res_arena = nil
		}
		delete(c.parser.body)
	}

	cb, user_data := c.cb, c.user_data
	conn_free(c)
	cb(res, err, user_data)
}

// Whether the current response is a redirect we should follow, and its Location header.
redirect_location :: proc(c: ^Conn) -> (loc: string, ok: bool) {
	if c.opts.max_redirects < 0 { return "", false }
	status := c.parser.status
	switch status {
	case 301, 302, 303, 307, 308:
	case:
		return "", false
	}
	preserves_body := false
	switch status {
	case 301, 302:
		preserves_body = c.method != .Post
	case 307, 308:
		preserves_body = true
	case 303:
		preserves_body = false
	}
	if preserves_body && c.source.read != nil && c.source.rewind == nil {
		// Can't resend a non-rewindable streaming upload: return the 3xx to the caller.
		return "", false
	}
	v, has := http.headers_get_lower(c.parser.headers, "location")
	if !has || http.trim_ows(v) == "" { return "", false }
	return v, true
}

follow_redirect :: proc(c: ^Conn, loc: string) {
	if c.redirects >= c.opts.max_redirects {
		finish_final(c, .Too_Many_Redirects)
		return
	}
	if expired(c) {
		finish_final(c, .Timeout)
		return
	}

	status := c.parser.status
	scratch: virtual.Arena
	_ = virtual.arena_init_growing(&scratch)
	defer virtual.arena_destroy(&scratch)
	scratch_alloc := virtual.arena_allocator(&scratch)

	next_target, uerr := resolve_url(c.cur_target, loc, scratch_alloc)
	if uerr != nil {
		finish_final(c, uerr)
		return
	}

	from_url := target_url(c.cur_target, scratch_alloc)
	to_url := target_url(next_target, scratch_alloc)
	if c.opts.on_redirect != nil {
		if !c.opts.on_redirect(http.Status(status), from_url, to_url, c.redirects + 1, c.opts.on_redirect_user_data) {
			finish_final(c, nil)
			return
		}
	} else if c.cur_target.tls && !next_target.tls {
		finish_final(c, .Insecure_Redirect)
		return
	}

	cross_origin := !same_origin(c.cur_target, next_target)
	log.debugf("client: redirect %i -> %s (cross_origin=%v)", status, to_url, cross_origin)
	next_method := c.method
	drop_body := false
	switch status {
	case 303:
		if next_method != .Head { next_method = .Get }
		drop_body = true
	case 301, 302:
		if next_method == .Post {
			next_method = .Get
			drop_body = true
		}
	case 307, 308:
		// Method and body preserved.
	}

	// Return current connection to pool if clean, else close it.
	if reusable(c) {
		key_buf: [2048]byte
		key := conn_pool_key(c, key_buf[:])
		pool_put(key, {
			socket  = c.socket,
			session = c.session,
			expires = time.tick_add(time.tick_now(), c.opts.idle_timeout),
		}, c.opts.max_idle_per_host)
		c.socket, c.session = 0, nil
	} else {
		close_connection(c)
	}

	// Clean up per-hop response state.
	release_response_state(c)
	delete(c.request, c.allocator)
	c.request = nil

	// Strip sensitive headers/cookies on cross-origin redirect and body headers when dropping body.
	if cross_origin {
		clear(&c.orig_cookies)
	}
	if drop_body {
		c.orig_body = nil
		c.source = {}
	}
	w := 0
	for pair in c.orig_headers {
		k := pair[0]
		if http.ascii_equal_fold(k, "host") { continue }
		if cross_origin && (http.ascii_equal_fold(k, "authorization") || http.ascii_equal_fold(k, "proxy-authorization") || http.ascii_equal_fold(k, "cookie")) {
			continue
		}
		if drop_body && (http.ascii_equal_fold(k, "content-type") || http.ascii_equal_fold(k, "content-encoding") || http.ascii_equal_fold(k, "content-language") || http.ascii_equal_fold(k, "content-location")) {
			continue
		}
		c.orig_headers[w] = pair
		w += 1
	}
	resize(&c.orig_headers, w)

	proxy_spec := c.orig_proxy if c.req_arena != nil else c.opts.proxy
	no_proxy := c.orig_no_proxy if c.req_arena != nil else c.opts.no_proxy
	route, rerr := resolve_proxy_route(proxy_spec, no_proxy, next_target, context.temp_allocator)
	if rerr != nil {
		finish_final(c, rerr)
		return
	}

	// Build the next hop's Request.
	tmp_req: Request
	request_init(&tmp_req, next_method, c.allocator)
	defer request_destroy(&tmp_req)
	for pair in c.orig_headers {
		http.headers_set_lower(&tmp_req.headers, pair[0], pair[1])
	}
	for ck in c.orig_cookies {
		append(&tmp_req.cookies, ck)
	}
	if len(c.orig_body) > 0 {
		bytes.buffer_write(&tmp_req.body, c.orig_body)
	}
	tmp_req.source = c.source

	c.method          = next_method
	c.auto_decompress = should_auto_decompress(&tmp_req, c.opts)
	c.redirects      += 1
	c.reused          = false
	c.got_bytes       = false
	c.send_failed     = false
	c.uploading       = false
	c.suppress_stream = false
	c.upload_parts    = 0

	jar_cookies: []http.Cookie
	if c.opts.jar != nil {
		jar_cookies = jar_cookies_for(c.opts.jar, target_url(next_target, context.temp_allocator), context.temp_allocator)
	}
	req_bytes, ferr := format_request_with(
		&tmp_req,
		next_target,
		jar_cookies,
		!c.opts.disable_keep_alive,
		c.allocator,
		c.auto_decompress,
		absolute_target = route.use_proxy && !route.tunnel,
		proxy_auth = route.proxy_auth if route.use_proxy && !route.tunnel else "",
	)
	if ferr != nil {
		finish_final(c, ferr)
		return
	}
	c.request = req_bytes

	if !init_res_state(c, next_target, route) {
		delete(c.request, c.allocator)
		c.request = nil
		release_response_state(c)
		cb, user_data := c.cb, c.user_data
		conn_free(c)
		cb({}, .Network_Error, user_data)
		return
	}

	if !c.opts.disable_keep_alive && (c.source.read == nil || c.source.rewind != nil) {
		key_buf: [2048]byte
		key := conn_pool_key(c, key_buf[:])
		if ic, ok := pool_get(key); ok {
			adopt(c, ic)
			send_request(c)
			return
		}
	}

	if cerr := connect(c); cerr != nil {
		finish_final(c, cerr)
	}
}

// Frees per-hop response/parser/connection buffers (not `c.request`).
@(private="file")
release_response_state :: proc(c: ^Conn) {
	parser_destroy(&c.parser)
	if c.res_arena != nil {
		virtual.arena_destroy(c.res_arena)
		free(c.res_arena, c.allocator)
		c.res_arena = nil
	}
	delete(c.parser.body)
	c.parser.body = nil
	delete(c.cin, c.allocator)
	c.cin = nil
	clear(&c.out)
	clear(&c.buf)
	delete(c.proxy_req, c.allocator)
	c.proxy_req = nil
}

close_connection :: proc(c: ^Conn) {
	if c.session != nil { http.tls_engine.session_free(c.session) }
	if c.socket != 0 { net.close(c.socket) }
	c.session, c.socket = nil, 0
}

/*
After a complete response, the connection can carry the next request unless: the server said
`Connection: close`, it's HTTP/1.0, the body ended with the connection, the request wasn't fully
sent, or anything (plaintext or TLS records) arrived beyond the response.
*/
reusable :: proc(c: ^Conn) -> bool {
	p := &c.parser
	if c.opts.disable_keep_alive || c.send_failed || p.http10 || p.close_delimited || len(c.buf) > 0 { return false }
	if conn, has := http.headers_get_lower(p.headers, "connection"); has && http.header_list_has_token(conn, "close") { return false }
	if c.session != nil && http.tls_engine.buffered(c.session) { return false }
	return true
}

// --- Retries ---

@(private="file")
method_idempotent :: proc(m: http.Method) -> bool {
	#partial switch m {
	case .Get, .Head, .Put, .Delete, .Options, .Trace:
		return true
	}
	return false
}

@(private="file")
body_resendable :: proc(c: ^Conn) -> bool {
	return c.source.read == nil || c.source.rewind != nil
}

/*
A connection from the pool that turns out to be closed (the server closed it between the
liveness check and our request) fails before any of the response arrives. Then the request is
sent again on a new connection, once, if repeating it is safe (an idempotent method, RFC 9110 9.2.2).
*/
should_retry_stale :: proc(c: ^Conn, err: Error) -> bool {
	if !c.reused || c.got_bytes || expired(c) { return false }
	if c.source.read != nil && c.source.rewind == nil { return false }
	#partial switch err {
	case .Connection_Closed, .Network_Error, .TLS_Failed:
	case:
		return false
	}
	return method_idempotent(c.method)
}

retry_stale :: proc(c: ^Conn) {
	log.debug("client: reused connection was closed, retrying on a new one")
	close_connection(c)
	delete(c.cin, c.allocator)
	c.cin = nil
	clear(&c.out)
	clear(&c.buf)
	c.reused = false
	c.send_failed = false
	c.uploading = false
	c.upload_parts = 0
	if c.source.read != nil {
		// The body was (being) sent, so `deadline` was set far ahead: start over (the body too,
		// see `after_head`).
		c.deadline = time.time_add(nbio.now(), c.opts.timeout)
	}
	if err := connect(c); err != nil {
		finish(c, err)
	}
}

@(private="file")
should_retry_error :: proc(c: ^Conn, err: Error) -> bool {
	if c.opts.max_retries <= 0 || c.retries >= c.opts.max_retries { return false }
	if !method_idempotent(c.method) || !body_resendable(c) { return false }
	if c.stream.on_body != nil && c.got_bytes { return false }
	#partial switch err {
	case .Connect_Failed, .Connection_Closed, .Network_Error, .Truncated:
		return true
	}
	return false
}

@(private="file")
should_retry_status :: proc(c: ^Conn) -> bool {
	if c.opts.max_retries <= 0 || c.retries >= c.opts.max_retries { return false }
	if c.stream.on_body != nil { return false }
	if !method_idempotent(c.method) || !body_resendable(c) { return false }
	#partial switch http.Status(c.parser.status) {
	case .Too_Many_Requests, .Bad_Gateway, .Service_Unavailable, .Gateway_Timeout:
		return true
	}
	return false
}

@(private="file")
retry_backoff_delay :: proc(c: ^Conn) -> time.Duration {
	delay := c.opts.retry_backoff
	for _ in 0 ..< min(c.retries, 6) {
		if delay > 30 * time.Second { break }
		delay *= 2
	}
	if delay < 0 { delay = 0 }
	return delay
}

@(private="file")
retry_delay_for_response :: proc(c: ^Conn) -> time.Duration {
	status := http.Status(c.parser.status)
	if status == .Too_Many_Requests || status == .Service_Unavailable {
		if ra, has := http.headers_get_lower(c.parser.headers, "retry-after"); has {
			if secs, ok := http.parse_decimal(http.trim_ows(ra)); ok {
				if secs > 1_000_000 { secs = 1_000_000 }
				return time.Duration(secs) * time.Second
			}
		}
	}
	return retry_backoff_delay(c)
}

// Schedules a retry after `delay` (non-blocking, on the event loop). Returns false when the delay
// doesn't fit in the remaining `timeout` (or the request was cancelled), so the caller delivers
// the current response/error instead.
@(private="file")
schedule_retry :: proc(c: ^Conn, delay: time.Duration) -> bool {
	if c.cancelled || cancel_token_is_cancelled(c.opts.cancel) { return false }
	d := max(delay, 0)
	remaining := time.diff(nbio.now(), c.deadline)
	if remaining <= 0 || d >= remaining { return false }
	c.retries += 1
	close_connection(c)
	op := nbio.timeout_poly(d, c, on_retry_timer)
	c.pending = op
	c.pending_kind = .Timeout
	return true
}

@(private="file")
on_retry_timer :: proc(_: ^nbio.Operation, c: ^Conn) {
	if io_done(c) { return }
	if cancel_token_is_cancelled(c.opts.cancel) {
		c.cancelled = true
		finish_final(c, .Cancelled)
		return
	}

	scratch: virtual.Arena
	_ = virtual.arena_init_growing(&scratch)
	defer virtual.arena_destroy(&scratch)
	sa := virtual.arena_allocator(&scratch)
	t := Target{
		tls         = c.cur_target.tls,
		host        = clone_string(c.cur_target.host, sa),
		is_ip       = c.cur_target.is_ip,
		port        = c.cur_target.port,
		host_header = clone_string(c.cur_target.host_header, sa),
		target      = clone_string(c.cur_target.target, sa),
	}

	release_response_state(c)
	c.reused      = false
	c.got_bytes   = false
	c.send_failed = false
	c.uploading   = false
	c.upload_parts = 0
	c.suppress_stream = false
	if c.source.read != nil {
		c.deadline = time.time_add(nbio.now(), c.opts.timeout)
	}

	proxy_spec := c.orig_proxy if c.req_arena != nil else c.opts.proxy
	no_proxy := c.orig_no_proxy if c.req_arena != nil else c.opts.no_proxy
	route, rerr := resolve_proxy_route(proxy_spec, no_proxy, t, context.temp_allocator)
	if rerr != nil {
		finish_final(c, rerr)
		return
	}
	if !init_res_state(c, t, route) {
		finish_final(c, .Network_Error)
		return
	}
	if err := connect(c); err != nil {
		finish(c, err)
	}
}
