#+private
package client

import "core:bytes"
import "core:log"
import "core:mem"
import "core:mem/virtual"
import "core:nbio"
import "core:net"
import "core:strconv"
import "core:sys/posix"
import "core:time"

import http ".."

// Ciphertext / plaintext read at once.
READ_SIZE :: 32 * 1024

// A request body from a `Body_Source` is sent in parts of at most this.
SOURCE_PART :: 64 * 1024

/*
One request in flight. Strictly sequential: connect (or take an idle connection from the pool),
TLS handshake, write the request (a body from a `Body_Source` part by part), read until the
response is complete. So at most one nbio
operation is pending, and `finish` (which frees the request's state) is only ever called from a
completion with nothing else in flight.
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
	// The pool's key for the origin, "" without keep-alive.
	key:         string,
	// The connection came from the pool (and may turn out to be closed already).
	reused:      bool,
	// Some of the response arrived.
	got_bytes:   bool,
	// The request couldn't be (fully) written: the server may still have answered (e.g. 413).
	send_failed: bool,
	// A request body from `source` is still being sent.
	uploading:   bool,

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
}


start :: proc(req: ^Request, url: string, opts: Opts, user_data: rawptr, cb: Callback, allocator: mem.Allocator, stream := Stream{}, stream_user: rawptr = nil) -> Error {
	if nbio.current_thread_event_loop() == nil { return .No_Event_Loop }
	t := parse_url(url, context.temp_allocator) or_return
	auto_dec := should_auto_decompress(req, opts)
	request := format_request(req, t, !opts.disable_keep_alive, allocator, auto_dec) or_return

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

	// Snapshot the request so redirect hops can rebuild it even after the caller destroys `req`.
	if opts.max_redirects >= 0 {
		if !snapshot_request(c, req, opts.tls_ca_file) {
			delete(c.request, allocator)
			free(c, allocator)
			return .Network_Error
		}
	}

	if !init_res_state(c, t) {
		conn_free(c)
		return .Network_Error
	}

	// A body that can't be sent again isn't sent on a reused connection, which can turn out to be
	// closed (see `should_retry`).
	if c.key != "" && (c.source.read == nil || c.source.rewind != nil) {
		if ic, ok := pool_get(c.key); ok {
			adopt(c, ic)
			send_request(c)
			return .None
		}
	}

	if err := connect(c); err != nil {
		parser_destroy(&c.parser)
		virtual.arena_destroy(c.res_arena)
		free(c.res_arena, allocator)
		delete(c.parser.body)
		conn_free(c)
		return err
	}
	return .None
}

init_res_state :: proc(c: ^Conn, t: Target) -> bool {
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
	c.key         = origin_key(c.cur_target, c.tls_ca_file, arena) if !c.opts.disable_keep_alive else ""
	parser_init(&c.parser, c.opts, c.method == .Head, arena, c.allocator, c.auto_decompress)
	if c.stream.on_body != nil {
		c.parser.on_head = on_stream_head
		c.parser.on_body = on_stream_body
		c.parser.user_data = c
	}
	return true
}

snapshot_request :: proc(c: ^Conn, req: ^Request, ca_file: string) -> bool {
	c.req_arena = new(virtual.Arena, c.allocator)
	if virtual.arena_init_growing(c.req_arena) != nil {
		free(c.req_arena, c.allocator)
		c.req_arena = nil
		return false
	}
	arena := virtual.arena_allocator(c.req_arena)
	c.orig_ca_file = clone_string(ca_file, arena)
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

// Resolves the host (on the resolver pool), sets up TLS and starts connecting.
connect :: proc(c: ^Conn) -> Error {
	c.alt_endpoint = {}
	c.connect_deadline = time.time_add(nbio.now(), min(c.opts.connect_timeout, time_left(c)))
	if c.tls_is_ip {
		addr := net.parse_address(c.tls_host)
		if addr == nil { return .Invalid_URL }
		if err := prepare_tls(c); err != nil { return err }
		dial_endpoint(c, {addr, c.port})
		return .None
	}
	if err := prepare_tls(c); err != nil { return err }

	if time.diff(nbio.now(), c.connect_deadline) <= 0 { return .Timeout }
	timeout := max(time.diff(nbio.now(), c.connect_deadline), time.Millisecond)
	if !dns_resolve(c.tls_host, nbio.current_thread_event_loop(), c, timeout, on_dns_resolved) {
		return .Resolve_Failed
	}
	return .None
}

@(private="file")
on_dns_resolved :: proc(user_data: rawptr, res: DNS_Result) {
	c := (^Conn)(user_data)
	if res.err != nil {
		finish(c, res.err)
		return
	}
	if expired(c) || time.diff(nbio.now(), c.connect_deadline) <= 0 {
		finish(c, .Timeout)
		return
	}
	ep4, ep6 := res.ep4, res.ep6
	if ep4 != {} { ep4.port = c.port }
	if ep6 != {} { ep6.port = c.port }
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
	nbio.dial_poly(endpoint, c, on_dialed, timeout = left)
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
	if c.tls_ctx != nil { http.tls_engine.context_free(c.tls_ctx) }
	if c.req_arena != nil {
		virtual.arena_destroy(c.req_arena)
		free(c.req_arena, c.allocator)
	}
	delete(c.cin, c.allocator)
	delete(c.src_buf, c.allocator)
	delete(c.out)
	delete(c.buf)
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

	if !c.tls {
		send_request(c)
		return
	}

	c.session = http.tls_engine.client_session(c.tls_ctx, c.tls_host, c.tls_is_ip)
	if c.session == nil {
		finish(c, .TLS_Setup_Failed)
		return
	}
	c.cin = make([]byte, READ_SIZE, c.allocator)
	handshake(c)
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
	nbio.send_poly(c.socket, {c.out[:]}, c, proc(op: ^nbio.Operation, c: ^Conn) {
		clear(&c.out)
		if op.send.err != nil {
			on_send_error(c, op.send.err)
			return
		}
		c.after_flush(c)
	}, all = true, timeout = io_timeout(c))
}

// Reads ciphertext into the TLS session, then calls `next`.
read_cipher :: proc(c: ^Conn, next: proc(c: ^Conn)) {
	if expired(c) { finish(c, .Timeout); return }
	c.after_flush = next
	nbio.recv_poly(c.socket, {c.cin}, c, proc(op: ^nbio.Operation, c: ^Conn) {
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
}

// --- Request ---

send_request :: proc(c: ^Conn) {
	if c.session == nil {
		if expired(c) { finish(c, .Timeout); return }
		nbio.send_poly(c.socket, {c.request}, c, proc(op: ^nbio.Operation, c: ^Conn) {
			if op.send.err != nil {
				on_send_error(c, op.send.err)
				return
			}
			after_head(c)
		}, all = true, timeout = time_left(c))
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
	if c.src_buf == nil { c.src_buf = make([]byte, SOURCE_PART, c.allocator) }
	send_part(c)
}

/*
Sends the next part of the body from the `Body_Source`. Chunked (the length isn't known) each part
is a chunk, the chunk header written in front of the data in `src_buf`, the last chunk behind it.
*/
send_part :: proc(c: ^Conn) {
	if early_response(c) { return }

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
		nbio.send_poly(c.socket, {part}, c, proc(op: ^nbio.Operation, c: ^Conn) {
			if op.send.err != nil {
				on_send_error(c, op.send.err)
				return
			}
			part_sent(c)
		}, all = true, timeout = io_timeout(c))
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
	nbio.recv_poly(c.socket, {spare}, c, proc(op: ^nbio.Operation, c: ^Conn) {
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
	if err != nil && should_retry(c, err) {
		retry(c)
		return
	}

	if err == nil {
		if loc, ok := redirect_location(c); ok {
			follow_redirect(c, loc)
			return
		}
	}

	finish_final(c, err)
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
		pool_put(c.key, {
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
	v, has := http.headers_get_unsafe(c.parser.headers, "location")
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

	cross_origin := !same_origin(c.cur_target, next_target)
	log.debugf("client: redirect %i -> %s (cross_origin=%v)", status, target_url(next_target, scratch_alloc), cross_origin)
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
		pool_put(c.key, {
			socket  = c.socket,
			session = c.session,
			expires = time.tick_add(time.tick_now(), c.opts.idle_timeout),
		}, c.opts.max_idle_per_host)
		c.socket, c.session = 0, nil
	} else {
		close_connection(c)
	}

	// Clean up per-hop response state.
	parser_destroy(&c.parser)
	virtual.arena_destroy(c.res_arena)
	free(c.res_arena, c.allocator)
	c.res_arena = nil
	delete(c.parser.body)
	c.parser.body = nil
	delete(c.cin, c.allocator)
	c.cin = nil
	clear(&c.out)
	clear(&c.buf)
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

	// Build the next hop's Request.
	tmp_req: Request
	request_init(&tmp_req, next_method, c.allocator)
	defer request_destroy(&tmp_req)
	for pair in c.orig_headers {
		http.headers_set_unsafe(&tmp_req.headers, pair[0], pair[1])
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

	req_bytes, ferr := format_request(&tmp_req, next_target, !c.opts.disable_keep_alive, c.allocator, c.auto_decompress)
	if ferr != nil {
		finish_final(c, ferr)
		return
	}
	c.request = req_bytes

	if !init_res_state(c, next_target) {
		delete(c.request, c.allocator)
		c.request = nil
		cb, user_data := c.cb, c.user_data
		conn_free(c)
		cb({}, .Network_Error, user_data)
		return
	}

	if c.key != "" && (c.source.read == nil || c.source.rewind != nil) {
		if ic, ok := pool_get(c.key); ok {
			adopt(c, ic)
			send_request(c)
			return
		}
	}

	if cerr := connect(c); cerr != nil {
		finish_final(c, cerr)
	}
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
	if c.key == "" || c.send_failed || p.http10 || p.close_delimited || len(c.buf) > 0 { return false }
	if conn, has := http.headers_get_unsafe(p.headers, "connection"); has && http.header_list_has_token(conn, "close") { return false }
	if c.session != nil && http.tls_engine.buffered(c.session) { return false }
	return true
}

/*
A connection from the pool that turns out to be closed (the server closed it between the
liveness check and our request) fails before any of the response arrives. Then the request is
sent again on a new connection, once, if repeating it is safe (an idempotent method, RFC 9110 9.2.2).
*/
should_retry :: proc(c: ^Conn, err: Error) -> bool {
	if !c.reused || c.got_bytes || expired(c) { return false }
	if c.source.read != nil && c.source.rewind == nil { return false }
	#partial switch err {
	case .Connection_Closed, .Network_Error, .TLS_Failed:
	case:
		return false
	}
	#partial switch c.method {
	case .Get, .Head, .Put, .Delete, .Options, .Trace:
		return true
	}
	return false
}

retry :: proc(c: ^Conn) {
	log.debug("client: reused connection was closed, retrying on a new one")
	close_connection(c)
	delete(c.cin, c.allocator)
	c.cin = nil
	clear(&c.out)
	clear(&c.buf)
	c.reused = false
	c.send_failed = false
	c.uploading = false
	if c.source.read != nil {
		// The body was (being) sent, so `deadline` was set far ahead: start over (the body too,
		// see `after_head`).
		c.deadline = time.time_add(nbio.now(), c.opts.timeout)
	}
	if err := connect(c); err != nil {
		finish(c, err)
	}
}
