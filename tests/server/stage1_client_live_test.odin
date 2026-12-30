package tests_server

import "core:fmt"
import "core:nbio"
import "core:net"
import "core:strings"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"

import "../../client"
import server "../../server"

@(private="file")
stage1_port_handler :: proc() -> server.Handler {
	return server.handler(proc(req: ^server.Request, res: ^server.Response) {
		server.respond_plain(res, fmt.tprint(req.client.port))
	})
}

@(test)
stage1_client_async_dns_and_pool_keys_live :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	q: Quarantine
	context.allocator = quarantine_allocator(&q)
	ts := server_start(t, stage1_port_handler(), threads = 2)
	defer server_stop(ts)
	defer client.close_idle_connections()

	port := ts.port

	// Verify blocking client.get goes through the resolver pool cleanly.
	blk_res, blk_err := client.get(fmt.tprintf("http://localhost:%i/", port))
	testing.expectf(t, blk_err == nil && blk_res.status == .OK, "blocking localhost: %v %v", blk_err, blk_res.status)
	client.response_destroy(&blk_res)

	// Verify host-case normalization and plain-http ca_file pooling on an isolated thread-local
	// event loop so parallel tests calling `client.close_idle_connections()` on the shared
	// background loop cannot evict our pooled connection mid-assertion.
	if err := nbio.acquire_thread_event_loop(); err != nil {
		testing.expectf(t, false, "acquire loop: %v", err)
		return
	}
	defer nbio.release_thread_event_loop()
	defer client.close_idle_connections()

	async_get :: proc(url: string, opts: client.Opts = client.Default_Opts) -> (string, client.Error) {
		State :: struct {
			done: bool,
			body: string,
			err:  client.Error,
		}
		st: State
		r: client.Request
		client.request_init(&r, .Get, context.temp_allocator)
		defer client.request_destroy(&r)
		err := client.request_async(&r, url, opts, &st, proc(res: client.Response, err: client.Error, ud: rawptr) {
			s := (^State)(ud)
			s.err = err
			if err == nil {
				s.body = strings.clone(res.body, context.temp_allocator)
			}
			r := res
			client.response_destroy(&r)
			s.done = true
		})
		if err != nil { return "", err }
		for !st.done {
			if terr := nbio.tick(); terr != nil { return "", .Network_Error }
		}
		return st.body, st.err
	}

	first, err := async_get(fmt.tprintf("http://localhost:%i/", port))
	testing.expectf(t, err == nil, "localhost: %v", err)

	// Host case is normalized in the pool key: the same connection is reused.
	second, err2 := async_get(fmt.tprintf("http://LOCALHOST:%i/", port))
	testing.expectf(t, err2 == nil, "LOCALHOST: %v", err2)
	testing.expectf(t, second == first, "host case did not share the pooled connection: %q vs %q", second, first)

	// For plain http:// the CA file isn't part of the origin key.
	ca_port, err3 := async_get(fmt.tprintf("http://127.0.0.1:%i/", port), {tls_ca_file = "/one.pem"})
	testing.expectf(t, err3 == nil, "http ca one: %v", err3)
	ca_port2, err4 := async_get(fmt.tprintf("http://127.0.0.1:%i/", port), {tls_ca_file = "/two.pem"})
	testing.expectf(t, err4 == nil, "http ca two: %v", err4)
	testing.expectf(t, ca_port2 == ca_port, "http ca_file split the pool key: %q vs %q", ca_port2, ca_port)
}

@(private="file")
Stage1_Raw_Mode :: enum {
	Early_1xx,
	Trickle_413,
	Redirect_302,
}

@(private="file")
Stage1_Raw :: struct {
	mode:     Stage1_Raw_Mode,
	body_len: int,
	listen:   net.TCP_Socket,
	port:     int,
	thread:   ^thread.Thread,
	accepted: int,
}

@(private="file")
stage1_read_head :: proc(conn: net.TCP_Socket) -> (body_seen: int, ok: bool) {
	data: [dynamic]byte
	defer delete(data)
	buf: [4096]byte
	for {
		n, err := tcp_recv(conn, buf[:])
		if err != nil || n == 0 { return 0, false }
		append(&data, ..buf[:n])
		if idx := strings.index(string(data[:]), "\r\n\r\n"); idx >= 0 {
			return len(data) - (idx + 4), true
		}
		if len(data) > 1 << 20 { return 0, false }
	}
}

@(private="file")
stage1_read_body :: proc(conn: net.TCP_Socket, seen, body_len: int) -> bool {
	buf: [4096]byte
	got := seen
	for got < body_len {
		n, err := tcp_recv(conn, buf[:min(len(buf), body_len - got)])
		if err != nil || n == 0 { return false }
		got += n
	}
	return true
}

@(private="file")
stage1_raw_thread :: proc(s: ^Stage1_Raw) {
	conn, _, err := tcp_accept(s.listen)
	if err != nil { return }
	net.set_option(conn, .Receive_Timeout, 2 * time.Second)

	switch s.mode {
	case .Early_1xx:
		seen, ok := stage1_read_head(conn)
		if !ok { net.close(conn); return }
		tcp_send(conn, transmute([]byte)string("HTTP/1.1 100 Continue\r\n\r\n"))
		if !stage1_read_body(conn, seen, s.body_len) { net.close(conn); return }
		tcp_send(conn, transmute([]byte)string("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"))
		time.sleep(20 * time.Millisecond)
		net.close(conn)

	case .Trickle_413:
		_, ok := stage1_read_head(conn)
		if !ok { net.close(conn); return }
		tcp_send(conn, transmute([]byte)string("HTTP/1.1 413 Payload Too Large\r\nContent-Length: 100\r\n\r\n"))
		one := [1]byte{'x'}
		for _ in 0 ..< 60 {
			time.sleep(10 * time.Millisecond)
			if _, serr := tcp_send(conn, one[:]); serr != nil { break }
		}
		net.close(conn)

	case .Redirect_302:
		sync.atomic_add(&s.accepted, 1)
		seen, ok := stage1_read_head(conn)
		if ok { ok = stage1_read_body(conn, seen, s.body_len) }
		if ok {
			tcp_send(conn, transmute([]byte)string("HTTP/1.1 302 Found\r\nLocation: /final\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
		}
		net.close(conn)

		// If a client wrongly follows the redirect, answer on a second connection too.
		net.set_option(s.listen, .Receive_Timeout, 300 * time.Millisecond)
		conn2, _, err2 := tcp_accept(s.listen)
		if err2 != nil { return }
		sync.atomic_add(&s.accepted, 1)
		net.set_option(conn2, .Receive_Timeout, 2 * time.Second)
		_, _ = stage1_read_head(conn2)
		tcp_send(conn2, transmute([]byte)string("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nfinal"))
		net.close(conn2)
	}
}

@(private="file")
stage1_raw_start :: proc(mode: Stage1_Raw_Mode, body_len: int) -> ^Stage1_Raw {
	s := new(Stage1_Raw)
	s.mode = mode
	s.body_len = body_len
	err: net.Network_Error
	s.listen, err = net.listen_tcp({net.IP4_Loopback, 0})
	assert(err == nil)
	ep, _ := net.bound_endpoint(s.listen)
	s.port = ep.port
	net.set_option(s.listen, .Receive_Timeout, 5 * time.Second)
	s.thread = thread.create_and_start_with_poly_data(s, stage1_raw_thread, context)
	return s
}

@(private="file")
stage1_raw_stop :: proc(s: ^Stage1_Raw) {
	net.close(s.listen)
	thread.join(s.thread)
	thread.destroy(s.thread)
	free(s)
}

@(private="file")
Stage1_Body :: struct {
	total: int,
	sent:  int,
	step:  int,
	delay: time.Duration,
}

@(private="file")
stage1_body_read :: proc(buf: []byte, user_data: rawptr) -> (n: int, done: bool, ok: bool) {
	b := (^Stage1_Body)(user_data)
	if b.delay > 0 { time.sleep(b.delay) }
	left := b.total - b.sent
	if left <= 0 { return 0, true, true }
	n = min(len(buf), min(left, b.step))
	for i in 0 ..< n { buf[i] = byte('a' + (b.sent + i) % 26) }
	b.sent += n
	return n, b.sent == b.total, true
}

@(test)
stage1_client_early_1xx_during_upload :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 15 * time.Second)
	q: Quarantine
	context.allocator = quarantine_allocator(&q)
	defer client.close_idle_connections()

	total := 256 << 10
	srv := stage1_raw_start(.Early_1xx, total)
	defer stage1_raw_stop(srv)

	body := Stage1_Body{total = total, step = 32 << 10, delay = 2 * time.Millisecond}
	req: client.Request
	client.request_init(&req, .Post, context.temp_allocator)
	defer client.request_destroy(&req)
	req.source = {user_data = &body, length = total, read = stage1_body_read}

	res, err := client.request(&req, fmt.tprintf("http://127.0.0.1:%i/up", srv.port), {timeout = 5 * time.Second})
	defer client.response_destroy(&res)
	testing.expectf(t, err == nil && res.status == .OK && res.body == "ok", "early 1xx: %v %v %q", err, res.status, res.body)
	testing.expect_value(t, body.sent, total)
}

@(test)
stage1_client_early_rejection_restores_timeout :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 10 * time.Second)
	q: Quarantine
	context.allocator = quarantine_allocator(&q)
	defer client.close_idle_connections()

	total := 1 << 20
	srv := stage1_raw_start(.Trickle_413, total)
	defer stage1_raw_stop(srv)

	body := Stage1_Body{total = total, step = 64 << 10, delay = 5 * time.Millisecond}
	req: client.Request
	client.request_init(&req, .Post, context.temp_allocator)
	defer client.request_destroy(&req)
	req.source = {user_data = &body, length = total, read = stage1_body_read}

	start := time.tick_now()
	res, err := client.request(&req, fmt.tprintf("http://127.0.0.1:%i/up", srv.port), {timeout = 300 * time.Millisecond})
	elapsed := time.tick_since(start)
	client.response_destroy(&res)
	testing.expectf(t, err == .Timeout && elapsed < 3 * time.Second, "trickling 413: %v after %v", err, elapsed)
}

@(test)
stage1_client_nonrewindable_redirect_refused :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 15 * time.Second)
	q: Quarantine
	context.allocator = quarantine_allocator(&q)
	defer client.close_idle_connections()

	total := 128 << 10
	srv := stage1_raw_start(.Redirect_302, total)
	defer stage1_raw_stop(srv)

	body := Stage1_Body{total = total, step = 32 << 10}
	req: client.Request
	client.request_init(&req, .Put, context.temp_allocator)
	defer client.request_destroy(&req)
	req.source = {user_data = &body, length = total, read = stage1_body_read}

	res, err := client.request(&req, fmt.tprintf("http://127.0.0.1:%i/redirect", srv.port))
	defer client.response_destroy(&res)
	testing.expectf(t, err == nil && res.status == .Found, "non-rewindable 302: %v %v", err, res.status)
	time.sleep(100 * time.Millisecond)
	testing.expect_value(t, sync.atomic_load(&srv.accepted), 1)
}
