// Stage 1 core hardening regressions: hijack safety, timeouts, shutdown cleanup and parsing.
package tests_server

import "core:net"
import "core:strings"
import "core:sync"
import "core:testing"
import "core:time"

import http "../.."
import server "../../server"

@(private="file")
Stage1_Hijack_State :: struct {
	res:             ^server.Response,
	ready:           sync.Sema,
	callback_called: bool,
	callback_ok:     bool,
	buffered_len:    int,
	first_byte:      byte,
}

@(test)
stage1_duplicate_cookie_headers :: proc(t: ^testing.T) {
	h := server.handler(proc(req: ^server.Request, res: ^server.Response) {
		cookie, _ := http.headers_get(req.headers, "cookie")
		other, _ := http.headers_get(req.headers, "x-test")
		server.respond_plain(res, strings.concatenate({cookie, " | ", other}, context.temp_allocator))
	})
	ts := server_start(t, h)
	defer server_stop(ts)

	resp := roundtrip(ts, "GET / HTTP/1.1\r\nHost: x\r\nCookie: a=1\r\nCookie: b=2\r\nX-Test: p\r\nX-Test: q\r\nConnection: close\r\n\r\n")
	testing.expectf(t, strings.has_suffix(resp, "a=1; b=2 | p, q"), "got %q", resp)
}

@(test)
stage1_leading_empty_line_uses_header_timeout :: proc(t: ^testing.T) {
	opts := server.Default_Server_Opts
	opts.idle_timeout   = 10 * time.Second
	opts.header_timeout = 300 * time.Millisecond
	ts := server_start(t, echo_handler(), opts)
	defer server_stop(ts)

	c, ok := raw_dial(ts)
	if !testing.expect(t, ok, "dial failed") { return }
	defer raw_close(c)

	raw_send(c, "GET / HTTP/1.1\r\nHost: x\r\n\r\n")
	resp, closed := raw_recv(c, 100 * time.Millisecond)
	if !testing.expectf(t, status_of(resp) == 200 && !closed, "first response: %q closed=%v", resp, closed) { return }

	start := time.tick_now()
	raw_send(c, "\r\n")
	_, closed = raw_recv(c, 2 * time.Second)
	elapsed := time.tick_since(start)
	testing.expectf(t, closed, "connection stayed open after a leading CRLF")
	testing.expectf(t, elapsed < 2 * time.Second, "leading CRLF waited for the idle timeout: %v", elapsed)
}

@(test)
stage1_auto_expect_continue_disabled_rejects :: proc(t: ^testing.T) {
	opts := server.Default_Server_Opts
	opts.auto_expect_continue = false
	ts := server_start(t, echo_handler(), opts)
	defer server_stop(ts)

	c, ok := raw_dial(ts)
	if !testing.expect(t, ok, "dial failed") { return }
	defer raw_close(c)

	// Only the head is sent: the client is waiting for 100 Continue before the body.
	raw_send(c, "POST /echo HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\nExpect: 100-continue\r\n\r\n")
	resp, _ := raw_recv(c, 500 * time.Millisecond)
	testing.expectf(t, status_of(resp) == 417 && !strings.contains(resp, "100 Continue"), "got %q", resp)
}

@(test)
stage1_hijack_after_failed_body_is_rejected :: proc(t: ^testing.T) {
	st := new(Stage1_Hijack_State)
	defer free(st)

	h := server.Handler{
		user_data = st,
		handle = proc(h: ^server.Handler, req: ^server.Request, res: ^server.Response) {
			st := (^Stage1_Hijack_State)(h.user_data)
			st.res = res
			server.body(req, 2, st, proc(user: rawptr, _: server.Body, err: server.Body_Error) {
				st := (^Stage1_Hijack_State)(user)
				if err == nil {
					server.respond_plain(st.res, "unexpected")
					sync.sema_post(&st.ready)
					return
				}
				server.response_hijack(st.res, st, proc(user: rawptr, _: server.Hijacked, _: []byte, ok: bool) {
					st := (^Stage1_Hijack_State)(user)
					st.callback_called = true
					st.callback_ok = ok
					sync.sema_post(&st.ready)
				})
			})
		},
	}
	ts := server_start(t, h)
	defer server_stop(ts)

	// Content-Length 5 with a handler limit of 2 makes the body read fail before any bytes are read.
	resp := roundtrip(ts, "POST /hijack HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello")
	testing.expectf(t, status_of(resp) == 400, "got %q", resp)
	testing.expect(t, sync.sema_wait_with_timeout(&st.ready, 2 * time.Second), "hijack callback never ran")
	testing.expect(t, st.callback_called && !st.callback_ok, "hijack callback was not rejected")
}

@(test)
stage1_hijack_close_in_callback_with_buffered_bytes :: proc(t: ^testing.T) {
	st := new(Stage1_Hijack_State)
	defer free(st)

	h := server.Handler{
		user_data = st,
		handle = proc(h: ^server.Handler, req: ^server.Request, res: ^server.Response) {
			st := (^Stage1_Hijack_State)(h.user_data)
			if req.url.path != "/hijack" {
				server.respond_plain(res, "hello")
				return
			}
			res.status = .Switching_Protocols
			http.headers_set(&res.headers, "upgrade", "stage1")
			http.headers_set(&res.headers, "connection", "upgrade")
			server.response_hijack(res, st, proc(user: rawptr, h: server.Hijacked, buffered: []byte, ok: bool) {
				st := (^Stage1_Hijack_State)(user)
				st.callback_called = true
				st.callback_ok     = ok
				st.buffered_len    = len(buffered)
				if len(buffered) > 0 { st.first_byte = buffered[0] }
				if ok { server.hijacked_close(h) }
				sync.sema_post(&st.ready)
			})
		},
	}
	ts := server_start(t, h)
	defer server_stop(ts)

	c, ok := raw_dial(ts)
	if !testing.expect(t, ok, "dial failed") { return }
	defer raw_close(c)

	raw_send(c, "GET /hijack HTTP/1.1\r\nHost: x\r\n\r\nPING!")
	resp, _ := raw_recv(c, 300 * time.Millisecond)
	testing.expectf(t, status_of(resp) == 101, "got %q", resp)
	testing.expect(t, sync.sema_wait_with_timeout(&st.ready, 2 * time.Second), "hijack callback never ran")
	testing.expectf(t, st.callback_called && st.callback_ok, "hijack failed: %v", st.callback_ok)
	testing.expectf(t, st.buffered_len == 5 && st.first_byte == 'P', "buffered = %d bytes, first %q", st.buffered_len, st.first_byte)

	// The server still works after the hijacked connection was closed from its callback.
	resp = roundtrip(ts, "GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
	testing.expectf(t, status_of(resp) == 200, "server unusable after hijacked close: %q", resp)
}

@(test)
stage1_worker_threads_temp_allocator_and_shutdown :: proc(t: ^testing.T) {
	ts := server_start(t, echo_handler(), threads = 4)
	stopped := false
	defer if !stopped { server_stop(ts) }

	raws: [4]Raw
	opened := 0
	defer for i in 0 ..< opened { raw_close(raws[i]) }

	for i in 0 ..< 4 {
		c, ok := raw_dial(ts)
		if !testing.expectf(t, ok, "dial %d failed", i) { break }
		raws[opened] = c
		opened += 1
		raw_send(c, "GET / HTTP/1.1\r\nHost: x\r\n\r\n")
		resp, _ := raw_recv(c, 300 * time.Millisecond)
		testing.expectf(t, status_of(resp) == 200, "request %d: %q", i, resp)
	}

	// Shutting down with several live keep-alive connections exercises worker exit with callbacks
	// having replaced `context.temp_allocator`.
	server_stop(ts)
	stopped = true
}

@(test)
stage1_shutdown_abandon_releases_connection :: proc(t: ^testing.T) {
	hang := server.handler(proc(_: ^server.Request, _: ^server.Response) {})
	opts := server.Default_Server_Opts
	opts.shutdown_timeout = 150 * time.Millisecond
	ts := server_start(t, hang, opts)

	c, ok := raw_dial(ts)
	if !testing.expect(t, ok, "dial failed") {
		server_stop(ts)
		return
	}
	defer raw_close(c)

	raw_send(c, "GET / HTTP/1.1\r\nHost: x\r\n\r\n")
	time.sleep(80 * time.Millisecond)

	start := time.tick_now()
	server_stop(ts)
	testing.expectf(t, time.tick_since(start) < 4 * time.Second, "shutdown took %v", time.tick_since(start))
}

@(test)
stage1_listen_reset_and_early_serve_cleanup :: proc(t: ^testing.T) {
	opts := server.Default_Server_Opts
	opts.thread_count = 1
	s := new(server.Server)
	defer free(s)
	endpoint := net.Endpoint{address = net.IP4_Loopback, port = 0}

	err := server.listen(s, endpoint, opts)
	if !testing.expect(t, err == nil, "first listen failed") { return }
	server.server_shutdown(s)
	server.serve(s, echo_handler()) // Closing before serving: cleans up and returns.
	testing.expect(t, s.threads == nil)

	// A fresh listen resets the closing flag and works again on the same Server.
	err = server.listen(s, endpoint, opts)
	if !testing.expect(t, err == nil, "second listen failed after early serve") { return }
	server.server_shutdown(s)
	server.serve(s, echo_handler())
}

@(test)
stage1_scanner_shrink_preserves_pipelined_request :: proc(t: ^testing.T) {
	opts := server.Default_Server_Opts
	opts.limit_headers = 200_000
	ts := server_start(t, echo_handler(), opts)
	defer server_stop(ts)

	big := strings.repeat("a", 70_000, context.temp_allocator)
	req := strings.concatenate({
		"GET / HTTP/1.1\r\nHost: x\r\nX-Big: ", big, "\r\n\r\n",
		"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
	}, context.temp_allocator)
	resp := roundtrip(ts, req, wait = time.Second)
	testing.expectf(t, count_responses(resp) == 2, "want 2 responses: %q", resp)
	testing.expectf(t, strings.contains(resp, "hello"), "got %q", resp)
}
