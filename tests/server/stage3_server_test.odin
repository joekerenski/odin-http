// Stage 3 server performance and protocol tests: connection pooling, response trailers,
// HTTP/1.0 keep-alive, handler_timeout and trusted-proxy helpers.
package tests_server

import "core:nbio"
import "core:net"
import "core:strings"
import "core:sync"
import "core:testing"
import "core:time"

import server "../../server"

@(private="file")
Stage3_Pool_State :: struct {
	mu:     sync.Mutex,
	arenas: [8]rawptr,
	count:  int,
}

@(test)
stage3_connection_pool_reuse_and_shutdown :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)
	state: Stage3_Pool_State
	h := server.Handler{
		user_data = &state,
		handle = proc(h: ^server.Handler, req: ^server.Request, res: ^server.Response) {
			st := (^Stage3_Pool_State)(h.user_data)
			arena := server.request_arena(req)
			{
				sync.guard(&st.mu)
				if st.count < len(st.arenas) {
					st.arenas[st.count] = arena.data
					st.count += 1
				}
			}
			server.respond_plain(res, "ok")
		},
	}
	ts := server_start(t, h)

	// Sequential connections that close normally: their Connection/arena is pooled and reused.
	for _ in 0 ..< 3 {
		resp := roundtrip(ts, "GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
		testing.expectf(t, status_of(resp) == 200 && strings.has_suffix(resp, "ok"), "got %q", resp)
		// Let the lingering close finish and put the connection in the thread's pool.
		time.sleep(100 * time.Millisecond)
	}

	{
		sync.guard(&state.mu)
		if testing.expectf(t, state.count == 3, "handler ran %i times", state.count) {
			testing.expectf(t, state.arenas[0] != nil && state.arenas[1] == state.arenas[0] && state.arenas[2] == state.arenas[0],
				"connection was not reused: arenas %v", state.arenas[:state.count])
		}
	}

	// Shutting down with pooled connections must free them all (the test runner checks leaks).
	server_stop(ts)
}

@(private="file")
Stage3_Trailer_State :: struct {
	mu:         sync.Mutex,
	bad_name:   bool,
	bad_value:  bool,
	forbidden:  bool,
	ok:         bool,
	head_ok:    bool,
	http10_ok:  bool,
}

@(test)
stage3_chunked_response_trailers :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)
	state: Stage3_Trailer_State
	h := server.Handler{
		user_data = &state,
		handle = proc(h: ^server.Handler, req: ^server.Request, res: ^server.Response) {
			st := (^Stage3_Trailer_State)(h.user_data)
			s := server.response_stream(res, .OK)
			switch req.url.path {
			case "/trailers":
				bad_name  := server.response_stream_set_trailer(s, "Bad Name", "x")
				bad_value := server.response_stream_set_trailer(s, "x-ok", "a\r\nb")
				forbidden := server.response_stream_set_trailer(s, "Content-Length", "5")
				ok        := server.response_stream_set_trailer(s, "X-Checksum", "abc123")
				{
					sync.guard(&st.mu)
					st.bad_name, st.bad_value, st.forbidden, st.ok = bad_name, bad_value, forbidden, ok
				}
				_ = server.response_stream_write_string(s, "hello")
			case "/head":
				head_ok := server.response_stream_set_trailer(s, "x-head", "1")
				{
					sync.guard(&st.mu)
					st.head_ok = head_ok
				}
				_ = server.response_stream_write_string(s, "hello")
			case "/http10":
				http10_ok := server.response_stream_set_trailer(s, "x-old", "1")
				{
					sync.guard(&st.mu)
					st.http10_ok = http10_ok
				}
				_ = server.response_stream_write_string(s, "hello")
			}
			server.response_stream_end(s)
		},
	}
	ts := server_start(t, h)
	defer server_stop(ts)

	resp := roundtrip(ts, "GET /trailers HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
	testing.expectf(t, status_of(resp) == 200, "got %q", resp)
	testing.expectf(t, strings.contains(resp, "transfer-encoding: chunked\r\n"), "got %q", resp)
	testing.expectf(t, strings.contains(resp, "5\r\nhello\r\n0\r\nx-checksum: abc123\r\n\r\n"), "got %q", resp)
	{
		sync.guard(&state.mu)
		testing.expect(t, !state.bad_name, "invalid trailer name accepted")
		testing.expect(t, !state.bad_value, "invalid trailer value accepted")
		testing.expect(t, !state.forbidden, "forbidden trailer field accepted")
		testing.expect(t, state.ok, "valid trailer rejected")
	}

	// HEAD responses are bodyless: no chunked framing or trailers.
	head := roundtrip(ts, "HEAD /head HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
	testing.expectf(t, status_of(head) == 200 && !strings.contains(head, "x-head"), "got %q", head)
	{
		sync.guard(&state.mu)
		testing.expect(t, !state.head_ok, "trailer accepted on a HEAD stream")
	}

	// HTTP/1.0 streams are close-delimited, not chunked, so trailers can't be sent.
	old := roundtrip(ts, "GET /http10 HTTP/1.0\r\nHost: x\r\n\r\n")
	testing.expectf(t, status_of(old) == 200 && strings.has_suffix(old, "hello"), "got %q", old)
	testing.expectf(t, !strings.contains(old, "x-old") && !strings.contains(old, "transfer-encoding"), "got %q", old)
	{
		sync.guard(&state.mu)
		testing.expect(t, !state.http10_ok, "trailer accepted on an HTTP/1.0 stream")
	}
}

@(test)
stage3_http10_keep_alive :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)
	ts := server_start(t, echo_handler())
	defer server_stop(ts)

	c, ok := raw_dial(ts)
	if !testing.expect(t, ok, "dial failed") { return }
	defer raw_close(c)

	// HTTP/1.0 with Connection: keep-alive stays open and answers with keep-alive.
	raw_send(c, "GET / HTTP/1.0\r\nHost: x\r\nConnection: keep-alive\r\n\r\n")
	resp, closed := raw_recv(c, 300 * time.Millisecond)
	testing.expectf(t, status_of(resp) == 200, "got %q", resp)
	testing.expectf(t, strings.contains(resp, "connection: keep-alive\r\n"), "got %q", resp)
	testing.expectf(t, !closed, "HTTP/1.0 keep-alive connection closed after first response")

	// The next HTTP/1.0 request without keep-alive closes as usual.
	raw_send(c, "GET / HTTP/1.0\r\nHost: x\r\n\r\n")
	resp2, closed2 := raw_recv(c, 500 * time.Millisecond)
	testing.expectf(t, status_of(resp2) == 200, "got %q", resp2)
	testing.expectf(t, strings.contains(resp2, "connection: close\r\n"), "got %q", resp2)
	testing.expect(t, closed2, "HTTP/1.0 connection without keep-alive stayed open")

	// A fresh HTTP/1.0 connection without Connection: keep-alive closes after responding.
	c2, ok2 := raw_dial(ts)
	if !testing.expect(t, ok2, "dial failed") { return }
	defer raw_close(c2)
	raw_send(c2, "GET / HTTP/1.0\r\nHost: x\r\n\r\n")
	resp3, closed3 := raw_recv(c2, 500 * time.Millisecond)
	testing.expectf(t, status_of(resp3) == 200 && closed3, "got %q closed=%v", resp3, closed3)
}

@(private="file")
Stage3_Stream_State :: struct {
	stream: ^server.Response_Stream,
}

@(test)
stage3_handler_timeout_reclaims_hung_handler :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)
	h := server.handler(proc(req: ^server.Request, res: ^server.Response) {
		switch req.url.path {
		case "/hang":
			return // never responds
		case "/stream":
			s := server.response_stream(res, .OK)
			st := new(Stage3_Stream_State, context.temp_allocator)
			st.stream = s
			nbio.timeout_poly(400 * time.Millisecond, st, proc(_: ^nbio.Operation, st: ^Stage3_Stream_State) {
				_ = server.response_stream_write_string(st.stream, "late")
				server.response_stream_end(st.stream)
			})
		case:
			server.respond_plain(res, "ok")
		}
	})
	opts := server.Default_Server_Opts
	opts.max_connections = 1
	opts.handler_timeout = 200 * time.Millisecond
	ts := server_start(t, h, opts)
	defer server_stop(ts)

	// The hung handler times out and the connection is closed and reclaimed.
	c, ok := raw_dial(ts)
	if !testing.expect(t, ok, "dial failed") { return }
	raw_send(c, "GET /hang HTTP/1.1\r\nHost: x\r\n\r\n")
	start := time.tick_now()
	_, closed := raw_recv(c, 2 * time.Second)
	elapsed := time.tick_since(start)
	raw_close(c)
	testing.expectf(t, closed, "hung handler connection stayed open after %v", elapsed)
	testing.expectf(t, elapsed < 1500 * time.Millisecond, "handler timeout took %v", elapsed)

	// Reclaimed: with max_connections = 1 a new connection is accepted and served.
	c2, ok2 := raw_dial(ts)
	if !testing.expect(t, ok2, "dial failed") { return }
	raw_send(c2, "GET /ok HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
	resp, _ := raw_recv(c2, 2 * time.Second)
	raw_close(c2)
	testing.expectf(t, status_of(resp) == 200 && strings.has_suffix(resp, "ok"), "got %q", resp)
	time.sleep(150 * time.Millisecond)

	// Starting a response stream clears the handler deadline, so slow streams keep working.
	stream_req := roundtrip(ts, "GET /stream HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n", wait = time.Second)
	testing.expectf(t, status_of(stream_req) == 200 && strings.contains(stream_req, "late"), "got %q", stream_req)
}

@(private="file")
stage3_proxy_handler :: proc(req: ^server.Request, res: ^server.Response) {
	ip := net.address_to_string(server.request_client_ip(req), context.temp_allocator)
	body := strings.concatenate({ip, "|", server.request_scheme(req), "|", server.request_host(req)}, context.temp_allocator)
	server.respond_plain(res, body)
}

@(private="file")
stage3_response_body :: proc(resp: string) -> string {
	if i := strings.index(resp, "\r\n\r\n"); i >= 0 {
		return resp[i + 4:]
	}
	return resp
}

@(test)
stage3_trusted_proxy_helpers :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)
	h := server.handler(stage3_proxy_handler)

	// trusted_proxies = 0: forwarding headers are ignored (spoofing rejected).
	direct := server_start(t, h)
	defer server_stop(direct)
	resp := roundtrip(direct, "GET / HTTP/1.1\r\nHost: real.example\r\nX-Forwarded-For: 1.2.3.4\r\nX-Forwarded-Proto: https\r\nX-Forwarded-Host: spoof.example\r\nConnection: close\r\n\r\n")
	testing.expectf(t, stage3_response_body(resp) == "127.0.0.1|http|real.example", "got %q", resp)

	// trusted_proxies = 1: the right-most XFF/XFP/XFH entries are used.
	opts1 := server.Default_Server_Opts
	opts1.trusted_proxies = 1
	one := server_start(t, h, opts1)
	defer server_stop(one)
	resp = roundtrip(one, "GET / HTTP/1.1\r\nHost: internal.example:8080\r\nX-Forwarded-For: 1.2.3.4, 203.0.113.9\r\nX-Forwarded-Proto: https\r\nX-Forwarded-Host: public.example\r\nConnection: close\r\n\r\n")
	testing.expectf(t, stage3_response_body(resp) == "203.0.113.9|https|public.example", "got %q", resp)

	// A spoofed left entry doesn't win over the proxy-appended right entry.
	resp = roundtrip(one, "GET / HTTP/1.1\r\nHost: x\r\nX-Forwarded-For: 9.9.9.9, 198.51.100.7\r\nConnection: close\r\n\r\n")
	testing.expectf(t, stage3_response_body(resp) == "198.51.100.7|http|x", "got %q", resp)

	// Malformed XFF falls back to the TCP peer.
	resp = roundtrip(one, "GET / HTTP/1.1\r\nHost: x\r\nX-Forwarded-For: not-an-ip\r\nConnection: close\r\n\r\n")
	testing.expectf(t, stage3_response_body(resp) == "127.0.0.1|http|x", "got %q", resp)

	// Not enough XFF entries for the configured trusted proxies falls back to the peer.
	opts2 := server.Default_Server_Opts
	opts2.trusted_proxies = 2
	two := server_start(t, h, opts2)
	defer server_stop(two)
	resp = roundtrip(two, "GET / HTTP/1.1\r\nHost: x\r\nX-Forwarded-For: 6.6.6.6\r\nConnection: close\r\n\r\n")
	testing.expectf(t, stage3_response_body(resp) == "127.0.0.1|http|x", "got %q", resp)

	// Lists are scanned right-to-left by trusted_proxies count for scheme and host too.
	resp = roundtrip(two, "GET / HTTP/1.1\r\nHost: x\r\nX-Forwarded-For: 6.6.6.6, 7.7.7.7\r\nX-Forwarded-Proto: https, http\r\nX-Forwarded-Host: a.example, b.example\r\nConnection: close\r\n\r\n")
	testing.expectf(t, stage3_response_body(resp) == "6.6.6.6|https|a.example", "got %q", resp)
	resp = roundtrip(one, "GET / HTTP/1.1\r\nHost: x\r\nX-Forwarded-Proto: https, http\r\nX-Forwarded-Host: a.example, b.example\r\nConnection: close\r\n\r\n")
	testing.expectf(t, stage3_response_body(resp) == "127.0.0.1|http|b.example", "got %q", resp)
}

@(test)
stage3_redirect_to_https_trusted_proxy :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)
	direct := server_start(t, server.redirect_to_https())
	defer server_stop(direct)
	resp := roundtrip(direct, "GET /x HTTP/1.1\r\nHost: real.example\r\nX-Forwarded-Host: spoof.example\r\nConnection: close\r\n\r\n")
	testing.expectf(t, status_of(resp) == 308 && strings.contains(resp, "location: https://real.example/x\r\n"), "got %q", resp)

	opts := server.Default_Server_Opts
	opts.trusted_proxies = 1
	proxied := server_start(t, server.redirect_to_https(), opts)
	defer server_stop(proxied)
	resp = roundtrip(proxied, "GET /x HTTP/1.1\r\nHost: internal.example\r\nX-Forwarded-Host: public.example\r\nConnection: close\r\n\r\n")
	testing.expectf(t, status_of(resp) == 308 && strings.contains(resp, "location: https://public.example/x\r\n"), "got %q", resp)

	// A forwarded host is still validated before it lands in Location.
	resp = roundtrip(proxied, "GET /x HTTP/1.1\r\nHost: internal.example\r\nX-Forwarded-Host: bad/host\r\nConnection: close\r\n\r\n")
	testing.expectf(t, status_of(resp) == 400, "got %q", resp)
}
