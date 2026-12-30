package tests_server

import "core:fmt"
import "core:nbio"
import "core:net"
import "core:strings"
import "core:sync"
import "core:testing"
import "core:time"

import http "../.."
import "../../client"
import server "../../server"

@(test)
response_stream_incremental_and_keep_alive :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	q: Quarantine
	context.allocator = quarantine_allocator(&q)

	Drip_State :: struct {
		stream: ^server.Response_Stream,
		step:   int,
	}

	h := server.handler(proc(req: ^server.Request, res: ^server.Response) {
		if req.url.path == "/ping" {
			server.respond_plain(res, "pong")
			return
		}
		http.headers_set(&res.headers, "x-stream", "yes")
		st := new(Drip_State, context.temp_allocator)
		st.stream = server.response_stream(res, .OK)

		tick :: proc(_: ^nbio.Operation, st: ^Drip_State) {
			parts := [?]string{"one ", "two ", "three ", "four"}
			if st.step < len(parts) {
				err := server.response_stream_write_string(st.stream, parts[st.step])
				st.step += 1
				if err != .None {
					server.response_stream_end(st.stream)
					return
				}
				nbio.timeout_poly(80 * time.Millisecond, st, tick)
				return
			}
			server.response_stream_end(st.stream)
		}
		nbio.timeout_poly(40 * time.Millisecond, st, tick)
	})

	ts := server_start(t, h)
	defer server_stop(ts)

	// 1. Streamed response arrives incrementally over time, not buffered until close.
	Seen :: struct {
		start:    time.Tick,
		head:     http.Status,
		body:     strings.Builder,
		arrivals: [dynamic]time.Duration,
		mu:       sync.Mutex,
	}
	seen: Seen
	seen.start = time.tick_now()
	strings.builder_init(&seen.body, context.temp_allocator)
	seen.arrivals.allocator = context.temp_allocator

	req: client.Request
	client.request_init(&req, .Get, context.temp_allocator)
	stream := client.Stream{
		on_head = proc(status: http.Status, headers: http.Headers, ud: rawptr) -> bool {
			s := (^Seen)(ud)
			s.head = status
			return true
		},
		on_body = proc(data: []byte, ud: rawptr) -> bool {
			s := (^Seen)(ud)
			sync.guard(&s.mu)
			strings.write_bytes(&s.body, data)
			append(&s.arrivals, time.tick_since(s.start))
			return true
		},
	}

	url := fmt.tprintf("http://127.0.0.1:%i/drip", ts.port)
	res, err := client.request_stream(&req, url, stream, &seen, {timeout = 200 * time.Millisecond})
	defer client.response_destroy(&res)

	testing.expectf(t, err == nil, "err %v", err)
	testing.expect_value(t, res.status, http.Status.OK)
	testing.expect_value(t, http.headers_get(res.headers, "x-stream"), "yes")
	testing.expect_value(t, strings.to_string(seen.body), "one two three four")
	if len(seen.arrivals) >= 2 {
		spread := seen.arrivals[len(seen.arrivals) - 1] - seen.arrivals[0]
		testing.expectf(t, len(seen.arrivals) >= 3 && spread >= 160 * time.Millisecond, "arrivals %v spread %v", len(seen.arrivals), spread)
	} else {
		testing.expectf(t, false, "expected incremental chunks, got %v calls", len(seen.arrivals))
	}

	// 2. Keep-alive works cleanly after a streamed response.
	raw := roundtrip(ts, "GET /drip HTTP/1.1\r\nHost: x\r\n\r\nGET /ping HTTP/1.1\r\nHost: x\r\n\r\n")
	testing.expectf(t, count_responses(raw) == 2 && strings.has_suffix(raw, "\r\n\r\npong"), "got %q", raw)
}

@(test)
response_stream_sse_end_to_end :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	q: Quarantine
	context.allocator = quarantine_allocator(&q)

	SSE_State :: struct {
		stream:  ^server.Response_Stream,
		step:    int,
		bad_err: server.Response_Stream_Error,
	}
	bad_err: server.Response_Stream_Error

	h := server.Handler{
		user_data = &bad_err,
		handle = proc(h: ^server.Handler, req: ^server.Request, res: ^server.Response) {
			bad_out := (^server.Response_Stream_Error)(h.user_data)
			st := new(SSE_State, context.temp_allocator)
			st.stream = server.sse_start(res)
			bad_out^ = server.sse_send(st.stream, {event = "bad\nname", data = "x"})
			_ = server.sse_comment(st.stream, "open")

			send_next :: proc(_: ^nbio.Operation, st: ^SSE_State) {
				switch st.step {
				case 0:
					_ = server.sse_send(st.stream, {event = "delta", id = "1", data = "line1\nline2", retry_ms = 2500})
				case 1:
					_ = server.sse_send(st.stream, {data = "plain\r\ntwo"})
				case 2:
					_ = server.sse_send(st.stream, {data = "[DONE]"})
					server.response_stream_end(st.stream)
					return
				}
				st.step += 1
				nbio.timeout_poly(30 * time.Millisecond, st, send_next)
			}
			nbio.timeout_poly(20 * time.Millisecond, st, send_next)
		},
	}

	ts := server_start(t, h)
	defer server_stop(ts)

	Got :: struct {
		events: [dynamic]string,
	}
	got: Got
	got.events.allocator = context.temp_allocator

	sse: client.SSE
	client.sse_init(&sse, proc(ev: client.SSE_Event, ud: rawptr) -> bool {
		g := (^Got)(ud)
		append(&g.events, fmt.aprintf("%s|%s|%s", ev.type, ev.id, ev.data, allocator = g.events.allocator))
		return true
	}, &got)
	defer client.sse_destroy(&sse)

	req: client.Request
	client.request_init(&req, .Get, context.temp_allocator)
	stream := client.Stream{
		on_body = proc(data: []byte, ud: rawptr) -> bool {
			return client.sse_feed((^client.SSE)(ud), data)
		},
	}
	res, err := client.request_stream(&req, fmt.tprintf("http://127.0.0.1:%i/events", ts.port), stream, &sse)
	defer client.response_destroy(&res)

	testing.expectf(t, err == nil, "err %v", err)
	testing.expect_value(t, bad_err, server.Response_Stream_Error.Invalid_Event)
	testing.expect_value(t, http.headers_get(res.headers, "content-type"), "text/event-stream")
	testing.expect_value(t, http.headers_get(res.headers, "cache-control"), "no-cache")
	testing.expect_value(t, sse.retry_ms, 2500)
	want := []string{"delta|1|line1\nline2", "message|1|plain\ntwo", "message|1|[DONE]"}
	testing.expectf(t, fmt.tprint(got.events[:]) == fmt.tprint(want), "got %v", got.events[:])
}

@(test)
response_stream_head_http10_and_tls :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	q: Quarantine
	context.allocator = quarantine_allocator(&q)

	h := server.handler(proc(req: ^server.Request, res: ^server.Response) {
		s := server.response_stream(res, .OK)
		_ = server.response_stream_write_string(s, "alpha-")
		_ = server.response_stream_write_string(s, "beta")
		server.response_stream_end(s)
	})

	// Plain HTTP: HEAD sends heading only, HTTP/1.0 sends raw unchunked body and closes.
	ts := server_start(t, h)
	defer server_stop(ts)

	head_resp := roundtrip(ts, "HEAD / HTTP/1.1\r\nHost: x\r\n\r\nGET / HTTP/1.1\r\nHost: x\r\n\r\n")
	testing.expectf(t, count_responses(head_resp) == 2 && strings.count(head_resp, "alpha-") == 1, "head: %q", head_resp)

	http10 := roundtrip(ts, "GET / HTTP/1.0\r\nHost: x\r\n\r\n")
	testing.expectf(t, status_of(http10) == 200 && !strings.contains(http10, "transfer-encoding") && strings.has_suffix(http10, "\r\n\r\nalpha-beta"), "http10: %q", http10)

	// Over server TLS: streaming works identically.
	opts := server.Default_Server_Opts
	opts.tls = server.TLS_Opts{
		cert_file = TLS_DIR + "server_a.pem",
		key_file  = TLS_DIR + "server_a.key",
	}
	tts := server_start(t, h, opts)
	defer server_stop(tts)

	res, err := client.get(fmt.tprintf("https://127.0.0.1:%i/", tts.port), {tls_ca_file = TLS_DIR + "ca_a.pem"})
	defer client.response_destroy(&res)
	testing.expectf(t, err == nil && res.status == .OK && res.body == "alpha-beta", "tls: %v %v %q", err, res.status, res.body)
}

@(test)
response_stream_backpressure :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	q: Quarantine
	context.allocator = quarantine_allocator(&q)

	Producer :: struct {
		stream:    ^server.Response_Stream,
		remaining: int,
		hit_full:  ^bool,
	}
	hit_full := false
	h := server.Handler{
		user_data = &hit_full,
		handle = proc(h: ^server.Handler, req: ^server.Request, res: ^server.Response) {
			p := new(Producer, context.temp_allocator)
			p.remaining = 16
			p.hit_full  = (^bool)(h.user_data)
			pump :: proc(ud: rawptr) {
				p := (^Producer)(ud)
				chunk: [4096]byte
				for &b in chunk { b = 'x' }
				for p.remaining > 0 {
					err := server.response_stream_write(p.stream, chunk[:])
					if err == .Queue_Full {
						p.hit_full^ = true
						return
					}
					if err != .None {
						server.response_stream_end(p.stream)
						return
					}
					p.remaining -= 1
				}
				server.response_stream_end(p.stream)
			}
			p.stream = server.response_stream(res, .OK, {max_buffer = 8192, user_data = p, on_drain = pump})
			pump(p)
		},
	}

	ts := server_start(t, h)
	defer server_stop(ts)

	res, err := client.get(fmt.tprintf("http://127.0.0.1:%i/", ts.port))
	defer client.response_destroy(&res)
	testing.expectf(t, err == nil && len(res.body) == 16 * 4096, "err=%v len=%d", err, len(res.body))
	testing.expect(t, hit_full, "expected Queue_Full backpressure")
}

@(test)
response_stream_shutdown_and_disconnect :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	q: Quarantine
	context.allocator = quarantine_allocator(&q)

	Idle_Stream :: struct {
		stream:   ^server.Response_Stream,
		timer:    ^nbio.Operation,
		notified: ^bool,
	}
	started: sync.Atomic_Mutex
	sync.atomic_mutex_lock(&started)
	notified := false

	Shared :: struct {
		started:  ^sync.Atomic_Mutex,
		notified: ^bool,
	}
	shared := Shared{&started, &notified}

	h := server.Handler{
		user_data = &shared,
		handle = proc(h: ^server.Handler, req: ^server.Request, res: ^server.Response) {
			sh := (^Shared)(h.user_data)
			st := new(Idle_Stream, context.temp_allocator)
			st.notified = sh.notified
			st.stream = server.sse_start(res, {
				user_data = st,
				on_shutdown = proc(ud: rawptr) {
					st := (^Idle_Stream)(ud)
					st.notified^ = true
					nbio.remove(st.timer)
					server.response_stream_end(st.stream)
				},
			})
			_ = server.sse_comment(st.stream, "waiting")
			st.timer = nbio.timeout_poly(10 * time.Second, st, proc(_: ^nbio.Operation, st: ^Idle_Stream) {
				server.response_stream_end(st.stream)
			})
			sync.atomic_mutex_unlock(sh.started)
		},
	}

	opts := server.Default_Server_Opts
	opts.shutdown_timeout = 5 * time.Second
	ts := server_start(t, h, opts)

	sock, derr := net.dial_tcp({net.IP4_Loopback, ts.port})
	testing.expect(t, derr == nil)
	defer net.close(sock)
	_, _ = tcp_send(sock, transmute([]byte)string("GET /events HTTP/1.1\r\nHost: x\r\n\r\n"))

	sync.atomic_mutex_lock(&started)
	sync.atomic_mutex_unlock(&started)

	t0 := time.tick_now()
	server_stop(ts)
	elapsed := time.tick_since(t0)

	testing.expect(t, notified, "expected on_shutdown to fire")
	testing.expectf(t, elapsed < 2 * time.Second, "shutdown took too long: %v", elapsed)
}
