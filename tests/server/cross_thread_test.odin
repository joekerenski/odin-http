// `response_handle` / `respond_from_any_thread`: handlers that leave the answer to another thread.
package tests_server

import "base:runtime"

import "core:fmt"
import "core:strings"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"

import server "../../server"

// Requests handed over by `deferred_handler`, answered by the test's threads.
Pending :: struct {
	mu:    sync.Mutex,
	items: [dynamic]Deferred,
	ready: sync.Sema,
}

Deferred :: struct {
	handle: server.Response_Handle,
	path:   string, // Heap allocated, see `deferred_free`.
}

pending_make :: proc() -> ^Pending {
	p := new(Pending, runtime.heap_allocator())
	p.items.allocator = runtime.heap_allocator()
	return p
}

pending_destroy :: proc(p: ^Pending) {
	for d in p.items { deferred_free(d) }
	delete(p.items)
	free(p, runtime.heap_allocator())
}

deferred_free :: proc(d: Deferred) {
	delete(d.path, runtime.heap_allocator())
}

pending_pop :: proc(p: ^Pending, wait: time.Duration) -> (d: Deferred, ok: bool) {
	sync.sema_wait_with_timeout(&p.ready, wait) or_return
	sync.guard(&p.mu)
	d = p.items[0]
	ordered_remove(&p.items, 0)
	return d, true
}

// Takes a handle and returns without responding.
deferred_handler :: proc(p: ^Pending) -> server.Handler {
	return {user_data = p, handle = proc(h: ^server.Handler, req: ^server.Request, res: ^server.Response) {
		p := (^Pending)(h.user_data)
		d := Deferred{handle = server.response_handle(res), path = strings.clone(req.url.path, runtime.heap_allocator())}
		{
			sync.guard(&p.mu)
			append(&p.items, d)
		}
		sync.sema_post(&p.ready)
	}}
}

respond_text :: proc(h: server.Response_Handle, text: string) -> bool {
	return server.respond_from_any_thread(h, .OK, transmute([]byte)text, "text/plain")
}

@(test)
cross_thread_respond_keep_alive :: proc(t: ^testing.T) {
	p := pending_make()
	defer pending_destroy(p)
	ts := server_start(t, deferred_handler(p))
	defer server_stop(ts)

	c, ok := raw_dial(ts)
	testing.expect(t, ok, "dial failed")
	defer raw_close(c)

	// Two requests on one connection, each answered from this (non-server) thread.
	for path in ([]string{"/a", "/b"}) {
		raw_send(c, fmt.tprintf("GET %s HTTP/1.1\r\nHost: x\r\n\r\n", path))
		d, popped := pending_pop(p, 2 * time.Second)
		if !testing.expectf(t, popped, "handler for %s never ran", path) { return }
		testing.expect(t, d.path == path)
		testing.expect(t, respond_text(d.handle, fmt.tprintf("answer %s", path)), "not queued")
		deferred_free(d)

		resp, closed := raw_recv(c, 300 * time.Millisecond)
		testing.expectf(t, status_of(resp) == 200, "want 200, got %q", resp)
		testing.expectf(t, strings.contains(resp, "content-type: text/plain"), "content type missing: %q", resp)
		testing.expectf(t, strings.has_suffix(resp, fmt.tprintf("answer %s", path)), "wrong body: %q", resp)
		testing.expectf(t, !closed, "connection closed after %s", path)
	}
}

@(test)
cross_thread_stale_handle_is_dropped :: proc(t: ^testing.T) {
	p := pending_make()
	defer pending_destroy(p)
	ts := server_start(t, deferred_handler(p))
	defer server_stop(ts)

	c, _ := raw_dial(ts)
	defer raw_close(c)

	raw_send(c, "GET /a HTTP/1.1\r\nHost: x\r\n\r\n")
	a, ok := pending_pop(p, 2 * time.Second)
	if !testing.expect(t, ok, "handler never ran") { return }
	defer deferred_free(a)
	// Twice: the second is dropped.
	testing.expect(t, respond_text(a.handle, "first"))
	testing.expect(t, respond_text(a.handle, "second"))
	resp, _ := raw_recv(c, 300 * time.Millisecond)
	testing.expectf(t, count_responses(resp) == 1 && strings.has_suffix(resp, "first"), "want only the first answer, got %q", resp)

	// The next request on the connection: the old handle must not answer it.
	raw_send(c, "GET /b HTTP/1.1\r\nHost: x\r\n\r\n")
	b, ok2 := pending_pop(p, 2 * time.Second)
	if !testing.expect(t, ok2, "handler never ran for the second request") { return }
	defer deferred_free(b)
	testing.expect(t, respond_text(a.handle, "stale"))
	resp, _ = raw_recv(c, 200 * time.Millisecond)
	testing.expectf(t, resp == "", "a stale handle answered the next request: %q", resp)

	testing.expect(t, respond_text(b.handle, "b"))
	resp, _ = raw_recv(c, 300 * time.Millisecond)
	testing.expectf(t, count_responses(resp) == 1 && strings.has_suffix(resp, "b"), "want the second answer, got %q", resp)
}

@(test)
cross_thread_respond_after_client_left :: proc(t: ^testing.T) {
	p := pending_make()
	defer pending_destroy(p)
	ts := server_start(t, deferred_handler(p))
	defer server_stop(ts)

	c, _ := raw_dial(ts)
	raw_send(c, "GET /gone HTTP/1.1\r\nHost: x\r\n\r\n")
	d, ok := pending_pop(p, 2 * time.Second)
	if !testing.expect(t, ok, "handler never ran") { return }
	raw_close(c)
	time.sleep(50 * time.Millisecond)
	testing.expect(t, respond_text(d.handle, "nobody listens"), "not queued")
	deferred_free(d)
	time.sleep(50 * time.Millisecond)

	// The server carries on.
	raw_send_and_answer(t, ts, p, "/next")
}

@(test)
cross_thread_respond_during_graceful_shutdown :: proc(t: ^testing.T) {
	p := pending_make()
	defer pending_destroy(p)
	ts := server_start(t, deferred_handler(p))

	c, _ := raw_dial(ts)
	defer raw_close(c)
	raw_send(c, "GET /late HTTP/1.1\r\nHost: x\r\n\r\n")
	d, ok := pending_pop(p, 2 * time.Second)
	if !testing.expect(t, ok, "handler never ran") {
		server_stop(ts)
		return
	}
	defer deferred_free(d)

	// The shutdown waits for the connection, the answer still goes out.
	stop := thread_start_stop(ts)
	time.sleep(100 * time.Millisecond)
	testing.expect(t, respond_text(d.handle, "in time"), "not queued during the shutdown")
	resp, _ := raw_recv(c, 500 * time.Millisecond)
	testing.expectf(t, status_of(resp) == 200 && strings.has_suffix(resp, "in time"), "want the answer, got %q", resp)
	thread_join_stop(stop)
}

@(test)
cross_thread_respond_after_shutdown :: proc(t: ^testing.T) {
	p := pending_make()
	defer pending_destroy(p)
	opts := fast_opts()
	opts.shutdown_timeout = 200 * time.Millisecond
	// The abandoned connection's memory is leaked on purpose (see `shutdown_with_active_connection`),
	// keep it out of the leak check.
	context.allocator = runtime.heap_allocator()
	ts := server_start(t, deferred_handler(p), opts)

	c, _ := raw_dial(ts)
	defer raw_close(c)
	raw_send(c, "GET /abandoned HTTP/1.1\r\nHost: x\r\n\r\n")
	d, ok := pending_pop(p, 2 * time.Second)
	if !testing.expect(t, ok, "handler never ran") {
		server_stop(ts)
		return
	}
	defer deferred_free(d)

	// The server gives up on the connection and its thread ends: too late to answer.
	server_stop(ts)
	testing.expect(t, !respond_text(d.handle, "too late"), "queued for a server thread that stopped")
}

@(test)
cross_thread_respond_from_many_threads :: proc(t: ^testing.T) {
	CLIENTS  :: 8
	REQUESTS :: 8
	ANSWERERS :: 4

	p := pending_make()
	defer pending_destroy(p)
	ts := server_start(t, deferred_handler(p), threads = 2)
	defer server_stop(ts)

	Shared :: struct {
		ts:       ^Test_Server,
		p:        ^Pending,
		answered: int,
		served:   int,
	}
	s := Shared{ts = ts, p = p}

	answerers: [ANSWERERS]^thread.Thread
	for &a in answerers {
		a = thread.create_and_start_with_poly_data(&s, proc(s: ^Shared) {
			// Bounded, so a lost request fails the test instead of hanging it.
			start := time.tick_now()
			for sync.atomic_load(&s.answered) < CLIENTS * REQUESTS && time.tick_since(start) < 20 * time.Second {
				d := pending_pop(s.p, 50 * time.Millisecond) or_continue
				respond_text(d.handle, fmt.tprintf("answer %s", d.path))
				deferred_free(d)
				sync.atomic_add(&s.answered, 1)
			}
		}, context)
	}

	clients: [CLIENTS]^thread.Thread
	for &c, i in clients {
		c = thread.create_and_start_with_poly_data2(&s, i, proc(s: ^Shared, i: int) {
			for r in 0 ..< REQUESTS {
				path := fmt.tprintf("/c%d/r%d", i, r)
				resp := roundtrip(s.ts, fmt.tprintf("GET %s HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n", path), 2 * time.Second)
				if status_of(resp) == 200 && strings.has_suffix(resp, fmt.tprintf("answer %s", path)) {
					sync.atomic_add(&s.served, 1)
				}
			}
		}, context)
	}

	for c in clients { thread.join(c); thread.destroy(c) }
	for a in answerers { thread.join(a); thread.destroy(a) }
	testing.expectf(t, s.served == CLIENTS * REQUESTS, "served %d of %d", s.served, CLIENTS * REQUESTS)
}

// One request on a fresh connection, answered from this thread.
raw_send_and_answer :: proc(t: ^testing.T, ts: ^Test_Server, p: ^Pending, path: string, loc := #caller_location) {
	c, _ := raw_dial(ts)
	defer raw_close(c)
	raw_send(c, fmt.tprintf("GET %s HTTP/1.1\r\nHost: x\r\n\r\n", path))
	d, ok := pending_pop(p, 2 * time.Second)
	if !testing.expect(t, ok, "handler never ran", loc = loc) { return }
	respond_text(d.handle, "ok")
	deferred_free(d)
	resp, _ := raw_recv(c, 300 * time.Millisecond)
	testing.expectf(t, status_of(resp) == 200, "want 200, got %q", resp, loc = loc)
}

// The editor's shape: the body is read first (`server.body`), the handle taken in its callback, and the
// answer is large (a screenshot), followed by another request on the connection.
@(test)
cross_thread_respond_from_body_callback_large :: proc(t: ^testing.T) {
	SIZE :: 4 * 1024 * 1024

	p := pending_make()
	defer pending_destroy(p)
	h := server.Handler{user_data = p, handle = proc(h: ^server.Handler, req: ^server.Request, res: ^server.Response) {
		Ctx :: struct { p: ^Pending, req: ^server.Request, res: ^server.Response }
		ctx := new(Ctx, context.temp_allocator)
		ctx^ = {(^Pending)(h.user_data), req, res}
		server.body(req, 1 << 20, ctx, proc(ctx: rawptr, body: server.Body, err: server.Body_Error) {
			ctx := (^Ctx)(ctx)
			if err != nil {
				server.respond(ctx.res, server.body_error_status(err))
				return
			}
			d := Deferred{handle = server.response_handle(ctx.res), path = strings.clone(string(body), runtime.heap_allocator())}
			{
				sync.guard(&ctx.p.mu)
				append(&ctx.p.items, d)
			}
			sync.sema_post(&ctx.p.ready)
		})
	}}
	ts := server_start(t, h)
	defer server_stop(ts)

	c, _ := raw_dial(ts)
	defer raw_close(c)

	big := make([]byte, SIZE, runtime.heap_allocator())
	defer delete(big, runtime.heap_allocator())
	for &b, i in big { b = byte(i % 251) }

	for round in 0 ..< 2 {
		cmd := fmt.tprintf("{{\"cmd\":\"shot\",\"round\":%d}}", round)
		raw_send(c, fmt.tprintf("POST /shot HTTP/1.1\r\nHost: x\r\nContent-Length: %d\r\n\r\n%s", len(cmd), cmd))
		d, ok := pending_pop(p, 2 * time.Second)
		if !testing.expectf(t, ok, "handler never ran in round %d", round) { return }
		testing.expectf(t, d.path == cmd, "body not handed over: %q", d.path)
		deferred_free(d)

		testing.expect(t, server.respond_from_any_thread(d.handle, .OK, big, "image/png"), "not queued")
		resp, closed := raw_recv(c, 500 * time.Millisecond, runtime.heap_allocator())
		defer delete(resp, runtime.heap_allocator())
		testing.expectf(t, status_of(resp) == 200, "round %d: want 200, got %q", round, resp[:min(len(resp), 200)])
		testing.expectf(t, strings.contains(resp, "content-type: image/png"), "round %d: content type missing", round)
		head_end := index(resp, "\r\n\r\n")
		got := resp[head_end + 4:] if head_end >= 0 else ""
		testing.expectf(t, len(got) == SIZE && got == string(big), "round %d: body of %d bytes, want %d identical", round, len(got), SIZE)
		testing.expectf(t, !closed, "connection closed after round %d", round)
	}
}
