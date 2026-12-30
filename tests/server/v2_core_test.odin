package tests_server

// v2 cross-thread streaming end-to-end: a handler hands a `Stream_Handle` to a `Worker_Pool`,
// which pushes raw bytes and SSE events and closes the stream from its worker thread.

import "base:runtime"

import "core:fmt"
import "core:strings"
import "core:sync"
import "core:testing"
import "core:time"

import "../../client"
import server "../../server"

@(private="file")
V2_Stream_Task :: struct {
	handle: server.Stream_Handle,
	done:   ^sync.Sema,
}

@(private="file")
v2_stream_worker :: proc(ud: rawptr) {
	task := (^V2_Stream_Task)(ud)
	defer {
		sync.sema_post(task.done)
		free(task, runtime.heap_allocator())
	}

	// Raw bytes on the same stream as the SSE events (an SSE comment line).
	if !server.stream_send_from_any_thread(task.handle, transmute([]byte)string(": worker comment\n\n")) {
		return
	}
	if !server.stream_sse_from_any_thread(task.handle, {event = "delta", id = "1", data = "from worker"}) {
		return
	}
	_ = server.stream_sse_from_any_thread(task.handle, {data = "[DONE]"})
	_ = server.stream_close_from_any_thread(task.handle)
}

@(test)
v2_stream_handle_worker_pool_sse :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	q: Quarantine
	context.allocator = quarantine_allocator(&q)

	pool: server.Worker_Pool
	if !testing.expect(t, server.worker_pool_init(&pool, worker_count = 2, max_queue = 8), "worker pool init failed") {
		return
	}
	defer server.worker_pool_destroy(&pool)

	task_done: sync.Sema
	State :: struct {
		pool: ^server.Worker_Pool,
		done: ^sync.Sema,
	}
	state := State{pool = &pool, done = &task_done}

	h := server.Handler{
		user_data = &state,
		handle = proc(h: ^server.Handler, _: ^server.Request, res: ^server.Response) {
			st := (^State)(h.user_data)
			stream := server.sse_start(res)
			handle := server.stream_handle(stream)
			task := new(V2_Stream_Task, runtime.heap_allocator())
			task^ = {handle = handle, done = st.done}
			if !server.worker_pool_submit(st.pool, v2_stream_worker, task) {
				free(task, runtime.heap_allocator())
				server.response_stream_end(stream)
			}
		},
	}

	ts := server_start(t, h)
	defer server_stop(ts)

	Got :: struct {
		events: [dynamic]string,
	}
	got: Got
	got.events.allocator = runtime.heap_allocator()
	defer {
		for e in got.events { delete(e, runtime.heap_allocator()) }
		delete(got.events)
	}
	sse: client.SSE
	client.sse_init(&sse, proc(ev: client.SSE_Event, ud: rawptr) -> bool {
		g := (^Got)(ud)
		append(&g.events, strings.concatenate({ev.type, "|", ev.id, "|", ev.data}, runtime.heap_allocator()))
		return true
	}, &got)
	defer client.sse_destroy(&sse)

	req: client.Request
	client.request_init(&req, .Get, context.temp_allocator)
	res, err := client.request_stream(&req, fmt.tprintf("http://127.0.0.1:%i/events", ts.port), {
		on_body = proc(data: []byte, ud: rawptr) -> bool {
			return client.sse_feed((^client.SSE)(ud), data)
		},
	}, &sse)
	defer client.response_destroy(&res)

	testing.expectf(t, err == nil, "stream err: %v", err)
	testing.expectf(t, len(got.events) == 2, "events: %v", got.events[:])
	if len(got.events) == 2 {
		testing.expect_value(t, got.events[0], "delta|1|from worker")
		testing.expect_value(t, got.events[1], "message|1|[DONE]")
	}
	testing.expect(t, sync.sema_wait_with_timeout(&task_done, 2 * time.Second), "worker task did not finish")
}
