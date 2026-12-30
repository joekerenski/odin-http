package tests_middleware

import "core:sync"
import "core:testing"
import "core:time"

import http "../.."
import server "../../server"
import middleware "../../middleware"

@(private="file")
Log_Capture :: struct {
	mu:         sync.Mutex,
	fired:      bool,
	method:     string,
	path_buf:   [128]byte,
	path_len:   int,
	status:     http.Status,
	bytes_sent: int,
	duration:   time.Duration,
}

@(private="file")
log_capture_proc :: proc(_: ^server.Request, _: ^server.Response, entry: middleware.Access_Log_Entry, user_data: rawptr) {
	c := (^Log_Capture)(user_data)
	sync.guard(&c.mu)
	c.fired = true
	c.method = entry.method
	n := min(len(entry.path), len(c.path_buf))
	copy(c.path_buf[:n], entry.path[:n])
	c.path_len = n
	c.status = entry.status
	c.bytes_sent = entry.bytes_sent
	c.duration = entry.duration
}

@(private="file")
log_capture_wait :: proc(c: ^Log_Capture) -> bool {
	for _ in 0 ..< 2000 {
		{
			sync.guard(&c.mu)
			if c.fired { return true }
		}
		time.sleep(time.Millisecond)
	}
	return false
}

@(private="file")
log_capture_path :: proc(c: ^Log_Capture) -> string {
	return string(c.path_buf[:c.path_len])
}

@(test)
access_log_sync_and_async_finish_hook :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)

	Body_State :: struct { res: ^server.Response }

	base := server.handler(proc(req: ^server.Request, res: ^server.Response) {
		if req.url.path == "/async" {
			st := new(Body_State, server.request_arena(req))
			st.res = res
			server.body(req, 1024, st, proc(ud: rawptr, _: server.Body, err: server.Body_Error) {
				st := (^Body_State)(ud)
				if err != nil {
					server.respond_with_status(st.res, .Bad_Request)
					return
				}
				server.respond_plain(st.res, "async-response")
			})
			return
		}
		server.respond_plain(res, "sync-response")
	})

	cap: Log_Capture
	opts := middleware.Access_Log_Opts{on_log = log_capture_proc, user_data = &cap}
	next := middleware.access_log(&base, &opts)
	ts := server_start(t, next)
	defer server_stop(ts)

	// Synchronous response.
	sync_raw := roundtrip(ts, "GET /logged HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
	testing.expectf(t, status_of(sync_raw) == 200, "sync status %d", status_of(sync_raw))
	testing.expect(t, log_capture_wait(&cap))
	{
		sync.guard(&cap.mu)
		testing.expectf(t, cap.method == "GET", "method = %q", cap.method)
		testing.expectf(t, log_capture_path(&cap) == "/logged", "path = %q", log_capture_path(&cap))
		testing.expectf(t, cap.status == .OK, "status = %v", cap.status)
		testing.expectf(t, cap.bytes_sent > len("sync-response"), "bytes_sent = %d", cap.bytes_sent)
		testing.expectf(t, cap.duration >= 0, "duration = %v", cap.duration)
		cap.fired = false
	}

	// Asynchronous handler: response is produced from the body callback.
	async_raw := roundtrip_split(ts,
		"POST /async HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\nConnection: close\r\n\r\n",
		"hello")
	testing.expectf(t, status_of(async_raw) == 200, "async status %d: %q", status_of(async_raw), async_raw[:min(160, len(async_raw))])
	testing.expect(t, log_capture_wait(&cap))
	{
		sync.guard(&cap.mu)
		testing.expectf(t, cap.method == "POST", "method = %q", cap.method)
		testing.expectf(t, log_capture_path(&cap) == "/async", "path = %q", log_capture_path(&cap))
		testing.expectf(t, cap.status == .OK, "status = %v", cap.status)
		testing.expectf(t, cap.bytes_sent > len("async-response"), "bytes_sent = %d", cap.bytes_sent)
		testing.expectf(t, cap.duration >= 0, "duration = %v", cap.duration)
	}
}
