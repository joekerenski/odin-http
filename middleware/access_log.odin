package middleware

import "core:log"
import "core:time"

import http ".."
import server "../server"

Access_Log_Entry :: struct {
	method:     string,
	path:       string,
	status:     http.Status,
	bytes_sent: int,
	duration:   time.Duration,
}

Access_Log_Proc :: #type proc(req: ^server.Request, res: ^server.Response, entry: Access_Log_Entry, user_data: rawptr)

Access_Log_Opts :: struct {
	// Called when the response finishes. When nil, it logs to the core:log default logger.
	on_log:    Access_Log_Proc,
	user_data: rawptr,
}

@(private="file")
access_log_state :: struct {
	start: time.Time,
	opts:  Access_Log_Opts,
}

/*
Access log middleware. Records the start time and registers a `response_on_finish` hook, so it logs
once the response is done with the final status, bytes sent to the socket, and duration. Works for
both synchronous and asynchronous handlers. `opts` must outlive the server.
*/
access_log :: proc(next: ^server.Handler, opts: ^Access_Log_Opts = nil) -> server.Handler {
	assert(next != nil)

	h := server.middleware_proc(next, proc(h: ^server.Handler, req: ^server.Request, res: ^server.Response) {
		opts := (^Access_Log_Opts)(h.user_data)
		state := new(access_log_state, server.request_arena(req))
		state.start = time.now()
		if opts != nil { state.opts = opts^ }
		server.response_on_finish(res, rawptr(state), access_log_on_finish)

		n := h.next.(^server.Handler)
		n.handle(n, req, res)
	})
	h.user_data = rawptr(opts)
	return h
}

@(private)
access_log_on_finish :: proc(req: ^server.Request, res: ^server.Response, bytes_sent: int, user_data: rawptr) {
	state := (^access_log_state)(user_data)
	method := "HEAD" if req.is_head else http.method_string(req.method)
	entry := Access_Log_Entry{
		method     = method,
		path       = req.url.path,
		status     = res.status,
		bytes_sent = bytes_sent,
		duration   = time.since(state.start),
	}

	if state.opts.on_log != nil {
		state.opts.on_log(req, res, entry, state.opts.user_data)
		return
	}
	log.infof("%s %s %d %d bytes %v", entry.method, entry.path, int(entry.status), entry.bytes_sent, entry.duration)
}
