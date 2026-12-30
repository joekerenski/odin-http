package http

import "core:log"
import "core:mem"
import "core:mem/virtual"
import "core:net"
import "core:strconv"

// Default per-stream write queue limit before `response_stream_write` returns `.Queue_Full`.
DEFAULT_RESPONSE_STREAM_BUFFER :: 256 * mem.Kilobyte

Response_Stream_Error :: enum u8 {
	None,
	// Buffered unsent bytes would exceed `Response_Stream_Opts.max_buffer`. Wait for `on_drain`.
	Queue_Full,
	// `response_stream_end` was already called.
	Closed,
	// The connection failed or timed out while writing; call `response_stream_end` to release it.
	Failed,
	// An SSE event/id/comment contained a forbidden line break or NUL byte.
	Invalid_Event,
}

Response_Stream_Opts :: struct {
	// Maximum unsent bytes buffered in `out` before `response_stream_write` returns `.Queue_Full`.
	// Defaults to 256 KiB.
	max_buffer:  int,
	user_data:   rawptr,
	// Called on the connection's thread when queued writes have flushed and the queue is empty.
	on_drain:    proc(user_data: rawptr),
	// Called once on the connection's thread when a write fails (client disconnected or write_timeout).
	// The handler must still call `response_stream_end` to release the stream.
	on_error:    proc(user_data: rawptr),
	// Called once on the connection's thread when the server begins a graceful shutdown.
	// Cancel any pending timers and call `response_stream_end` so shutdown completes promptly.
	on_shutdown: proc(user_data: rawptr),
}

/*
An incrementally streamed HTTP response (chunked transfer encoding on HTTP/1.1, close-delimited on
HTTP/1.0).

Unlike `Response_Writer` (which buffers the full response until `io.close`), `response_stream` sends
the response heading immediately and flushes every `response_stream_write` to the socket as it is
called, over plain TCP or TLS, with `write_timeout` enforced per send.

All operations (`response_stream`, `response_stream_write`, `response_stream_end`, and the SSE
helpers) must run on the connection's event-loop thread. The handler must call `response_stream_end`
exactly once — even after `on_error` or `on_shutdown` — and must not touch the stream afterwards.
*/
Response_Stream :: struct {
	_conn:             ^Connection,
	_max_buffer:       int,
	_user_data:        rawptr,
	_on_drain:         proc(user_data: rawptr),
	_on_error:         proc(user_data: rawptr),
	_on_shutdown:      proc(user_data: rawptr),

	// Chunks queued for the next send, and the buffer currently handed to `connection_send`.
	// Allocated from `server.conn_allocator` and reused via `clear` so long-lived streams don't
	// grow `conn.temp_allocator`.
	_out:              [dynamic]byte,
	_inflight:         [dynamic]byte,

	_chunked:          bool,
	_is_head:          bool,
	_bodyless:         bool,
	// A request body stream that was abandoned is still reading/discarding, or a 100-continue
	// write is still in flight: the response can't be finished (and the connection cleaned up) yet.
	_body_pending:     bool,
	_close_after:      bool,
	_sending:          bool,
	_ended:            bool,
	_failed:           bool,
	_error_notified:   bool,
	_shutdown_notified: bool,
}

/*
Starts streaming the response with `status` and the headers/cookies currently on `res`. The heading
is queued and sent immediately.
*/
response_stream :: proc(
	res: ^Response,
	status: Status = .OK,
	opts := Response_Stream_Opts{},
	loc := #caller_location,
) -> ^Response_Stream {
	assert_has_td(loc)
	assert(!res.sent, "response has already been sent", loc)
	assert(!res._heading_written, "response heading has already been written", loc)

	conn := res._conn
	req  := &conn.loop.req
	context.temp_allocator = virtual.arena_allocator(&conn.temp_allocator)

	res.sent = true
	res.status = status

	line := req.line.(Requestline)
	http11 := line.version.major == 1 && line.version.minor >= 1
	bodyless := req.is_head || response_status_bodyless(status)
	chunked := http11 && !bodyless

	s := new(Response_Stream, context.temp_allocator)
	s^ = {
		_conn        = conn,
		_max_buffer  = opts.max_buffer if opts.max_buffer > 0 else DEFAULT_RESPONSE_STREAM_BUFFER,
		_user_data   = opts.user_data,
		_on_drain    = opts.on_drain,
		_on_error    = opts.on_error,
		_on_shutdown = opts.on_shutdown,
		_chunked     = chunked,
		_is_head     = req.is_head,
		_bodyless    = bodyless,
	}
	s._out.allocator      = conn.server.conn_allocator
	s._inflight.allocator = conn.server.conn_allocator

	// Abandon an active request body stream before starting the response; its read or discard can
	// finish asynchronously, and the response waits for that before cleaning up the connection.
	res._stream = s
	conn.response_stream = s
	if st := req._stream; st != nil && !st.finished {
		s._body_pending = true
		if !body_stream_abandon(st, res) {
			s._body_pending = false
		}
	} else if res._body_in_progress {
		// A `body()` scan is in flight: let it finish (discarding the body) before cleaning up, and
		// don't let its callback run after the response started streaming.
		s._body_pending = true
		res._body_abandoned = true
	}

	close_after := response_must_close(req, res)
	if !http11 {
		close_after = true
		headers_set_close(&res.headers)
	}
	// If the request has an unread body (or pending Expect: 100-continue), close after the stream
	// instead of blocking stream startup to drain it (RFC 9112 9.3).
	if req._framing != .None && req._body_ok == nil {
		close_after = true
		headers_set_close(&res.headers)
	} else if req._expect_continue {
		close_after = true
		headers_set_close(&res.headers)
	}
	if s._close_after { close_after = true }

	if close_after {
		connection_set_state(conn, .Will_Close)
		headers_set_close(&res.headers)
	}
	s._close_after = close_after

	if response_status_bodyless(status) {
		headers_delete_unsafe(&res.headers, "content-length")
	}
	if bodyless {
		// Bodyless responses (1xx, 204, 304) and HEAD never carry a chunked body.
		headers_delete_unsafe(&res.headers, "transfer-encoding")
	} else if chunked {
		headers_delete_unsafe(&res.headers, "content-length")
		if !headers_has_unsafe(res.headers, "transfer-encoding") {
			headers_set_unsafe(&res.headers, "transfer-encoding", "chunked")
		}
	}

	_response_write_heading(res, -1)

	append(&s._out, ..res._buf.buf[:res._heading_len])
	response_stream_flush(s)
	return s
}

// Writes `data` to the stream and flushes it to the socket. Empty writes are a no-op.
response_stream_write :: proc(s: ^Response_Stream, data: []byte, loc := #caller_location) -> Response_Stream_Error {
	assert_has_td(loc)
	if s == nil || s._ended { return .Closed }
	if s._failed { return .Failed }
	if len(data) == 0 || s._bodyless { return .None }

	overhead := 22 if s._chunked else 0
	if len(s._out) + len(data) + overhead > s._max_buffer {
		return .Queue_Full
	}

	if s._chunked {
		write_chunk_header(&s._out, len(data))
		append(&s._out, ..data)
		append(&s._out, '\r', '\n')
	} else {
		append(&s._out, ..data)
	}

	response_stream_flush(s)
	return .Failed if s._failed else .None
}

// Convenience wrapper around `response_stream_write` for strings.
response_stream_write_string :: proc(s: ^Response_Stream, text: string, loc := #caller_location) -> Response_Stream_Error {
	return response_stream_write(s, transmute([]byte)text, loc)
}

/*
Ends the stream (writing the final chunk for HTTP/1.1) and finishes the request once all queued
bytes have been sent. Safe to call after a failure; must be called exactly once per stream, and the
stream must not be used afterwards.
*/
response_stream_end :: proc(s: ^Response_Stream, loc := #caller_location) {
	assert_has_td(loc)
	if s == nil || s._ended { return }
	s._ended = true

	if !s._failed && s._chunked && !s._bodyless {
		append(&s._out, '0', '\r', '\n', '\r', '\n')
	}

	if !s._sending {
		if !s._failed && len(s._out) > 0 {
			response_stream_flush(s)
		} else {
			response_stream_maybe_finish(s)
		}
	}
}

// --- Server-Sent Events (WHATWG HTML 9.2) ---

SSE_Event :: struct {
	// Optional event type (`event: ...`). Must not contain CR, LF or NUL.
	event:    string,
	// Event payload (`data: ...`). Multi-line strings are split into multiple `data:` lines.
	data:     string,
	// Optional event ID (`id: ...`). Must not contain CR, LF or NUL.
	id:       string,
	// Optional client reconnection delay in milliseconds (`retry: ...`), omitted when <= 0.
	retry_ms: int,
}

/*
Starts a Server-Sent Events (`text/event-stream`) response stream. Sets `Content-Type:
text/event-stream` and `Cache-Control: no-cache` unless the caller already set them.
*/
sse_start :: proc(res: ^Response, opts := Response_Stream_Opts{}, loc := #caller_location) -> ^Response_Stream {
	if !headers_has_unsafe(res.headers, "content-type") {
		headers_set_unsafe(&res.headers, "content-type", "text/event-stream")
	}
	if !headers_has_unsafe(res.headers, "cache-control") {
		headers_set_unsafe(&res.headers, "cache-control", "no-cache")
	}
	if !headers_has_unsafe(res.headers, "x-accel-buffering") {
		headers_set_unsafe(&res.headers, "x-accel-buffering", "no")
	}
	return response_stream(res, .OK, opts, loc)
}

/*
Formats and sends one Server-Sent Event without allocating per-event temporary memory.
*/
sse_send :: proc(s: ^Response_Stream, ev: SSE_Event, loc := #caller_location) -> Response_Stream_Error {
	assert_has_td(loc)
	if s == nil || s._ended { return .Closed }
	if s._failed { return .Failed }
	if !sse_field_valid(ev.event) || !sse_field_valid(ev.id) { return .Invalid_Event }
	if s._bodyless { return .None }

	retry_buf: [24]byte
	retry_str: string
	if ev.retry_ms > 0 {
		retry_str = strconv.write_int(retry_buf[:], i64(ev.retry_ms), 10)
	}

	// Compute the exact wire length so we can emit one chunk directly into `s._out`.
	payload_len := 1 // trailing '\n'
	if len(ev.event) > 0  { payload_len += len("event: ") + len(ev.event) + 1 }
	if len(ev.id) > 0     { payload_len += len("id: ") + len(ev.id) + 1 }
	if len(retry_str) > 0 { payload_len += len("retry: ") + len(retry_str) + 1 }
	rest := ev.data
	for {
		line, next, more := sse_next_line(rest)
		payload_len += len("data: ") + len(line) + 1
		if !more { break }
		rest = next
	}

	overhead := 22 if s._chunked else 0
	if len(s._out) + payload_len + overhead > s._max_buffer {
		return .Queue_Full
	}

	if s._chunked { write_chunk_header(&s._out, payload_len) }
	if len(ev.event) > 0 {
		append_str(&s._out, "event: ")
		append_str(&s._out, ev.event)
		append(&s._out, '\n')
	}
	if len(ev.id) > 0 {
		append_str(&s._out, "id: ")
		append_str(&s._out, ev.id)
		append(&s._out, '\n')
	}
	if len(retry_str) > 0 {
		append_str(&s._out, "retry: ")
		append_str(&s._out, retry_str)
		append(&s._out, '\n')
	}
	rest = ev.data
	for {
		line, next, more := sse_next_line(rest)
		append_str(&s._out, "data: ")
		append_str(&s._out, line)
		append(&s._out, '\n')
		if !more { break }
		rest = next
	}
	append(&s._out, '\n')
	if s._chunked { append(&s._out, '\r', '\n') }

	response_stream_flush(s)
	return .Failed if s._failed else .None
}

/*
Sends an SSE comment (`: <text>\n\n`), useful as a keep-alive heartbeat on idle streams.
*/
sse_comment :: proc(s: ^Response_Stream, text := "", loc := #caller_location) -> Response_Stream_Error {
	assert_has_td(loc)
	if s == nil || s._ended { return .Closed }
	if s._failed { return .Failed }
	if !sse_field_valid(text) { return .Invalid_Event }
	if s._bodyless { return .None }

	payload_len := len(": ") + len(text) + 2
	overhead := 22 if s._chunked else 0
	if len(s._out) + payload_len + overhead > s._max_buffer {
		return .Queue_Full
	}

	if s._chunked { write_chunk_header(&s._out, payload_len) }
	append_str(&s._out, ": ")
	append_str(&s._out, text)
	append(&s._out, '\n', '\n')
	if s._chunked { append(&s._out, '\r', '\n') }

	response_stream_flush(s)
	return .Failed if s._failed else .None
}

// --- Internals ---

@(private="file")
append_str :: #force_inline proc(buf: ^[dynamic]byte, s: string) {
	append(buf, ..transmute([]byte)s)
}

@(private="file")
write_chunk_header :: proc(buf: ^[dynamic]byte, n: int) {
	hex: [20]byte
	s := strconv.write_int(hex[:], i64(n), 16)
	append_str(buf, s)
	append(buf, '\r', '\n')
}

@(private="file")
sse_field_valid :: proc(s: string) -> bool {
	for i in 0 ..< len(s) {
		c := s[i]
		if c == '\r' || c == '\n' || c == 0 { return false }
	}
	return true
}

@(private="file")
sse_next_line :: proc(s: string) -> (line, rest: string, more: bool) {
	for i in 0 ..< len(s) {
		if s[i] == '\r' {
			if i + 1 < len(s) && s[i + 1] == '\n' {
				return s[:i], s[i + 2:], true
			}
			return s[:i], s[i + 1:], true
		}
		if s[i] == '\n' {
			return s[:i], s[i + 1:], true
		}
	}
	return s, "", false
}

@(private="file")
response_stream_flush :: proc(s: ^Response_Stream) {
	if s._sending || s._failed { return }
	// A 100-continue write may be in flight; the callback that completes it resumes the stream.
	if s._conn.send_done != nil { return }
	if len(s._out) == 0 {
		if s._ended { response_stream_maybe_finish(s) }
		return
	}

	s._inflight, s._out = s._out, s._inflight
	clear(&s._out)
	s._sending = true
	connection_send(s._conn, s._inflight[:], response_stream_on_sent)
}

@(private="file")
response_stream_maybe_finish :: proc(s: ^Response_Stream) {
	if s._sending || s._body_pending || !s._ended { return }
	if !s._failed && len(s._out) > 0 { return }
	response_stream_finish(s)
}

@(private="file")
response_stream_kick :: proc(s: ^Response_Stream) {
	if s._sending { return }
	if s._failed {
		response_stream_maybe_finish(s)
		return
	}
	if len(s._out) > 0 {
		response_stream_flush(s)
		return
	}
	response_stream_maybe_finish(s)
}

@(private="file")
response_stream_on_sent :: proc(conn: ^Connection, ok: bool) {
	context.temp_allocator = virtual.arena_allocator(&conn.temp_allocator)
	s := conn.response_stream
	s._sending = false
	clear(&s._inflight)

	if !ok {
		log.debugf("response stream send failed on connection %i", conn.socket)
		s._failed = true
		clear(&s._out)
		connection_set_state(conn, .Will_Close)
		if s._ended {
			response_stream_maybe_finish(s)
			return
		}
		if s._on_error != nil && !s._error_notified {
			s._error_notified = true
			s._on_error(s._user_data)
		}
		return
	}

	if len(s._out) > 0 {
		response_stream_flush(s)
		return
	}

	if s._ended {
		response_stream_maybe_finish(s)
		return
	}

	if s._on_drain != nil {
		s._on_drain(s._user_data)
	}
}

@(private="file")
response_stream_finish :: proc(s: ^Response_Stream) {
	conn := s._conn
	ok := !s._failed && !s._close_after
	delete(s._out)
	delete(s._inflight)
	conn.response_stream = nil
	if conn.loop.res._stream == s { conn.loop.res._stream = nil }
	on_response_sent(conn, ok)
}

// Called when an abandoned request body stream finished reading/discarding.
@(private)
response_stream_body_settled :: proc(s: ^Response_Stream) {
	if s == nil { return }
	s._body_pending = false
	conn := s._conn
	if body_ok, got_body := conn.loop.req._body_ok.?; got_body && !body_ok {
		s._close_after = true
		connection_set_state(conn, .Will_Close)
	}
	response_stream_kick(s)
}

// Called after an interim 100 Continue write completes; it was holding the connection's send slot.
@(private)
response_stream_continue_sent :: proc(c: ^Connection) {
	s := c.loop.res._stream
	if s == nil { return }
	response_stream_kick(s)
}

// Shutdown handling for active response streams, see `_server_thread_shutdown`.
@(private)
response_stream_on_shutdown :: proc(c: ^Connection, force: bool) {
	s := c.response_stream
	if s == nil { return }
	if !s._shutdown_notified {
		s._shutdown_notified = true
		if s._on_shutdown != nil {
			context.temp_allocator = virtual.arena_allocator(&c.temp_allocator)
			s._on_shutdown(s._user_data)
		}
	}
	if force {
		net.shutdown(c.socket, .Both)
	}
}
