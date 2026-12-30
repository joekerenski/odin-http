package server

import "base:runtime"

import "core:log"
import "core:mem"
import "core:mem/virtual"
import "core:net"
import "core:nbio"
import "core:strconv"
import "core:strings"

import http ".."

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

// SSE event payload for streaming helpers; same fields as `http.SSE_Write_Event`.
SSE_Event :: http.SSE_Write_Event

/*
An incrementally streamed HTTP response (chunked transfer encoding on HTTP/1.1, close-delimited on
HTTP/1.0).

Unlike buffered responses (`body_set` + `respond`), `response_stream` sends the response heading
immediately and flushes every `response_stream_write` to the socket as it is called, over plain TCP
or TLS, with `write_timeout` enforced per send.

All connection-local operations (`response_stream`, `response_stream_write`, `response_stream_end`,
and the SSE helpers) must run on the connection's event-loop thread. The handler must call
`response_stream_end` exactly once — even after `on_error` or `on_shutdown` — and must not touch the
stream afterwards. Cross-thread producers can use `Stream_Handle` and its `*_from_any_thread` APIs.
*/
Response_Stream :: struct {
	_conn:              ^Connection,
	_id:                u64,
	_max_buffer:        int,
	_user_data:         rawptr,
	_on_drain:          proc(user_data: rawptr),
	_on_error:          proc(user_data: rawptr),
	_on_shutdown:       proc(user_data: rawptr),

	// Chunks queued for the next send, the buffer currently handed to `connection_send`, a
	// reusable scratch buffer for SSE formatting, and the formatted trailer lines emitted at the
	// end of a chunked response. Allocated from `server.conn_allocator`.
	_out:               [dynamic]byte,
	_inflight:          [dynamic]byte,
	_scratch:           [dynamic]byte,
	_trailers:          [dynamic]byte,

	_chunked:           bool,
	_is_head:           bool,
	_bodyless:          bool,
	// A request body stream that was abandoned is still reading/discarding, or a 100-continue
	// write is still in flight: the response can't be finished (and the connection cleaned up) yet.
	_body_pending:      bool,
	_close_after:       bool,
	_sending:           bool,
	_ended:             bool,
	_failed:            bool,
	_error_notified:    bool,
	_shutdown_notified: bool,
}

/*
Starts streaming the response with `status` and the headers/cookies currently on `res`. The heading
is queued and sent immediately.
*/
response_stream :: proc(
	res: ^Response,
	status: http.Status = .OK,
	opts := Response_Stream_Opts{},
	loc := #caller_location,
) -> ^Response_Stream {
	assert_has_td(loc)
	assert(!res.sent, "response has already been sent", loc)
	assert(res._stream == nil, "response is already being streamed", loc)

	conn := res._conn
	req  := &conn.loop.req
	context.temp_allocator = virtual.arena_allocator(&conn.temp_allocator)
	conn.handler_deadline = {}

	res.sent = true
	res.status = status

	s := new(Response_Stream, context.temp_allocator)
	s^ = {
		_conn        = conn,
		_max_buffer  = opts.max_buffer if opts.max_buffer > 0 else DEFAULT_RESPONSE_STREAM_BUFFER,
		_user_data   = opts.user_data,
		_on_drain    = opts.on_drain,
		_on_error    = opts.on_error,
		_on_shutdown = opts.on_shutdown,
	}
	s._out.allocator      = conn.server.conn_allocator
	s._inflight.allocator = conn.server.conn_allocator
	s._scratch.allocator  = conn.server.conn_allocator
	s._trailers.allocator = conn.server.conn_allocator
	s._id = res._id

	res._stream = s
	conn.response_stream = s

	response_run_before_send_hooks(res)
	res._committed = true

	http11 := req.line.version.major == 1 && req.line.version.minor >= 1
	status_bodyless := http.status_is_bodyless(res.status)
	bodyless := req.is_head || status_bodyless
	chunked := http11 && !bodyless
	s._chunked = chunked
	s._is_head = req.is_head
	s._bodyless = bodyless

	// Abandon an active request body stream before starting the response; its read or discard can
	// finish asynchronously, and the response waits for that before cleaning up the connection.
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
		http.headers_set_close(&res.headers)
	}
	// If the request has an unread body (or pending Expect: 100-continue), close after the stream
	// instead of blocking stream startup to drain it (RFC 9112 9.3).
	if req._framing != .None && req._body_ok == nil {
		close_after = true
		http.headers_set_close(&res.headers)
	} else if req._expect_continue {
		close_after = true
		http.headers_set_close(&res.headers)
	}

	if close_after {
		connection_set_state(conn, .Will_Close)
		http.headers_set_close(&res.headers)
	}
	s._close_after = close_after

	if status_bodyless {
		http.headers_delete(&res.headers, "content-length")
	}
	if bodyless {
		// Bodyless responses (1xx, 204, 304) and HEAD never carry a chunked body.
		http.headers_delete(&res.headers, "transfer-encoding")
		if status_bodyless {
			http.headers_delete(&res.headers, "content-length")
		}
	} else if chunked {
		http.headers_delete(&res.headers, "content-length")
		http.headers_set(&res.headers, "transfer-encoding", "chunked")
	} else {
		// HTTP/1.0 close-delimited stream.
		http.headers_delete(&res.headers, "content-length")
		http.headers_delete(&res.headers, "transfer-encoding")
	}

	heading := response_build_heading(res, {
		content_length           = -1,
		keep_user_content_length = req.is_head && !status_bodyless,
		chunked                  = chunked,
		close                    = close_after,
	})
	append(&s._out, ..heading)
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
Registers a trailer field to send after the final chunk of a chunked response. Returns false when
the stream isn't chunked/bodyless or has ended, or when the name/value is invalid or the field
isn't allowed in a trailer (RFC 9110 6.5.1). The name and value are copied.
*/
response_stream_set_trailer :: proc(s: ^Response_Stream, name, value: string, loc := #caller_location) -> bool {
	assert_has_td(loc)
	if s == nil || s._ended || s._failed || !s._chunked || s._bodyless { return false }
	if !http.is_token(name) || !http.is_field_value(value) { return false }

	lower: [128]byte
	lower_name: string
	if len(name) <= len(lower) {
		for i in 0 ..< len(name) {
			ch := name[i]
			if ch >= 'A' && ch <= 'Z' { ch += 32 }
			lower[i] = ch
		}
		lower_name = string(lower[:len(name)])
	} else {
		allocator := s._conn.server.conn_allocator
		lower_name = strings.to_lower(name, allocator)
		defer delete(lower_name, allocator)
	}
	if !http.header_allowed_trailer(lower_name) { return false }

	append(&s._trailers, ..transmute([]byte)lower_name)
	append(&s._trailers, ':', ' ')
	append(&s._trailers, ..transmute([]byte)value)
	append(&s._trailers, '\r', '\n')
	return true
}

/*
Ends the stream (writing the final chunk and trailers for HTTP/1.1) and finishes the request once
all queued bytes have been sent. Safe to call after a failure; must be called exactly once per
stream, and the stream must not be used afterwards.
*/
response_stream_end :: proc(s: ^Response_Stream, loc := #caller_location) {
	assert_has_td(loc)
	if s == nil || s._ended { return }
	s._ended = true

	if !s._failed && s._chunked && !s._bodyless {
		append(&s._out, '0', '\r', '\n')
		if len(s._trailers) > 0 {
			append(&s._out, ..s._trailers[:])
		}
		append(&s._out, '\r', '\n')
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

/*
Starts a Server-Sent Events (`text/event-stream`) response stream. Sets `Content-Type:
text/event-stream` and `Cache-Control: no-cache` unless the caller already set them.
*/
sse_start :: proc(res: ^Response, opts := Response_Stream_Opts{}, loc := #caller_location) -> ^Response_Stream {
	if !http.headers_has(res.headers, "content-type") {
		http.headers_set_content_type(&res.headers, "text/event-stream")
	}
	if !http.headers_has(res.headers, "cache-control") {
		http.headers_set(&res.headers, "cache-control", "no-cache")
	}
	if !http.headers_has(res.headers, "x-accel-buffering") {
		http.headers_set(&res.headers, "x-accel-buffering", "no")
	}
	return response_stream(res, .OK, opts, loc)
}

// Formats and sends one Server-Sent Event.
sse_send :: proc(s: ^Response_Stream, ev: SSE_Event, loc := #caller_location) -> Response_Stream_Error {
	assert_has_td(loc)
	if s == nil || s._ended { return .Closed }
	if s._failed { return .Failed }
	if !sse_field_valid(ev.event) || !sse_field_valid(ev.id) { return .Invalid_Event }
	if s._bodyless { return .None }

	if err := http.sse_format_event_buf(&s._scratch, ev); err != nil {
		return .Invalid_Event if err == .Invalid_Write else .Failed
	}
	payload_len := len(s._scratch)
	overhead := 22 if s._chunked else 0
	if len(s._out) + payload_len + overhead > s._max_buffer {
		return .Queue_Full
	}

	if s._chunked { write_chunk_header(&s._out, payload_len) }
	append(&s._out, ..s._scratch[:])
	if s._chunked { append(&s._out, '\r', '\n') }

	response_stream_flush(s)
	return .Failed if s._failed else .None
}

// Sends an SSE comment (`: <text>\n\n`), useful as a keep-alive heartbeat on idle streams.
sse_comment :: proc(s: ^Response_Stream, text := "", loc := #caller_location) -> Response_Stream_Error {
	assert_has_td(loc)
	if s == nil || s._ended { return .Closed }
	if s._failed { return .Failed }
	if !sse_field_valid(text) { return .Invalid_Event }
	if s._bodyless { return .None }

	if err := http.sse_format_comment_buf(&s._scratch, text); err != nil {
		return .Invalid_Event if err == .Invalid_Write else .Failed
	}
	payload_len := len(s._scratch)
	overhead := 22 if s._chunked else 0
	if len(s._out) + payload_len + overhead > s._max_buffer {
		return .Queue_Full
	}

	if s._chunked { write_chunk_header(&s._out, payload_len) }
	append(&s._out, ..s._scratch[:])
	if s._chunked { append(&s._out, '\r', '\n') }

	response_stream_flush(s)
	return .Failed if s._failed else .None
}

// --- Cross-thread streaming ------------------------------------------------------------------------

/*
A reference to a response stream that can be used from any thread (e.g. a worker pool or a pubsub
hub) to push data/SSE events or close the stream. Like `Response_Handle`, sends to a stream whose
connection closed or whose server shut down are dropped safely.
*/
Stream_Handle :: struct {
	loop:   ^nbio.Event_Loop,
	socket: net.TCP_Socket,
	id:     u64,
}

// Takes a handle to `s`, call it on the connection's thread (inside the handler or a callback).
stream_handle :: proc(s: ^Response_Stream, loc := #caller_location) -> Stream_Handle {
	assert_has_td(loc)
	assert(s != nil, "stream_handle needs a stream", loc)
	return {loop = td.event_loop, socket = s._conn.socket, id = s._id}
}

// Queues `data` to be written to the stream from any thread. The data is copied. Returns false if
// the server loop/mailbox is gone or its mailbox is over `RESPONSE_MAILBOX_LIMIT`. True means
// queued; a stream that already ended (or whose queue is full when drained) drops it.
stream_send_from_any_thread :: proc(h: Stream_Handle, data: []byte) -> bool {
	if len(data) == 0 { return true }
	allocator := runtime.heap_allocator()
	buf, err := make([]byte, len(data), allocator)
	if err != nil { return false }
	copy(buf, data)
	return mailbox_enqueue(Mail{
		kind   = .Stream_Send,
		loop   = h.loop,
		socket = h.socket,
		id     = h.id,
		data   = buf,
	})
}

// Queues an SSE event to be sent on the stream from any thread. Strings are copied. Returns false
// for an invalid event/id or when it can't be queued.
stream_sse_from_any_thread :: proc(h: Stream_Handle, ev: SSE_Event) -> bool {
	if !sse_field_valid(ev.event) || !sse_field_valid(ev.id) { return false }
	allocator := runtime.heap_allocator()
	total := len(ev.event) + len(ev.data) + len(ev.id)
	buf: []byte
	if total > 0 {
		alloc, err := make([]byte, total, allocator)
		if err != nil { return false }
		buf = alloc
		copy(buf, ev.event)
		copy(buf[len(ev.event):], ev.data)
		copy(buf[len(ev.event) + len(ev.data):], ev.id)
	}
	copied := SSE_Event{
		event    = string(buf[:len(ev.event)]),
		data     = string(buf[len(ev.event):len(ev.event) + len(ev.data)]),
		id       = string(buf[len(ev.event) + len(ev.data):total]),
		retry_ms = ev.retry_ms,
	}
	return mailbox_enqueue(Mail{
		kind   = .Stream_SSE,
		loop   = h.loop,
		socket = h.socket,
		id     = h.id,
		data   = buf,
		sse    = copied,
	})
}

// Queues the end of the stream from any thread. Returns true when queued.
stream_close_from_any_thread :: proc(h: Stream_Handle) -> bool {
	return mailbox_enqueue(Mail{
		kind   = .Stream_Close,
		loop   = h.loop,
		socket = h.socket,
		id     = h.id,
	})
}

// Delivers cross-thread stream mail on the connection's event loop; implemented here and called by
// the mailbox drain.
@(private="package")
stream_deliver :: proc(m: Mail) {
	c := td.conns[m.socket] or_else nil
	if c == nil || (c.state != .Active && c.state != .Will_Close) { return }
	if c.loop.res._id != m.id { return }
	s := c.response_stream
	if s == nil || s._ended || s._failed { return }
	context.temp_allocator = virtual.arena_allocator(&c.temp_allocator)
	switch m.kind {
	case .Stream_Send:
		if response_stream_write(s, m.data) == .Queue_Full {
			log.debugf("stream_send_from_any_thread: stream queue full on connection %i, chunk dropped", m.socket)
		}
	case .Stream_SSE:
		if sse_send(s, m.sse) == .Queue_Full {
			log.debugf("stream_sse_from_any_thread: stream queue full on connection %i, event dropped", m.socket)
		}
	case .Stream_Close:
		response_stream_end(s)
	case .Response:
	}
}

// --- Internals ---

@(private="file")
write_chunk_header :: proc(buf: ^[dynamic]byte, n: int) {
	hex: [20]byte
	s := strconv.write_int(hex[:], i64(n), 16)
	append(buf, ..transmute([]byte)s)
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
	delete(s._scratch)
	delete(s._trailers)
	conn.response_stream = nil
	if conn.loop.res._stream == s { conn.loop.res._stream = nil }
	on_response_sent(conn, ok)
}

// Called when an abandoned request body stream finished reading/discarding.
@(private="package")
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
@(private="package")
response_stream_continue_sent :: proc(c: ^Connection) {
	s := c.response_stream
	if s == nil { return }
	response_stream_kick(s)
}

// Shutdown handling for active response streams, see `_server_thread_shutdown`.
@(private="package")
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
