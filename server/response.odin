package server

import "core:bytes"
import "core:encoding/json"
import "core:io"
import "core:log"
import "core:mem"
import "core:mem/virtual"
import "core:nbio"
import "core:strconv"

import http ".."

// Response hooks run with the request's thread/arena active.

// Called right before the response heading is serialized, in LIFO registration order (the last
// registered hook runs first). Hooks may inspect/modify `res.status`, `res.headers`, and read or
// replace the body (`response_body` / `response_replace_body`).
Response_Before_Send_Proc :: #type proc(req: ^Request, res: ^Response, user_data: rawptr)

// Called once when the response is done (all bytes sent, or sending failed). `bytes_sent` is the
// number of response bytes actually accepted by the socket. Also runs in LIFO registration order.
Response_Finish_Proc :: #type proc(req: ^Request, res: ^Response, bytes_sent: int, user_data: rawptr)

@(private="package")
Before_Send_Hook :: struct {
	callback:  Response_Before_Send_Proc,
	user_data: rawptr,
}

@(private="package")
Finish_Hook :: struct {
	callback:  Response_Finish_Proc,
	user_data: rawptr,
}

Response :: struct {
	// Add your headers and cookies here directly.
	headers:   http.Headers,
	cookies:   [dynamic]http.Cookie,

	// True once `respond` / `response_stream` / `response_hijack` has taken the response.
	sent:      bool,

	// Defaults to `.OK`; set before responding.
	status:    http.Status,

	// Internal usage only.
	_conn:            ^Connection,
	// Unique per request, see `response_handle`.
	_id:              u64,
	_body:            bytes.Buffer,
	_body_slice:      []byte,
	_body_is_view:    bool,
	_heading:         [dynamic]byte,
	_before_send:     [dynamic]Before_Send_Hook,
	_finish_hooks:    [dynamic]Finish_Hook,
	_hooks_ran:       bool,
	_committed:       bool,
	_finish_called:   bool,
	// A file to send after the heading, see `respond_file_handle`. The handle is owned by the response.
	_file:            Maybe(Response_File),
	// Non-nil while this response is being sent incrementally by `response_stream`.
	_stream:          ^Response_Stream,
	// A `body()` read is in flight (or waiting for 100-continue), and whether it was superseded by
	// `response_stream` so its callback must not run and the response must wait for it.
	_body_in_progress: bool,
	_body_abandoned:   bool,
}

@(private="package")
Response_File :: struct {
	handle: nbio.Handle,
	offset: int,
	length: int,
	buf:    []byte,
}

// Files are streamed through a buffer of this size (read a chunk, send it, repeat), so memory use is
// bounded and `write_timeout` applies per chunk rather than to the whole file.
//
// NOTE: not `nbio.sendfile`: on Linux (dev-2026-09) it leaks the pipe it splices through on every
// successful call, see docs/REPORT.md (U1).
@(private="package")
FILE_CHUNK :: 256 * mem.Kilobyte

response_init :: proc(r: ^Response, allocator := context.allocator) {
	r.status = .OK
	http.headers_init(&r.headers, allocator)
	r.cookies.allocator = allocator
	r._body.buf.allocator = allocator
	r._heading.allocator = allocator
	r._before_send.allocator = allocator
	r._finish_hooks.allocator = allocator
}

// The request this response belongs to.
response_request :: proc(res: ^Response) -> ^Request {
	return &res._conn.loop.req
}

// The response's request-scoped arena allocator (freed after the response is sent).
response_arena :: proc(res: ^Response) -> mem.Allocator {
	return virtual.arena_allocator(&res._conn.temp_allocator)
}

// True while `response_stream` is driving this response (useful for middleware to skip buffered
// body transforms).
response_is_stream :: proc(res: ^Response) -> bool {
	return res._stream != nil
}

// True while `respond_file_handle` is streaming a file for this response.
response_has_file :: proc(res: ^Response) -> bool {
	_, has_file := res._file.?
	return has_file
}

/* --- Body --- */

response_body :: proc(res: ^Response) -> []byte {
	if res._body_is_view { return res._body_slice }
	return bytes.buffer_to_bytes(&res._body)
}

// Replaces the body with a copy of `new_body`. Safe to call from before-send hooks.
response_replace_body :: proc(res: ^Response, new_body: []byte, loc := #caller_location) {
	assert(!res._committed, "the response has already been committed", loc)
	res._body_is_view = false
	res._body_slice = nil
	bytes.buffer_reset(&res._body)
	if len(new_body) > 0 {
		bytes.buffer_write(&res._body, new_body)
	}
}

// Replaces the body with a borrowed view of `new_body` (must stay valid until the response is
// sent, e.g. a static literal or a request-arena slice). Zero copy.
response_replace_body_view :: proc(res: ^Response, new_body: []byte, loc := #caller_location) {
	assert(!res._committed, "the response has already been committed", loc)
	bytes.buffer_reset(&res._body)
	res._body_slice = new_body
	res._body_is_view = true
}

// Sets the response body, copying it into the response. Prefer `body_set_view` for static/arena
// slices to avoid the copy.
body_set_bytes :: proc(r: ^Response, byts: []byte, loc := #caller_location) {
	response_replace_body(r, byts, loc)
}

body_set_str :: proc(r: ^Response, str: string, loc := #caller_location) {
	response_replace_body(r, transmute([]byte)str, loc)
}

body_set :: proc {
	body_set_bytes,
	body_set_str,
}

// Sets the response body without copying: the bytes must stay valid until the response is sent
// (e.g. compile-time literals via `#load`, or slices from the request/response arena).
body_set_view_bytes :: proc(r: ^Response, byts: []byte) {
	response_replace_body_view(r, byts)
}

body_set_view_str :: proc(r: ^Response, str: string) {
	response_replace_body_view(r, transmute([]byte)str)
}

body_set_view :: proc {
	body_set_view_bytes,
	body_set_view_str,
}

// Returns a writer that appends to the response body. Call `respond(res)` when done; the exact
// Content-Length is computed and written then.
response_writer :: proc(r: ^Response) -> io.Writer {
	assert(!r._committed, "the response has already been committed")
	return io.Writer{
		procedure = proc(stream_data: rawptr, mode: io.Stream_Mode, p: []byte, offset: i64, whence: io.Seek_From) -> (n: i64, err: io.Error) {
			res := (^Response)(stream_data)
			#partial switch mode {
			case .Write:
				if res._body_is_view {
					if len(res._body_slice) > 0 {
						bytes.buffer_write(&res._body, res._body_slice)
					}
					res._body_slice = nil
					res._body_is_view = false
				}
				written, werr := bytes.buffer_write(&res._body, p)
				return i64(written), werr
			case .Flush:
				return 0, nil
			case .Query:
				return io.query_utility({.Write, .Flush})
			}
			return 0, .Empty
		},
		data = r,
	}
}

/* --- Hooks --- */

// Registers a hook to run when the response is about to be serialized. Hooks run LIFO (last
// registered first). Must be registered before `respond`.
response_before_send :: proc(res: ^Response, user_data: rawptr, callback: Response_Before_Send_Proc, loc := #caller_location) {
	assert(!res._hooks_ran, "before-send hooks have already run", loc)
	assert(callback != nil, "response_before_send needs a hook", loc)
	append(&res._before_send, Before_Send_Hook{callback = callback, user_data = user_data})
}

// Registers a completion hook, called once after the response has been sent or failed. Hooks run
// LIFO (last registered first).
response_on_finish :: proc(res: ^Response, user_data: rawptr, callback: Response_Finish_Proc, loc := #caller_location) {
	assert(!res._finish_called, "the response has already finished", loc)
	assert(callback != nil, "response_on_finish needs a hook", loc)
	append(&res._finish_hooks, Finish_Hook{callback = callback, user_data = user_data})
}

@(private="package")
response_run_before_send_hooks :: proc(r: ^Response) {
	if r._hooks_ran { return }
	r._hooks_ran = true
	req := response_request(r)
	for i := len(r._before_send) - 1; i >= 0; i -= 1 {
		h := r._before_send[i]
		h.callback(req, r, h.user_data)
	}
}

@(private="package")
response_run_finish_hooks :: proc(r: ^Response, bytes_sent: int) {
	if r._finish_called { return }
	r._finish_called = true
	req := response_request(r)
	for i := len(r._finish_hooks) - 1; i >= 0; i -= 1 {
		h := r._finish_hooks[i]
		h.callback(req, r, bytes_sent, h.user_data)
	}
}

/* --- Status / response helpers --- */

// Updates the status before the response is sent.
response_status :: proc(r: ^Response, status: http.Status) {
	if !r._committed {
		r.status = status
	}
}

// Sets the status and sends the response.
respond_with_status :: proc(r: ^Response, status: http.Status, loc := #caller_location) {
	assert(!r.sent, "response has already been sent", loc)
	r.status = status
	respond_with_none(r, loc)
}

// Sends the response.
respond_with_none :: proc(r: ^Response, loc := #caller_location) {
	assert(!r.sent, "response has already been sent", loc)
	response_send(r, loc)
}

respond :: proc {
	respond_with_none,
	respond_with_status,
}

respond_status :: respond_with_status

respond_plain :: proc(r: ^Response, text: string, status: http.Status = .OK, loc := #caller_location) {
	assert(!r.sent, "response has already been sent", loc)
	r.status = status
	http.headers_set_content_type(&r.headers, "text/plain; charset=utf-8")
	body_set(r, text, loc)
	respond(r, loc)
}

respond_html :: proc(r: ^Response, html: string, status: http.Status = .OK, loc := #caller_location) {
	assert(!r.sent, "response has already been sent", loc)
	r.status = status
	http.headers_set_content_type(&r.headers, "text/html; charset=utf-8")
	body_set(r, html, loc)
	respond(r, loc)
}

// Sets the response to one that returns the JSON representation of `v`.
respond_json :: proc(r: ^Response, v: any, status: http.Status = .OK, opt: json.Marshal_Options = {}, loc := #caller_location) -> (err: json.Marshal_Error) {
	assert(!r.sent, "response has already been sent", loc)
	r.status = status
	http.headers_set_content_type(&r.headers, http.mime_to_content_type(.Json))

	w := response_writer(r)
	if err = json.marshal_to_writer(w, v, opt); err != nil {
		response_replace_body(r, nil)
		http.headers_set_close(&r.headers)
		r.status = .Internal_Server_Error
	}
	respond(r, loc)
	return
}

/* --- File streaming primitive --- */

/*
Takes ownership of `handle` and streams `length` bytes starting at `offset` in bounded 256 KiB
chunks. The handle is closed on completion, error, or for a HEAD/bodyless response.
*/
respond_file_handle :: proc(res: ^Response, handle: nbio.Handle, offset, length: int, loc := #caller_location) {
	assert(!res.sent, "response has already been sent", loc)
	assert(length >= 0, "respond_file_handle needs a non-negative length", loc)
	assert(res._file == nil, "a file is already attached to this response", loc)
	res._file = Response_File{handle = handle, offset = offset, length = length}
	respond_with_none(res, loc)
}

/* --- Sending / heading serialization --- */

@(private="package")
Response_Heading_Opts :: struct {
	// Emit `content-length: N` when >= 0.
	content_length:           int,
	// When content_length < 0 and true, preserve a valid user-set Content-Length header.
	keep_user_content_length: bool,
	chunked:                  bool,
	close:                    bool,
}

@(private="file")
_heading_append :: proc(buf: ^[dynamic]byte, s: string) {
	append(buf, ..transmute([]byte)s)
}

@(private="file")
_heading_append_int :: proc(buf: ^[dynamic]byte, v: int) {
	tmp: [32]byte
	append(buf, ..transmute([]byte)strconv.write_int(tmp[:], i64(v), 10))
}

@(private="package")
response_build_heading :: proc(r: ^Response, opts: Response_Heading_Opts) -> []byte {
	conn := r._conn
	b := &r._heading
	clear(b)

	_heading_append(b, "HTTP/1.1 ")
	_heading_append(b, http.status_string(r.status))
	_heading_append(b, "\r\n")

	// RFC 9110 6.6.1: a Date header should be sent with 2xx and larger responses.
	if r.status >= .OK && !http.headers_has(r.headers, "date") {
		_heading_append(b, "date: ")
		_heading_append(b, server_date(conn.server))
		_heading_append(b, "\r\n")
	}

	if conn.tls != nil && conn.server.tls.enabled && conn.server.tls.hsts != "" && !http.headers_has(r.headers, "strict-transport-security") {
		_heading_append(b, "strict-transport-security: ")
		_heading_append(b, conn.server.tls.hsts)
		_heading_append(b, "\r\n")
	}

	if opts.close && !http.headers_has(r.headers, "connection") {
		http.headers_set_close(&r.headers)
	}

	entries := http.headers_entries(r.headers)
	for header, value in entries {
		// A name that isn't a token or a value with CR/LF/NUL/other CTLs would let whoever controls
		// it inject headers or split the response. Such a header is dropped, not "escaped".
		if !http.is_token(header) || !http.is_field_value(value) {
			log.warnf("dropping invalid response header %q (value %q)", header, value)
			continue
		}
		// Framing headers are always generated below, never echoed from user headers, so a
		// response can't carry conflicting Content-Length and Transfer-Encoding.
		if header == "content-length" || header == "transfer-encoding" { continue }
		_heading_append(b, header)
		_heading_append(b, ": ")
		_heading_append(b, value)
		_heading_append(b, "\r\n")
	}

	for cookie in r.cookies {
		if !http.cookie_valid(cookie) {
			log.warnf("dropping invalid cookie %q", cookie.name)
			continue
		}
		cookie_str := http.cookie_string(cookie, context.temp_allocator)
		if cookie_str == "" { continue }
		_heading_append(b, cookie_str)
		_heading_append(b, "\r\n")
	}

	if opts.content_length >= 0 {
		_heading_append(b, "content-length: ")
		_heading_append_int(b, opts.content_length)
		_heading_append(b, "\r\n")
	} else if opts.keep_user_content_length {
		if cl, has_cl := http.headers_get(r.headers, "content-length"); has_cl {
			if _, ok := http.parse_content_length(cl); ok {
				_heading_append(b, "content-length: ")
				_heading_append(b, cl)
				_heading_append(b, "\r\n")
			}
		}
	}

	if opts.chunked {
		_heading_append(b, "transfer-encoding: chunked\r\n")
	}

	// Empty line denotes end of headers and start of body.
	_heading_append(b, "\r\n")
	return b[:]
}

@(private="package")
response_close_file :: proc(r: ^Response) {
	if file, has_file := r._file.?; has_file {
		nbio.close(file.handle)
		r._file = nil
	}
}

@(private="package")
response_send :: proc(r: ^Response, loc := #caller_location) {
	assert(!r.sent, "response has already been sent", loc)
	conn := r._conn
	context.temp_allocator = virtual.arena_allocator(&conn.temp_allocator)
	conn.handler_deadline = {}

	r.sent = true
	response_run_before_send_hooks(r)
	r._committed = true

	// A streamed request body that is still coming in is dealt with first.
	if st := conn.loop.req._stream; st != nil && body_stream_abandon(st, r) {
		return
	}
	response_send_decide(r)
}

@(private)
response_send_decide :: proc(r: ^Response) {
	conn := r._conn
	req  := &conn.loop.req

	check_body :: proc(res: rawptr, _: Body, err: Body_Error) {
		r := cast(^Response)res
		will_close := err != nil
		if err != nil {
			// The handler's response stands, but the connection is in an unknown state now.
			log.debugf("could not drain request body: %v, closing connection", err)
		}
		will_close = will_close || response_must_close(response_request(r), r)
		response_send_got_body(r, will_close)
	}

	// RFC 9112 9.3: A server MUST read the entire request message body or close the connection
	// after sending its response, since otherwise the remaining data on a persistent connection
	// would be misinterpreted as the next request.
	switch {
	case response_must_close(req, r):
		response_send_got_body(r, true)

	case req._body_ok != nil || req._framing == .None:
		// Body has been read during handling, or there is none.
		response_send_got_body(r, false)

	case req._expect_continue:
		// The client is waiting for a 100 Continue before sending the body, which it now won't
		// get. It may or may not send the body anyway, so the connection can't be reused.
		http.headers_set_close(&r.headers)
		response_send_got_body(r, true)

	case:
		// Drain a reasonably sized unread body so the connection can be reused, close otherwise.
		body(req, Max_Post_Handler_Discard_Bytes, r, check_body)
	}
}

@(private)
response_send_got_body :: proc(r: ^Response, will_close: bool) {
	conn := r._conn
	req  := &conn.loop.req
	context.temp_allocator = response_arena(r)

	if will_close {
		if !connection_set_state(conn, .Will_Close) {
			response_close_file(r)
			response_run_finish_hooks(r, conn.res_bytes_sent)
			return
		}
		http.headers_set_close(&r.headers)
	}

	status_bodyless := http.status_is_bodyless(r.status)
	connect_2xx := http.status_is_success(r.status) && req.method == .Connect
	no_content_length := status_bodyless || connect_2xx

	has_file := false
	had_file := false
	file_length := 0
	if file, has := r._file.?; has {
		had_file = true
		file_length = file.length
		if status_bodyless || req.is_head || file.length == 0 {
			nbio.close(file.handle)
			r._file = nil
		} else {
			has_file = true
		}
	}

	body_view := response_body(r)
	body_len := len(body_view)
	if had_file { body_len = file_length }

	content_length := -1
	if !no_content_length {
		content_length = body_len
	}

	heading := response_build_heading(r, {
		content_length = content_length,
		chunked        = false,
		close          = will_close,
	})

	if has_file {
		connection_send(conn, heading, response_file_on_heading_sent)
		return
	}

	body_out: []byte
	if !status_bodyless && !connect_2xx && !req.is_head && body_len > 0 {
		body_out = body_view
	}

	connection_send_bufs(conn, {heading, body_out}, on_response_sent)
}

@(private)
response_file_on_heading_sent :: proc(conn: ^Connection, ok: bool) {
	if !ok {
		response_file_done(conn, false)
		return
	}
	response_file_send_next(conn)
}

@(private)
response_file_send_next :: proc(conn: ^Connection) {
	file := &conn.loop.res._file.?
	context.temp_allocator = virtual.arena_allocator(&conn.temp_allocator)
	if file.buf == nil {
		file.buf = make([]byte, min(file.length, FILE_CHUNK), context.temp_allocator)
	}
	n := min(file.length, len(file.buf))
	nbio.read_poly(file.handle, file.offset, file.buf[:n], conn, response_file_on_read, all = true)
}

@(private)
response_file_on_read :: proc(op: ^nbio.Operation, conn: ^Connection) {
	context.temp_allocator = response_arena(&conn.loop.res)
	file := &conn.loop.res._file.?
	if op.read.err != nil || op.read.read == 0 {
		// Includes the file shrinking since it was stat'ed: the promised length can't be sent.
		log.infof("reading file for connection %i failed: %v (read %i)", conn.socket, op.read.err, op.read.read)
		response_file_done(conn, false)
		return
	}

	file.offset += op.read.read
	file.length -= op.read.read
	connection_send(conn, file.buf[:op.read.read], response_file_on_sent)
}

@(private)
response_file_on_sent :: proc(conn: ^Connection, ok: bool) {
	if !ok {
		response_file_done(conn, false)
		return
	}
	if conn.loop.res._file.?.length > 0 {
		response_file_send_next(conn)
		return
	}
	response_file_done(conn, true)
}

@(private)
response_file_done :: proc(conn: ^Connection, ok: bool) {
	file, has_file := conn.loop.res._file.?
	if has_file {
		nbio.close(file.handle)
		conn.loop.res._file = nil
	}
	// The heading promised a body we didn't fully send: the connection can't be reused.
	on_response_sent(conn, ok)
}

@(private="package")
on_response_sent :: proc(conn: ^Connection, ok: bool) {
	res := &conn.loop.res
	context.temp_allocator = virtual.arena_allocator(&conn.temp_allocator)
	response_run_finish_hooks(res, conn.res_bytes_sent)

	if !ok {
		if !connection_set_state(conn, .Will_Close) { return }
	}
	clean_request_loop(conn)
}

// Response has been sent, clean up and close/handle next.
@(private="package")
clean_request_loop :: proc(conn: ^Connection, close: Maybe(bool) = nil) {
	context.temp_allocator = virtual.arena_allocator(&conn.temp_allocator)

	free_all(context.temp_allocator)
	conn.res_bytes_sent = 0

	scanner_reset(&conn.scanner)

	client := conn.loop.req.client
	conn.loop.req = {}
	conn.loop.req.client = client

	conn.loop.res = {}

	if c, ok := close.?; (ok && c) || conn.state == .Will_Close {
		connection_close(conn)
	} else {
		if !connection_set_state(conn, .Idle) { return }
		conn_handle_req(conn, context.temp_allocator)
	}
}

// Determines if the connection needs to be closed after sending the response.
@(private="package")
response_must_close :: proc(req: ^Request, res: ^Response) -> bool {
	// If the request we are responding to indicates it is closing the connection, close our side too.
	if v, has := http.headers_get(req.headers, "connection"); has && http.connection_has_close(v) {
		http.headers_set_close(&res.headers)
		return true
	}

	// If we are responding with a close connection header, make sure we close.
	if v, has := http.headers_get(res.headers, "connection"); has && http.connection_has_close(v) {
		return true
	}

	// The request framing was suspicious or invalid.
	if req._close_after {
		http.headers_set_close(&res.headers)
		return true
	}

	// If the body was tried to be received, but failed, close.
	if body_ok, got_body := req._body_ok.?; got_body && !body_ok {
		http.headers_set_close(&res.headers)
		return true
	}

	// If the connection's state indicates closing, close.
	if res._conn.state >= .Will_Close {
		http.headers_set_close(&res.headers)
		return true
	}

	// HTTP/1.0 closes by default; it keeps the connection alive only when the client asks with
	// `Connection: keep-alive`, in which case we answer with the same token.
	if req.version == {1, 0} {
		if conn_hdr, has := http.headers_get(req.headers, "connection"); has && http.connection_has_token(conn_hdr, "keep-alive") {
			http.headers_set_lower(&res.headers, "connection", "keep-alive")
			return false
		}
		http.headers_set_close(&res.headers)
		return true
	}

	return false
}
