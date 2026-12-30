package http

import "core:bytes"
import "core:io"
import "core:log"
import "core:mem"
import "core:mem/virtual"
import "core:nbio"
import "core:slice"
import "core:strconv"

Response :: struct {
	// Add your headers and cookies here directly.
	headers:          Headers,
	cookies:          [dynamic]Cookie,

	// If the response has been sent.
	sent:             bool,

	// NOTE: use `http.response_status` if the response body might have been set already.
	status:           Status,

	// Only for internal usage.
	_conn:            ^Connection,
	// Unique per request, see `response_handle`.
	_id:              u64,
	// TODO/PERF: with some internal refactoring, we should be able to write directly to the
	// connection (maybe a small buffer in this struct).
	_buf:             bytes.Buffer,
	_heading_written: bool,
	// Length of the status line + headers in `_buf`, used to send only the heading for HEAD requests.
	_heading_len:     int,
	// Whether the written heading contains `connection: close`.
	_close_written:   bool,
	// A file to send after the heading, see `respond_file`. The handle is owned by the response.
	_file:              Maybe(Response_File),
	// Set by `response_writer_init` (chunked body in `_buf`).
	_is_chunked_writer: bool,
	// Set by the `compress` middleware.
	_compress_vary:     bool,
	_compress_gzip:     bool,
	_compress_level:    u8,
	_compress_min_size: int,
	// Non-nil while this response is being sent incrementally by `response_stream`.
	_stream:            ^Response_Stream,
	// A `body()` read is in flight (or waiting for 100-continue), and whether it was superseded by
	// `response_stream` so its callback must not run and the response must wait for it.
	_body_in_progress:  bool,
	_body_abandoned:    bool,
}

@(private)
Response_File :: struct {
	handle: nbio.Handle,
	offset: int,
	length: int,
	buf:    []byte,
}

// Files are streamed through a buffer of this size (read a chunk, send it, repeat), so memory use
// is bounded and `write_timeout` applies per chunk rather than to the whole file.
//
// NOTE: not `nbio.sendfile`: on Linux (dev-2026-09) it leaks the pipe it splices through on every
// successful call, see docs/REPORT.md (U1).
@(private)
FILE_CHUNK :: 256 * mem.Kilobyte

response_init :: proc(r: ^Response, allocator := context.allocator) {
	r.status             = .Not_Found
	r.cookies.allocator  = allocator
	r._buf.buf.allocator = allocator

	headers_init(&r.headers, allocator)
}

/*
Prefer the procedure group `body_set`.
*/
body_set_bytes :: proc(r: ^Response, byts: []byte, loc := #caller_location) {
	assert(bytes.buffer_length(&r._buf) == 0, "the response body has already been written", loc)
	_response_write_heading(r, len(byts))
	bytes.buffer_write(&r._buf, byts)
}

/*
Prefer the procedure group `body_set`.
*/
body_set_str :: proc(r: ^Response, str: string, loc := #caller_location) {
	// This is safe because we don't write to the bytes.
	body_set_bytes(r, transmute([]byte)str, loc)
}

/*
Sets the response body. After calling this you can no longer add headers to the response.
If, after calling, you want to change the status code, use the `response_status` procedure.

For bodies where you do not know the size or want an `io.Writer`, use the `response_writer_init`
procedure to create a writer.
*/
body_set :: proc{
	body_set_str,
	body_set_bytes,
}

/*
Sets the status code with the safety of being able to do this after writing (part of) the body.
*/
response_status :: proc(r: ^Response, status: Status) {
	if r.status == status { return }

	r.status = status

	// If we have already written the heading, we can address the bytes directly to overwrite,
	// this is because of the fact that every status code is of length 3, and because we omit
	// the "optional" reason phrase out of the response.
	if bytes.buffer_length(&r._buf) > 0 {
		OFFSET :: len("HTTP/1.1 ")

		status_int_str := status_string(r.status)
		if len(status_int_str) < 4 {
			status_int_str = "500 "
		} else {
			status_int_str = status_int_str[0:4]
		}

		copy(r._buf.buf[OFFSET:OFFSET + 4], status_int_str)

		if response_status_bodyless(status) {
			headers_delete_unsafe(&r.headers, "content-length")
			_response_remove_heading_header(r, "content-length")
		}
	}
}

// Removes a header line (already written) from the heading buffer, shifting the rest left.
@(private)
_response_remove_heading_header :: proc(r: ^Response, name: string) {
	buf := r._buf.buf[:]
	total := bytes.buffer_length(&r._buf)
	heading_end := r._heading_len
	if heading_end <= 0 || heading_end > total { return }

	pos := 0
	if nl := bytes.index_byte(buf[:heading_end], '\n'); nl >= 0 { pos = nl + 1 }
	for pos < heading_end {
		rel_end := bytes.index_byte(buf[pos:heading_end], '\n')
		if rel_end < 0 { break }
		line_end := pos + rel_end + 1
		colon := bytes.index_byte(buf[pos:line_end], ':')
		if colon > 0 && string(buf[pos:pos + colon]) == name {
			removed := line_end - pos
			copy(buf[pos:], buf[line_end:total])
			resize(&r._buf.buf, total - removed)
			total       -= removed
			heading_end -= removed
			r._heading_len = heading_end
			continue
		}
		pos = line_end
	}
}

Response_Writer :: struct {
	r:     ^Response,
	// The writer you can write to.
	w:     io.Writer,
	// A dynamic wrapper over the `buffer` given in `response_writer_init`, doesn't allocate.
	buf:   [dynamic]byte,
	// If destroy or close has been called.
	ended: bool,
}

/*
Initialize a writer you can use to write responses. Use the `body_set` procedure group if you have
a string or byte slice.

The buffer can be used to avoid very small writes, like the ones when you use the json package
(each write in the json package is only a few bytes). You are allowed to pass nil which will disable
buffering.

Set `r.status` before calling this (or use `response_status` afterwards): a response starts out as
404 Not Found, and this writes the status line.

NOTE: You need to call io.close (or io.destroy, which closes) to end the body and send the response.
*/
response_writer_init :: proc(rw: ^Response_Writer, r: ^Response, buffer: []byte) -> io.Writer {
	r._is_chunked_writer = true
	headers_delete_unsafe(&r.headers, "content-length")
	headers_set_unsafe(&r.headers, "transfer-encoding", "chunked")
	_response_write_heading(r, -1)

	rw.buf = slice.into_dynamic(buffer)
	rw.r   = r

	rw.w = io.Stream{
		procedure = proc(stream_data: rawptr, mode: io.Stream_Mode, p: []byte, offset: i64, whence: io.Seek_From) -> (n: i64, err: io.Error) {
			ws :: bytes.buffer_write_string
			write_chunk :: proc(b: ^bytes.Buffer, chunk: []byte) {
				plen := i64(len(chunk))
				if plen == 0 { return }

				log.debugf("response_writer chunk of size: %i", plen)

				bytes.buffer_grow(b, 16)
				size_buf := _dynamic_unwritten(b.buf)
				size := strconv.write_int(size_buf, plen, 16)
				_dynamic_add_len(&b.buf, len(size))

				ws(b, "\r\n")
				bytes.buffer_write(b, chunk)
				ws(b, "\r\n")
			}

			rw := (^Response_Writer)(stream_data)
			b := &rw.r._buf

			#partial switch mode {
			case .Flush:
				assert(!rw.ended)

				write_chunk(b, rw.buf[:])
				clear(&rw.buf)
				return 0, nil

			case .Destroy:
				// `io.destroy` closes the stream first, which already ended the body and sent it.
				if rw.ended { return 0, nil }

				// Write what is left.
				write_chunk(b, rw.buf[:])

				// Signals the end of the body.
				ws(b, "0\r\n\r\n")

				rw.ended = true
				return 0, nil

			case .Close:
				// Write what is left.
				write_chunk(b, rw.buf[:])

				if !rw.ended {
					// Signals the end of the body.
					ws(b, "0\r\n\r\n")
					rw.ended = true
				}

				// Send the response.
				respond(rw.r)
				return 0, nil

			case .Write:
				assert(!rw.ended)

				// No space, first write rw.buf, then check again for space, if still no space,
				// fully write the given p.
				if len(rw.buf) + len(p) > cap(rw.buf) {
					write_chunk(b, rw.buf[:])
					clear(&rw.buf)

					if len(p) > cap(rw.buf) {
						write_chunk(b, p)
					} else {
						append(&rw.buf, ..p)
					}
				} else {
					// Space, append bytes to the buffer.
					append(&rw.buf, ..p)
				}

				return i64(len(p)), .None

			case .Query:
				return io.query_utility({.Write, .Flush, .Destroy, .Close})
			}
			return 0, .Empty
		},
		data = rw,
	}
	return rw.w
}

/*
Writes the response status and headers to the buffer.

This is automatically called before writing anything to the Response.body or before calling a procedure
that sends the response.

You can pass `content_length < 0` to omit the content-length header, note that this header is
required on most responses, but there are things like transfer-encodings that could leave it out.
*/
_response_write_heading :: proc(r: ^Response, content_length: int) {
	if r._heading_written { return }
	r._heading_written = true

	ws   :: bytes.buffer_write_string
	conn := r._conn
	b    := &r._buf

	MIN             :: len("HTTP/1.1 200 \r\ndate: \r\ncontent-length: 1000\r\n") + DATE_LENGTH
	AVG_HEADER_SIZE :: 20
	reserve_size    := MIN + content_length + (AVG_HEADER_SIZE * headers_count(r.headers))
	bytes.buffer_grow(&r._buf, reserve_size)

	// According to RFC 7230 3.1.2 the reason phrase is insignificant,
	// because not doing so (and the fact that a status code is always length 3), we can change
	// the status code when we are already writing a body by just addressing the 3 bytes directly.
	status_int_str := status_string(r.status)
	if len(status_int_str) < 4 {
		status_int_str = "500 "
	} else {
		status_int_str = status_int_str[0:4]
	}

	ws(b, "HTTP/1.1 ")
	ws(b, status_int_str)
	ws(b, "\r\n")

	// RFC 9110 6.6.1: a Date header should be sent with 2xx and larger responses.
	if r.status >= .OK && !headers_has_unsafe(r.headers, "date") {
		ws(b, "date: ")
		ws(b, server_date(conn.server))
		ws(b, "\r\n")
	}

	if conn.tls != nil && conn.server.tls.hsts != "" && !headers_has_unsafe(r.headers, "strict-transport-security") {
		ws(b, "strict-transport-security: ")
		ws(b, conn.server.tls.hsts)
		ws(b, "\r\n")
	}

	if (
		content_length > -1                              &&
		!headers_has_unsafe(r.headers, "content-length") &&
		!headers_has_unsafe(r.headers, "transfer-encoding") &&
		response_needs_content_length(r, conn) \
	) {
		if content_length == 0 {
			ws(b, "content-length: 0\r\n")
		} else {
			ws(b, "content-length: ")

			assert(content_length < 1000000000000000000 && content_length > -1000000000000000000)
			buf: [20]byte
			ws(b, strconv.write_int(buf[:], i64(content_length), 10))
			ws(b, "\r\n")
		}
	}

	bstream := bytes.buffer_to_stream(b)

	if v, has := headers_get_unsafe(r.headers, "connection"); has && header_list_has_token(v, "close") {
		r._close_written = true
	}

	for header, value in r.headers._kv {
		// A name that isn't a token or a value with CR/LF/NUL/other CTLs would let whoever controls
		// it inject headers or split the response. Such a header is dropped, not "escaped".
		if !is_token(header) || !is_field_value(value) {
			log.warnf("dropping invalid response header %q (value %q)", header, value)
			continue
		}
		if header == "content-length" && !response_needs_content_length(r, conn) {
			continue
		}
		ws(b, header)
		ws(b, ": ")
		ws(b, value)
		ws(b, "\r\n")
	}

	for cookie in r.cookies {
		if !cookie_valid(cookie) {
			log.warnf("dropping invalid cookie %q", cookie.name)
			continue
		}
		cookie_write(bstream, cookie)
		ws(b, "\r\n")
	}

	// Empty line denotes end of headers and start of body.
	ws(b, "\r\n")

	r._heading_len = bytes.buffer_length(b)
}

// Sends the response over the connection.
// Frees the allocator (should be a request scoped allocator).
// Closes the connection or starts the handling of the next request.
@(private)
response_send :: proc(r: ^Response, conn: ^Connection, loc := #caller_location) {
	assert(!r.sent, "response has already been sent", loc)
	r.sent = true

	// A streamed request body that is still coming in is dealt with first.
	if st := conn.loop.req._stream; st != nil && body_stream_abandon(st, r) {
		return
	}
	response_send_decide(r)
}

// Sends the response, after reading or discarding what's left of the request body, or closes.
@(private)
response_send_decide :: proc(r: ^Response) {
	conn := r._conn

	check_body :: proc(res: rawptr, body: Body, err: Body_Error) {
		res := cast(^Response)res
		will_close: bool

		if err != nil {
			// The handler's response stands, but the connection is in an unknown state now.
			log.debugf("could not drain request body: %v, closing connection", err)
			will_close = true
		}

		response_send_got_body(res, will_close)
	}

	req := &conn.loop.req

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
		headers_set_close(&r.headers)
		response_send_got_body(r, true)

	case:
		// Drain a reasonably sized unread body so the connection can be reused, close otherwise.
		body(req, Max_Post_Handler_Discard_Bytes, r, check_body)
	}
}

@(private)
response_send_got_body :: proc(r: ^Response, will_close: bool) {
	conn := r._conn

	if will_close {
		if !connection_set_state(r._conn, .Will_Close) {
			if file, has_file := r._file.?; has_file {
				nbio.close(file.handle)
				r._file = nil
			}
			return
		}
		_response_ensure_close_header(r)
	}

	if bytes.buffer_length(&r._buf) == 0 {
		_response_write_heading(r, 0)
	}

	if r._compress_vary {
		response_maybe_compress(r, conn)
		if will_close { _response_ensure_close_header(r) }
	}

	buf := bytes.buffer_to_bytes(&r._buf)

	// RFC 9110 9.3.2: The server SHOULD send the same header fields in response to a HEAD request
	// as it would have sent if the request method had been GET, but MUST NOT send content.
	// 1xx, 204 and 304 responses also never carry a body (RFC 9110 6.4.1); leaving bytes in the
	// buffer would corrupt the next response on a persistent connection.
	bodyless := conn.loop.req.is_head || response_status_bodyless(r.status)
	if bodyless {
		buf = buf[:r._heading_len]
	}

	if file, has_file := r._file.?; has_file {
		if bodyless {
			nbio.close(file.handle)
			r._file = nil
		} else {
			connection_send(conn, buf, on_heading_sent)
			return
		}
	}

	connection_send(conn, buf, on_response_sent)

	on_heading_sent :: proc(conn: ^Connection, ok: bool) {
		if !ok {
			response_file_done(conn, false)
			return
		}
		response_file_send_next(conn)
	}
}

@(private)
response_file_send_next :: proc(conn: ^Connection) {
	file := &conn.loop.res._file.?
	if file.buf == nil {
		file.buf = make([]byte, min(file.length, FILE_CHUNK), virtual.arena_allocator(&conn.temp_allocator))
	}
	n := min(file.length, len(file.buf))
	nbio.read_poly(file.handle, file.offset, file.buf[:n], conn, on_read, all = true)

	on_read :: proc(op: ^nbio.Operation, conn: ^Connection) {
		file := &conn.loop.res._file.?
		if op.read.err != nil || op.read.read == 0 {
			// Includes the file shrinking since we stat'ed it: the promised length can't be sent.
			log.infof("reading file for connection %i failed: %v (read %i)", conn.socket, op.read.err, op.read.read)
			response_file_done(conn, false)
			return
		}

		file.offset += op.read.read
		file.length -= op.read.read
		connection_send(conn, file.buf[:op.read.read], on_sent)
	}

	on_sent :: proc(conn: ^Connection, ok: bool) {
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
}

@(private)
response_file_done :: proc(conn: ^Connection, ok: bool) {
	if file, has_file := conn.loop.res._file.?; has_file {
		nbio.close(file.handle)
		conn.loop.res._file = nil
	}
	// The heading promised a body we didn't fully send: the connection can't be reused.
	on_response_sent(conn, ok)
}

// Makes sure the response tells the client the connection is closed (RFC 9112 9.6), also when
// the heading was already written by the time we decided to close.
@(private)
_response_ensure_close_header :: proc(r: ^Response) {
	if !r._heading_written {
		headers_set_close(&r.headers)
		return
	}
	if r._close_written { return }

	CLOSE :: "connection: close\r\n"
	// Insert right before the empty line that ends the heading.
	at := r._heading_len - 2
	old_len := bytes.buffer_length(&r._buf)
	resize(&r._buf.buf, old_len + len(CLOSE))
	copy(r._buf.buf[at + len(CLOSE):], r._buf.buf[at:old_len])
	copy(r._buf.buf[at:], CLOSE)
	r._heading_len  += len(CLOSE)
	r._close_written = true
}

@(private)
on_response_sent :: proc(conn: ^Connection, ok: bool) {
	if !ok {
		if !connection_set_state(conn, .Will_Close) { return }
	}

	clean_request_loop(conn)
}

// Response has been sent, clean up and close/handle next.
@(private)
clean_request_loop :: proc(conn: ^Connection, close: Maybe(bool) = nil) {
	context.temp_allocator = virtual.arena_allocator(&conn.temp_allocator)

	// blocks, size, used := allocator_free_all(&conn.temp_allocator)
	// log.debugf("temp_allocator had %d blocks of a total size of %m of which %m was used", blocks, size, used)
	free_all(context.temp_allocator)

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

// Statuses whose responses never include a body (RFC 9110 6.4.1).
@(private="package")
response_status_bodyless :: proc(status: Status) -> bool {
	return status_is_informational(status) || status == .No_Content || status == .Not_Modified
}

// A server MUST NOT send a Content-Length header field in any response
// with a status code of 1xx (Informational) or 204 (No Content).  A
// server MUST NOT send a Content-Length header field in any 2xx
// (Successful) response to a CONNECT request.
@(private)
response_needs_content_length :: proc(r: ^Response, conn: ^Connection) -> bool {
	if status_is_informational(r.status) || r.status == .No_Content || r.status == .Not_Modified {
		return false
	}

	if status_is_success(r.status) {
		line, _ := conn.loop.req.line.?
		if line.method == .Connect {
			return false
		}
	}

	return true
}

// Determines if the connection needs to be closed after sending the response.
@(private)
response_must_close :: proc(req: ^Request, res: ^Response) -> bool {
	// If the request we are responding to indicates it is closing the connection, close our side too.
	if v, has := headers_get_unsafe(req.headers, "connection"); has && header_list_has_token(v, "close") {
		headers_set_close(&res.headers)
		return true
	}

	// If we are responding with a close connection header, make sure we close.
	if v, has := headers_get_unsafe(res.headers, "connection"); has && header_list_has_token(v, "close") {
		return true
	}

	// The request framing was suspicious or invalid.
	if req._close_after {
		headers_set_close(&res.headers)
		return true
	}

	// If the body was tried to be received, but failed, close.
	if body_ok, got_body := req._body_ok.?; got_body && !body_ok {
		headers_set_close(&res.headers)
		return true
	}

	// If the connection's state indicates closing, close.
	if res._conn.state >= .Will_Close {
		headers_set_close(&res.headers)
		return true
	}

	// HTTP 1.0 does not have persistent connections (we don't implement the keep-alive extension).
	line := req.line.?
	if line.version == {1, 0} {
		headers_set_close(&res.headers)
		return true
	}

	return false
}
