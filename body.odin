package http

import "core:bufio"
import "core:io"
import "core:log"
import "core:mem"
import "core:mem/virtual"
import "core:strings"

Body :: string

Body_Callback :: #type proc(user_data: rawptr, body: Body, err: Body_Error)

Body_Error :: bufio.Scanner_Error

/*
Retrieves the request's body.

The framing (chunked Transfer-Encoding or Content-Length) has already been validated by the server
when the request head was read.

`max_length` can be used to set a maximum amount of bytes we try to read, once it goes over this,
an error is returned. The server-wide `Server_Opts.max_body_size` always applies, `max_length` can
only lower it.

If the client sent `Expect: 100-continue`, the interim 100 response is sent now, right before reading.

Do not call this more than once.

**Tip** If an error is returned, easily respond with an appropriate error code like this, `http.respond(res, http.body_error_status(err))`.
*/
body :: proc(req: ^Request, max_length: int = -1, user_data: rawptr, cb: Body_Callback) {
	assert(req._body_ok == nil, "you can only call body (or body_stream) once per request")

	conn := req._scanner.connection
	context.temp_allocator = virtual.arena_allocator(&conn.temp_allocator)

	limit := conn.server.opts.max_body_size
	if max_length > -1 && max_length < limit {
		limit = max_length
	}

	switch req._framing {
	case .None:
		req._body_ok = true
		cb(user_data, "", nil)
		return
	case .Length:
		if req._content_length > limit {
			req._body_ok = false
			cb(user_data, "", .Too_Long)
			return
		}
	case .Chunked:
	}

	conn.loop.res._body_in_progress = true
	conn.loop.res._body_abandoned   = false

	if req._expect_continue {
		_body_send_continue(req, limit, user_data, cb)
		return
	}

	_body_start(req, limit, user_data, cb)
}

@(private)
_body_start :: proc(req: ^Request, limit: int, user_data: rawptr, cb: Body_Callback) {
	scanner_start_rate(req._scanner, req._scanner.connection.server.opts.body_min_rate)
	switch req._framing {
	case .None:    unreachable()
	case .Length:  _body_length(req, user_data, cb)
	case .Chunked: _body_chunked(req, limit, user_data, cb)
	}
}

// Sends the interim "100 Continue" response, and starts reading the body once that is out.
@(private)
_body_send_continue :: proc(req: ^Request, limit: int, user_data: rawptr, cb: Body_Callback) {
	CONTINUE :: "HTTP/1.1 100 Continue\r\n\r\n"

	req._expect_continue = false

	Continue_State :: struct {
		req:       ^Request,
		limit:     int,
		user_data: rawptr,
		cb:        Body_Callback,
	}

	st := new(Continue_State, context.temp_allocator)
	st^ = {req, limit, user_data, cb}

	conn := req._scanner.connection
	conn.continue_state = st
	connection_send(conn, transmute([]byte)string(CONTINUE), proc(c: ^Connection, ok: bool) {
		context.temp_allocator = virtual.arena_allocator(&c.temp_allocator)
		st := (^Continue_State)(c.continue_state)
		c.continue_state = nil
		response_stream_continue_sent(c)
		if !ok {
			st.req._body_ok = false
			res := &c.loop.res
			res._body_in_progress = false
			if res._body_abandoned {
				res._body_abandoned = false
				if res._stream != nil {
					response_stream_body_settled(res._stream)
					return
				}
			}
			st.cb(st.user_data, "", .Unknown)
			return
		}
		_body_start(st.req, st.limit, st.user_data, st.cb)
	})
}

/*
Parses a URL encoded body, aka bodies with the 'Content-Type: application/x-www-form-urlencoded'.

Key&value pairs are percent decoded and put in a map.
*/
body_url_encoded :: proc(plain: Body, allocator := context.temp_allocator) -> (res: map[string]string, ok: bool) {
	count := 1
	for b in plain {
		if b == '&' { count += 1 }
	}

	queries := make(map[string]string, count, allocator)
	owned: [dynamic]string
	owned.allocator = allocator

	cleanup := proc(queries: ^map[string]string, owned: ^[dynamic]string, allocator: mem.Allocator) {
		for s in owned^ {
			delete(s, allocator)
		}
		delete(owned^)
		delete(queries^)
	}

	insert :: proc(
		m: ^map[string]string,
		owned: ^[dynamic]string,
		plain: string,
		keys: int,
		vals: int,
		end: int,
		allocator: mem.Allocator,
	) -> bool {
		has_value := vals != -1
		key_end   := vals - 1 if has_value else end
		key       := plain[keys:key_end]
		val       := plain[vals:end] if has_value else ""

		keye, key_owned, key_ok := _form_url_decode_component(key, allocator)
		if !key_ok { return false }

		vale := ""
		val_owned := false
		if has_value {
			val_ok: bool
			vale, val_owned, val_ok = _form_url_decode_component(val, allocator)
			if !val_ok {
				if key_owned { delete(keye, allocator) }
				return false
			}
		}

		if key_owned { append(owned, keye) }
		if val_owned { append(owned, vale) }
		m[keye] = vale
		return true
	}

	keys := 0
	vals := -1
	for b, i in plain {
		switch b {
		case '=':
			if vals == -1 { vals = i + 1 }
		case '&':
			if !insert(&queries, &owned, plain, keys, vals, i, allocator) {
				cleanup(&queries, &owned, allocator)
				return nil, false
			}
			keys = i + 1
			vals = -1
		}
	}

	if !insert(&queries, &owned, plain, keys, vals, len(plain), allocator) {
		cleanup(&queries, &owned, allocator)
		return nil, false
	}
	delete(owned)
	return queries, true
}

// Decodes one `application/x-www-form-urlencoded` name or value: `+` is a space, then %XX escapes.
@(private)
_form_url_decode_component :: proc(s: string, allocator: mem.Allocator) -> (out: string, allocated: bool, ok: bool) {
	if strings.index_any(s, "%+") < 0 {
		return s, false, true
	}

	hex_val :: proc(c: byte) -> (int, bool) {
		switch c {
		case '0' ..= '9': return int(c - '0'), true
		case 'a' ..= 'f': return int(c - 'a' + 10), true
		case 'A' ..= 'F': return int(c - 'A' + 10), true
		}
		return 0, false
	}

	b, berr := strings.builder_make_len_cap(0, len(s), allocator)
	if berr != nil { return "", false, false }
	failed := false

	for i := 0; i < len(s); {
		switch s[i] {
		case '+':
			strings.write_byte(&b, ' ')
			i += 1
		case '%':
			if i + 1 < len(s) && s[i + 1] == '%' {
				strings.write_byte(&b, '%')
				i += 2
				continue
			}
			if i + 2 >= len(s) {
				failed = true
				break
			}
			hi, hi_ok := hex_val(s[i + 1])
			if !hi_ok {
				failed = true
				break
			}
			lo, lo_ok := hex_val(s[i + 2])
			if !lo_ok {
				failed = true
				break
			}
			strings.write_byte(&b, byte(hi << 4 | lo))
			i += 3
		case:
			strings.write_byte(&b, s[i])
			i += 1
		}
		if failed { break }
	}

	if failed {
		strings.builder_destroy(&b)
		return "", false, false
	}
	return strings.to_string(b), true, true
}

// Returns an appropriate status code for the given body error.
body_error_status :: proc(e: Body_Error) -> Status {
	switch t in e {
	case bufio.Scanner_Extra_Error:
		switch t {
		case .Too_Long:                            return .Payload_Too_Large
		case .Too_Short, .Bad_Read_Count:          return .Bad_Request
		case .Negative_Advance, .Advanced_Too_Far: return .Internal_Server_Error
		case .None:                                return .OK
		case:
			return .Internal_Server_Error
		}
	case io.Error:
		switch t {
		case .EOF, .Unknown, .No_Progress, .Unexpected_EOF:
			return .Bad_Request
		case .Empty, .Short_Write, .Buffer_Full, .Short_Buffer,
		     .Invalid_Write, .Negative_Read, .Invalid_Whence, .Invalid_Offset,
		     .Invalid_Unread, .Negative_Write, .Negative_Count,
		     .Permission_Denied, .No_Size, .Closed:
			return .Internal_Server_Error
		case .None:
			return .OK
		case:
			return .Internal_Server_Error
		}
	case: unreachable()
	}
}


// Reads a Content-Length delimited body. The length has been validated and checked against the limit.
@(private)
_body_length :: proc(req: ^Request, user_data: rawptr, cb: Body_Callback) {
	ilen := req._content_length
	assert(ilen > 0)

	req._body_ok = false

	Length_State :: struct {
		req:       ^Request,
		user_data: rawptr,
		cb:        Body_Callback,
	}
	st := new(Length_State, context.temp_allocator)
	st^ = {req, user_data, cb}

	req._scanner.max_token_size = ilen
	req._scanner.split          = scan_num_bytes
	req._scanner.split_data     = rawptr(uintptr(ilen))

	scanner_scan(req._scanner, st, proc(st: rawptr, token: string, err: bufio.Scanner_Error) {
		st := cast(^Length_State)st
		conn := st.req._scanner.connection
		context.temp_allocator = virtual.arena_allocator(&conn.temp_allocator)
		res := &conn.loop.res
		res._body_in_progress = false

		if err != nil {
			st.req._body_ok = false
			if res._body_abandoned {
				res._body_abandoned = false
				if res._stream != nil {
					response_stream_body_settled(res._stream)
					return
				}
			}
			st.cb(st.user_data, "", err)
			return
		}
		st.req._body_ok = true
		if res._body_abandoned {
			res._body_abandoned = false
			if res._stream != nil {
				response_stream_body_settled(res._stream)
				return
			}
		}
		st.cb(st.user_data, token, nil)
	})
}

// Chunk size lines (size + extensions) longer than this are rejected.
@(private)
MAX_CHUNK_LINE :: 4096

/*
Decodes a chunked transfer encoded request body (RFC 9112 7.1).

PERF: this could be made non-allocating by writing over the part of the body that contains the
metadata with the rest of the body, and then returning a slice of that.

Trailer fields are parsed into `req.trailers`, subject to the same size and count limits as the
header section. Fields that are not allowed in trailers are dropped.
*/
@(private)
_body_chunked :: proc(req: ^Request, max_length: int, user_data: rawptr, cb: Body_Callback) {
	req._body_ok = false

	Chunked_Phase :: enum u8 {
		Size_Line,
		Chunk_Data,
		Chunk_End,
		Trailers,
	}

	Chunked_State :: struct {
		req:                ^Request,
		max_length:         int,
		user_data:          rawptr,
		cb:                 Body_Callback,
		trailer_bytes_left: int,
		trailer_count:      int,
		phase:              Chunked_Phase,
		chunk_size:         int,
		// The driver has another scanner step to run right away.
		scan_needed:        bool,
		// The body finished, with `err` nil for success.
		complete:           bool,
		err:                bufio.Scanner_Error,
		driving:            bool,

		buf:                strings.Builder,
	}

	fail :: proc(s: ^Chunked_State, err: bufio.Scanner_Error) {
		s.req._body_ok = false
		s.err = err
		s.complete = true
		s.scan_needed = false
	}

	configure :: proc(s: ^Chunked_State) {
		scanner := s.req._scanner
		switch s.phase {
		case .Size_Line, .Chunk_End:
			scanner.max_token_size = MAX_CHUNK_LINE
			scanner.split          = scan_lines
			scanner.split_data     = nil
		case .Chunk_Data:
			scanner.max_token_size = s.chunk_size
			scanner.split          = scan_num_bytes
			#assert(size_of(int) == size_of(uintptr))
			scanner.split_data     = rawptr(uintptr(s.chunk_size))
		case .Trailers:
			scanner.max_token_size = max(s.trailer_bytes_left, 1)
			scanner.split          = scan_lines
			scanner.split_data     = nil
		}
	}

	on_scan :: proc(st: rawptr, token: string, err: bufio.Scanner_Error) {
		s := cast(^Chunked_State)st
		context.temp_allocator = virtual.arena_allocator(&s.req._scanner.connection.temp_allocator)

		switch s.phase {
		case .Size_Line:
			if err != nil {
				fail(s, .Bad_Read_Count if err == .Too_Long else err)
				break
			}
			size, ok := parse_chunk_size_line(token)
			if !ok {
				log.infof("Encountered an invalid chunk size when decoding a chunked body: %q", token)
				fail(s, .Bad_Read_Count)
				break
			}
			// Last chunk, start scanning trailer fields.
			if size == 0 {
				s.phase              = .Trailers
				s.trailer_bytes_left = s.req._scanner.connection.server.opts.limit_headers
				s.scan_needed        = true
				break
			}
			if size > s.max_length - strings.builder_len(s.buf) {
				fail(s, .Too_Long)
				break
			}
			s.chunk_size  = size
			s.phase       = .Chunk_Data
			s.scan_needed = true

		case .Chunk_Data:
			if err != nil {
				fail(s, err)
				break
			}
			strings.write_string(&s.buf, token)
			// chunk-data is followed by CRLF, so the next line must be empty.
			s.phase       = .Chunk_End
			s.scan_needed = true

		case .Chunk_End:
			if err != nil {
				fail(s, .Bad_Read_Count if err == .Too_Long else err)
				break
			}
			if len(token) != 0 {
				log.info("chunk data was not followed by CRLF")
				fail(s, .Bad_Read_Count)
				break
			}
			s.phase       = .Size_Line
			s.scan_needed = true

		case .Trailers:
			if err != nil {
				fail(s, .Bad_Read_Count if err == .Too_Long else err)
				break
			}
			// Trailer section is done, success.
			if len(token) == 0 {
				s.req.trailers.readonly = true
				s.req._body_ok = true
				s.complete = true
				s.scan_needed = false
				break
			}
			if terr := _body_trailer_line(s.req, token, &s.trailer_bytes_left, &s.trailer_count); terr != nil {
				fail(s, terr)
				break
			}
			s.scan_needed = true
		}

		if !s.driving {
			chunked_drive(s)
		}
	}

	chunked_drive :: proc(s: ^Chunked_State) {
		if s.driving { return }
		s.driving = true
		for s.scan_needed && !s.complete {
			configure(s)
			s.scan_needed = false
			scanner_scan(s.req._scanner, s, on_scan)
		}
		s.driving = false
		if !s.complete { return }

		err       := s.err
		body      := strings.to_string(s.buf)
		user_data := s.user_data
		cb        := s.cb
		conn      := s.req._scanner.connection
		res       := &conn.loop.res
		res._body_in_progress = false
		if res._body_abandoned {
			res._body_abandoned = false
			if res._stream != nil {
				response_stream_body_settled(res._stream)
			}
			return
		}
		// Do not touch `s` after `cb`: it may respond and free the connection arena.
		cb(user_data, "" if err != nil else body, err)
	}

	s := new(Chunked_State, context.temp_allocator)
	s.buf.buf.allocator = context.temp_allocator
	s.req        = req
	s.max_length = max_length
	s.user_data  = user_data
	s.cb         = cb
	s.phase      = .Size_Line
	s.scan_needed = true

	chunked_drive(s)
}

// Adds a trailer field line of a chunked body to `req.trailers`, within the header limits.
@(private)
_body_trailer_line :: proc(req: ^Request, line: string, bytes_left, count: ^int) -> Body_Error {
	bytes_left^ -= len(line) + 2
	count^      += 1
	opts := req._scanner.connection.server.opts
	if bytes_left^ < 0 || count^ > opts.limit_header_count {
		log.info("trailer section too large")
		return .Too_Long
	}

	key, ok := header_parse(&req.trailers, line)
	if !ok {
		log.infof("Invalid trailer field when decoding chunked body: %q", line)
		return .Bad_Read_Count
	}

	// A recipient MUST ignore (or consider as an error) any fields that are forbidden to be sent in a trailer.
	if !header_allowed_trailer(key) {
		log.infof("Invalid trailer header received, discarding it: %q", key)
		headers_delete_unsafe(&req.trailers, key)
	}
	return nil
}
