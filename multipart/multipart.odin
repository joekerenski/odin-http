/*
multipart/form-data bodies (RFC 7578): what an HTML form with a file input
(`enctype="multipart/form-data"`) sends. Each part is a form field: headers (Content-Disposition with
the field's name, and a filename for files) and its content.

`multipart_stream` reads such a body as it arrives, on top of `server.body_stream`, so files of any
size pass through without being held in memory. `multipart_parse` splits a body that is in memory
already (read with `server.body`), for small forms. `Writer` builds valid multipart/form-data bodies
for HTTP clients.
*/
package multipart

import "base:runtime"

import "core:bufio"
import "core:bytes"
import "core:io"
import "core:strings"

import http ".."
import server "../server"

Multipart_Event :: enum u8 {
	// A new part starts: `part` has its headers.
	Part,
	// The next piece of the current part's content in `data`.
	Data,
	// The current part is complete.
	Part_End,
	// The body ended, all parts were delivered; or, with `err` set, reading or parsing it failed.
	Done,
}

Multipart_Error :: union #shared_nil {
	io.Error,
	bufio.Scanner_Extra_Error,
	Multipart_Parse_Error,
}

Multipart_Parse_Error :: enum u8 {
	None,
	// The request isn't multipart/form-data with a valid boundary.
	Not_Multipart,
	// The body doesn't follow the multipart syntax, or ended before the closing delimiter.
	Malformed,
	// More parts than `Multipart_Opts.max_parts`.
	Too_Many_Parts,
	// A part's header section over `Multipart_Opts.max_header_size` or `max_headers`.
	Headers_Too_Large,
}

Multipart_Part :: struct {
	// The part's header fields, lower-case names. Read-only.
	headers:      http.Headers,
	// The form field's name, from Content-Disposition.
	name:         string,
	// The file's name as the client sent it (a file input), "" for other fields. Never use it as a
	// path as is: it can contain anything, "../" included.
	filename:     string,
	// The part's Content-Type, "text/plain" when it has none (RFC 7578 4.4).
	content_type: string,

	// Set when the parser allocated `name`/`filename` (quoted-pair unescaping or `filename*`).
	_name_owned:     bool,
	_filename_owned: bool,
}

Multipart_Opts :: struct {
	max_parts:       int,
	// Per part, in bytes, and the number of header fields.
	max_header_size: int,
	max_headers:     int,
}

Default_Multipart_Opts :: Multipart_Opts {
	max_parts       = 1000,
	max_header_size = 8 * 1024,
	max_headers     = 32,
}

/*
Gets the next event of a multipart body, see `multipart_stream`. `part` is the current part (valid
until the response is sent). `data` (for `.Data`) is valid until `multipart_stream_next` is called
or the response is sent.
*/
Multipart_Callback :: #type proc(user_data: rawptr, event: Multipart_Event, part: ^Multipart_Part, data: []byte, err: Multipart_Error)

/*
Reads a multipart/form-data body as it arrives, part by part, see `server.body_stream`, which this
builds on: `cb` gets the first event, then nothing happens until `multipart_stream_next` is called,
which gets the next one to `cb`. For each part: `.Part`, its content in `.Data` pieces (none for an
empty part), `.Part_End`; after the last part `.Done`. An error ends it with `.Done` and `err` set:
respond (see `multipart_error_status`), the connection is closed after that.

`max_length` limits the body's total size, -1 for no limit. The handler may respond at any point,
the rest of the body is then dealt with like for `server.body_stream`.

Example, storing files as they come (error handling and the writing itself shortened):

	multipart.multipart_stream(req, 1 * mem.Gigabyte, up, proc(up: rawptr, event: multipart.Multipart_Event, part: ^multipart.Multipart_Part, data: []byte, err: multipart.Multipart_Error) {
		up := (^Upload)(up)
		switch event {
		case .Part:     if part.filename != "" { start_file(up, part.name) }
		case .Data:     write(up, data) // then `multipart.multipart_stream_next(up.req)` once written
		                return
		case .Part_End: finish_file(up)
		case .Done:
			server.respond(up.res, http.Status.Created if err == nil else multipart.multipart_error_status(err))
			return
		}
		multipart.multipart_stream_next(up.req)
	})
*/
multipart_stream :: proc(req: ^server.Request, max_length: int, user_data: rawptr, cb: Multipart_Callback, opts := Default_Multipart_Opts, loc := #caller_location) {
	assert(cb != nil, "multipart_stream needs a callback", loc)
	context.temp_allocator = server.request_arena(req)

	m := new(Multipart_Stream, context.temp_allocator)
	m.req       = req
	m.cb        = cb
	m.user_data = user_data
	server.request_local_set(req, MULTIPART_LOCAL_KEY, m)

	boundary, ok := multipart_boundary(req.headers)
	if !ok {
		// The body isn't read: the response (an error) decides about it.
		m.finished = true
		cb(user_data, .Done, nil, nil, Multipart_Parse_Error.Not_Multipart)
		return
	}
	multipart_parser_init(&m.p, boundary, opts, context.temp_allocator)

	server.body_stream(req, max_length, m, multipart_on_piece, loc)
}

// Gets the next event to the callback given to `multipart_stream`. Does nothing once it's done or
// the response was sent.
multipart_stream_next :: proc(req: ^server.Request) {
	m_raw, has := server.request_local_get(req, MULTIPART_LOCAL_KEY)
	if !has { return }
	m := (^Multipart_Stream)(m_raw)
	if m == nil || m.finished { return }
	if m.in_cb {
		m.want_next = true
		return
	}
	if m.driving { return }
	context.temp_allocator = server.request_arena(req)
	multipart_drive(m)
}

// Alias for `multipart_stream_next`.
multipart_next :: multipart_stream_next

// Returns an appropriate status code for the given multipart error.
multipart_error_status :: proc(err: Multipart_Error) -> http.Status {
	switch e in err {
	case io.Error:                  return server.body_error_status(e)
	case bufio.Scanner_Extra_Error: return server.body_error_status(e)
	case Multipart_Parse_Error:
		switch e {
		case .None:              return .OK
		case .Not_Multipart:     return .Unsupported_Media_Type
		case .Malformed:         return .Bad_Request
		case .Too_Many_Parts:    return .Payload_Too_Large
		case .Headers_Too_Large: return .Request_Header_Fields_Too_Large
		}
	}
	return .OK
}

// A form field of a body split by `multipart_parse`.
Multipart_Field :: struct {
	using part: Multipart_Part,
	// The content. A slice of the body when it's in one piece, which it is unless the part is
	// empty (then "").
	data:       string,
	_data_owned: bool,
}

/*
Splits a multipart/form-data body that is in memory (e.g. read with `server.body`) into its parts,
with the boundary from the request's Content-Type. Names, headers and the field list are allocated
with `allocator`, the data are slices of `body`. Free the result with `multipart_fields_destroy`
(when not using the temporary/arena allocator).
*/
multipart_parse :: proc(req: ^server.Request, body: string, opts := Default_Multipart_Opts, allocator := context.temp_allocator) -> (fields: []Multipart_Field, err: Multipart_Error) {
	boundary, ok := multipart_boundary(req.headers)
	if !ok { return nil, Multipart_Parse_Error.Not_Multipart }

	// On the heap, freed on return: the fields hold slices of the body and copies made with
	// `allocator`, never of the parser.
	p, alloc_err := new(Multipart_Parser, allocator)
	if alloc_err != nil { return nil, io.Error.Unknown }
	multipart_parser_init(p, boundary, opts, allocator)
	multipart_parser_input(p, transmute([]byte)body, true)

	list := make([dynamic]Multipart_Field, allocator)
	success := false
	defer {
		if !success {
			for i in 0 ..< len(list) {
				f := &list[i]
				if f._data_owned { delete(f.data, allocator) }
				multipart_part_free(&f.part, allocator)
			}
			delete(list)
			if !p.part_emitted {
				multipart_part_free(&p.part, allocator)
			}
		}
		multipart_parser_destroy(p)
		free(p, allocator)
	}
	for {
		ev, data, perr := multipart_parser_step(p)
		switch ev {
		case .Need_Input: unreachable()
		case .Part:
			append(&list, Multipart_Field{part = p.part})
		case .Data:
			f := &list[len(list) - 1]
			if f.data == "" {
				if slice_within(data, transmute([]byte)body) {
					f.data = string(data)
				} else {
					f.data = strings.clone(string(data), allocator)
					f._data_owned = true
				}
			} else {
				combined := strings.concatenate({f.data, string(data)}, allocator)
				if f._data_owned { delete(f.data, allocator) }
				f.data = combined
				f._data_owned = true
			}
		case .Part_End:
		case .Done:
			if perr != nil { return nil, perr }
			success = true
			return list[:], nil
		}
	}
}

// Frees fields returned by `multipart_parse`, using the same allocator passed to it.
multipart_fields_destroy :: proc(fields: []Multipart_Field, allocator := context.temp_allocator) {
	for i in 0 ..< len(fields) {
		f := &fields[i]
		if f._data_owned { delete(f.data, allocator) }
		multipart_part_free(&f.part, allocator)
	}
	delete(fields, allocator)
}

@(private="file")
multipart_part_free :: proc(part: ^Multipart_Part, allocator: runtime.Allocator) {
	if part.headers._kv != nil {
		for k, v in part.headers._kv {
			delete(k, allocator)
			delete(v, allocator)
		}
		delete(part.headers._kv)
	}
	if part._name_owned { delete(part.name, allocator) }
	if part._filename_owned { delete(part.filename, allocator) }
	part^ = {}
}

@(private="file")
multipart_parser_destroy :: proc(p: ^Multipart_Parser) {
	if p.delim != "" {
		delete(p.delim, p.allocator)
		p.delim = ""
	}
	delete(p.line)
}

@(private="file")
slice_within :: proc(inner, outer: []byte) -> bool {
	if len(inner) == 0 { return true }
	if len(outer) == 0 { return false }
	i := uintptr(raw_data(inner))
	o := uintptr(raw_data(outer))
	return i >= o && i + uintptr(len(inner)) <= o + uintptr(len(outer))
}

/*
The boundary of a multipart/form-data Content-Type (RFC 2046 5.1.1): 1 to 70 characters, quoted or a
token.
*/
multipart_boundary :: proc(headers: http.Headers) -> (boundary: string, ok: bool) {
	ct, has_ct := http.headers_get_lower(headers, "content-type")
	if !has_ct { return }
	semi := strings.index_byte(ct, ';')
	if semi <= 0 { return }
	if !http.ascii_equal_fold(http.trim_ows(ct[:semi]), "multipart/form-data") { return }

	params := ct[semi + 1:]
	for len(params) > 0 {
		param: string
		if i := strings.index_byte(params, ';'); i >= 0 {
			param, params = params[:i], params[i + 1:]
		} else {
			param, params = params, ""
		}
		param = http.trim_ows(param)
		eq := strings.index_byte(param, '=')
		if eq <= 0 || !http.ascii_equal_fold(param[:eq], "boundary") { continue }
		boundary = param[eq + 1:]
		if len(boundary) >= 2 && boundary[0] == '"' && boundary[len(boundary) - 1] == '"' {
			boundary = boundary[1:len(boundary) - 1]
		}
		if len(boundary) < 1 || len(boundary) > 70 { return }
		for c in transmute([]byte)boundary {
			switch c {
			case '0' ..= '9', 'a' ..= 'z', 'A' ..= 'Z', '\'', '(', ')', '+', '_', ',', '-', '.', '/', ':', '=', '?', ' ':
			case: return
			}
		}
		// A trailing space isn't allowed (RFC 2046).
		if boundary[len(boundary) - 1] == ' ' { return }
		return boundary, true
	}
	return
}

// --- Streaming, on top of `server.body_stream` ---

@(private="file")
MULTIPART_LOCAL_KEY :: "odin-http.multipart.stream"

@(private)
Multipart_Stream :: struct {
	req:           ^server.Request,
	cb:            Multipart_Callback,
	user_data:     rawptr,
	p:             Multipart_Parser,
	body_err:      server.Body_Error,
	// `body_stream_next` was called, `multipart_on_piece` carries on with the piece.
	waiting_input: bool,
	// `multipart_drive` is on the stack.
	driving:       bool,
	in_cb:         bool,
	want_next:     bool,
	finished:      bool,
}

@(private="file")
multipart_on_piece :: proc(m: rawptr, data: []byte, done: bool, err: server.Body_Error) {
	m := (^Multipart_Stream)(m)
	m.waiting_input = false
	if err != nil {
		m.body_err = err
	} else {
		multipart_parser_input(&m.p, data, done)
	}
	if !m.driving { multipart_drive(m) }
}

/*
Hands events to the callback, in a loop (like `server.stream_drive`): a callback that asks for the
next event right away doesn't nest a call per event. After `.Done` `m` may be freed already.
*/
@(private="file")
multipart_drive :: proc(m: ^Multipart_Stream) {
	m.driving = true
	for !m.waiting_input {
		ev:   Multipart_Step
		data: []byte
		err:  Multipart_Error
		if m.body_err != nil {
			ev = .Done
			switch e in m.body_err {
			case io.Error:                  err = e
			case bufio.Scanner_Extra_Error: err = e
			}
		} else {
			ev, data, err = multipart_parser_step(&m.p)
		}

		if ev == .Need_Input {
			m.waiting_input = true
			// Delivers right away when it has data buffered, `multipart_on_piece` only stores it then.
			server.body_stream_next(m.req)
			continue
		}

		if ev == .Done { m.finished = true }
		m.in_cb     = true
		m.want_next = false
		m.cb(m.user_data, Multipart_Event(ev), &m.p.part, data, err)
		if ev == .Done { return }
		m.in_cb = false
		if !m.want_next { break }
	}
	m.driving = false
}

// --- The parser, over input in pieces ---

@(private)
Multipart_Step :: enum u8 {
	Part,
	Data,
	Part_End,
	Done,
	// The input is used up, give it the next piece (`multipart_parser_input`).
	Need_Input,
}

@(private)
Multipart_State :: enum u8 {
	// Before the first delimiter, discarded.
	Preamble,
	// After a delimiter: "--" (the end) or CRLF (a part follows).
	Delimiter_Tail,
	// A valid delimiter was recognized; deliver the previous part's end first.
	Part_End_Emit,
	// Finish the delimiter: reset for the next part, or enter the epilogue.
	Delimiter_Ready,
	Headers,
	Data,
	// After the closing delimiter, discarded.
	Epilogue,
	Finished,
}

@(private)
Multipart_Parser :: struct {
	opts:         Multipart_Opts,
	allocator:    runtime.Allocator,
	// "\r\n--" boundary.
	delim:        string,
	state:        Multipart_State,

	input:        []byte,
	// The input is the last there is.
	input_last:   bool,

	// The end of earlier input that may be the start of a delimiter, kept until more input tells:
	// carry[c0:c1].
	carry:        [80]byte,
	c0, c1:       int,
	// The carry and the start of the input, to look for a delimiter across them.
	scratch:      [160]byte,

	// After a delimiter: a dash seen (of the closing "--"), CR seen, whitespace skipped.
	tail_dash:    bool,
	tail_cr:      bool,
	tail_ws:      int,
	// The delimiter found in data (not preamble), whether it is the closing one, and the bytes
	// read since (delimiter + tail) to roll back if it wasn't a delimiter after all.
	delimiter_in_data: bool,
	delimiter_close:   bool,
	rollback:          [512]byte,
	rollback_len:      int,
	// Whether `part` has been delivered with a `.Part` event (and is in the parse result list).
	part_emitted:      bool,

	// The current header line, and what the part's header section used so far.
	line:         [dynamic]byte,
	header_bytes: int,
	header_count: int,

	parts:        int,
	part:         Multipart_Part,
}

@(private)
multipart_parser_init :: proc(p: ^Multipart_Parser, boundary: string, opts: Multipart_Opts, allocator: runtime.Allocator) {
	p.opts = opts
	if p.opts.max_parts <= 0       { p.opts.max_parts       = Default_Multipart_Opts.max_parts }
	if p.opts.max_header_size <= 0 { p.opts.max_header_size = Default_Multipart_Opts.max_header_size }
	if p.opts.max_headers <= 0     { p.opts.max_headers     = Default_Multipart_Opts.max_headers }
	p.allocator      = allocator
	p.delim          = strings.concatenate({"\r\n--", boundary}, allocator)
	p.line.allocator = allocator
	assert(len(p.delim) < len(p.carry))

	// The first delimiter may be right at the start, without the CRLF before it: as if there was one.
	p.carry[0], p.carry[1] = '\r', '\n'
	p.c0, p.c1 = 0, 2
}

@(private)
multipart_parser_input :: proc(p: ^Multipart_Parser, data: []byte, last: bool) {
	assert(len(p.input) == 0)
	p.input      = data
	p.input_last = last
}

/*
Parses until there is something to deliver: the next event, its data for `.Data` (valid until the
next step), the error with `.Done`.
*/
@(private)
multipart_parser_step :: proc(p: ^Multipart_Parser) -> (ev: Multipart_Step, data: []byte, err: Multipart_Error) {
	fail :: proc(p: ^Multipart_Parser, err: Multipart_Parse_Error) -> (Multipart_Step, []byte, Multipart_Error) {
		p.state = .Finished
		return .Done, nil, err
	}
	// Out of input: wait for more, or it ended too early.
	out_of_input :: proc(p: ^Multipart_Parser) -> (Multipart_Step, []byte, Multipart_Error) {
		if p.input_last { return fail(p, .Malformed) }
		return .Need_Input, nil, nil
	}

	for {
		switch p.state {
		case .Finished:
			return .Done, nil, nil

		case .Preamble, .Data:
			content, found, need := multipart_scan(p)
			if p.state == .Data && len(content) > 0 {
				return .Data, content, nil
			}
			if found {
				p.delimiter_in_data = p.state == .Data
				p.delimiter_close   = false
				p.tail_dash         = false
				p.tail_cr           = false
				p.tail_ws           = 0
				p.rollback_len      = copy(p.rollback[:], transmute([]byte)p.delim)
				p.state             = .Delimiter_Tail
				continue
			}
			if need {
				return out_of_input(p)
			}

		case .Delimiter_Tail:
			if len(p.input) == 0 { return out_of_input(p) }
			b := p.input[0]

			invalid := false
			prefix := false
			completed := false
			if p.tail_dash {
				if b == '-' {
					p.tail_dash       = false
					p.delimiter_close = true
					completed = true
				} else {
					invalid = true
				}
			} else if p.tail_cr {
				if b == '\n' {
					p.tail_cr         = false
					p.delimiter_close = false
					completed = true
				} else {
					invalid = true
				}
			} else {
				switch {
				case b == '-' && p.tail_ws == 0:
					p.tail_dash = true
					prefix = true
				case b == '\r':
					p.tail_cr = true
					prefix = true
				case (b == ' ' || b == '\t') && p.tail_ws < 256:
					// Transport padding (RFC 2046 5.1.1).
					p.tail_ws += 1
					prefix = true
				case b == '\n':
					// A bare LF can't end a delimiter line.
					return fail(p, .Malformed)
				case:
					invalid = true
				}
			}

			if completed {
				p.input = p.input[1:]
				p.state = .Part_End_Emit if p.delimiter_in_data else .Delimiter_Ready
				continue
			}

			if prefix {
				p.input = p.input[1:]
				if p.rollback_len >= len(p.rollback) { return fail(p, .Malformed) }
				p.rollback[p.rollback_len] = b
				p.rollback_len += 1
				continue
			}

			if invalid {
				// `p.rollback` has `\r\n--boundary` plus what followed it. Unless that followed a
				// valid delimiter suffix, all of it is regular part content, not a malformed
				// delimiter. A CR could still be the start of the next delimiter, so leave it in
				// the input.
				if b != '\r' {
					p.input = p.input[1:]
					if p.rollback_len >= len(p.rollback) { return fail(p, .Malformed) }
					p.rollback[p.rollback_len] = b
					p.rollback_len += 1
				}
				if p.delimiter_in_data {
					p.state = .Data
					return .Data, p.rollback[:p.rollback_len], nil
				}
				p.state = .Preamble
				continue
			}

		case .Part_End_Emit:
			p.state = .Delimiter_Ready
			return .Part_End, nil, nil

		case .Delimiter_Ready:
			if p.delimiter_close {
				p.state = .Epilogue
				continue
			}
			p.parts += 1
			if p.parts > p.opts.max_parts { return fail(p, .Too_Many_Parts) }
			p.part = {}
			http.headers_init(&p.part.headers, p.allocator)
			p.header_bytes, p.header_count = 0, 0
			p.part_emitted = false
			clear(&p.line)
			p.state = .Headers

		case .Headers:
			if len(p.input) == 0 { return out_of_input(p) }
			nl := bytes.index_byte(p.input, '\n')
			chunk := p.input[:nl + 1] if nl >= 0 else p.input
			p.header_bytes += len(chunk)
			if p.header_bytes > p.opts.max_header_size { return fail(p, .Headers_Too_Large) }
			append(&p.line, ..chunk)
			p.input = p.input[len(chunk):]
			if nl < 0 { continue }

			line := p.line[:]
			if len(line) < 2 || line[len(line) - 2] != '\r' { return fail(p, .Malformed) }
			line = line[:len(line) - 2]
			clear(&p.line)

			if len(line) == 0 {
				// The end of the part's headers.
				if !multipart_part_finish(&p.part, p.allocator) { return fail(p, .Malformed) }
				p.part_emitted = true
				p.state = .Data
				return .Part, nil, nil
			}
			p.header_count += 1
			if p.header_count > p.opts.max_headers { return fail(p, .Headers_Too_Large) }
			if _, ok := http.header_parse(&p.part.headers, string(line), p.allocator); !ok {
				return fail(p, .Malformed)
			}

		case .Epilogue:
			p.input = p.input[len(p.input):]
			if p.input_last {
				p.state = .Finished
				return .Done, nil, nil
			}
			return .Need_Input, nil, nil
		}
	}
}

/*
Looks for the next delimiter. Returns the content before it, or as much content as is certain
(the end of the input may be the start of a delimiter: that's kept back in `carry`). `found` when
the delimiter itself was consumed (right after `content`), `need` when the input is used up.
*/
@(private="file")
multipart_scan :: proc(p: ^Multipart_Parser) -> (content: []byte, found: bool, need: bool) {
	d := p.delim

	if p.c1 > p.c0 {
		carry := p.carry[p.c0:p.c1]
		n := copy(p.scratch[:], carry)
		n += copy(p.scratch[n:], p.input[:min(len(p.input), len(d))])
		window := p.scratch[:n]

		for k in 0 ..< len(carry) {
			rest := window[k:]
			m := min(len(rest), len(d))
			if string(rest[:m]) != d[:m] { continue }
			if k > 0 {
				// What comes before is content (delivered from the carry, which stays as it is
				// until the next step).
				content = p.carry[p.c0:p.c0 + k]
				p.c0 += k
				return
			}
			if m == len(d) {
				// A delimiter starting in the carry, ending in the input.
				p.input = p.input[len(d) - len(carry):]
				p.c0, p.c1 = 0, 0
				found = true
				return
			}
			// Still maybe a delimiter, all of the input is part of it: keep it too.
			copy(p.carry[:], carry)
			p.c0, p.c1 = 0, len(carry)
			p.c1 += copy(p.carry[p.c1:], p.input)
			p.input = p.input[len(p.input):]
			need = true
			return
		}
		// Not a delimiter after all, content.
		content = carry
		p.c0, p.c1 = 0, 0
		return
	}

	if len(p.input) == 0 {
		need = true
		return
	}
	if i := bytes.index(p.input, transmute([]byte)d); i >= 0 {
		if i > 0 {
			content = p.input[:i]
			p.input = p.input[i:]
			return
		}
		p.input = p.input[len(d):]
		found = true
		return
	}

	// The end of the input may be the start of a delimiter: keep that back.
	keep := 0
	for k := max(0, len(p.input) - len(d) + 1); k < len(p.input); k += 1 {
		if string(p.input[k:]) == d[:len(p.input) - k] {
			keep = len(p.input) - k
			break
		}
	}
	if keep < len(p.input) {
		content = p.input[:len(p.input) - keep]
		p.input = p.input[len(p.input) - keep:]
		return
	}
	p.c0, p.c1 = 0, copy(p.carry[:], p.input)
	p.input = p.input[len(p.input):]
	need = true
	return
}

@(private="file")
multipart_unescape_quoted :: proc(raw: string, allocator: runtime.Allocator) -> (value: string, owned: bool, ok: bool) {
	needs_unescape := false
	for i := 0; i < len(raw); i += 1 {
		if raw[i] == '\\' && i + 1 < len(raw) && (raw[i + 1] == '"' || raw[i + 1] == '\\') {
			needs_unescape = true
			break
		}
	}
	if !needs_unescape { return raw, false, true }

	b, err := strings.builder_make_len_cap(0, len(raw), allocator)
	if err != nil { return "", false, false }
	for i := 0; i < len(raw); {
		if raw[i] == '\\' && i + 1 < len(raw) && (raw[i + 1] == '"' || raw[i + 1] == '\\') {
			strings.write_byte(&b, raw[i + 1])
			i += 2
		} else {
			strings.write_byte(&b, raw[i])
			i += 1
		}
	}
	return strings.to_string(b), true, true
}

// RFC 5987/8187 ext-value: charset "'" [ language ] "'" value-chars.
@(private="file")
multipart_decode_ext_value :: proc(s: string, allocator: runtime.Allocator) -> (value: string, ok: bool) {
	first := strings.index_byte(s, '\'')
	if first < 0 { return }
	rest := s[first + 1:]
	second := strings.index_byte(rest, '\'')
	if second < 0 { return }
	charset := s[:first]
	if !http.ascii_equal_fold(charset, "utf-8") && !http.ascii_equal_fold(charset, "utf8") { return }
	encoded := rest[second + 1:]
	decoded, dec_ok := http.percent_decode(encoded, allocator)
	if !dec_ok { return "", false }
	for i in 0 ..< len(decoded) {
		c := decoded[i]
		if c < 0x20 || c == 0x7f {
			delete(decoded, allocator)
			return "", false
		}
	}
	return decoded, true
}

// Fills in the name, filename and content type from the headers (RFC 7578 4.2, 4.4).
@(private="file")
multipart_part_finish :: proc(part: ^Multipart_Part, allocator: runtime.Allocator) -> bool {
	part.headers.readonly = true
	ct, has_ct := http.headers_get_lower(part.headers, "content-type")
	part.content_type = ct if has_ct else "text/plain"

	cd, has_cd := http.headers_get_lower(part.headers, "content-disposition")
	if !has_cd { return false }
	semi := strings.index_byte(cd, ';')
	if !(semi > 0 && http.ascii_equal_fold(http.trim_ows(cd[:semi]), "form-data")) { return false }

	has_name: bool
	has_ext_filename := false
	rest := cd[semi + 1:]
	for {
		rest = http.trim_ows(rest)
		if len(rest) == 0 { break }
		eq := strings.index_byte(rest, '=')
		if eq <= 0 { return false }
		key := http.trim_ows(rest[:eq])
		rest = http.trim_ows(rest[eq + 1:])

		value: string
		value_owned: bool
		if len(rest) > 0 && rest[0] == '"' {
			i := 1
			closed := false
			for i < len(rest) {
				c := rest[i]
				if c == '\\' && i + 1 < len(rest) {
					i += 2
					continue
				}
				if c == '"' {
					closed = true
					break
				}
				i += 1
			}
			if !closed { return false }
			raw := rest[1:i]
			unescaped, owned, uok := multipart_unescape_quoted(raw, allocator)
			if !uok { return false }
			value = unescaped
			value_owned = owned
			rest = rest[i + 1:]
		} else {
			end := strings.index_byte(rest, ';')
			if end < 0 { end = len(rest) }
			value = http.trim_ows(rest[:end])
			rest = rest[end:]
		}
		rest = http.trim_ows(rest)
		if len(rest) > 0 {
			if rest[0] != ';' {
				if value_owned { delete(value, allocator) }
				return false
			}
			rest = rest[1:]
		}

		switch {
		case http.ascii_equal_fold(key, "name"):
			if part._name_owned { delete(part.name, allocator) }
			part.name = value
			part._name_owned = value_owned
			has_name = true
		case http.ascii_equal_fold(key, "filename"):
			if !has_ext_filename {
				if part._filename_owned { delete(part.filename, allocator) }
				part.filename = value
				part._filename_owned = value_owned
			} else if value_owned {
				delete(value, allocator)
			}
		case http.ascii_equal_fold(key, "filename*"):
			decoded, dok := multipart_decode_ext_value(value, allocator)
			if !dok {
				if value_owned { delete(value, allocator) }
				return false
			}
			if part._filename_owned { delete(part.filename, allocator) }
			part.filename = decoded
			part._filename_owned = true
			has_ext_filename = true
			if value_owned { delete(value, allocator) }
		case:
			if value_owned { delete(value, allocator) }
		}
	}
	return has_name
}
