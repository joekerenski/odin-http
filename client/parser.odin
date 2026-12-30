package client

import "core:bytes"
import "core:mem"
import "core:strings"

import http ".."

// Interim (1xx) responses skipped before giving up.
@(private)
MAX_INTERIM_RESPONSES :: 16

// Longest chunk-size line (with extensions) accepted.
@(private)
MAX_CHUNK_LINE :: 4096

@(private)
Parse_State :: enum u8 {
	Status_Line,
	Headers,
	Body_Length,
	Body_Close,
	Chunk_Size,
	Chunk_Data,
	Chunk_Data_End,
	Trailers,
	Done,
}

/*
Incremental HTTP/1.x response parser (RFC 9112). Feed it the bytes as they arrive (`parser_feed`),
and tell it when the stream ended (`parser_eof`). Never panics on any input.

Header names are lower-cased, repeated headers are joined with ", " (Set-Cookie goes to `cookies`
instead). Header names and values, Content-Length, Transfer-Encoding and chunk sizes are checked
with the server's strict parsers.

Streaming: with `on_body` set, the body is handed over as it is decoded instead of collected in
`body`, and `max_body_size` limits a single chunk rather than the whole body. `on_head` is called
once the final response's head is complete, before any of its body. Either returning false stops
the parse with `.Cancelled`.
*/
Parser :: struct {
	// Configuration.
	max_header_size: int,
	max_headers:     int,
	max_body_size:   int,
	// The request was HEAD: the response has no body whatever its headers say.
	head_request:    bool,
	// Whether the client automatically sent Accept-Encoding and should transparently decompress
	// gzip/deflate responses.
	auto_decompress: bool,

	// Result.
	status:          int,
	// HTTP/1.0 response (no persistent connection), and whether the body ended with the connection.
	http10:          bool,
	close_delimited: bool,
	headers:         http.Headers,
	trailers:        http.Headers,
	cookies:         [dynamic]http.Cookie,
	body:            [dynamic]byte,

	state:           Parse_State,
	section_bytes:   int,
	section_count:   int,
	left:            int,
	interim:         int,
	// Headers, cookies and trailers.
	arena:           mem.Allocator,

	decompressor:    Decompressor,
	on_head:         proc(p: ^Parser) -> bool,
	on_body:         proc(p: ^Parser, data: []byte) -> bool,
	user_data:       rawptr,
}

parser_init :: proc(p: ^Parser, opts: Opts, head_request: bool, arena: mem.Allocator, body_allocator: mem.Allocator, auto_decompress := false) {
	p^ = {
		max_header_size = opts.max_header_size,
		max_headers     = opts.max_headers,
		max_body_size   = opts.max_body_size,
		head_request    = head_request,
		auto_decompress = auto_decompress,
		arena           = arena,
	}
	http.headers_init(&p.headers, arena)
	http.headers_init(&p.trailers, arena)
	p.cookies.allocator = arena
	p.body.allocator = body_allocator
}

// Releases any internal decompression state owned by the parser (does not free `body` or `arena`).
parser_destroy :: proc(p: ^Parser) {
	decompress_destroy(&p.decompressor)
}

// Parses as much of `data` as possible. Returns how much was consumed; the rest has to be fed
// again together with more data. Done when `p.state == .Done`.
parser_feed :: proc(p: ^Parser, data: []byte) -> (consumed: int, err: Error) {
	pos := 0
	for p.state != .Done {
		switch p.state {
		case .Status_Line, .Headers, .Chunk_Size, .Chunk_Data_End, .Trailers:
			nl := bytes.index_byte(data[pos:], '\n')
			if nl < 0 {
				// A partial line: make sure it can still fit.
				pending := len(data) - pos
				switch p.state {
				case .Chunk_Size, .Chunk_Data_End:
					if pending > MAX_CHUNK_LINE { return pos, .Invalid_Response }
				case .Status_Line, .Headers, .Trailers:
					if p.section_bytes + pending > p.max_header_size { return pos, .Response_Too_Large }
				case .Body_Length, .Body_Close, .Chunk_Data, .Done:
				}
				return pos, .None
			}
			raw := data[pos:pos + nl]
			pos += nl + 1
			#partial switch p.state {
			case .Chunk_Size, .Chunk_Data_End:
				if len(raw) > MAX_CHUNK_LINE { return pos, .Invalid_Response }
			}
			// CRLF, or a bare LF (RFC 9112 2.2).
			line := string(raw[:len(raw) - 1] if len(raw) > 0 && raw[len(raw) - 1] == '\r' else raw)
			parse_line(p, line, nl + 1) or_return

		case .Body_Length, .Chunk_Data:
			n := min(p.left, len(data) - pos)
			if n == 0 { return pos, .None }
			body_bytes(p, data[pos:pos + n]) or_return
			pos += n
			p.left -= n
			if p.left == 0 {
				if p.state == .Body_Length {
					decompress_finish(&p.decompressor) or_return
					p.state = .Done
				} else {
					p.state = .Chunk_Data_End
				}
			}

		case .Body_Close:
			if pos == len(data) { return pos, .None }
			if p.on_body == nil && !p.decompressor.active && len(p.body) + len(data) - pos > p.max_body_size { return pos, .Response_Too_Large }
			body_bytes(p, data[pos:]) or_return
			return len(data), .None

		case .Done:
		}
	}
	return pos, .None
}

// Body bytes: decompressed if requested, then collected or handed to `on_body` when streaming.
@(private)
body_bytes :: proc(p: ^Parser, data: []byte) -> Error {
	if p.decompressor.active {
		return decompress_feed(&p.decompressor, data, emit_body_bytes, p)
	}
	return emit_body_bytes(p, data)
}

@(private="file")
emit_body_bytes :: proc(ctx: rawptr, data: []byte) -> Error {
	p := (^Parser)(ctx)
	if p.on_body != nil {
		if !p.on_body(p, data) { return .Cancelled }
		return .None
	}
	if len(p.body) + len(data) > p.max_body_size { return .Response_Too_Large }
	append(&p.body, ..data)
	return .None
}

// The stream ended. Fine for a body delimited by the connection closing, an error otherwise.
parser_eof :: proc(p: ^Parser) -> Error {
	#partial switch p.state {
	case .Done:
		return .None
	case .Body_Close:
		decompress_finish(&p.decompressor) or_return
		p.state = .Done
		return .None
	case .Status_Line, .Headers:
		return .Connection_Closed
	}
	return .Truncated
}

@(private)
parse_line :: proc(p: ^Parser, line: string, raw_len: int) -> Error {
	switch p.state {
	case .Status_Line:
		p.section_bytes += raw_len
		if p.section_bytes > p.max_header_size { return .Response_Too_Large }
		// Tolerate empty lines before the status line (RFC 9112 2.2); they count against the limit.
		if line == "" { return .None }
		p.status, p.http10 = parse_status_line(line) or_return
		p.state = .Headers

	case .Headers, .Trailers:
		p.section_bytes += raw_len
		if p.section_bytes > p.max_header_size { return .Response_Too_Large }
		if line == "" {
			if p.state == .Trailers {
				decompress_finish(&p.decompressor) or_return
				p.state = .Done
				return .None
			}
			return headers_done(p)
		}
		p.section_count += 1
		if p.section_count > p.max_headers { return .Response_Too_Large }
		add_field(p, line, trailer = p.state == .Trailers) or_return

	case .Chunk_Size:
		size, ok := http.parse_chunk_size_line(line)
		if !ok { return .Invalid_Response }
		if size == 0 {
			p.state = .Trailers
			p.section_bytes, p.section_count = 0, 0
			return .None
		}
		if !p.decompressor.active && size > p.max_body_size - len(p.body) { return .Response_Too_Large }
		if p.decompressor.active && size > p.max_body_size { return .Response_Too_Large }
		p.left = size
		p.state = .Chunk_Data

	case .Chunk_Data_End:
		if line != "" { return .Invalid_Response }
		p.state = .Chunk_Size

	case .Body_Length, .Body_Close, .Chunk_Data, .Done:
		unreachable()
	}
	return .None
}

// status-line = HTTP-version SP 3DIGIT SP [ reason-phrase ]; the SP before an empty reason is
// often left out and accepted.
@(private)
parse_status_line :: proc(line: string) -> (status: int, http10: bool, err: Error) {
	if len(line) < 12 || line[8] != ' ' { return 0, false, .Invalid_Response }
	version, ok := http.parse_http_version(line[:8])
	if !ok || version.major != 1 { return 0, false, .Invalid_Response }
	for i in 9 ..< 12 {
		if line[i] < '0' || line[i] > '9' { return 0, false, .Invalid_Response }
		status = status * 10 + int(line[i] - '0')
	}
	if status < 100 { return 0, false, .Invalid_Response }
	if len(line) > 12 && (line[12] != ' ' || !http.is_field_value(line[13:])) { return 0, false, .Invalid_Response }
	return status, version.minor == 0, .None
}

@(private)
add_field :: proc(p: ^Parser, line: string, trailer: bool) -> Error {
	colon := strings.index_byte(line, ':')
	if colon <= 0 { return .Invalid_Response }
	// No whitespace before the colon, and no obsolete line folding (a line starting with SP/HTAB).
	name := line[:colon]
	if !http.is_token(name) { return .Invalid_Response }
	value := http.trim_ows(line[colon + 1:])
	if !http.is_field_value(value) { return .Invalid_Response }

	lower := strings.to_lower(name, p.arena)
	if !trailer && lower == "set-cookie" {
		// Unparseable cookies are skipped, they don't make the response invalid.
		if cookie, ok := http.cookie_parse(strings.clone(value, p.arena), p.arena); ok {
			append(&p.cookies, cookie)
		}
		return .None
	}

	h := &p.trailers if trailer else &p.headers
	if prev, has := http.headers_get_unsafe(h^, lower); has {
		http.headers_set_unsafe(h, lower, strings.concatenate({prev, ", ", value}, p.arena))
	} else {
		http.headers_set_unsafe(h, lower, strings.clone(value, p.arena))
	}
	return .None
}

// The end of the header section: interim responses start over, otherwise the body's framing is
// decided (RFC 9112 6.3) and a streaming parse reports the head.
@(private)
headers_done :: proc(p: ^Parser) -> Error {
	body_framing(p) or_return
	if p.status >= 200 && p.state != .Done && p.auto_decompress {
		if ce, has := http.headers_get_unsafe(p.headers, "content-encoding"); has {
			if enc := parse_content_encoding(ce); enc != .None {
				if !decompress_init(&p.decompressor, enc) { return .Invalid_Response }
				// The decoded body no longer matches the wire Content-Encoding or Content-Length.
				http.headers_delete_unsafe(&p.headers, "content-encoding")
				http.headers_delete_unsafe(&p.headers, "content-length")
			}
		}
	}
	if p.status >= 200 && p.on_head != nil && !p.on_head(p) { return .Cancelled }
	return .None
}

@(private)
body_framing :: proc(p: ^Parser) -> Error {
	if p.status < 200 {
		// 101 Switching Protocols: we never ask for an upgrade.
		if p.status == 101 { return .Invalid_Response }
		p.interim += 1
		if p.interim > MAX_INTERIM_RESPONSES { return .Invalid_Response }
		clear(&p.headers._kv)
		clear(&p.cookies)
		p.section_bytes, p.section_count = 0, 0
		p.state = .Status_Line
		return .None
	}

	if p.head_request || p.status == 204 || p.status == 205 || p.status == 304 {
		p.state = .Done
		return .None
	}

	if te, has := http.headers_get_unsafe(p.headers, "transfer-encoding"); has {
		// We don't ask for any coding (no TE or Accept-Encoding), so only plain chunked is expected.
		if http.parse_transfer_encoding(te) != .Chunked { return .Unsupported_Encoding }
		p.state = .Chunk_Size
		return .None
	}

	if cl, has := http.headers_get_unsafe(p.headers, "content-length"); has {
		n, ok := http.parse_content_length(cl)
		if !ok { return .Invalid_Response }
		if p.on_body == nil && n > p.max_body_size { return .Response_Too_Large }
		if n == 0 {
			p.state = .Done
			return .None
		}
		if p.on_body == nil { reserve(&p.body, n) }
		p.left = n
		p.state = .Body_Length
		return .None
	}

	p.state = .Body_Close
	p.close_delimited = true
	return .None
}
