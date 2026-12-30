package http

import "core:io"
import "core:mem"
import "core:strconv"

/*
An incremental parser for Server-Sent Events (`text/event-stream`, WHATWG HTML 9.2), the format
streaming APIs answer in. Feed it the body as it arrives, in pieces of any size; it calls
`on_event` once per complete event.

	on_event :: proc(ev: http.SSE_Event, user_data: rawptr) -> bool {
		fmt.println(ev.type, ev.data)
		return true // false stops: sse_feed returns false, and so can on_body
	}

	sse: http.SSE
	http.sse_init(&sse, on_event, &my_state)
	defer http.sse_destroy(&sse)
	// feed each received chunk with http.sse_feed(&sse, data)

Lines end in CRLF, LF or CR. `data` fields are joined with "\n", `event` names the event
("message" when it doesn't), `id` sets the last event ID (kept across events, as the spec says),
`retry` sets `retry_ms`; lines starting with ':' are comments (keep-alives), other fields are
ignored. A leading byte order mark is skipped. An event still incomplete when the stream ends is
not dispatched; call `sse_finish` at EOF.
*/
SSE :: struct {
	on_event:       proc(ev: SSE_Event, user_data: rawptr) -> bool,
	user_data:      rawptr,
	// The last valid `retry` field, in milliseconds; 0 if none came.
	retry_ms:       int,
	// A line longer than this (bytes) stops the parse, with `too_long` set. Defaults to 4 MiB.
	max_line:       int,
	// Total `data:` bytes accumulated for one event before its terminating blank line. A stream
	// exceeding it stops the parse, with `too_long` set. Defaults to 4 MiB.
	max_event_size: int,
	too_long:       bool,

	line:           [dynamic]byte,
	data:           [dynamic]byte,
	type:           [dynamic]byte,
	id:             [dynamic]byte,
	after_cr:       bool,
	bom:            int, // byte order mark bytes matched at the start, 3 once past it
}

// One event. The strings are only valid during the `on_event` call.
SSE_Event :: struct {
	type: string,
	data: string,
	id:   string,
}

sse_init :: proc(s: ^SSE, on_event: proc(ev: SSE_Event, user_data: rawptr) -> bool, user_data: rawptr = nil, allocator := context.allocator) {
	s^ = {
		on_event       = on_event,
		user_data      = user_data,
		max_line       = 4 * mem.Megabyte,
		max_event_size = 4 * mem.Megabyte,
	}
	s.line.allocator = allocator
	s.data.allocator = allocator
	s.type.allocator = allocator
	s.id.allocator = allocator
}

sse_destroy :: proc(s: ^SSE) {
	delete(s.line)
	delete(s.data)
	delete(s.type)
	delete(s.id)
}

// Parses `data`. False when `on_event` asked to stop or a line was too long; feeding more after
// that is a mistake.
sse_feed :: proc(s: ^SSE, data: []byte) -> bool {
	bom := [3]byte{0xef, 0xbb, 0xbf}
	for i := 0; i < len(data); i += 1 {
		b := data[i]
		if s.bom < 3 {
			if b == bom[s.bom] {
				s.bom += 1
				continue
			}
			// Not a byte order mark after all: what matched of it is text.
			append(&s.line, ..bom[:s.bom])
			s.bom = 3
		}
		if s.after_cr {
			s.after_cr = false
			if b == '\n' { continue } // the LF of a CRLF
		}
		switch b {
		case '\r':
			s.after_cr = true
			sse_line(s) or_return
		case '\n':
			sse_line(s) or_return
		case:
			// Up to the next line end at once.
			end := i + 1
			for end < len(data) && data[end] != '\n' && data[end] != '\r' { end += 1 }
			if len(s.line) + end - i > s.max_line {
				s.too_long = true
				return false
			}
			append(&s.line, ..data[i:end])
			i = end - 1
		}
	}
	return true
}

// Signals end of stream. Incomplete events are not dispatched (WHATWG), so this only reports
// whether the parser is still healthy.
sse_finish :: proc(s: ^SSE) -> bool {
	return !s.too_long
}

@(private="file")
sse_line :: proc(s: ^SSE) -> bool {
	defer clear(&s.line)
	line := string(s.line[:])
	if line == "" { return sse_dispatch(s) }
	if line[0] == ':' { return true }

	field, value := line, ""
	for c, i in line {
		if c == ':' {
			field, value = line[:i], line[i + 1:]
			if len(value) > 0 && value[0] == ' ' { value = value[1:] }
			break
		}
	}
	switch field {
	case "event":
		clear(&s.type)
		append(&s.type, value)
	case "data":
		limit := s.max_event_size if s.max_event_size > 0 else s.max_line
		if len(s.data) + len(value) + 1 > limit {
			s.too_long = true
			return false
		}
		append(&s.data, value)
		append(&s.data, '\n')
	case "id":
		// An id containing NUL is ignored.
		for c in transmute([]byte)value { if c == 0 { return true } }
		clear(&s.id)
		append(&s.id, value)
	case "retry":
		n := 0
		for c in transmute([]byte)value {
			if c < '0' || c > '9' { return true }
			d := int(c - '0')
			if n > (max(int) - d) / 10 { return true }
			n = n * 10 + d
		}
		if len(value) > 0 { s.retry_ms = n }
	}
	return true
}

// A blank line: the event so far, if it has data.
@(private="file")
sse_dispatch :: proc(s: ^SSE) -> bool {
	defer {
		clear(&s.data)
		clear(&s.type)
	}
	if len(s.data) == 0 { return true }
	ev := SSE_Event{
		type = string(s.type[:]) if len(s.type) > 0 else "message",
		data = string(s.data[:len(s.data) - 1]), // without the last "\n"
		id   = string(s.id[:]),
	}
	return s.on_event(ev, s.user_data)
}

// --- Server-Sent Events wire format -----------------------------------------------------------------

// One event to serialize for `text/event-stream`. `event` and `id` must not contain CR, LF or NUL.
SSE_Write_Event :: struct {
	event:    string,
	data:     string,
	id:       string,
	retry_ms: int,
}

@(private="file")
SSE_Sink :: struct {
	w:      io.Writer,
	buf:    ^[dynamic]byte,
	failed: bool,
}

@(private="file")
_sse_sink_string :: proc(s: ^SSE_Sink, str: string) {
	if s.failed { return }
	if s.buf != nil {
		append(s.buf, ..transmute([]byte)str)
		return
	}
	if _, err := io.write_string(s.w, str); err != nil {
		s.failed = true
	}
}

@(private="file")
_sse_sink_byte :: proc(s: ^SSE_Sink, b: byte) {
	if s.failed { return }
	if s.buf != nil {
		append(s.buf, b)
		return
	}
	if err := io.write_byte(s.w, b); err != nil {
		s.failed = true
	}
}

@(private="file")
_sse_field_valid :: proc(s: string) -> bool {
	for i in 0 ..< len(s) {
		c := s[i]
		if c == '\r' || c == '\n' || c == 0 { return false }
	}
	return true
}

@(private="file")
_sse_next_line :: proc(s: string) -> (line, rest: string, more: bool) {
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
_sse_write_retry :: proc(sink: ^SSE_Sink, retry_ms: int) {
	if retry_ms <= 0 { return }
	retry_buf: [24]byte
	retry_str := strconv.write_int(retry_buf[:], i64(retry_ms), 10)
	_sse_sink_string(sink, "retry: ")
	_sse_sink_string(sink, retry_str)
	_sse_sink_byte(sink, '\n')
}

@(private="file")
_sse_write_data :: proc(sink: ^SSE_Sink, data: string) {
	rest := data
	for {
		line, next, more := _sse_next_line(rest)
		_sse_sink_string(sink, "data: ")
		_sse_sink_string(sink, line)
		_sse_sink_byte(sink, '\n')
		if !more { break }
		rest = next
	}
}

@(private="file")
_sse_format_event_sink :: proc(sink: ^SSE_Sink, ev: SSE_Write_Event) -> io.Error {
	if !_sse_field_valid(ev.event) || !_sse_field_valid(ev.id) { return .Invalid_Write }
	if len(ev.event) > 0 {
		_sse_sink_string(sink, "event: ")
		_sse_sink_string(sink, ev.event)
		_sse_sink_byte(sink, '\n')
	}
	if len(ev.id) > 0 {
		_sse_sink_string(sink, "id: ")
		_sse_sink_string(sink, ev.id)
		_sse_sink_byte(sink, '\n')
	}
	_sse_write_retry(sink, ev.retry_ms)
	_sse_write_data(sink, ev.data)
	_sse_sink_byte(sink, '\n')
	return .Unknown if sink.failed else nil
}

@(private="file")
_sse_format_comment_sink :: proc(sink: ^SSE_Sink, text: string) -> io.Error {
	if !_sse_field_valid(text) { return .Invalid_Write }
	_sse_sink_string(sink, ": ")
	_sse_sink_string(sink, text)
	_sse_sink_byte(sink, '\n')
	_sse_sink_byte(sink, '\n')
	return .Unknown if sink.failed else nil
}

// Serializes one SSE event to `w` (WHATWG wire format: `event:`, `id:`, `retry:` and `data:` lines,
// terminated by a blank line). Returns `.Invalid_Write` without writing anything if `ev.event` or
// `ev.id` contains CR, LF or NUL.
sse_format_event :: proc(w: io.Writer, ev: SSE_Write_Event) -> io.Error {
	if !_sse_field_valid(ev.event) || !_sse_field_valid(ev.id) { return .Invalid_Write }
	sink := SSE_Sink{w = w}
	return _sse_format_event_sink(&sink, ev)
}

// Like `sse_format_event`, appending to (and replacing the contents of) `buf` without needing a
// writer. On `.Invalid_Write`, `buf` is cleared.
sse_format_event_buf :: proc(buf: ^[dynamic]byte, ev: SSE_Write_Event) -> io.Error {
	clear(&buf^)
	if !_sse_field_valid(ev.event) || !_sse_field_valid(ev.id) { return .Invalid_Write }
	sink := SSE_Sink{buf = buf}
	return _sse_format_event_sink(&sink, ev)
}

// Serializes an SSE comment line (`: text\n\n`). Returns `.Invalid_Write` without writing anything
// if `text` contains CR, LF or NUL.
sse_format_comment :: proc(w: io.Writer, text: string) -> io.Error {
	if !_sse_field_valid(text) { return .Invalid_Write }
	sink := SSE_Sink{w = w}
	return _sse_format_comment_sink(&sink, text)
}

// Like `sse_format_comment`, appending to (and replacing the contents of) `buf`.
sse_format_comment_buf :: proc(buf: ^[dynamic]byte, text: string) -> io.Error {
	clear(&buf^)
	if !_sse_field_valid(text) { return .Invalid_Write }
	sink := SSE_Sink{buf = buf}
	return _sse_format_comment_sink(&sink, text)
}
