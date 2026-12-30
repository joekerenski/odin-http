package http

import "core:bytes"
import "core:c"
import "core:mem"
import "core:mem/virtual"
import "core:strings"

import zlib "vendor:zlib"

Compress_Opts :: struct {
	// Zlib compression level (1 = fastest, 9 = smallest). Defaults to 1.
	level:    int,
	// Responses smaller than this (in bytes) are sent uncompressed. Defaults to 1024.
	min_size: int,
}

Default_Compress_Opts :: Compress_Opts{
	level    = 1,
	min_size = 1024,
}

/*
Middleware that gzip-compresses buffered responses (including `respond_plain`, `respond_html`,
`respond_json`, `respond_file_content`, and `Response_Writer`) when the client's `Accept-Encoding`
allows `gzip`, the response is compressible, at least `opts.min_size` bytes, and compresses smaller.

Works with async handlers (e.g. callbacks after `http.body` or `client.request_async`). Streamed
files (`respond_file`) and `response_stream` responses are left untouched.

Pass `opts = nil` for `Default_Compress_Opts` (level 1, min_size 1024). If non-nil, `opts` must
outlive the server.
*/
compress :: proc(next: ^Handler, opts: ^Compress_Opts = nil) -> Handler {
	assert(next != nil)
	return Handler{
		user_data = opts,
		next      = next,
		handle = proc(h: ^Handler, req: ^Request, res: ^Response) {
			o := Default_Compress_Opts
			if h.user_data != nil {
				u := (^Compress_Opts)(h.user_data)^
				if u.level >= 1 && u.level <= 9 { o.level = u.level }
				if u.min_size > 0               { o.min_size = u.min_size }
			}

			res._compress_vary     = true
			res._compress_level    = u8(o.level)
			res._compress_min_size = o.min_size
			if ae, has := headers_get_unsafe(req.headers, "accept-encoding"); has && accept_encoding_allows(ae, "gzip") {
				res._compress_gzip = true
			}

			next := h.next.(^Handler)
			next.handle(next, req, res)
		},
	}
}

// Reports whether an `Accept-Encoding` header value accepts `encoding` with quality > 0 (RFC 9110 12.5.3).
accept_encoding_allows :: proc "contextless" (header: string, encoding: string) -> bool {
	s := header
	wildcard_ok := false
	wildcard_seen := false
	for {
		comma := -1
		for i in 0 ..< len(s) {
			if s[i] == ',' { comma = i; break }
		}
		elem := trim_ows(s if comma < 0 else s[:comma])
		if len(elem) > 0 {
			name := elem
			params := ""
			for i in 0 ..< len(elem) {
				if elem[i] == ';' {
					name = trim_ows(elem[:i])
					params = elem[i + 1:]
					break
				}
			}
			allowed := qvalue_nonzero(params)
			if ascii_equal_fold(name, encoding) {
				return allowed
			}
			if name == "*" {
				wildcard_seen = true
				wildcard_ok = allowed
			}
		}
		if comma < 0 { break }
		s = s[comma + 1:]
	}
	return wildcard_seen && wildcard_ok
}

// Parses optional `; q=...` parameters; returns true unless an explicit `q=0` / `q=0.000` is present.
@(private="file")
qvalue_nonzero :: proc "contextless" (params: string) -> bool {
	s := params
	for {
		semi := -1
		for i in 0 ..< len(s) {
			if s[i] == ';' { semi = i; break }
		}
		part := trim_ows(s if semi < 0 else s[:semi])
		eq := -1
		for i in 0 ..< len(part) {
			if part[i] == '=' { eq = i; break }
		}
		if eq > 0 && ascii_equal_fold(trim_ows(part[:eq]), "q") {
			val := trim_ows(part[eq + 1:])
			if len(val) == 0 { return false }
			for i in 0 ..< len(val) {
				ch := val[i]
				if ch >= '1' && ch <= '9' { return true }
			}
			return false
		}
		if semi < 0 { break }
		s = s[semi + 1:]
	}
	return true
}

@(private="file")
is_compressible_type :: proc(ct: string) -> bool {
	if ct == "" { return true }
	media := ct
	if semi := strings.index_byte(media, ';'); semi >= 0 {
		media = trim_ows(media[:semi])
	}
	switch {
	case strings.has_prefix(media, "text/"):
		return true
	case ascii_equal_fold(media, "application/json"),
	     ascii_equal_fold(media, "application/javascript"),
	     ascii_equal_fold(media, "application/xml"),
	     ascii_equal_fold(media, "application/xhtml+xml"),
	     ascii_equal_fold(media, "application/rss+xml"),
	     ascii_equal_fold(media, "application/atom+xml"),
	     ascii_equal_fold(media, "application/wasm"),
	     ascii_equal_fold(media, "image/svg+xml"):
		return true
	}
	return false
}

@(private="file")
cache_control_no_transform :: proc(cc: string) -> bool {
	s := cc
	for {
		comma := -1
		for i in 0 ..< len(s) {
			if s[i] == ',' { comma = i; break }
		}
		elem := trim_ows(s if comma < 0 else s[:comma])
		name := elem
		for i in 0 ..< len(elem) {
			if elem[i] == '=' { name = trim_ows(elem[:i]); break }
		}
		if ascii_equal_fold(name, "no-transform") { return true }
		if comma < 0 { return false }
		s = s[comma + 1:]
	}
}

@(private="file")
has_strong_etag :: proc(etag: string) -> bool {
	et := trim_ows(etag)
	return !strings.has_prefix(et, "W/")
}

// Called from `response_send_got_body` when the `compress` middleware ran on this response.
@(private)
response_maybe_compress :: proc(r: ^Response, conn: ^Connection) {
	if !r._compress_vary || r._file != nil { return }
	if status_is_informational(r.status) || r.status == .No_Content || r.status == .Not_Modified { return }
	if r.status == .Partial_Content { return }
	if headers_has_unsafe(r.headers, "content-encoding") { return }
	if cc, has := headers_get_unsafe(r.headers, "cache-control"); has && cache_control_no_transform(cc) { return }
	if etag, has := headers_get_unsafe(r.headers, "etag"); has && has_strong_etag(etag) { return }

	ct, _ := headers_get_unsafe(r.headers, "content-type")
	if !is_compressible_type(ct) { return }

	arena := virtual.arena_allocator(&conn.temp_allocator)
	ensure_vary_accept_encoding(r, arena)

	if !r._compress_gzip || conn.loop.req.is_head {
		// Rebuild heading so `Vary: Accept-Encoding` is present even on uncompressed responses.
		if r._heading_written {
			raw_body := bytes.buffer_to_bytes(&r._buf)[r._heading_len:]
			body_copy := make([]byte, len(raw_body), arena)
			copy(body_copy, raw_body)
			r._heading_written = false
			r._close_written   = false
			bytes.buffer_reset(&r._buf)
			if r._is_chunked_writer {
				_response_write_heading(r, -1)
			} else {
				_response_write_heading(r, len(body_copy))
			}
			bytes.buffer_write(&r._buf, body_copy)
		}
		return
	}

	raw_body := bytes.buffer_to_bytes(&r._buf)[r._heading_len:]
	plain := raw_body
	if r._is_chunked_writer {
		ok: bool
		plain, ok = decode_chunked_body(raw_body, arena)
		if !ok { return }
	}

	if len(plain) < r._compress_min_size {
		// Still ensure `Vary: Accept-Encoding` is written.
		body_copy := make([]byte, len(raw_body), arena)
		copy(body_copy, raw_body)
		r._heading_written = false
		r._close_written   = false
		bytes.buffer_reset(&r._buf)
		if r._is_chunked_writer {
			_response_write_heading(r, -1)
		} else {
			_response_write_heading(r, len(body_copy))
		}
		bytes.buffer_write(&r._buf, body_copy)
		return
	}

	gz, ok := gzip_encode(plain, int(r._compress_level), arena)
	if !ok || len(gz) >= len(plain) {
		body_copy := make([]byte, len(raw_body), arena)
		copy(body_copy, raw_body)
		r._heading_written = false
		r._close_written   = false
		bytes.buffer_reset(&r._buf)
		if r._is_chunked_writer {
			_response_write_heading(r, -1)
		} else {
			_response_write_heading(r, len(body_copy))
		}
		bytes.buffer_write(&r._buf, body_copy)
		return
	}

	headers_set_unsafe(&r.headers, "content-encoding", "gzip")
	headers_delete_unsafe(&r.headers, "transfer-encoding")
	headers_delete_unsafe(&r.headers, "content-length")
	r._heading_written   = false
	r._close_written     = false
	r._is_chunked_writer = false
	bytes.buffer_reset(&r._buf)
	_response_write_heading(r, len(gz))
	bytes.buffer_write(&r._buf, gz)
}

@(private="file")
ensure_vary_accept_encoding :: proc(r: ^Response, allocator: mem.Allocator) {
	if prev, has := headers_get_unsafe(r.headers, "vary"); has {
		if header_list_has_token(prev, "accept-encoding") || header_list_has_token(prev, "*") {
			return
		}
		headers_set_unsafe(&r.headers, "vary", strings.concatenate({prev, ", Accept-Encoding"}, allocator))
	} else {
		headers_set_unsafe(&r.headers, "vary", "Accept-Encoding")
	}
}

@(private="file")
decode_chunked_body :: proc(src: []byte, allocator: mem.Allocator) -> (out: []byte, ok: bool) {
	res := make([dynamic]byte, 0, len(src), allocator)
	pos := 0
	for {
		crlf := bytes.index(src[pos:], {'\r', '\n'})
		if crlf < 0 { return nil, false }
		size, sz_ok := parse_chunk_size_line(string(src[pos:pos + crlf]))
		if !sz_ok { return nil, false }
		pos += crlf + 2
		if size == 0 {
			return res[:], true
		}
		if pos + size + 2 > len(src) { return nil, false }
		append(&res, ..src[pos:pos + size])
		pos += size + 2
	}
}

@(private="file")
gzip_encode :: proc(data: []byte, level: int, allocator: mem.Allocator) -> (out: []byte, ok: bool) {
	lvl := level if level >= 1 && level <= 9 else 1
	strm: zlib.z_stream
	if zlib.deflateInit2(&strm, c.int(lvl), zlib.DEFLATED, 15 + 16, 8, zlib.DEFAULT_STRATEGY) != zlib.OK {
		return nil, false
	}
	defer zlib.deflateEnd(&strm)

	bound := int(zlib.deflateBound(&strm, zlib.uLong(len(data)))) + 18
	buf := make([]byte, bound, allocator)
	strm.next_in   = raw_data(data)
	strm.avail_in  = zlib.uInt(len(data))
	strm.next_out  = raw_data(buf)
	strm.avail_out = zlib.uInt(len(buf))

	if zlib.deflate(&strm, zlib.FINISH) != zlib.STREAM_END {
		return nil, false
	}
	return buf[:len(buf) - int(strm.avail_out)], true
}
