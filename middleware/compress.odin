package middleware

import "core:c"
import "core:mem"
import "core:strings"

import http ".."
import server "../server"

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
Middleware that gzip-compresses buffered responses when the client accepts `gzip`, the response is
compressible, at least `min_size` bytes, and compresses smaller.

It runs in the deferred heading phase (`response_before_send`), so it works for synchronous and
asynchronous handlers alike, and GET/HEAD headers stay identical (the server strips the HEAD body
after hooks run). Streams, files, bodyless/206/304 responses, already encoded responses,
`Cache-Control: no-transform`, strong ETags, and non-compressible content types are skipped
without copying the body.

`opts` must outlive the server (pass nil for `Default_Compress_Opts`).
*/
compress :: proc(next: ^server.Handler, opts: ^Compress_Opts = nil) -> server.Handler {
	assert(next != nil)

	h := server.middleware_proc(next, proc(h: ^server.Handler, req: ^server.Request, res: ^server.Response) {
		server.response_before_send(res, h.user_data, compress_before_send)
		n := h.next.(^server.Handler)
		n.handle(n, req, res)
	})
	h.user_data = rawptr(opts)
	return h
}

@(private)
compress_before_send :: proc(req: ^server.Request, res: ^server.Response, user_data: rawptr) {
	opt := Default_Compress_Opts
	if user_data != nil {
		o := (^Compress_Opts)(user_data)^
		if o.level >= 1 && o.level <= 9 { opt.level = o.level }
		if o.min_size > 0               { opt.min_size = o.min_size }
	}

	if server.response_is_stream(res) || server.response_has_file(res) { return }
	if http.status_is_bodyless(res.status) || res.status == .Partial_Content { return }
	if http.headers_has(res.headers, "content-encoding") { return }
	if cc, has := http.headers_get(res.headers, "cache-control"); has && cache_control_no_transform(cc) { return }
	if etag, has := http.headers_get(res.headers, "etag"); has && has_strong_etag(etag) { return }

	ct, _ := http.headers_get(res.headers, "content-type")
	if !is_compressible_type(ct) { return }

	arena := server.response_arena(res)
	append_vary(res, "Accept-Encoding", arena)

	body := server.response_body(res)
	if len(body) < opt.min_size { return }

	ae, has_ae := http.headers_get(req.headers, "accept-encoding")
	if !has_ae || !http.accepts_gzip(ae) { return }

	compressed, ok := gzip_encode(body, opt.level, arena)
	if !ok || len(compressed) >= len(body) { return }

	http.headers_set(&res.headers, "content-encoding", "gzip")
	server.response_replace_body_view(res, compressed)
}

@(private="package")
append_vary :: proc(res: ^server.Response, token: string, arena: mem.Allocator) {
	if prev, has := http.headers_get(res.headers, "vary"); has {
		if http.header_list_has_token(prev, token) || http.header_list_has_token(prev, "*") { return }
		http.headers_set(&res.headers, "vary", strings.concatenate({prev, ", ", token}, arena))
	} else {
		http.headers_set(&res.headers, "vary", token)
	}
}

@(private="file")
is_compressible_type :: proc(ct: string) -> bool {
	if ct == "" { return true }
	media := ct
	if semi := strings.index_byte(media, ';'); semi >= 0 {
		media = http.trim_ows(media[:semi])
	}
	switch {
	case strings.has_prefix(media, "text/"):
		return true
	case http.ascii_equal_fold(media, "application/json"),
	     http.ascii_equal_fold(media, "application/javascript"),
	     http.ascii_equal_fold(media, "application/xml"),
	     http.ascii_equal_fold(media, "application/xhtml+xml"),
	     http.ascii_equal_fold(media, "application/rss+xml"),
	     http.ascii_equal_fold(media, "application/atom+xml"),
	     http.ascii_equal_fold(media, "application/wasm"),
	     http.ascii_equal_fold(media, "image/svg+xml"):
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
		elem := http.trim_ows(s if comma < 0 else s[:comma])
		name := elem
		for i in 0 ..< len(elem) {
			if elem[i] == '=' { name = http.trim_ows(elem[:i]); break }
		}
		if http.ascii_equal_fold(name, "no-transform") { return true }
		if comma < 0 { return false }
		s = s[comma + 1:]
	}
}

@(private="file")
has_strong_etag :: proc(etag: string) -> bool {
	et := http.trim_ows(etag)
	return !strings.has_prefix(et, "W/")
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
