package tests_server

import "core:bytes"
import "core:fmt"
import "core:strings"
import "core:testing"
import "core:time"

import zlib "vendor:zlib"

import http "../.."
import "../../client"

@(private="file")
gzip_compress :: proc(data: []byte, allocator := context.temp_allocator) -> []byte {
	strm: zlib.z_stream
	r := zlib.deflateInit2(&strm, zlib.DEFAULT_COMPRESSION, zlib.DEFLATED, 15 + 16, 8, zlib.DEFAULT_STRATEGY)
	assert(r == zlib.OK)
	defer zlib.deflateEnd(&strm)

	out := make([dynamic]byte, 0, len(data) + 64, allocator)
	strm.next_in = raw_data(data)
	strm.avail_in = zlib.uInt(len(data))
	buf: [4096]byte
	for {
		strm.next_out = raw_data(buf[:])
		strm.avail_out = zlib.uInt(len(buf))
		res := zlib.deflate(&strm, zlib.FINISH)
		n := len(buf) - int(strm.avail_out)
		if n > 0 { append(&out, ..buf[:n]) }
		if res == zlib.STREAM_END { break }
		assert(res == zlib.OK)
	}
	return out[:]
}

@(test)
client_redirects :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	q: Quarantine
	context.allocator = quarantine_allocator(&q)

	// Target server (different origin / port) to verify cross-origin header & cookie stripping.
	target_h := http.handler(proc(req: ^http.Request, res: ^http.Response) {
		auth, has_auth := http.headers_get_unsafe(req.headers, "authorization")
		cookie, has_cookie := http.headers_get_unsafe(req.headers, "cookie")
		rline := req.line.(http.Requestline)
		http.respond_plain(res, fmt.tprintf("target method=%s auth=%v:%s cookie=%v:%s", http.method_string(rline.method), has_auth, auth, has_cookie, cookie))
	})
	target_ts := server_start(t, target_h)
	defer server_stop(target_ts)

	target_port := target_ts.port
	h := http.Handler{
		user_data = &target_port,
		handle = proc(h: ^http.Handler, req: ^http.Request, res: ^http.Response) {
			tport := (^int)(h.user_data)^
			rline := req.line.(http.Requestline)
			switch req.url.path {
			case "/start":
				http.headers_set_unsafe(&res.headers, "location", "step2?ok=1")
				http.respond(res, http.Status.Found)
			case "/step2":
				http.headers_set_unsafe(&res.headers, "location", "/final")
				http.respond(res, http.Status.Moved_Permanently)
			case "/final":
				auth, _ := http.headers_get_unsafe(req.headers, "authorization")
				cookie, _ := http.headers_get_unsafe(req.headers, "cookie")
				http.respond_plain(res, fmt.tprintf("final method=%s auth=%s cookie=%s", http.method_string(rline.method), auth, cookie))
			case "/post-303":
				http.body(req, -1, res, proc(res: rawptr, body: http.Body, err: http.Body_Error) {
					res := (^http.Response)(res)
					http.headers_set_unsafe(&res.headers, "location", "/final")
					http.respond(res, http.Status.See_Other)
				})
			case "/post-307":
				http.body(req, -1, res, proc(res: rawptr, body: http.Body, err: http.Body_Error) {
					res := (^http.Response)(res)
					http.headers_set_unsafe(&res.headers, "location", "/echo-body")
					http.respond(res, http.Status.Temporary_Redirect)
				})
			case "/echo-body":
				http.body(req, -1, res, proc(res: rawptr, body: http.Body, err: http.Body_Error) {
					res := (^http.Response)(res)
					http.respond_plain(res, fmt.tprintf("echo:%s", body))
				})
			case "/cross":
				http.headers_set_unsafe(&res.headers, "location", fmt.tprintf("http://127.0.0.1:%i/landed", tport))
				http.respond(res, http.Status.Found)
			case "/loop":
				http.headers_set_unsafe(&res.headers, "location", "/loop")
				http.respond(res, http.Status.Found)
			case:
				http.respond(res, http.Status.Not_Found)
			}
		},
	}

	ts := server_start(t, h)
	defer server_stop(ts)

	base := fmt.tprintf("http://127.0.0.1:%i", ts.port)

	// 1. Multi-hop relative + root-relative same-origin redirect preserves Authorization & cookies.
	{
		r: client.Request
		client.request_init(&r, .Get, context.temp_allocator)
		defer client.request_destroy(&r)
		http.headers_set(&r.headers, "Authorization", "Bearer secret")
		append(&r.cookies, http.Cookie{name = "sid", value = "42"})
		res, err := client.request(&r, fmt.tprintf("%s/start", base))
		defer client.response_destroy(&res)
		testing.expectf(t, err == nil && res.status == .OK, "err=%v status=%v", err, res.status)
		testing.expect_value(t, res.body, "final method=GET auth=Bearer secret cookie=sid=42")
		testing.expect_value(t, res.final_url, fmt.tprintf("%s/final", base))
	}

	// 2. Cross-origin redirect strips Authorization and Cookie headers.
	{
		r: client.Request
		client.request_init(&r, .Get, context.temp_allocator)
		defer client.request_destroy(&r)
		http.headers_set(&r.headers, "Authorization", "Bearer secret")
		append(&r.cookies, http.Cookie{name = "sid", value = "42"})
		res, err := client.request(&r, fmt.tprintf("%s/cross", base))
		defer client.response_destroy(&res)
		testing.expectf(t, err == nil && res.status == .OK, "err=%v status=%v", err, res.status)
		testing.expect_value(t, res.body, "target method=GET auth=false: cookie=false:")
		testing.expect_value(t, res.final_url, fmt.tprintf("http://127.0.0.1:%i/landed", target_ts.port))
	}

	// 3. POST -> 303 switches to GET and drops body; POST -> 307 preserves POST and body.
	{
		r: client.Request
		client.request_init(&r, .Post, context.temp_allocator)
		defer client.request_destroy(&r)
		bytes.buffer_write_string(&r.body, "payload")
		res, err := client.request(&r, fmt.tprintf("%s/post-303", base))
		defer client.response_destroy(&res)
		testing.expectf(t, err == nil && res.status == .OK && strings.has_prefix(res.body, "final method=GET"), "303: %v %q", err, res.body)

		res2, err2 := client.request(&r, fmt.tprintf("%s/post-307", base))
		defer client.response_destroy(&res2)
		testing.expectf(t, err2 == nil && res2.status == .OK && res2.body == "echo:payload", "307: %v %q", err2, res2.body)
	}

	// 4. Redirect loop hits Too_Many_Redirects; max_redirects = -1 returns 302 directly.
	{
		res, err := client.get(fmt.tprintf("%s/loop", base), {max_redirects = 3})
		client.response_destroy(&res)
		testing.expect_value(t, err, client.Error.Too_Many_Redirects)

		res2, err2 := client.get(fmt.tprintf("%s/start", base), {max_redirects = -1})
		defer client.response_destroy(&res2)
		testing.expectf(t, err2 == nil && res2.status == .Found, "disabled: %v %v", err2, res2.status)
	}

	// 5. Streaming across redirects suppresses intermediate 3xx head/body and delivers only final response.
	{
		Seen :: struct { heads: int, body: strings.Builder }
		seen: Seen
		strings.builder_init(&seen.body, context.temp_allocator)
		r: client.Request
		client.request_init(&r, .Get, context.temp_allocator)
		defer client.request_destroy(&r)
		stream := client.Stream{
			on_head = proc(status: http.Status, headers: http.Headers, ud: rawptr) -> bool {
				s := (^Seen)(ud)
				s.heads += 1
				return status == .OK
			},
			on_body = proc(data: []byte, ud: rawptr) -> bool {
				s := (^Seen)(ud)
				strings.write_bytes(&s.body, data)
				return true
			},
		}
		res, err := client.request_stream(&r, fmt.tprintf("%s/start", base), stream, &seen)
		defer client.response_destroy(&res)
		testing.expectf(t, err == nil && seen.heads == 1 && strings.has_prefix(strings.to_string(seen.body), "final method=GET"),
			"stream redirect: err=%v heads=%d body=%q", err, seen.heads, strings.to_string(seen.body))
	}
}

@(test)
client_gzip_decompression_live :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	q: Quarantine
	context.allocator = quarantine_allocator(&q)

	payload := strings.repeat("The quick brown fox jumps over the lazy dog. ", 100, context.temp_allocator)
	gz := gzip_compress(transmute([]byte)payload)

	Ctx :: struct { payload: string, gz: []byte }
	ctx := Ctx{payload, gz}

	h := http.Handler{
		user_data = &ctx,
		handle = proc(h: ^http.Handler, req: ^http.Request, res: ^http.Response) {
			c := (^Ctx)(h.user_data)
			ae, has_ae := http.headers_get_unsafe(req.headers, "accept-encoding")
			if has_ae && strings.contains(ae, "gzip") {
				res.status = .OK
				http.headers_set_unsafe(&res.headers, "content-encoding", "gzip")
				http.headers_set_content_type(&res.headers, "text/plain")
				http.body_set(res, c.gz)
				http.respond(res)
				return
			}
			http.respond_plain(res, "uncompressed")
		},
	}

	ts := server_start(t, h)
	defer server_stop(ts)
	url := fmt.tprintf("http://127.0.0.1:%i/", ts.port)

	// Default: client asks for gzip and transparently decompresses it.
	res, err := client.get(url)
	defer client.response_destroy(&res)
	testing.expectf(t, err == nil && res.status == .OK && res.body == payload, "err=%v len=%d", err, len(res.body))
	testing.expect(t, !http.headers_has_unsafe(res.headers, "content-encoding"))

	// Streaming also transparently decompresses gzip chunks.
	sb := strings.builder_make(context.temp_allocator)
	r: client.Request
	client.request_init(&r, .Get, context.temp_allocator)
	defer client.request_destroy(&r)
	res_s, err_s := client.request_stream(&r, url, {
		on_body = proc(data: []byte, ud: rawptr) -> bool {
			strings.write_bytes((^strings.Builder)(ud), data)
			return true
		},
	}, &sb)
	defer client.response_destroy(&res_s)
	testing.expectf(t, err_s == nil && strings.to_string(sb) == payload, "stream gzip: err=%v len=%d", err_s, len(sb.buf))

	// With disable_compression = true, client does not send Accept-Encoding.
	res_nc, err_nc := client.get(url, {disable_compression = true})
	defer client.response_destroy(&res_nc)
	testing.expectf(t, err_nc == nil && res_nc.body == "uncompressed", "no-comp: %v %q", err_nc, res_nc.body)
}
