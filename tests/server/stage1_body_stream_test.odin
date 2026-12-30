package tests_server

import "base:runtime"

import "core:fmt"
import "core:io"
import "core:mem"
import "core:os"
import "core:path/filepath"
import "core:strings"
import "core:testing"
import "core:time"

import http "../.."
import server "../../server"
import middleware "../../middleware"
import static "../../static"
import multipart "../../multipart"

// --- body: chunked decoding, url encoded form, body_stream/response_stream ---

@(private="file")
stage1_join :: proc(parts: ..string) -> string {
	p, _ := filepath.join(parts, context.temp_allocator)
	return p
}

@(private="file")
stage1_header_val :: proc(resp: string, name: string) -> string {
	head := resp
	if i := strings.index(resp, "\r\n\r\n"); i >= 0 { head = resp[:i] }
	prefix := fmt.tprintf("\r\n%s: ", name)
	if idx := strings.index(head, prefix); idx >= 0 {
		rest := head[idx + len(prefix):]
		if end := strings.index(rest, "\r\n"); end >= 0 { return rest[:end] }
		return rest
	}
	return ""
}

@(test)
stage1_chunked_many_tiny_chunks_iterative :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	q: Quarantine
	context.allocator = quarantine_allocator(&q)

	Count_State :: struct {
		req: ^server.Request,
		res: ^server.Response,
		out: [32]byte,
	}
	h := server.handler(proc(req: ^server.Request, res: ^server.Response) {
		st := new(Count_State, context.temp_allocator)
		st.req, st.res = req, res
		server.body(req, 2 << 20, st, proc(ud: rawptr, b: server.Body, err: server.Body_Error) {
			st := (^Count_State)(ud)
			if err != nil {
				server.respond(st.res, server.body_error_status(err))
				return
			}
			server.respond_plain(st.res, fmt.bprintf(st.out[:], "%i", len(b)))
		})
	})
	ts := server_start(t, h)
	defer server_stop(ts)

	// 60k one-byte chunks: recursive scanning would overflow the stack long before this.
	N :: 60000
	b := strings.builder_make_len_cap(0, N * 6 + 64, context.temp_allocator)
	strings.write_string(&b, "POST /chunked HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n")
	for _ in 0 ..< N {
		strings.write_string(&b, "1\r\nX\r\n")
	}
	strings.write_string(&b, "0\r\n\r\n")
	resp := roundtrip(ts, strings.to_string(b), wait = 5 * time.Second)
	testing.expectf(t, status_of(resp) == 200 && strings.has_suffix(resp, fmt.tprintf("%i", N)), "got %q", resp[max(0, len(resp) - 120):])
}

@(test)
stage1_body_url_encoded :: proc(t: ^testing.T) {
	// Split on the first '=', '+' -> space, percent decoding.
	got, ok := server.body_url_encoded("a=b=c&plus=hello+world&pct=%41%42&empty=&flag", context.temp_allocator)
	testing.expect(t, ok)
	if !ok { return }
	testing.expect_value(t, got["a"], "b=c")
	testing.expect_value(t, got["plus"], "hello world")
	testing.expect_value(t, got["pct"], "AB")
	testing.expect_value(t, got["empty"], "")
	v, has_flag := got["flag"]
	testing.expectf(t, has_flag && v == "", "flag=%q %v", v, has_flag)

	// A percent-decode error frees everything allocated with a custom allocator.
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, runtime.heap_allocator())
	defer mem.tracking_allocator_destroy(&track)
	_, bok := server.body_url_encoded("a=1&b=2&bad=%zz&c=3", mem.tracking_allocator(&track))
	testing.expect(t, !bok)
	testing.expectf(t, len(track.allocation_map) == 0, "leaked %v allocations", len(track.allocation_map))
}

@(test)
stage1_response_stream_bodyless_and_cap :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	q: Quarantine
	context.allocator = quarantine_allocator(&q)

	Full :: struct { hit: bool }
	full := new(Full, context.temp_allocator)
	h := server.Handler{
		user_data = full,
		handle = proc(h: ^server.Handler, req: ^server.Request, res: ^server.Response) {
			switch req.url.path {
			case "/204":
				s := server.response_stream(res, .No_Content)
				_ = server.response_stream_write_string(s, "must-not-appear")
				server.response_stream_end(s)
			case "/304":
				s := server.response_stream(res, .Not_Modified)
				_ = server.response_stream_write_string(s, "must-not-appear")
				server.response_stream_end(s)
			case "/cl":
				http.headers_set(&res.headers, "content-length", "999")
				s := server.response_stream(res, .OK)
				_ = server.response_stream_write_string(s, "abc")
				server.response_stream_end(s)
			case "/head":
				s := server.response_stream(res, .OK)
				_ = server.response_stream_write_string(s, "abc")
				server.response_stream_end(s)
			case "/cap":
				f := (^Full)(h.user_data)
				s := server.response_stream(res, .OK, {max_buffer = 128})
				big: [256]byte
				for &c in big { c = 'x' }
				if server.response_stream_write(s, big[:]) == .Queue_Full { f.hit = true }
				server.response_stream_end(s)
			case "/sse":
				s := server.sse_start(res)
				_ = server.sse_comment(s, "hi")
				server.response_stream_end(s)
			case "/ping":
				server.respond_plain(res, "pong")
			case:
				server.respond_plain(res, "nope")
			}
		},
	}
	ts := server_start(t, h)
	defer server_stop(ts)

	// Bodyless streaming responses send no body, no chunked framing, and keep the connection usable.
	resp: string
	for path in ([]string{"/204", "/304"}) {
		resp = roundtrip(ts, fmt.tprintf("GET %s HTTP/1.1\r\nHost: x\r\n\r\nGET /ping HTTP/1.1\r\nHost: x\r\n\r\n", path))
		testing.expectf(t, count_responses(resp) == 2 && strings.has_suffix(resp, "pong") && !strings.contains(resp, "must-not-appear") && !strings.contains(resp, "transfer-encoding"),
			"%s: %q", path, resp)
	}

	// HEAD stream: heading only, no chunked TE, no final chunk.
	resp = roundtrip(ts, "HEAD /head HTTP/1.1\r\nHost: x\r\n\r\nGET /ping HTTP/1.1\r\nHost: x\r\n\r\n")
	testing.expectf(t, count_responses(resp) == 2 && strings.has_suffix(resp, "pong") && !strings.contains(resp, "transfer-encoding") && !strings.contains(resp, "abc"), "head: %q", resp)

	// A pre-set Content-Length is removed when streaming sets chunked.
	resp = roundtrip(ts, "GET /cl HTTP/1.1\r\nHost: x\r\n\r\n")
	testing.expectf(t, status_of(resp) == 200 && strings.contains(resp, "transfer-encoding: chunked") && !strings.contains(resp, "content-length"),
		"cl: %q", resp)

	// A single write larger than max_buffer is rejected, even with an empty queue.
	resp = roundtrip(ts, "GET /cap HTTP/1.1\r\nHost: x\r\n\r\n")
	testing.expectf(t, status_of(resp) == 200 && full.hit, "cap: %q hit=%v", resp, full.hit)

	// SSE disables reverse-proxy buffering.
	resp = roundtrip(ts, "GET /sse HTTP/1.1\r\nHost: x\r\n\r\n")
	testing.expectf(t, strings.contains(resp, "x-accel-buffering: no"), "sse: %q", resp)
}

@(test)
stage1_response_stream_with_body_stream :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	q: Quarantine
	context.allocator = quarantine_allocator(&q)

	h := server.handler(proc(req: ^server.Request, res: ^server.Response) {
		switch req.url.path {
		case "/early":
			server.body_stream(req, -1, res, proc(ud: rawptr, data: []byte, done: bool, err: server.Body_Error) {
				r := (^server.Response)(ud)
				s := server.response_stream(r, .OK)
				_ = server.response_stream_write_string(s, "early")
				server.response_stream_end(s)
			})
		case "/expect":
			server.body_stream(req, -1, res, proc(ud: rawptr, data: []byte, done: bool, err: server.Body_Error) {
				server.respond((^server.Response)(ud), .Bad_Request)
			})
			s := server.response_stream(res, .OK)
			_ = server.response_stream_write_string(s, "early")
			server.response_stream_end(s)
		case "/body-active":
			server.body(req, -1, res, proc(ud: rawptr, b: server.Body, err: server.Body_Error) {
				server.respond((^server.Response)(ud), .Bad_Request)
			})
			s := server.response_stream(res, .OK)
			_ = server.response_stream_write_string(s, "early")
			server.response_stream_end(s)
		case "/body-expect":
			server.body(req, -1, res, proc(ud: rawptr, b: server.Body, err: server.Body_Error) {
				server.respond((^server.Response)(ud), .Bad_Request)
			})
			s := server.response_stream(res, .OK)
			_ = server.response_stream_write_string(s, "early")
			server.response_stream_end(s)
		case "/ping":
			server.respond_plain(res, "pong")
		}
	})
	ts := server_start(t, h)
	defer server_stop(ts)

	// Response streaming started while the body stream still has data coming.
	r, ok := raw_dial(ts)
	testing.expect(t, ok)
	raw_send(r, "POST /early HTTP/1.1\r\nHost: x\r\nContent-Length: 10\r\n\r\nabc")
	first, _ := raw_recv(r, 300 * time.Millisecond)
	raw_send(r, "defghij")
	second, _ := raw_recv(r, 500 * time.Millisecond)
	raw_close(r)
	early := strings.concatenate({first, second}, context.temp_allocator)
	testing.expectf(t, strings.contains(early, "early") && !strings.contains(early, "defghij"), "early: %q", early)

	// Response streaming while a 100-continue write is in flight: no collision or UAF.
	r, ok = raw_dial(ts)
	testing.expect(t, ok)
	raw_send(r, "POST /expect HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\nExpect: 100-continue\r\n\r\n")
	first, _ = raw_recv(r, 500 * time.Millisecond)
	raw_send(r, "hello")
	second, _ = raw_recv(r, 500 * time.Millisecond)
	raw_close(r)
	expect_resp := strings.concatenate({first, second}, context.temp_allocator)
	testing.expectf(t, strings.contains(expect_resp, "100 Continue") && strings.contains(expect_resp, "early"), "expect: %q", expect_resp)

	// A buffered body() read in flight when response streaming starts is drained and its callback
	// never fires afterwards.
	r, ok = raw_dial(ts)
	testing.expect(t, ok)
	raw_send(r, "POST /body-active HTTP/1.1\r\nHost: x\r\nContent-Length: 10\r\n\r\n")
	first, _ = raw_recv(r, 300 * time.Millisecond)
	raw_send(r, "0123456789")
	second, _ = raw_recv(r, 500 * time.Millisecond)
	raw_close(r)
	body_active := strings.concatenate({first, second}, context.temp_allocator)
	testing.expectf(t, strings.contains(body_active, "early") && !strings.contains(body_active, "400"), "body-active: %q", body_active)

	r, ok = raw_dial(ts)
	testing.expect(t, ok)
	raw_send(r, "POST /body-expect HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\nExpect: 100-continue\r\n\r\n")
	first, _ = raw_recv(r, 500 * time.Millisecond)
	raw_send(r, "hello")
	second, _ = raw_recv(r, 500 * time.Millisecond)
	raw_close(r)
	body_expect := strings.concatenate({first, second}, context.temp_allocator)
	testing.expectf(t, strings.contains(body_expect, "100 Continue") && strings.contains(body_expect, "early"), "body-expect: %q", body_expect)

	// The server is still healthy.
	ping := roundtrip(ts, "GET /ping HTTP/1.1\r\nHost: x\r\n\r\n")
	testing.expectf(t, status_of(ping) == 200 && strings.has_suffix(ping, "pong"), "ping: %q", ping)
}

// --- response.odin: bodyless statuses, CL/TE, Date ---

@(test)
stage1_response_bodyless_and_headers :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)

	h := server.handler(proc(req: ^server.Request, res: ^server.Response) {
		switch req.url.path {
		case "/204":
			res.status = .No_Content
			server.body_set(res, "secret204")
			server.respond(res)
		case "/304":
			res.status = .Not_Modified
			server.body_set(res, "secret304")
			server.respond(res)
		case "/102":
			res.status = .Processing
			server.body_set(res, "secret102")
			server.respond(res)
		case "/204-late":
			res.status = .OK
			server.body_set(res, "secretlate")
			server.response_status(res, .No_Content)
			server.respond(res)
		case "/501":
			server.respond(res, .Not_Implemented)
		case "/writer":
			http.headers_set(&res.headers, "content-length", "999")
			res.status = .OK
			w := server.response_writer(res)
			io.write_string(w, "abc")
			io.close(w)
			server.respond(res)
		case "/ping":
			server.respond_plain(res, "pong")
		}
	})
	ts := server_start(t, h)
	defer server_stop(ts)

	req := strings.concatenate({
		"GET /204 HTTP/1.1\r\nHost: x\r\n\r\n",
		"GET /304 HTTP/1.1\r\nHost: x\r\n\r\n",
		"GET /102 HTTP/1.1\r\nHost: x\r\n\r\n",
		"GET /ping HTTP/1.1\r\nHost: x\r\n\r\n",
	}, context.temp_allocator)
	resp := roundtrip(ts, req)
	testing.expectf(t, count_responses(resp) == 4 && strings.has_suffix(resp, "pong"), "pipeline: %q", resp)
	testing.expectf(t, !strings.contains(resp, "secret"), "body leaked: %q", resp)

	// Changing the status to a bodyless one after writing the body strips it, and removes the
	// Content-Length the heading already got.
	resp = roundtrip(ts, "GET /204-late HTTP/1.1\r\nHost: x\r\n\r\nGET /ping HTTP/1.1\r\nHost: x\r\n\r\n")
	testing.expectf(t, count_responses(resp) == 2 && strings.has_suffix(resp, "pong") && !strings.contains(resp, "secretlate"), "late 204: %q", resp)
	first_resp := resp
	if i := strings.index(resp[1:], "HTTP/1.1 "); i >= 0 { first_resp = resp[:i + 1] }
	testing.expectf(t, status_of(resp) == 204 && !strings.contains(first_resp, "content-length"), "late 204 headers: %q", resp)

	// Date is also sent for status >= 501.
	resp = roundtrip(ts, "GET /501 HTTP/1.1\r\nHost: x\r\n\r\n")
	testing.expectf(t, status_of(resp) == 501 && strings.contains(resp, "date: "), "501: %q", resp)

	// response_writer produces an exact Content-Length, replacing a pre-set one.
	resp = roundtrip(ts, "GET /writer HTTP/1.1\r\nHost: x\r\n\r\n")
	testing.expectf(t, status_of(resp) == 200 && strings.contains(resp, "content-length: 3") && !strings.contains(resp, "transfer-encoding") && strings.has_suffix(resp, "\r\n\r\nabc"),
		"writer: %q", resp)
}

// --- responses.odin: symlinks, path lifetime, Content-Type on 404, conditionals ---

@(test)
stage1_static_hardening :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	heap := runtime.heap_allocator()
	tmp, _ := os.temp_directory(heap)
	root, err := os.make_directory_temp(tmp, "odin-http-stage1-*", heap)
	testing.expectf(t, err == nil, "temp dir: %v", err)
	if err != nil { return }
	defer {
		_ = os.remove_all(root)
		delete(root, heap)
		delete(tmp, heap)
	}
	www_heap := strings.concatenate({root, "/", "www"}, heap)
	defer delete(www_heap, heap)
	_ = os.make_directory(www_heap)
	_ = os.write_entire_file(stage1_join(www_heap, "a.txt"), transmute([]byte)string("hello file"))
	_ = os.write_entire_file(stage1_join(root, "secret.txt"), transmute([]byte)string("topsecret"))
	_ = os.symlink("../secret.txt", stage1_join(www_heap, "escape.txt"))
	_ = os.symlink("a.txt", stage1_join(www_heap, "inside.txt"))

	// dir_resolve refuses escaping symlinks but allows ones staying inside target.
	if got, ok := static.dir_resolve("/static", www_heap, "/static/escape.txt", false, context.temp_allocator); ok {
		testing.expectf(t, false, "escape resolved to %q", got)
	}
	if _, ok := static.dir_resolve("/static", www_heap, "/static/inside.txt", false, context.temp_allocator); !ok {
		testing.expectf(t, false, "inside link rejected")
	}

	Serve :: struct { root: string }
	srv := new(Serve, context.temp_allocator)
	srv.root = www_heap
	h := server.Handler{
		user_data = srv,
		handle = proc(h: ^server.Handler, req: ^server.Request, res: ^server.Response) {
			s := (^Serve)(h.user_data)
			switch req.url.path {
			case "/missing":
				static.serve_file(res, stage1_join(s.root, "missing.txt"))
			case "/scribble":
				buf: [512]byte
				full := stage1_join(s.root, "a.txt")
				n := copy(buf[:], full)
				static.serve_file(res, string(buf[:n]))
				for &b in buf { b = 'X' }
			case "/secret":
				static.serve_file(res, stage1_join(s.root, "a.txt"))
			case:
				static.serve_dir(res, "/static", s.root, req.url.raw)
			}
		},
	}
	ts := server_start(t, h)
	defer server_stop(ts)

	resp := roundtrip(ts, "GET /static/escape.txt HTTP/1.1\r\nHost: x\r\n\r\n")
	testing.expectf(t, status_of(resp) == 404 && !strings.contains(resp, "topsecret"), "escape: %q", resp)

	resp = roundtrip(ts, "GET /static/inside.txt HTTP/1.1\r\nHost: x\r\n\r\n")
	testing.expectf(t, status_of(resp) == 200 && strings.has_suffix(resp, "hello file"), "inside: %q", resp)

	// 404 from respond_file drops the Content-Type derived from the path.
	resp = roundtrip(ts, "GET /missing HTTP/1.1\r\nHost: x\r\n\r\n")
	testing.expectf(t, status_of(resp) == 404 && !strings.contains(resp, "content-type"), "missing: %q", resp)

	// Caller-owned path cleared right after respond_file is still opened correctly (cloned).
	resp = roundtrip(ts, "GET /scribble HTTP/1.1\r\nHost: x\r\n\r\n")
	testing.expectf(t, status_of(resp) == 200 && strings.has_suffix(resp, "hello file"), "scribble: %q", resp)

	// Conditional If-None-Match / If-Modified-Since only yields 304 for GET/HEAD.
	resp = roundtrip(ts, "GET /secret HTTP/1.1\r\nHost: x\r\n\r\n")
	etag := stage1_header_val(resp, "etag")
	last_mod := stage1_header_val(resp, "last-modified")
	testing.expectf(t, len(etag) > 2 && len(last_mod) > 0, "etag=%q lm=%q", etag, last_mod)

	resp = roundtrip(ts, fmt.tprintf("POST /secret HTTP/1.1\r\nHost: x\r\nIf-None-Match: %s\r\nContent-Length: 0\r\n\r\n", etag))
	testing.expectf(t, status_of(resp) == 200 && strings.has_suffix(resp, "hello file"), "post inm: %q", resp)
	resp = roundtrip(ts, fmt.tprintf("POST /secret HTTP/1.1\r\nHost: x\r\nIf-Modified-Since: %s\r\nContent-Length: 0\r\n\r\n", last_mod))
	testing.expectf(t, status_of(resp) == 200 && strings.has_suffix(resp, "hello file"), "post ims: %q", resp)
	resp = roundtrip(ts, fmt.tprintf("GET /secret HTTP/1.1\r\nHost: x\r\nIf-None-Match: %s\r\n\r\n", etag))
	testing.expectf(t, status_of(resp) == 304 && !strings.contains(resp, "hello file"), "get inm: %q", resp)
	resp = roundtrip(ts, fmt.tprintf("HEAD /secret HTTP/1.1\r\nHost: x\r\nIf-None-Match: %s\r\n\r\n", etag))
	testing.expectf(t, status_of(resp) == 304 && !strings.contains(resp, "hello file"), "head inm: %q", resp)
}

// --- compress.odin edge cases ---

@(test)
stage1_compress_edge_cases :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	q: Quarantine
	context.allocator = quarantine_allocator(&q)

	text := strings.repeat("compress me please! ", 200, context.temp_allocator)
	Ctx :: struct { text: string }
	ctx := Ctx{text}
	inner := server.Handler{
		user_data = &ctx,
		handle = proc(h: ^server.Handler, req: ^server.Request, res: ^server.Response) {
			body_text := (^Ctx)(h.user_data).text
			switch req.url.path {
			case "/206":
				res.status = .Partial_Content
				http.headers_set_content_type(&res.headers, "text/plain")
				server.body_set(res, body_text)
				server.respond(res)
			case "/no-transform":
				http.headers_set(&res.headers, "cache-control", "no-cache, no-transform")
				server.respond_plain(res, body_text)
			case "/strong-etag":
				http.headers_set(&res.headers, "etag", "\"strong\"")
				server.respond_plain(res, body_text)
			case "/weak-etag":
				http.headers_set(&res.headers, "etag", "W/\"weak\"")
				server.respond_plain(res, body_text)
			}
		},
	}
	ts := server_start(t, middleware.compress(&inner))
	defer server_stop(ts)

	for path in ([]string{"/206", "/no-transform", "/strong-etag"}) {
		resp := roundtrip(ts, fmt.tprintf("GET %s HTTP/1.1\r\nHost: x\r\nAccept-Encoding: gzip\r\n\r\n", path))
		testing.expectf(t, !strings.contains(resp, "content-encoding") && strings.has_suffix(resp, text), "%s: %q", path, resp[:min(300, len(resp))])
	}
	resp := roundtrip(ts, "GET /weak-etag HTTP/1.1\r\nHost: x\r\nAccept-Encoding: gzip\r\n\r\n")
	testing.expectf(t, strings.contains(resp, "content-encoding: gzip"), "weak etag: %q", resp[:min(300, len(resp))])
}

// --- multipart.odin edge cases ---

@(private="file")
stage1_mp_request :: proc(content_type: string) -> (req: server.Request) {
	server.request_init(&req, context.temp_allocator)
	http.headers_set(&req.headers, "content-type", content_type)
	return
}

@(private="file")
stage1_mp_part :: proc(headers, data: string) -> string {
	b := strings.builder_make(context.temp_allocator)
	strings.write_string(&b, "--Stage1Boundary\r\n")
	strings.write_string(&b, headers)
	strings.write_string(&b, "\r\n")
	strings.write_string(&b, data)
	strings.write_string(&b, "\r\n")
	return strings.to_string(b)
}

@(test)
stage1_multipart_fixes :: proc(t: ^testing.T) {
	// Boundary-prefix bytes in part content are content, not a malformed delimiter.
	req := stage1_mp_request("multipart/form-data; boundary=Stage1Boundary")
	data := "before\r\n--Stage1BoundaryXafter\r\n--Stage1Boundary-extra\r\n--Stage1Boundarymid\r\n--Stage1Boundary-\r\n--Stage1Boundary\r"
	body := strings.concatenate({
		stage1_mp_part("Content-Disposition: form-data; name=\"a\"\r\n", data),
		"--Stage1Boundary--\r\n",
	}, context.temp_allocator)
	fields, perr := multipart.multipart_parse(&req, body, allocator = context.temp_allocator)
	testing.expectf(t, perr == nil && len(fields) == 1, "err=%v len=%v", perr, len(fields))
	if len(fields) == 1 {
		testing.expect_value(t, fields[0].name, "a")
		testing.expect_value(t, fields[0].data, data)
	}

	// Quoted-pair unescaping and RFC 5987 filename*.
	req2 := stage1_mp_request("multipart/form-data; boundary=Stage1Boundary")
	body2 := strings.concatenate({
		"--Stage1Boundary\r\nContent-Disposition: form-data; name=\"a\\\"b\"; filename=\"c\\\\d.txt\"\r\n\r\none\r\n",
		"--Stage1Boundary\r\nContent-Disposition: form-data; name=\"f\"; filename=\"fallback.txt\"; filename*=UTF-8''%E2%82%AC%20rates.txt\r\n\r\ntwo\r\n",
		"--Stage1Boundary--\r\n",
	}, context.temp_allocator)
	fields2, err2 := multipart.multipart_parse(&req2, body2, allocator = context.temp_allocator)
	testing.expectf(t, err2 == nil && len(fields2) == 2, "err=%v len=%v", err2, len(fields2))
	if len(fields2) == 2 {
		testing.expect_value(t, fields2[0].name, "a\"b")
		testing.expect_value(t, fields2[0].filename, "c\\d.txt")
		testing.expect_value(t, fields2[0].data, "one")
		testing.expect_value(t, fields2[1].filename, "\u20AC rates.txt")
		testing.expect_value(t, fields2[1].data, "two")
	}

	// Parser-internal allocations and partial results are freed on error with a non-arena allocator.
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, runtime.heap_allocator())
	defer mem.tracking_allocator_destroy(&track)
	req3 := stage1_mp_request("multipart/form-data; boundary=Stage1Boundary")
	bad := strings.concatenate({
		stage1_mp_part("Content-Disposition: form-data; name=\"ok\"\r\n", "value"),
		"--Stage1Boundary\r\nContent-Disposition: attachment; name=\"bad\"\r\n\r\nx\r\n",
		"--Stage1Boundary--\r\n",
	}, context.temp_allocator)
	_, berr := multipart.multipart_parse(&req3, bad, allocator = mem.tracking_allocator(&track))
	testing.expect(t, berr != nil)
	testing.expectf(t, len(track.allocation_map) == 0, "leaked %v allocations on error", len(track.allocation_map))
}
