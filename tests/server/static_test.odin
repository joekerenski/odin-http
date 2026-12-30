package tests_server

import "base:runtime"

import "core:fmt"
import "core:os"
import "core:path/filepath"
import "core:strings"
import "core:sync"
import "core:testing"

import http "../.."
import server "../../server"
import static "../../static"

// A directory tree shared by the static file tests:
//   <root>/secret.txt          outside the served dir
//   <root>/www/a.txt           "hello file"
//   <root>/www/empty.txt       0 bytes
//   <root>/www/big.bin         20 MiB pattern
//   <root>/www/sub/index.html
//   <root>/www/noindex/x.txt
//   <root>/www/fifo            (POSIX only)
@(private="file")
static_root: string
@(private="file")
static_once: sync.Once

BIG_SIZE :: 20 << 20

@(private="file")
static_setup :: proc() {
	sync.once_do(&static_once, proc() {
		// Lives for the whole test run, so keep it out of the per-test tracking allocator.
		context.allocator = runtime.heap_allocator()
		tmp, _ := os.temp_directory(context.allocator)
		root, err := os.make_directory_temp(tmp, "odin-http-static-*", context.allocator)
		assert(err == nil)
		static_root = root

		join :: proc(parts: ..string) -> string {
			p, _ := filepath.join(parts, context.allocator)
			return p
		}
		www := join(root, "www")
		os.make_directory(www)
		os.make_directory(join(www, "sub"))
		os.make_directory(join(www, "noindex"))
		_ = os.write_entire_file(join(root, "secret.txt"), transmute([]byte)string("secret"))
		_ = os.write_entire_file(join(www, "a.txt"), transmute([]byte)string("hello file"))
		_ = os.write_entire_file(join(www, "empty.txt"), []byte{})
		_ = os.write_entire_file(join(www, "sub", "index.html"), transmute([]byte)string("<p>index</p>"))
		_ = os.write_entire_file(join(www, "noindex", "x.txt"), transmute([]byte)string("x"))
		big := make([]byte, BIG_SIZE)
		for &b, i in big { b = byte(i % 251) }
		_ = os.write_entire_file(join(www, "big.bin"), big)
		delete(big)
		when ODIN_OS != .Windows {
			make_fifo(join(www, "fifo"))
		}
	})
}

@(fini, private="file")
static_cleanup :: proc "contextless" () {
	if static_root == "" { return }
	context = runtime.default_context()
	_ = os.remove_all(static_root)
}

static_handler :: proc() -> server.Handler {
	static_setup()
	return server.handler(proc(req: ^server.Request, res: ^server.Response) {
		www, _ := filepath.join({static_root, "www"}, context.temp_allocator)
		static.serve_dir(res, "/static", www, req.url.raw)
	})
}

@(test)
static_files :: proc(t: ^testing.T) {
	ts := server_start(t, static_handler())
	defer server_stop(ts)

	resp := roundtrip(ts, "GET /static/a.txt HTTP/1.1\r\nHost: x\r\n\r\n")
	testing.expectf(t, status_of(resp) == 200 && strings.has_suffix(resp, "\r\n\r\nhello file"), "got %q", resp)
	testing.expectf(t, strings.contains(resp, "content-type: text/plain; charset=utf-8") && strings.contains(resp, "content-length: 10"), "got %q", resp)

	resp = roundtrip(ts, "GET /static/empty.txt HTTP/1.1\r\nHost: x\r\n\r\nGET /static/a.txt HTTP/1.1\r\nHost: x\r\n\r\n")
	testing.expectf(t, count_responses(resp) == 2 && strings.contains(resp, "content-length: 0"), "got %q", resp)

	resp = roundtrip(ts, "HEAD /static/a.txt HTTP/1.1\r\nHost: x\r\n\r\nGET /static/a.txt HTTP/1.1\r\nHost: x\r\n\r\n")
	testing.expectf(t, count_responses(resp) == 2 && strings.count(resp, "hello file") == 1, "got %q", resp)

	resp = roundtrip(ts, "GET /static/sub/ HTTP/1.1\r\nHost: x\r\n\r\n")
	testing.expectf(t, status_of(resp) == 200 && strings.has_suffix(resp, "<p>index</p>"), "got %q", resp)

	// A directory with an index redirects to its slash form.
	resp = roundtrip(ts, "GET /static/sub HTTP/1.1\r\nHost: x\r\n\r\n")
	testing.expectf(t, status_of(resp) == 301 && strings.contains(resp, "location: /static/sub/"), "sub: got %q", resp)

	for path in ([]string{"/static/noindex/", "/static/nope.txt", "/static/fifo"}) {
		resp = roundtrip(ts, fmt.tprintf("GET %s HTTP/1.1\r\nHost: x\r\n\r\n", path))
		testing.expectf(t, status_of(resp) == 404, "%s: got %q", path, resp)
	}
}

@(test)
static_traversal :: proc(t: ^testing.T) {
	ts := server_start(t, static_handler())
	defer server_stop(ts)

	for path in ([]string{
		"/static/../secret.txt",
		"/static../secret.txt",
		"/static/%2e%2e/secret.txt",
		"/static/..%2fsecret.txt",
		"/static/sub/../../secret.txt",
		"/static/a.txt%00.html",
	}) {
		resp := roundtrip(ts, fmt.tprintf("GET %s HTTP/1.1\r\nHost: x\r\n\r\n", path))
		testing.expectf(t, !strings.contains(resp, "secret") && (status_of(resp) == 404 || status_of(resp) == 400), "%s: got %q", path, resp)
	}
}

@(test)
static_ranges :: proc(t: ^testing.T) {
	ts := server_start(t, static_handler())
	defer server_stop(ts)

	resp := roundtrip(ts, "GET /static/a.txt HTTP/1.1\r\nHost: x\r\nRange: bytes=0-4\r\n\r\n")
	testing.expectf(t, status_of(resp) == 206 && strings.has_suffix(resp, "\r\n\r\nhello") && strings.contains(resp, "content-range: bytes 0-4/10"), "got %q", resp)

	resp = roundtrip(ts, "GET /static/a.txt HTTP/1.1\r\nHost: x\r\nRange: bytes=-4\r\n\r\n")
	testing.expectf(t, status_of(resp) == 206 && strings.has_suffix(resp, "\r\n\r\nfile"), "got %q", resp)

	resp = roundtrip(ts, "GET /static/a.txt HTTP/1.1\r\nHost: x\r\nRange: bytes=50-\r\n\r\n")
	testing.expectf(t, status_of(resp) == 416 && strings.contains(resp, "content-range: bytes */10"), "got %q", resp)

	// Multiple ranges are not supported: the full file.
	resp = roundtrip(ts, "GET /static/a.txt HTTP/1.1\r\nHost: x\r\nRange: bytes=0-1,3-4\r\n\r\n")
	testing.expectf(t, status_of(resp) == 200 && strings.has_suffix(resp, "hello file"), "got %q", resp)
}

@(test)
static_big_file_streams :: proc(t: ^testing.T) {
	ts := server_start(t, static_handler())
	defer server_stop(ts)

	// Pipelined: the big body must be framed exactly so the second response follows it.
	resp := roundtrip(ts, "GET /static/big.bin HTTP/1.1\r\nHost: x\r\n\r\nGET /static/a.txt HTTP/1.1\r\nHost: x\r\n\r\n", allocator = context.allocator)
	defer delete(resp)

	head_end := strings.index(resp, "\r\n\r\n")
	testing.expect(t, head_end > 0 && status_of(resp) == 200)
	if head_end < 0 { return }
	body := resp[head_end + 4:]
	testing.expectf(t, len(body) >= BIG_SIZE, "short body: %d", len(body))
	if len(body) < BIG_SIZE { return }
	ok := true
	for i in 0 ..< BIG_SIZE {
		if body[i] != byte(i % 251) { ok = false; break }
	}
	testing.expect(t, ok, "big file content corrupted")
	testing.expectf(t, strings.has_suffix(body[BIG_SIZE:], "hello file"), "second response: %q", body[BIG_SIZE:][:min(200, len(body) - BIG_SIZE)])
}

@(test)
static_file_preserves_content_type :: proc(t: ^testing.T) {
	static_setup()
	h := server.handler(proc(req: ^server.Request, res: ^server.Response) {
		path, _ := filepath.join({static_root, "www", "a.txt"}, context.temp_allocator)
		http.headers_set(&res.headers, "Content-Type", "application/x-custom")
		if req.url.path == "/override" {
			static.serve_file(res, path, http.Mime_Type.Json)
		} else {
			static.serve_file(res, path)
		}
	})
	ts := server_start(t, h)
	defer server_stop(ts)

	resp := roundtrip(ts, "GET /keep HTTP/1.1\r\nHost: x\r\n\r\n")
	testing.expectf(t, status_of(resp) == 200 && strings.contains(resp, "content-type: application/x-custom"), "got %q", resp)

	resp = roundtrip(ts, "GET /override HTTP/1.1\r\nHost: x\r\n\r\n")
	testing.expectf(t, status_of(resp) == 200 && strings.contains(resp, "content-type: application/json"), "got %q", resp)
}

@(private="file")
header_val :: proc(resp: string, name: string) -> string {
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
static_conditional_requests :: proc(t: ^testing.T) {
	ts := server_start(t, static_handler())
	defer server_stop(ts)

	// 1. Initial GET returns ETag and Last-Modified.
	resp := roundtrip(ts, "GET /static/a.txt HTTP/1.1\r\nHost: x\r\n\r\n")
	testing.expect_value(t, status_of(resp), 200)
	etag := header_val(resp, "etag")
	last_mod := header_val(resp, "last-modified")
	testing.expectf(t, len(etag) > 2 && etag[0] == '"' && etag[len(etag) - 1] == '"', "bad etag %q", etag)
	testing.expectf(t, len(last_mod) > 0 && strings.has_suffix(last_mod, " GMT"), "bad last-modified %q", last_mod)

	// 2. If-None-Match exact, weak, wildcard, and keep-alive after 304.
	r304 := roundtrip(ts, fmt.tprintf("GET /static/a.txt HTTP/1.1\r\nHost: x\r\nIf-None-Match: %s\r\n\r\nGET /static/a.txt HTTP/1.1\r\nHost: x\r\n\r\n", etag))
	testing.expectf(t, count_responses(r304) == 2 && status_of(r304) == 304 && strings.has_suffix(r304, "hello file"), "inm exact: %q", r304)

	r304_weak := roundtrip(ts, fmt.tprintf("GET /static/a.txt HTTP/1.1\r\nHost: x\r\nIf-None-Match: \"other\", W/%s\r\n\r\n", etag))
	testing.expectf(t, status_of(r304_weak) == 304 && !strings.contains(r304_weak, "hello file") && !strings.contains(r304_weak, "content-length"), "inm weak: %q", r304_weak)

	r304_star := roundtrip(ts, "GET /static/a.txt HTTP/1.1\r\nHost: x\r\nIf-None-Match: *\r\n\r\n")
	testing.expect_value(t, status_of(r304_star), 304)

	// Mismatched If-None-Match returns 200 even if If-Modified-Since would match (RFC 9110 13.1.3).
	r200_prec := roundtrip(ts, fmt.tprintf("GET /static/a.txt HTTP/1.1\r\nHost: x\r\nIf-None-Match: \"nope\"\r\nIf-Modified-Since: %s\r\n\r\n", last_mod))
	testing.expectf(t, status_of(r200_prec) == 200 && strings.has_suffix(r200_prec, "hello file"), "inm precedence: %q", r200_prec)

	// 3. If-Modified-Since matching returns 304; older date returns 200.
	r304_ims := roundtrip(ts, fmt.tprintf("GET /static/a.txt HTTP/1.1\r\nHost: x\r\nIf-Modified-Since: %s\r\n\r\n", last_mod))
	testing.expectf(t, status_of(r304_ims) == 304 && !strings.contains(r304_ims, "hello file"), "ims match: %q", r304_ims)

	r200_old := roundtrip(ts, "GET /static/a.txt HTTP/1.1\r\nHost: x\r\nIf-Modified-Since: Mon, 01 Jan 2001 00:00:00 GMT\r\n\r\n")
	testing.expectf(t, status_of(r200_old) == 200 && strings.has_suffix(r200_old, "hello file"), "ims old: %q", r200_old)

	// 4. If-Range: strong ETag or matching date -> 206; weak ETag or mismatch -> full 200.
	r206_etag := roundtrip(ts, fmt.tprintf("GET /static/a.txt HTTP/1.1\r\nHost: x\r\nRange: bytes=0-4\r\nIf-Range: %s\r\n\r\n", etag))
	testing.expectf(t, status_of(r206_etag) == 206 && strings.has_suffix(r206_etag, "\r\n\r\nhello"), "if-range etag: %q", r206_etag)

	r206_date := roundtrip(ts, fmt.tprintf("GET /static/a.txt HTTP/1.1\r\nHost: x\r\nRange: bytes=0-4\r\nIf-Range: %s\r\n\r\n", last_mod))
	testing.expectf(t, status_of(r206_date) == 206 && strings.has_suffix(r206_date, "\r\n\r\nhello"), "if-range date: %q", r206_date)

	r200_weak_ir := roundtrip(ts, fmt.tprintf("GET /static/a.txt HTTP/1.1\r\nHost: x\r\nRange: bytes=0-4\r\nIf-Range: W/%s\r\n\r\n", etag))
	testing.expectf(t, status_of(r200_weak_ir) == 200 && strings.has_suffix(r200_weak_ir, "\r\n\r\nhello file"), "if-range weak: %q", r200_weak_ir)

	r200_mismatch_ir := roundtrip(ts, "GET /static/a.txt HTTP/1.1\r\nHost: x\r\nRange: bytes=0-4\r\nIf-Range: \"stale\"\r\n\r\n")
	testing.expectf(t, status_of(r200_mismatch_ir) == 200 && strings.has_suffix(r200_mismatch_ir, "\r\n\r\nhello file"), "if-range stale: %q", r200_mismatch_ir)
}
