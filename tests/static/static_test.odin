package tests_static

import "base:runtime"

import "core:fmt"
import "core:mem"
import "core:os"
import "core:path/filepath"
import "core:strings"
import "core:sync"
import "core:testing"

import http "../.."
import server "../../server"
import static "../../static"

// A directory tree shared by all tests:
//   <root>/secret.txt              outside the served dir
//   <root>/outside/index.html      outside directory
//   <root>/www/index.html
//   <root>/www/a.txt               "hello file"
//   <root>/www/empty.txt           0 bytes
//   <root>/www/big.bin             2 MiB pattern
//   <root>/www/sub/index.html
//   <root>/www/noindex/x.txt
//   <root>/www/alt/home.html
//   <root>/www/escape.txt          -> ../secret.txt (escaping symlink)
//   <root>/www/inside.txt          -> a.txt (contained symlink)
//   <root>/www/linkdir             -> sub (contained directory symlink)
//   <root>/www/outdir              -> ../outside (escaping directory symlink)
//   <root>/www/leak.txt            "safe public"
//   <root>/www/leak.txt.br         -> ../secret.txt (escaping precompressed sibling)
//   <root>/www/fifo                (POSIX only)
@(private="file")
static_root: string
@(private="file")
static_once: sync.Once

BIG_SIZE :: 2 << 20

@(private="file")
static_setup :: proc() {
	sync.once_do(&static_once, proc() {
		context.allocator = runtime.heap_allocator()
		tmp, _ := os.temp_directory(context.allocator)
		root, err := os.make_directory_temp(tmp, "odin-http-static-pkg-*", context.allocator)
		assert(err == nil)
		static_root = root

		join :: proc(parts: ..string) -> string {
			p, _ := filepath.join(parts, context.allocator)
			return p
		}
		write :: proc(path, data: string) {
			_ = os.write_entire_file(path, transmute([]byte)data)
		}

		www := join(root, "www")
		_ = os.make_directory(www)
		_ = os.make_directory(join(www, "sub"))
		_ = os.make_directory(join(www, "noindex"))
		_ = os.make_directory(join(www, "alt"))
		_ = os.make_directory(join(root, "outside"))

		write(join(root, "secret.txt"), "secret")
		write(join(root, "outside", "index.html"), "<p>outside</p>")
		write(join(www, "index.html"), "<p>root index</p>")
		write(join(www, "a.txt"), "hello file")
		write(join(www, "empty.txt"), "")
		write(join(www, "sub", "index.html"), "<p>index</p>")
		write(join(www, "noindex", "x.txt"), "x")
		write(join(www, "alt", "home.html"), "alt index")
		write(join(www, "page.html"), "uncompressed page")
		write(join(www, "page.html.br"), "brotli-bytes")
		write(join(www, "page.html.gz"), "gzip-bytes")
		write(join(www, "onlygz.html"), "plain only gz")
		write(join(www, "onlygz.html.gz"), "gz only")
		write(join(www, "onlybr.html"), "plain only br")
		write(join(www, "onlybr.html.br"), "br only")
		write(join(www, "plain.html"), "plain text no siblings")
		write(join(www, "leak.txt"), "safe public")

		big := make([]byte, BIG_SIZE)
		for &b, i in big { b = byte(i % 251) }
		_ = os.write_entire_file(join(www, "big.bin"), big)
		delete(big)

		_ = os.symlink("../secret.txt", join(www, "escape.txt"))
		_ = os.symlink("a.txt", join(www, "inside.txt"))
		_ = os.symlink("sub", join(www, "linkdir"))
		_ = os.symlink("../outside", join(www, "outdir"))
		_ = os.symlink("../secret.txt", join(www, "leak.txt.br"))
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

@(private="file")
static_www :: proc() -> string {
	static_setup()
	p, _ := filepath.join({static_root, "www"}, context.temp_allocator)
	return p
}

@(private="file")
start_static :: proc(t: ^testing.T, opts := static.Default_Opts) -> (ts: ^Test_Server, h: ^server.Handler) {
	www := static_www()
	h = new(server.Handler)
	h^ = static.dir_handler("/static", www, opts, runtime.heap_allocator())
	ts = server_start(t, h^)
	return
}

@(private="file")
stop_static :: proc(ts: ^Test_Server, h: ^server.Handler) {
	server_stop(ts)
	static.dir_handler_destroy(h)
	free(h)
}

@(test)
static_files_and_dirs :: proc(t: ^testing.T) {
	opts := static.Default_Opts
	opts.cache_control = "public, max-age=60"
	ts, h := start_static(t, opts)
	defer stop_static(ts, h)

	resp := roundtrip(ts, "GET /static/a.txt HTTP/1.1\r\nHost: x\r\n\r\n")
	testing.expectf(t, status_of(resp) == 200 && body_of(resp) == "hello file", "got %q", resp)
	testing.expect_value(t, header_val(resp, "content-type"), "text/plain; charset=utf-8")
	testing.expect_value(t, header_val(resp, "content-length"), "10")
	testing.expect_value(t, header_val(resp, "accept-ranges"), "bytes")
	testing.expect_value(t, header_val(resp, "x-content-type-options"), "nosniff")
	testing.expect_value(t, header_val(resp, "cache-control"), "public, max-age=60")

	resp = roundtrip(ts, "GET /static/empty.txt HTTP/1.1\r\nHost: x\r\n\r\nGET /static/a.txt HTTP/1.1\r\nHost: x\r\n\r\n")
	testing.expectf(t, count_responses(resp) == 2 && strings.contains(resp, "content-length: 0") && strings.has_suffix(resp, "hello file"), "got %q", resp)

	resp = roundtrip(ts, "HEAD /static/a.txt HTTP/1.1\r\nHost: x\r\n\r\nGET /static/a.txt HTTP/1.1\r\nHost: x\r\n\r\n")
	testing.expectf(t, count_responses(resp) == 2 && strings.count(resp, "hello file") == 1, "got %q", resp)

	for path in ([]string{"/static/sub/", "/static/"}) {
		resp = roundtrip(ts, fmt.tprintf("GET %s HTTP/1.1\r\nHost: x\r\n\r\n", path))
		testing.expectf(t, status_of(resp) == 200 && strings.contains(body_of(resp), "index"), "%s: got %q", path, resp)
	}

	// The base path itself is a directory too: redirect to the slash form.
	resp = roundtrip(ts, "GET /static HTTP/1.1\r\nHost: x\r\n\r\n")
	testing.expectf(t, status_of(resp) == 301 && header_val(resp, "location") == "/static/", "base redirect: %q", resp)

	for path in ([]string{"/static/noindex/", "/static/noindex", "/static/nope.txt", "/static/missing.html"}) {
		resp = roundtrip(ts, fmt.tprintf("GET %s HTTP/1.1\r\nHost: x\r\n\r\n", path))
		testing.expectf(t, status_of(resp) == 404 && header_val(resp, "content-type") == "", "%s: got %q", path, resp)
	}
	when ODIN_OS != .Windows {
		resp = roundtrip(ts, "GET /static/fifo HTTP/1.1\r\nHost: x\r\n\r\n")
		testing.expectf(t, status_of(resp) == 404 && header_val(resp, "content-type") == "", "fifo: %q", resp)
	}

	// Trailing-slash redirect for a directory with an index, keeping the query.
	resp = roundtrip(ts, "GET /static/sub HTTP/1.1\r\nHost: x\r\n\r\n")
	testing.expectf(t, status_of(resp) == 301 && header_val(resp, "location") == "/static/sub/", "redirect: %q", resp)
	testing.expectf(t, header_val(resp, "content-type") == "" && body_of(resp) == "", "redirect body: %q", resp)

	resp = roundtrip(ts, "GET /static/sub?x=1 HTTP/1.1\r\nHost: x\r\n\r\n")
	testing.expectf(t, status_of(resp) == 301 && header_val(resp, "location") == "/static/sub/?x=1", "redirect query: %q", resp)
}

@(test)
static_symlinks_and_traversal :: proc(t: ^testing.T) {
	ts, h := start_static(t)
	defer stop_static(ts, h)

	resp := roundtrip(ts, "GET /static/inside.txt HTTP/1.1\r\nHost: x\r\n\r\n")
	testing.expectf(t, status_of(resp) == 200 && body_of(resp) == "hello file", "inside symlink: %q", resp)

	resp = roundtrip(ts, "GET /static/linkdir/ HTTP/1.1\r\nHost: x\r\n\r\n")
	testing.expectf(t, status_of(resp) == 200 && body_of(resp) == "<p>index</p>", "inside dir symlink: %q", resp)

	for path in ([]string{"/static/escape.txt", "/static/outdir/index.html", "/static/outdir/", "/static/outdir"}) {
		resp = roundtrip(ts, fmt.tprintf("GET %s HTTP/1.1\r\nHost: x\r\n\r\n", path))
		testing.expectf(t, status_of(resp) == 404 && !strings.contains(resp, "secret") && !strings.contains(resp, "outside"), "%s: got %q", path, resp)
	}

	for path in ([]string{
		"/static/../secret.txt",
		"/static../secret.txt",
		"/static/%2e%2e/secret.txt",
		"/static/..%2fsecret.txt",
		"/static/sub/../../secret.txt",
		"/static/a.txt%00.html",
		"/static/%5c..%5csecret.txt",
	}) {
		resp = roundtrip(ts, fmt.tprintf("GET %s HTTP/1.1\r\nHost: x\r\n\r\n", path))
		testing.expectf(t, status_of(resp) == 404 && !strings.contains(resp, "secret") && header_val(resp, "content-type") == "", "%s: got %q", path, resp)
	}

	www := static_www()
	path, ok := static.dir_resolve("/static", www, "/static/a.txt")
	testing.expectf(t, ok && strings.has_suffix(path, "/a.txt"), "resolve file: %q %v", path, ok)
	path, ok = static.dir_resolve("/static", www, "/static/sub/")
	testing.expectf(t, ok && strings.has_suffix(path, "/sub/index.html"), "resolve index: %q %v", path, ok)
	_, ok = static.dir_resolve("/static", www, "/static/escape.txt")
	testing.expect(t, !ok, "escaping symlink resolved")
	_, ok = static.dir_resolve("/static", www, "/static/outdir/index.html")
	testing.expect(t, !ok, "escaping dir symlink resolved")
	_, ok = static.dir_resolve("/static", www, "/static/../secret.txt")
	testing.expect(t, !ok, "traversal resolved")
	_, ok = static.dir_resolve("/static", www, "/static/inside.txt")
	testing.expect(t, ok, "contained symlink rejected")

	// Explicitly allowing external symlinks opts out of the realpath containment check.
	path, ok = static.dir_resolve("/static", www, "/static/escape.txt", follow_external_symlinks = true)
	testing.expectf(t, ok && strings.has_suffix(path, "/escape.txt"), "follow external: %q %v", path, ok)
}

@(test)
static_file_direct :: proc(t: ^testing.T) {
	Serve :: struct {
		root: string,
	}
	www := static_www()
	srv := new(Serve, context.temp_allocator)
	srv.root = www
	h := server.Handler{
		user_data = srv,
		handle = proc(h: ^server.Handler, req: ^server.Request, res: ^server.Response) {
			s := (^Serve)(h.user_data)
			join :: proc(root, name: string) -> string {
				p, _ := filepath.join({root, name}, context.temp_allocator)
				return p
			}
			switch req.url.path {
			case "/missing":
				static.serve_file(res, join(s.root, "missing.html"))
			case "/nul":
				static.serve_file(res, join(s.root, "a.txt\x00.html"))
			case "/scribble":
				buf: [512]byte
				full := join(s.root, "a.txt")
				n := copy(buf[:], full)
				static.serve_file(res, string(buf[:n]))
				for &b in buf { b = 'X' }
			case "/keep":
				http.headers_set_content_type(&res.headers, "application/x-custom")
				static.serve_file(res, join(s.root, "a.txt"))
			case "/override":
				static.serve_file(res, join(s.root, "a.txt"), http.Mime_Type.Json)
			}
		},
	}
	ts := server_start(t, h)
	defer server_stop(ts)

	resp := roundtrip(ts, "GET /missing HTTP/1.1\r\nHost: x\r\n\r\n")
	testing.expectf(t, status_of(resp) == 404 && header_val(resp, "content-type") == "", "missing: %q", resp)

	resp = roundtrip(ts, "GET /nul HTTP/1.1\r\nHost: x\r\n\r\n")
	testing.expectf(t, status_of(resp) == 404 && header_val(resp, "content-type") == "", "nul: %q", resp)

	resp = roundtrip(ts, "GET /scribble HTTP/1.1\r\nHost: x\r\n\r\n")
	testing.expectf(t, status_of(resp) == 200 && body_of(resp) == "hello file", "scribble: %q", resp)

	resp = roundtrip(ts, "GET /keep HTTP/1.1\r\nHost: x\r\n\r\n")
	testing.expectf(t, status_of(resp) == 200 && header_val(resp, "content-type") == "application/x-custom", "keep: %q", resp)

	resp = roundtrip(ts, "GET /override HTTP/1.1\r\nHost: x\r\n\r\n")
	testing.expectf(t, status_of(resp) == 200 && header_val(resp, "content-type") == "application/json", "override: %q", resp)
}

@(test)
static_big_file_streams :: proc(t: ^testing.T) {
	ts, h := start_static(t)
	defer stop_static(ts, h)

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
static_conditionals_and_ranges :: proc(t: ^testing.T) {
	ts, h := start_static(t)
	defer stop_static(ts, h)

	resp := roundtrip(ts, "GET /static/a.txt HTTP/1.1\r\nHost: x\r\n\r\n")
	testing.expect_value(t, status_of(resp), 200)
	etag := header_val(resp, "etag")
	last_mod := header_val(resp, "last-modified")
	testing.expectf(t, len(etag) > 2 && etag[0] == '"' && etag[len(etag) - 1] == '"', "bad etag %q", etag)
	testing.expectf(t, len(last_mod) > 0 && strings.has_suffix(last_mod, " GMT"), "bad last-modified %q", last_mod)

	r304 := roundtrip(ts, fmt.tprintf("GET /static/a.txt HTTP/1.1\r\nHost: x\r\nIf-None-Match: %s\r\n\r\nGET /static/a.txt HTTP/1.1\r\nHost: x\r\n\r\n", etag))
	testing.expectf(t, count_responses(r304) == 2 && status_of(r304) == 304 && strings.has_suffix(r304, "hello file"), "inm exact: %q", r304)

	r304_weak := roundtrip(ts, fmt.tprintf("GET /static/a.txt HTTP/1.1\r\nHost: x\r\nIf-None-Match: \"other\", W/%s\r\n\r\n", etag))
	testing.expectf(t, status_of(r304_weak) == 304 && !strings.contains(r304_weak, "hello file") && !strings.contains(r304_weak, "content-length"), "inm weak: %q", r304_weak)

	r304_star := roundtrip(ts, "GET /static/a.txt HTTP/1.1\r\nHost: x\r\nIf-None-Match: *\r\n\r\n")
	testing.expect_value(t, status_of(r304_star), 304)

	// Mismatched If-None-Match wins over a matching If-Modified-Since (RFC 9110 13.1.3).
	r200_prec := roundtrip(ts, fmt.tprintf("GET /static/a.txt HTTP/1.1\r\nHost: x\r\nIf-None-Match: \"nope\"\r\nIf-Modified-Since: %s\r\n\r\n", last_mod))
	testing.expectf(t, status_of(r200_prec) == 200 && strings.has_suffix(r200_prec, "hello file"), "inm precedence: %q", r200_prec)

	r304_ims := roundtrip(ts, fmt.tprintf("GET /static/a.txt HTTP/1.1\r\nHost: x\r\nIf-Modified-Since: %s\r\n\r\n", last_mod))
	testing.expectf(t, status_of(r304_ims) == 304 && !strings.contains(r304_ims, "hello file"), "ims match: %q", r304_ims)

	r200_old := roundtrip(ts, "GET /static/a.txt HTTP/1.1\r\nHost: x\r\nIf-Modified-Since: Mon, 01 Jan 2001 00:00:00 GMT\r\n\r\n")
	testing.expectf(t, status_of(r200_old) == 200 && strings.has_suffix(r200_old, "hello file"), "ims old: %q", r200_old)

	// Conditional handling only applies to GET and HEAD.
	for hdr in ([]string{
		fmt.tprintf("If-None-Match: %s", etag),
		fmt.tprintf("If-Modified-Since: %s", last_mod),
	}) {
		resp = roundtrip(ts, fmt.tprintf("POST /static/a.txt HTTP/1.1\r\nHost: x\r\n%s\r\nContent-Length: 0\r\n\r\n", hdr))
		testing.expectf(t, status_of(resp) == 200 && body_of(resp) == "hello file", "post %s: %q", hdr, resp)
	}
	resp = roundtrip(ts, fmt.tprintf("HEAD /static/a.txt HTTP/1.1\r\nHost: x\r\nIf-None-Match: %s\r\n\r\n", etag))
	testing.expectf(t, status_of(resp) == 304 && body_of(resp) == "", "head inm: %q", resp)

	// Ranges.
	resp = roundtrip(ts, "GET /static/a.txt HTTP/1.1\r\nHost: x\r\nRange: bytes=0-4\r\n\r\n")
	testing.expectf(t, status_of(resp) == 206 && strings.has_suffix(resp, "\r\n\r\nhello") && header_val(resp, "content-range") == "bytes 0-4/10", "range: %q", resp)

	resp = roundtrip(ts, "GET /static/a.txt HTTP/1.1\r\nHost: x\r\nRange: bytes=-4\r\n\r\n")
	testing.expectf(t, status_of(resp) == 206 && strings.has_suffix(resp, "\r\n\r\nfile"), "suffix range: %q", resp)

	resp = roundtrip(ts, "GET /static/a.txt HTTP/1.1\r\nHost: x\r\nRange: bytes=50-\r\n\r\n")
	testing.expectf(t, status_of(resp) == 416 && header_val(resp, "content-range") == "bytes */10", "unsatisfiable: %q", resp)

	resp = roundtrip(ts, "GET /static/a.txt HTTP/1.1\r\nHost: x\r\nRange: bytes=0-1,3-4\r\n\r\n")
	testing.expectf(t, status_of(resp) == 200 && strings.has_suffix(resp, "hello file"), "multi range: %q", resp)

	// If-Range.
	resp = roundtrip(ts, fmt.tprintf("GET /static/a.txt HTTP/1.1\r\nHost: x\r\nRange: bytes=0-4\r\nIf-Range: %s\r\n\r\n", etag))
	testing.expectf(t, status_of(resp) == 206 && strings.has_suffix(resp, "\r\n\r\nhello"), "if-range etag: %q", resp)
	resp = roundtrip(ts, fmt.tprintf("GET /static/a.txt HTTP/1.1\r\nHost: x\r\nRange: bytes=0-4\r\nIf-Range: %s\r\n\r\n", last_mod))
	testing.expectf(t, status_of(resp) == 206 && strings.has_suffix(resp, "\r\n\r\nhello"), "if-range date: %q", resp)
	resp = roundtrip(ts, fmt.tprintf("GET /static/a.txt HTTP/1.1\r\nHost: x\r\nRange: bytes=0-4\r\nIf-Range: W/%s\r\n\r\n", etag))
	testing.expectf(t, status_of(resp) == 200 && strings.has_suffix(resp, "\r\n\r\nhello file"), "if-range weak: %q", resp)
	resp = roundtrip(ts, "GET /static/a.txt HTTP/1.1\r\nHost: x\r\nRange: bytes=0-4\r\nIf-Range: \"stale\"\r\n\r\n")
	testing.expectf(t, status_of(resp) == 200 && strings.has_suffix(resp, "\r\n\r\nhello file"), "if-range stale: %q", resp)
}

@(private="file")
precompressed_get :: proc(ts: ^Test_Server, path, accept_encoding: string, extra_headers := "") -> string {
	return roundtrip(ts, fmt.tprintf("GET %s HTTP/1.1\r\nHost: x\r\nAccept-Encoding: %s\r\n%s\r\n", path, accept_encoding, extra_headers))
}

@(test)
static_precompressed :: proc(t: ^testing.T) {
	opts := static.Default_Opts
	opts.precompressed = true
	ts, h := start_static(t, opts)
	defer stop_static(ts, h)

	resp := roundtrip(ts, "GET /static/page.html HTTP/1.1\r\nHost: x\r\n\r\n")
	testing.expectf(t, status_of(resp) == 200 && body_of(resp) == "uncompressed page", "no ae: %q", resp)
	testing.expect(t, header_val(resp, "content-encoding") == "", "no ae encoding")
	testing.expect_value(t, header_val(resp, "vary"), "accept-encoding")
	plain_etag := header_val(resp, "etag")

	resp = precompressed_get(ts, "/static/page.html", "br")
	testing.expectf(t, status_of(resp) == 200 && body_of(resp) == "brotli-bytes", "br: %q", resp)
	testing.expect_value(t, header_val(resp, "content-encoding"), "br")
	testing.expect_value(t, header_val(resp, "content-type"), "text/html; charset=utf-8")
	testing.expect_value(t, header_val(resp, "vary"), "accept-encoding")
	br_etag := header_val(resp, "etag")
	testing.expectf(t, strings.has_suffix(br_etag, "-br\"") && br_etag != plain_etag, "br etag %q", br_etag)

	resp = precompressed_get(ts, "/static/page.html", "gzip")
	testing.expectf(t, status_of(resp) == 200 && body_of(resp) == "gzip-bytes", "gzip: %q", resp)
	testing.expect_value(t, header_val(resp, "content-encoding"), "gzip")
	gz_etag := header_val(resp, "etag")
	testing.expectf(t, strings.has_suffix(gz_etag, "-gz\"") && gz_etag != br_etag, "gz etag %q", gz_etag)

	resp = precompressed_get(ts, "/static/page.html", "gzip, br")
	testing.expectf(t, status_of(resp) == 200 && body_of(resp) == "brotli-bytes", "prefer br: %q", resp)

	resp = precompressed_get(ts, "/static/page.html", "br;q=0, gzip")
	testing.expectf(t, status_of(resp) == 200 && body_of(resp) == "gzip-bytes", "q=0 br: %q", resp)

	resp = precompressed_get(ts, "/static/page.html", "identity")
	testing.expectf(t, status_of(resp) == 200 && body_of(resp) == "uncompressed page", "identity: %q", resp)
	testing.expect(t, header_val(resp, "content-encoding") == "", "identity encoding")

	// Fallbacks when a sibling is missing.
	resp = precompressed_get(ts, "/static/onlygz.html", "gzip")
	testing.expectf(t, status_of(resp) == 200 && body_of(resp) == "gz only", "only gz: %q", resp)
	resp = precompressed_get(ts, "/static/onlygz.html", "br")
	testing.expectf(t, status_of(resp) == 200 && body_of(resp) == "plain only gz" && header_val(resp, "content-encoding") == "", "only gz br fallback: %q", resp)
	resp = precompressed_get(ts, "/static/onlygz.html", "br, gzip")
	testing.expectf(t, status_of(resp) == 200 && body_of(resp) == "gz only", "only gz gzip after br fallback: %q", resp)
	resp = precompressed_get(ts, "/static/onlybr.html", "gzip")
	testing.expectf(t, status_of(resp) == 200 && body_of(resp) == "plain only br" && header_val(resp, "content-encoding") == "", "only br gzip fallback: %q", resp)
	resp = precompressed_get(ts, "/static/plain.html", "br")
	testing.expectf(t, status_of(resp) == 200 && body_of(resp) == "plain text no siblings" && header_val(resp, "content-encoding") == "", "plain fallback: %q", resp)

	// Range requests use the uncompressed representation.
	resp = roundtrip(ts, "GET /static/page.html HTTP/1.1\r\nHost: x\r\nAccept-Encoding: br\r\nRange: bytes=0-3\r\n\r\n")
	testing.expectf(t, status_of(resp) == 206 && body_of(resp) == "unco" && header_val(resp, "content-encoding") == "" && header_val(resp, "content-range") == "bytes 0-3/17", "range precompressed: %q", resp)

	// Conditional requests compare the selected encoding's ETag.
	resp = roundtrip(ts, fmt.tprintf("GET /static/page.html HTTP/1.1\r\nHost: x\r\nAccept-Encoding: br\r\nIf-None-Match: %s\r\n\r\n", br_etag))
	testing.expectf(t, status_of(resp) == 304 && body_of(resp) == "", "br 304: %q", resp)
	resp = roundtrip(ts, fmt.tprintf("GET /static/page.html HTTP/1.1\r\nHost: x\r\nAccept-Encoding: br\r\nIf-None-Match: %s\r\n\r\n", plain_etag))
	testing.expectf(t, status_of(resp) == 200 && body_of(resp) == "brotli-bytes", "plain etag vs br: %q", resp)
	resp = roundtrip(ts, fmt.tprintf("HEAD /static/page.html HTTP/1.1\r\nHost: x\r\nAccept-Encoding: br\r\nIf-None-Match: %s\r\n\r\n", br_etag))
	testing.expectf(t, status_of(resp) == 304 && body_of(resp) == "", "head br 304: %q", resp)

	// An escaping `.br` symlink is not served: fall back to the contained uncompressed file.
	resp = precompressed_get(ts, "/static/leak.txt", "br")
	testing.expectf(t, status_of(resp) == 200 && body_of(resp) == "safe public" && header_val(resp, "content-encoding") == "" && !strings.contains(resp, "secret"), "leak br fallback: %q", resp)
}

@(test)
static_dir_options :: proc(t: ^testing.T) {
	// redirect_dirs = false serves the index directly instead of redirecting.
	opts := static.Default_Opts
	opts.redirect_dirs = false
	www := static_www()
	h := new(server.Handler)
	h^ = static.dir_handler("/static", www, opts, runtime.heap_allocator())
	ts := server_start(t, h^)
	defer {
		server_stop(ts)
		static.dir_handler_destroy(h)
		free(h)
	}
	resp := roundtrip(ts, "GET /static/sub HTTP/1.1\r\nHost: x\r\n\r\n")
	testing.expectf(t, status_of(resp) == 200 && body_of(resp) == "<p>index</p>", "no redirect: %q", resp)

	// Custom index_file.
	alt := strings.concatenate({www, "/alt"}, context.temp_allocator)
	h2 := new(server.Handler)
	h2^ = static.dir_handler("/alt", alt, static.Opts{index_file = "home.html", redirect_dirs = true}, runtime.heap_allocator())
	ts2 := server_start(t, h2^)
	defer {
		server_stop(ts2)
		static.dir_handler_destroy(h2)
		free(h2)
	}
	resp = roundtrip(ts2, "GET /alt/ HTTP/1.1\r\nHost: x\r\n\r\n")
	testing.expectf(t, status_of(resp) == 200 && body_of(resp) == "alt index", "custom index: %q", resp)
	resp = roundtrip(ts2, "GET /alt?q=1 HTTP/1.1\r\nHost: x\r\n\r\n")
	testing.expectf(t, status_of(resp) == 301 && header_val(resp, "location") == "/alt/?q=1", "custom index redirect: %q", resp)

	// follow_external_symlinks allows escaping symlinks.
	h3 := new(server.Handler)
	h3^ = static.dir_handler("/static", www, static.Opts{index_file = "index.html", redirect_dirs = true, follow_external_symlinks = true}, runtime.heap_allocator())
	ts3 := server_start(t, h3^)
	defer {
		server_stop(ts3)
		static.dir_handler_destroy(h3)
		free(h3)
	}
	resp = roundtrip(ts3, "GET /static/escape.txt HTTP/1.1\r\nHost: x\r\n\r\n")
	testing.expectf(t, status_of(resp) == 200 && body_of(resp) == "secret", "follow external: %q", resp)
	resp = roundtrip(ts3, "GET /static/outdir/ HTTP/1.1\r\nHost: x\r\n\r\n")
	testing.expectf(t, status_of(resp) == 200 && body_of(resp) == "<p>outside</p>", "follow external dir: %q", resp)
}

@(test)
static_memory_ownership :: proc(t: ^testing.T) {
	static_setup()
	www := static_www()

	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, runtime.heap_allocator())
	defer mem.tracking_allocator_destroy(&track)
	alloc := mem.tracking_allocator(&track)

	h := static.dir_handler("/static", www, static.Default_Opts, alloc)
	static.dir_handler_destroy(&h)
	testing.expectf(t, len(track.allocation_map) == 0, "handler leaked %v allocations", len(track.allocation_map))

	path, ok := static.dir_resolve("/static", www, "/static/a.txt", allocator = alloc)
	testing.expect(t, ok)
	if ok { delete(path, alloc) }
	_, ok = static.dir_resolve("/static", www, "/static/%2e%2e/secret.txt", allocator = alloc)
	testing.expect(t, !ok)
	testing.expectf(t, len(track.allocation_map) == 0, "dir_resolve leaked %v allocations", len(track.allocation_map))
}
