// Red-Team Agent 4C: filesystem/symlink/precompressed static serving, multipart parsing,
// CSRF/CORS/cookie security, and client redirect/proxy/cookie-jar exploits.
package tests_iqa

import "core:fmt"
import "core:io"
import "core:mem"
import "core:os"
import "core:strings"
import "core:sync"
import "core:testing"
import "core:time"

import http "../.."
import client "../../client"
import middleware "../../middleware"
import multipart "../../multipart"
import _ "../../openssl"
import server "../../server"
import static "../../static"

@(private="file")
WS_CANARY :: "TOP_SECRET_CANARY_999"

@(private="file")
WS_TLS_DIR :: #directory + "/../server/testdata/tls/"

@(private="file")
ws_head :: proc(resp: string) -> string {
	if i := strings.index(resp, "\r\n\r\n"); i >= 0 { return resp[:i] }
	return resp
}

@(private="file")
ws_body :: proc(resp: string) -> string {
	if i := strings.index(resp, "\r\n\r\n"); i >= 0 { return resp[i + 4:] }
	return ""
}

@(private="file")
ws_header :: proc(resp, name: string) -> (value: string, ok: bool) {
	rest := ws_head(resp)
	if nl := strings.index(rest, "\r\n"); nl >= 0 {
		rest = rest[nl + 2:]
	} else {
		return "", false
	}
	for line in strings.split_iterator(&rest, "\r\n") {
		colon := strings.index_byte(line, ':')
		if colon <= 0 { continue }
		if http.ascii_equal_fold(line[:colon], name) {
			return http.trim_ows(line[colon + 1:]), true
		}
	}
	return "", false
}

@(private="file")
ws_get :: proc(port: int, path: string, extra := "") -> string {
	return iqa_roundtrip(port, fmt.tprintf("GET %s HTTP/1.1\r\nHost: x\r\n%sConnection: close\r\n\r\n", path, extra))
}

@(private="file")
ws_write_file :: proc(t: ^testing.T, path, content: string) {
	werr := os.write_entire_file(path, transmute([]byte)content)
	testing.expectf(t, werr == nil, "write %s: %v", path, werr)
}

// --- 1. Static files, traversal, escaping symlinks, precompressed siblings, open redirects ---

@(private="file")
WS_Static_Ctx :: struct {
	root: string,
	base: string,
	opts: static.Opts,
}

@(private="file")
ws_static_handler :: proc(ctx: ^WS_Static_Ctx) -> server.Handler {
	return server.Handler{
		user_data = rawptr(ctx),
		handle = proc(h: ^server.Handler, req: ^server.Request, res: ^server.Response) {
			c := (^WS_Static_Ctx)(h.user_data)
			static.serve_dir(res, c.base, c.root, req.url.raw, c.opts)
		},
	}
}

@(private="file")
ws_make_static_fixture :: proc(t: ^testing.T) -> (dir, www: string) {
	tmp, terr := os.temp_directory(context.temp_allocator)
	testing.expectf(t, terr == nil, "temp_directory: %v", terr)
	if terr != nil { return "", "" }
	made, derr := os.make_directory_temp(tmp, "odin-http-iqa-websec-*", context.temp_allocator)
	testing.expectf(t, derr == nil, "make_directory_temp: %v", derr)
	if derr != nil { return "", "" }
	dir = made

	www = fmt.tprintf("%s/www", dir)
	sub := fmt.tprintf("%s/sub", www)
	merr := os.make_directory(www)
	testing.expectf(t, merr == nil, "mkdir %s: %v", www, merr)
	merr = os.make_directory(sub)
	testing.expectf(t, merr == nil, "mkdir %s: %v", sub, merr)

	ws_write_file(t, fmt.tprintf("%s/secret.txt", dir), fmt.tprintf("%s\n", WS_CANARY))
	ws_write_file(t, fmt.tprintf("%s/index.html", www), "root index\n")
	ws_write_file(t, fmt.tprintf("%s/hello.txt", www), "hello from odin-http v2 static\n")
	ws_write_file(t, fmt.tprintf("%s/hello.txt.gz", www), "FAKE_GZIP_PRECOMPRESSED_PAYLOAD")
	ws_write_file(t, fmt.tprintf("%s/hello.txt.br", www), "FAKE_BROTLI_PRECOMPRESSED_PAYLOAD")
	ws_write_file(t, fmt.tprintf("%s/sub/index.html", www), "subdir index\n")

	escape := fmt.tprintf("%s/escape.txt", www)
	_ = os.remove(escape)
	serr := os.symlink("../secret.txt", escape)
	testing.expectf(t, serr == nil, "symlink %s: %v", escape, serr)

	escape_gz := fmt.tprintf("%s/hello.txt.escape.gz", www)
	_ = os.remove(escape_gz)
	serr = os.symlink("../secret.txt", escape_gz)
	testing.expectf(t, serr == nil, "symlink %s: %v", escape_gz, serr)

	inside := fmt.tprintf("%s/inside.txt", www)
	_ = os.remove(inside)
	serr = os.symlink("hello.txt", inside)
	testing.expectf(t, serr == nil, "symlink %s: %v", inside, serr)

	escape_dir := fmt.tprintf("%s/escape_dir", www)
	_ = os.remove(escape_dir)
	serr = os.symlink("..", escape_dir)
	testing.expectf(t, serr == nil, "symlink %s: %v", escape_dir, serr)
	return dir, www
}

@(test)
web_security_static_traversal_symlink_precompressed :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	dir, www := ws_make_static_fixture(t)
	if dir == "" { return }
	defer _ = os.remove_all(dir)

	ctx := WS_Static_Ctx{
		root = www,
		base = "/static",
		opts = {
			precompressed            = true,
			cache_control            = "public, max-age=60",
			index_file               = "index.html",
			redirect_dirs            = true,
			follow_external_symlinks = false,
		},
	}
	st := iqa_start(ws_static_handler(&ctx))
	defer iqa_stop(st)

	traversals := []string{
		"/static/../secret.txt",
		"/static/..%2fsecret.txt",
		"/static/%2e%2e/secret.txt",
		"/static/%2E%2E/secret.txt",
		"/static/%252e%252e/secret.txt",
		"/static/..%5csecret.txt",
		"/static/..\\secret.txt",
		"/static/sub/../../secret.txt",
		"/static/sub/..%2f..%2fsecret.txt",
		"/static/hello.txt%00.png",
		"/static/hello.txt%00",
		"/static/escape.txt",
		"/static/./escape.txt",
		"/static/%2e/escape.txt",
		"/static/hello.txt.escape",
		"/static/hello.txt.escape.gz",
		"/static/escape.txt.gz",
		"/static//etc/passwd",
		"/static/%2fetc/passwd",
		"/static/%5c..%5csecret.txt",
		"/static/..;/secret.txt",
		"/static/....//secret.txt",
		"/static/%c0%ae%c0%ae/secret.txt",
		"/static/%2e%2e%2fsecret.txt",
		"/static/..%252fsecret.txt",
		"/static/sub%2f..%2f..%2fsecret.txt",
		"/static/escape_dir",
		"/static/escape_dir/",
		"/static/escape_dir/secret.txt",
	}
	for path in traversals {
		resp := ws_get(st.port, path)
		testing.expectf(t, iqa_status(resp) == 404, "%s: status %d body=%q", path, iqa_status(resp), resp[:min(len(resp), 120)])
		testing.expectf(t, !strings.contains(resp, WS_CANARY), "%s leaked canary", path)
		_, has_loc := ws_header(resp, "location")
		testing.expectf(t, !has_loc, "%s unexpectedly redirected", path)
	}

	// Precompressed negotiation never follows the escaping `.gz` symlink.
	for enc in ([]string{"gzip", "br", "gzip, br"}) {
		ok := ws_get(st.port, "/static/hello.txt", fmt.tprintf("Accept-Encoding: %s\r\n", enc))
		testing.expectf(t, iqa_status(ok) == 200, "hello %s: %d", enc, iqa_status(ok))
		encoding, has_encoding := ws_header(ok, "content-encoding")
		want_encoding := "br" if enc == "br" || enc == "gzip, br" else "gzip"
		testing.expectf(t, has_encoding && encoding == want_encoding, "hello %s encoding=%q", enc, encoding)

		for path in ([]string{"/static/hello.txt.escape", "/static/hello.txt.escape.gz", "/static/escape.txt"}) {
			resp := ws_get(st.port, path, fmt.tprintf("Accept-Encoding: %s\r\n", enc))
			testing.expectf(t, iqa_status(resp) == 404, "%s enc=%s: status %d", path, enc, iqa_status(resp))
			testing.expectf(t, !strings.contains(resp, WS_CANARY), "%s enc=%s leaked canary", path, enc)
		}
	}

	// A symlink whose target stays inside the root is served.
	inside := ws_get(st.port, "/static/inside.txt")
	testing.expectf(t, iqa_status(inside) == 200 && ws_body(inside) == "hello from odin-http v2 static\n", "inside symlink: %q", inside[:min(len(inside), 120)])

	// Directory redirect is strictly root-relative (never protocol-relative / open redirect).
	redir := ws_get(st.port, "/static/sub")
	testing.expectf(t, iqa_status(redir) == 301, "dir redirect status %d", iqa_status(redir))
	loc, has_loc := ws_header(redir, "location")
	testing.expectf(t, has_loc && loc == "/static/sub/", "dir redirect location=%q has=%v", loc, has_loc)
	sub_index := ws_get(st.port, "/static/sub/")
	testing.expectf(t, iqa_status(sub_index) == 200 && ws_body(sub_index) == "subdir index\n", "sub index: %q", sub_index[:min(len(sub_index), 120)])
	redir_q := ws_get(st.port, "/static/sub?x=1")
	loc_q, has_loc_q := ws_header(redir_q, "location")
	testing.expectf(t, iqa_status(redir_q) == 301 && has_loc_q && loc_q == "/static/sub/?x=1", "query redirect: %d %q", iqa_status(redir_q), loc_q)

	for path in ([]string{"/static//evil.com", "/static///evil.com", "//evil.com", "/static/evil.com", "/static/sub%2f..%2f..%2fevil.com"}) {
		resp := ws_get(st.port, path)
		testing.expectf(t, iqa_status(resp) == 404, "open-redirect probe %s: status %d", path, iqa_status(resp))
		_, has := ws_header(resp, "location")
		testing.expectf(t, !has, "open-redirect probe %s set Location", path)
		testing.expectf(t, !strings.contains(resp, WS_CANARY), "probe %s leaked canary", path)
	}
}

// SECURITY FINDING (confirmed, library-level): `static.serve_dir` builds the directory redirect
// `Location` by concatenating the raw request path (static/static.odin:426). When a caller mounts
// at base "/" (or ""), a request target beginning with `//<existing-dir>` produces a
// protocol-relative `Location: //<dir>/` open redirect. The live IQA target mounts at "/static",
// where the base-prefix check prevents this. This test documents the current vulnerable behavior;
// invert the Location expectation once `serve_dir` rejects/neutralizes leading `//`.
@(test)
web_security_static_root_base_open_redirect_finding :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)
	dir, www := ws_make_static_fixture(t)
	if dir == "" { return }
	defer _ = os.remove_all(dir)

	ctx := WS_Static_Ctx{
		root = www,
		base = "/",
		opts = {index_file = "index.html", redirect_dirs = true, follow_external_symlinks = false},
	}
	st := iqa_start(ws_static_handler(&ctx))
	defer iqa_stop(st)

	resp := ws_get(st.port, "//sub")
	testing.expectf(t, iqa_status(resp) == 301, "status %d", iqa_status(resp))
	loc, has := ws_header(resp, "location")
	testing.expectf(t, has && loc == "/sub/", "base=/ must collapse leading slashes, got location=%q has=%v", loc, has)
}

// --- 2. Multipart adversarial parsing ---

@(private="file")
ws_mp_part :: proc(boundary, headers, data: string) -> string {
	return strings.concatenate({"--", boundary, "\r\n", headers, "\r\n\r\n", data, "\r\n"}, context.temp_allocator)
}

@(private="file")
ws_mp_post :: proc(port: int, body: string, ctype := "multipart/form-data; boundary=BOUND") -> string {
	return iqa_roundtrip(port, fmt.tprintf(
		"POST /multipart HTTP/1.1\r\nHost: x\r\nContent-Type: %s\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		ctype, len(body), body))
}

@(private="file")
ws_mp_handler :: proc() -> server.Handler {
	return server.handler(proc(req: ^server.Request, res: ^server.Response) {
		server.body(req, 2 * mem.Megabyte, res, proc(ud: rawptr, b: server.Body, err: server.Body_Error) {
			res := (^server.Response)(ud)
			if err != nil {
				server.respond_status(res, server.body_error_status(err))
				return
			}
			req := server.response_request(res)
			fields, merr := multipart.multipart_parse(req, b, allocator = server.response_arena(res))
			if merr != nil {
				server.respond_plain(res, fmt.tprintf("multipart_err=%v", merr), multipart.multipart_error_status(merr))
				return
			}
			sb := strings.builder_make(server.response_arena(res))
			for f in fields {
				fmt.sbprintf(&sb, "field:%s:%s:%d\n", f.name, f.filename, len(f.data))
			}
			server.respond_plain(res, strings.to_string(sb))
		})
	})
}

@(test)
web_security_multipart_adversarial :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	st := iqa_start(ws_mp_handler())
	defer iqa_stop(st)

	// Baseline.
	base := ws_mp_post(st.port, "--BOUND\r\nContent-Disposition: form-data; name=\"a\"; filename=\"f.txt\"\r\nContent-Type: text/plain\r\n\r\nhello\r\n--BOUND--\r\n")
	testing.expectf(t, iqa_status(base) == 200 && ws_body(base) == "field:a:f.txt:5\n", "baseline: %d %q", iqa_status(base), ws_body(base))

	// Boundary-prefix spoofing (`\r\n--BOUNDnotreally`) is data, not a delimiter.
	spoof := "--BOUND\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nhello\r\n--BOUNDnotreally\r\nmore\r\n--BOUND--\r\n"
	resp := ws_mp_post(st.port, spoof)
	testing.expectf(t, iqa_status(resp) == 200 && ws_body(resp) == "field:a::29\n", "boundary spoof: %d %q", iqa_status(resp), ws_body(resp))
	resp = ws_mp_post(st.port, "--BOUND\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n\r\n--BOUNDX\r\n--BOUND--\r\n")
	testing.expectf(t, iqa_status(resp) == 200 && ws_body(resp) == "field:a::10\n", "boundary X: %d %q", iqa_status(resp), ws_body(resp))
	// Trailing transport padding on a real delimiter is accepted.
	resp = ws_mp_post(st.port, "--BOUND   \r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nx\r\n--BOUND--  \r\n")
	testing.expectf(t, iqa_status(resp) == 200 && ws_body(resp) == "field:a::1\n", "delimiter padding: %d %q", iqa_status(resp), ws_body(resp))

	// Zero-byte part, empty name/filename, duplicate parameters, quoted-pair escapes.
	resp = ws_mp_post(st.port, strings.concatenate({ws_mp_part("BOUND", "Content-Disposition: form-data; name=\"empty\"", ""), "--BOUND--\r\n"}, context.temp_allocator))
	testing.expectf(t, iqa_status(resp) == 200 && ws_body(resp) == "field:empty::0\n", "0-byte: %d %q", iqa_status(resp), ws_body(resp))
	resp = ws_mp_post(st.port, strings.concatenate({ws_mp_part("BOUND", "Content-Disposition: form-data; name=\"\"; filename=\"\"", "x"), "--BOUND--\r\n"}, context.temp_allocator))
	testing.expectf(t, iqa_status(resp) == 200 && ws_body(resp) == "field:::1\n", "empty name: %d %q", iqa_status(resp), ws_body(resp))
	resp = ws_mp_post(st.port, strings.concatenate({ws_mp_part("BOUND", "Content-Disposition: form-data; name=\"first\"; name=\"second\"", "x"), "--BOUND--\r\n"}, context.temp_allocator))
	testing.expectf(t, iqa_status(resp) == 200 && ws_body(resp) == "field:second::1\n", "dup name: %d %q", iqa_status(resp), ws_body(resp))
	resp = ws_mp_post(st.port, strings.concatenate({ws_mp_part("BOUND", "Content-Disposition: form-data; name=\"a\"; filename=\"one.txt\"; filename=\"two.txt\"", "x"), "--BOUND--\r\n"}, context.temp_allocator))
	testing.expectf(t, iqa_status(resp) == 200 && ws_body(resp) == "field:a:two.txt:1\n", "dup filename: %d %q", iqa_status(resp), ws_body(resp))
	resp = ws_mp_post(st.port, strings.concatenate({ws_mp_part("BOUND", "Content-Disposition: form-data; name=\"a\\\"b\"; filename=\"c\\\\d.txt\"", "x"), "--BOUND--\r\n"}, context.temp_allocator))
	testing.expectf(t, iqa_status(resp) == 200 && ws_body(resp) == "field:a\"b:c\\d.txt:1\n", "quoted-pair: %d %q", iqa_status(resp), ws_body(resp))

	// filename*: valid decoding, malformed escapes and bad charsets are rejected.
	resp = ws_mp_post(st.port, strings.concatenate({ws_mp_part("BOUND", "Content-Disposition: form-data; name=\"a\"; filename=\"plain.txt\"; filename*=UTF-8''%41%2Etxt", "x"), "--BOUND--\r\n"}, context.temp_allocator))
	testing.expectf(t, iqa_status(resp) == 200 && ws_body(resp) == "field:a:A.txt:1\n", "filename*: %d %q", iqa_status(resp), ws_body(resp))
	for bad_cd in ([]string{
		"Content-Disposition: form-data; name=\"a\"; filename*=UTF-8''%ZZ",
		"Content-Disposition: form-data; name=\"a\"; filename*=iso-8859-1''%41",
		"Content-Disposition: form-data; name=\"a\"; filename*=UTF-8'%41",
	}) {
		resp = ws_mp_post(st.port, strings.concatenate({ws_mp_part("BOUND", bad_cd, "x"), "--BOUND--\r\n"}, context.temp_allocator))
		testing.expectf(t, iqa_status(resp) == 400 && strings.contains(ws_body(resp), "Malformed"), "bad filename* %s: %d %q", bad_cd, iqa_status(resp), ws_body(resp))
	}

	// Raw CRLF in a quoted Content-Disposition value is rejected and never injects headers.
	for raw_cd in ([]string{
		"Content-Disposition: form-data; name=\"a\r\nX-Injected: yes\"",
		"Content-Disposition: form-data; name=\"a\"; filename=\"x\r\nSet-Cookie: pwn=1\"",
	}) {
		body := strings.concatenate({"--BOUND\r\n", raw_cd, "\r\n\r\nx\r\n--BOUND--\r\n"}, context.temp_allocator)
		resp = ws_mp_post(st.port, body)
		head := ws_head(resp)
		testing.expectf(t, iqa_status(resp) == 400, "raw CRLF CD: status %d", iqa_status(resp))
		testing.expectf(t, !strings.contains(head, "x-injected") && !strings.contains(head, "set-cookie"), "raw CRLF CD injected header: %q", head)
	}

	// Percent-encoded CRLF in filename* is rejected as malformed (no control bytes in decoded filenames).
	crlf_cd := "Content-Disposition: form-data; name=\"a\"; filename*=UTF-8''ok%0d%0aX-Injected:%20yes"
	resp = ws_mp_post(st.port, strings.concatenate({ws_mp_part("BOUND", crlf_cd, "x"), "--BOUND--\r\n"}, context.temp_allocator))
	head := ws_head(resp)
	testing.expectf(t, iqa_status(resp) == 400, "filename* CRLF status %d", iqa_status(resp))
	testing.expectf(t, !strings.contains(head, "x-injected"), "filename* CRLF injected header: %q", head)

	// Unclosed/truncated bodies, bare LF, missing/wrong disposition, duplicate CD headers.
	malformed := []string{
		"--BOUND\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nhello\r\n",
		"--BOUND\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nhello\r\n--BOUND\r\n",
		"--BOUND\nContent-Disposition: form-data; name=\"a\"\r\n\r\nx\r\n--BOUND--\r\n",
		"--BOUND\r\nContent-Disposition: form-data; name=\"a\"\n\r\nx\r\n--BOUND--\r\n",
		"--BOUND\r\nX: y\r\n\r\nx\r\n--BOUND--\r\n",
		"--BOUND\r\nContent-Disposition: attachment; name=\"a\"\r\n\r\nx\r\n--BOUND--\r\n",
		"--BOUND\r\nContent-Disposition: form-data; name=\"a\"\r\nContent-Disposition: form-data; name=\"b\"\r\n\r\nx\r\n--BOUND--\r\n",
	}
	for body in malformed {
		resp = ws_mp_post(st.port, body)
		testing.expectf(t, iqa_status(resp) == 400, "malformed body: status %d body=%q", iqa_status(resp), ws_body(resp))
	}

	// Nested boundary bytes and preamble/epilogue.
	nested := "--BOUND\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n--BOUND\r\nContent-Disposition: form-data; name=\"b\"\r\n\r\ninner\r\n--BOUND--\r\n"
	resp = ws_mp_post(st.port, nested)
	testing.expectf(t, iqa_status(resp) == 200 && ws_body(resp) == "field:a::58\n", "nested boundary: %d %q", iqa_status(resp), ws_body(resp))
	resp = ws_mp_post(st.port, "preamble\r\n--BOUND\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nx\r\n--BOUND--\r\nepilogue")
	testing.expectf(t, iqa_status(resp) == 200 && ws_body(resp) == "field:a::1\n", "preamble/epilogue: %d %q", iqa_status(resp), ws_body(resp))

	// Limits: >1000 parts, 9 KiB part header, >32 headers, >2 MiB body.
	many := strings.builder_make(0, 128 * 1024, context.temp_allocator)
	for i in 0 ..< 1001 {
		fmt.sbprintf(&many, "--BOUND\r\nContent-Disposition: form-data; name=\"p%d\"\r\n\r\nx\r\n", i)
	}
	strings.write_string(&many, "--BOUND--\r\n")
	resp = ws_mp_post(st.port, strings.to_string(many))
	testing.expectf(t, iqa_status(resp) == 413 && strings.contains(ws_body(resp), "Too_Many_Parts"), "1001 parts: %d %q", iqa_status(resp), ws_body(resp))

	big_hdr := strings.concatenate({"--BOUND\r\nContent-Disposition: form-data; name=\"a\"\r\nX-Big: ", strings.repeat("A", 9000, context.temp_allocator), "\r\n\r\nx\r\n--BOUND--\r\n"}, context.temp_allocator)
	resp = ws_mp_post(st.port, big_hdr)
	testing.expectf(t, iqa_status(resp) == 431, "9KB header: %d", iqa_status(resp))

	hdrs := strings.builder_make(0, 2048, context.temp_allocator)
	strings.write_string(&hdrs, "Content-Disposition: form-data; name=\"a\"\r\n")
	for i in 0 ..< 40 {
		fmt.sbprintf(&hdrs, "X-H%d: v\r\n", i)
	}
	many_hdrs := strings.concatenate({"--BOUND\r\n", strings.to_string(hdrs), "\r\nx\r\n--BOUND--\r\n"}, context.temp_allocator)
	resp = ws_mp_post(st.port, many_hdrs)
	testing.expectf(t, iqa_status(resp) == 431, "40 headers: %d", iqa_status(resp))

	big_body := ws_mp_part("BOUND", "Content-Disposition: form-data; name=\"big\"", strings.repeat("A", 2 * 1024 * 1024 + 100, context.temp_allocator))
	big_body = strings.concatenate({big_body, "--BOUND--\r\n"}, context.temp_allocator)
	resp = ws_mp_post(st.port, big_body)
	testing.expectf(t, iqa_status(resp) == 413, ">2MB body: %d", iqa_status(resp))

	// Invalid Content-Type / boundary.
	long_boundary := fmt.tprintf("multipart/form-data; boundary=%s", strings.repeat("a", 71, context.temp_allocator))
	for ct in ([]string{
		"application/json",
		"multipart/form-data; boundary=",
		"multipart/form-data; boundary=\"\"",
		long_boundary,
		"multipart/form-data; boundary=a\"b",
	}) {
		resp = ws_mp_post(st.port, "--x--\r\n", ct)
		testing.expectf(t, iqa_status(resp) == 415, "bad ctype %q: %d", ct, iqa_status(resp))
	}
	resp = ws_mp_post(st.port, "--abc def\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nx\r\n--abc def--\r\n", "multipart/form-data; boundary=\"abc def\"")
	testing.expectf(t, iqa_status(resp) == 200 && ws_body(resp) == "field:a::1\n", "quoted boundary: %d %q", iqa_status(resp), ws_body(resp))
}

// --- 3. CSRF, CORS and Cookie security ---

@(private="file")
ws_post_req :: proc(port: int, headers: string) -> string {
	return iqa_roundtrip(port, fmt.tprintf(
		"POST /csrf HTTP/1.1\r\nHost: example.com\r\n%sContent-Length: 0\r\nConnection: close\r\n\r\n", headers))
}

@(test)
web_security_csrf_fetch_metadata :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)
	base := server.handler(proc(_: ^server.Request, res: ^server.Response) {
		server.respond_plain(res, "ok")
	})
	opts := middleware.CSRF_Opts{trusted_origins = {"https://trusted.example"}}
	next := middleware.csrf_protect(&base, &opts)
	st := iqa_start(next)
	defer iqa_stop(st)

	blocked := []string{
		"Sec-Fetch-Site: cross-site\r\n",
		"Sec-Fetch-Site: Cross-Site\r\n",
		"Sec-Fetch-Site: same-site\r\n",
		"Origin: https://evil.com\r\n",
		"Origin: null\r\n",
		"Origin: http://example.com.evil.com\r\n",
		"Origin: http://example.com/\r\n",
		"Origin: http://example.com@evil.com\r\n",
		"Origin: http://example.com:80\r\n",
		"Origin: https://example.com\r\n",
		"Origin: https://example.com\r\nX-Forwarded-Proto: https\r\n",
		"Sec-Fetch-Site: cross-site\r\nOrigin: http://example.com\r\n",
		"Sec-Fetch-Site: same-origin\r\nOrigin: https://evil.com\r\n",
	}
	for hdr in blocked {
		resp := ws_post_req(st.port, hdr)
		testing.expectf(t, iqa_status(resp) == 403, "CSRF should block %q: got %d", hdr, iqa_status(resp))
	}

	allowed := []string{
		"",
		"Sec-Fetch-Site: same-origin\r\n",
		"Sec-Fetch-Site: none\r\n",
		"Origin: http://example.com\r\n",
		"Origin: HTTP://EXAMPLE.COM\r\n",
		"Origin:  http://example.com \r\n",
		"Origin: https://trusted.example\r\n",
		"Origin: https://trusted.example\r\nSec-Fetch-Site: cross-site\r\n",
	}
	for hdr in allowed {
		resp := ws_post_req(st.port, hdr)
		testing.expectf(t, iqa_status(resp) == 200, "CSRF should allow %q: got %d", hdr, iqa_status(resp))
	}

	// Safe methods always pass, even cross-site.
	get := iqa_roundtrip(st.port, "GET / HTTP/1.1\r\nHost: example.com\r\nSec-Fetch-Site: cross-site\r\nConnection: close\r\n\r\n")
	testing.expectf(t, iqa_status(get) == 200, "GET cross-site: %d", iqa_status(get))

	// X-Forwarded-Proto is only honored when explicitly opted in (trusted reverse proxy).
	proxy_opts := middleware.CSRF_Opts{trust_forwarded_proto = true}
	proxy_next := middleware.csrf_protect(&base, &proxy_opts)
	proxy_st := iqa_start(proxy_next)
	defer iqa_stop(proxy_st)
	spoof := ws_post_req(proxy_st.port, "Origin: https://example.com\r\nX-Forwarded-Proto: https\r\n")
	testing.expectf(t, iqa_status(spoof) == 200, "trusted proxy XFP https: %d", iqa_status(spoof))
	spoof_first := ws_post_req(proxy_st.port, "Origin: https://example.com\r\nX-Forwarded-Proto: https, http\r\n")
	testing.expectf(t, iqa_status(spoof_first) == 200, "trusted proxy XFP first https: %d", iqa_status(spoof_first))
	spoof_http := ws_post_req(proxy_st.port, "Origin: https://example.com\r\nX-Forwarded-Proto: http\r\n")
	testing.expectf(t, iqa_status(spoof_http) == 403, "trusted proxy XFP http: %d", iqa_status(spoof_http))
}

@(private="file")
ws_cors_actual :: proc(port: int, origin: string) -> string {
	return iqa_roundtrip(port, fmt.tprintf(
		"GET / HTTP/1.1\r\nHost: x\r\nOrigin: %s\r\nConnection: close\r\n\r\n", origin))
}

@(private="file")
ws_cors_preflight :: proc(port: int, headers: string) -> string {
	return iqa_roundtrip(port, fmt.tprintf(
		"OPTIONS / HTTP/1.1\r\nHost: x\r\n%sContent-Length: 0\r\nConnection: close\r\n\r\n", headers))
}

@(test)
web_security_cors_origin_traps :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)
	base := server.handler(proc(_: ^server.Request, res: ^server.Response) {
		server.respond_plain(res, "ok")
	})
	opts := middleware.CORS_Opts{allowed_origins = {"https://trusted.example"}}
	next := middleware.cors(&base, &opts)
	st := iqa_start(next)
	defer iqa_stop(st)

	ok := ws_cors_actual(st.port, "https://trusted.example")
	acao, has_acao := ws_header(ok, "access-control-allow-origin")
	testing.expectf(t, iqa_status(ok) == 200 && has_acao && acao == "https://trusted.example", "allowed origin: %d %q %v", iqa_status(ok), acao, has_acao)
	vary, has_vary := ws_header(ok, "vary")
	testing.expectf(t, has_vary && strings.contains(vary, "Origin"), "allowed origin vary=%q", vary)

	for origin in ([]string{
		"https://trusted.example.evil.com",
		"https://evil.com",
		"null",
		"https://trusted.example/",
		"https://trusted.example:443",
		"https://trusted.example@evil.com",
		"http://trusted.example",
	}) {
		resp := ws_cors_actual(st.port, origin)
		_, has := ws_header(resp, "access-control-allow-origin")
		testing.expectf(t, iqa_status(resp) == 200 && !has, "evil origin %s reflected ACAO", origin)
		_, has_cred := ws_header(resp, "access-control-allow-credentials")
		testing.expectf(t, !has_cred, "evil origin %s got credentials header", origin)
	}
	upper := ws_cors_actual(st.port, "https://TRUSTED.EXAMPLE")
	upper_acao, upper_has := ws_header(upper, "access-control-allow-origin")
	testing.expectf(t, upper_has && upper_acao == "https://TRUSTED.EXAMPLE", "case-folded allowed origin: %q %v", upper_acao, upper_has)

	// Preflight method checks.
	for method in ([]string{"GET", "POST"}) {
		resp := ws_cors_preflight(st.port, fmt.tprintf("Origin: https://trusted.example\r\nAccess-Control-Request-Method: %s\r\n", method))
		acao_p, has_p := ws_header(resp, "access-control-allow-origin")
		methods, has_m := ws_header(resp, "access-control-allow-methods")
		testing.expectf(t, iqa_status(resp) == 204 && has_p && acao_p == "https://trusted.example", "preflight %s: %d %q", method, iqa_status(resp), acao_p)
		testing.expectf(t, has_m && strings.contains(methods, method), "preflight %s allow-methods=%q", method, methods)
	}
	for method in ([]string{"DELETE", "PUT", "PATCH"}) {
		resp := ws_cors_preflight(st.port, fmt.tprintf("Origin: https://trusted.example\r\nAccess-Control-Request-Method: %s\r\n", method))
		testing.expectf(t, iqa_status(resp) == 403, "preflight %s should be 403: got %d", method, iqa_status(resp))
		_, has_m := ws_header(resp, "access-control-allow-methods")
		testing.expectf(t, !has_m, "preflight %s leaked allow-methods", method)
	}
	for hdr in ([]string{
		"Origin: https://evil.com\r\nAccess-Control-Request-Method: GET\r\n",
		"Origin: https://trusted.example.evil.com\r\nAccess-Control-Request-Method: GET\r\n",
		"Origin: null\r\nAccess-Control-Request-Method: GET\r\n",
		"Access-Control-Request-Method: GET\r\n",
	}) {
		resp := ws_cors_preflight(st.port, hdr)
		testing.expectf(t, iqa_status(resp) == 403, "bad preflight %q: %d", hdr, iqa_status(resp))
		_, has := ws_header(resp, "access-control-allow-origin")
		testing.expectf(t, !has, "bad preflight %q leaked ACAO", hdr)
	}
	no_acrm := ws_cors_preflight(st.port, "Origin: https://trusted.example\r\n")
	testing.expectf(t, iqa_status(no_acrm) == 200 && ws_body(no_acrm) == "ok", "OPTIONS without ACRM: %d %q", iqa_status(no_acrm), ws_body(no_acrm))
	_, has_am := ws_header(no_acrm, "access-control-allow-methods")
	testing.expectf(t, !has_am, "OPTIONS without ACRM got allow-methods")

	// Empty allowed_headers echoes Access-Control-Request-Headers (documented default).
	echo := ws_cors_preflight(st.port, "Origin: https://trusted.example\r\nAccess-Control-Request-Method: GET\r\nAccess-Control-Request-Headers: Authorization, X-Evil\r\n")
	ach, has_ach := ws_header(echo, "access-control-allow-headers")
	testing.expectf(t, iqa_status(echo) == 204 && has_ach && strings.contains(ach, "Authorization") && strings.contains(ach, "X-Evil"),
		"preflight echo headers: %d %q", iqa_status(echo), ach)
}

@(private="file")
ws_jar_names :: proc(cookies: []http.Cookie) -> string {
	sb := strings.builder_make(0, 64, context.temp_allocator)
	for c, i in cookies {
		if i > 0 { strings.write_byte(&sb, ',') }
		strings.write_string(&sb, c.name)
		strings.write_byte(&sb, '=')
		strings.write_string(&sb, c.value)
	}
	return strings.to_string(sb)
}

@(private="file")
ws_jar_store :: proc(t: ^testing.T, jar: ^client.Cookie_Jar, header, url: string, want: bool) {
	c, ok := http.cookie_parse(header)
	if !testing.expectf(t, ok, "parse Set-Cookie %q", header) { return }
	got := client.jar_store(jar, c, url)
	testing.expectf(t, got == want, "jar_store %q for %s: got %v, want %v", header, url, got, want)
}

@(test)
web_security_cookie_validation_and_jar :: proc(t: ^testing.T) {
	// Header/cookie injection and browser security rules in cookie_valid/cookie_write.
	invalid := []http.Cookie{
		{name = "", value = "v"},
		{name = "a b", value = "v"},
		{name = "a=b", value = "v"},
		{name = "s", value = "x; Domain=evil.com"},
		{name = "s", value = "x\r\nInjected: 1"},
		{name = "s", value = "x\ny"},
		{name = "s", value = "x\x00y"},
		{name = "s", value = "a,b"},
		{name = "s", value = "a b"},
		{name = "s", value = "v", domain = "evil.com; Path=/"},
		{name = "s", value = "v", domain = "-bad.com"},
		{name = "s", value = "v", domain = "bad-.com"},
		{name = "s", value = "v", domain = "."},
		{name = "s", value = "v", domain = "a..b"},
		{name = "s", value = "v", path = "/\r\nx"},
		{name = "s", value = "v", path = "/x;y"},
		{name = "s", value = "v", same_site = .None},
		{name = "s", value = "v", partitioned = true},
	}
	for c in invalid {
		testing.expectf(t, !http.cookie_valid(c), "cookie_valid accepted %#v", c)
		testing.expectf(t, http.cookie_string(c, context.temp_allocator) == "", "cookie_string emitted %#v", c)
		b := strings.builder_make(0, 32, context.temp_allocator)
		werr := http.cookie_write(strings.to_writer(&b), c)
		testing.expectf(t, werr == io.Error.Invalid_Write && strings.to_string(b) == "", "cookie_write invalid: %v %q", werr, strings.to_string(b))
	}
	valid := []http.Cookie{
		{name = "session", value = "abc123"},
		{name = "s", value = ""},
		{name = "s", value = "\"quoted\""},
		{name = "s", value = "v", same_site = .None, secure = true},
		{name = "s", value = "v", partitioned = true, secure = true},
		{name = "s", value = "v", domain = "example.com", path = "/a"},
	}
	for c in valid {
		testing.expectf(t, http.cookie_valid(c), "cookie_valid rejected %#v", c)
		testing.expectf(t, http.cookie_string(c, context.temp_allocator) != "", "cookie_string empty for %#v", c)
	}

	jar: client.Cookie_Jar
	client.jar_init(&jar, context.allocator)
	defer client.jar_destroy(&jar)

	// Domain suffix trap: Domain=evil.com must not match notevil.com.
	ws_jar_store(t, &jar, "bad=1; Domain=evil.com; Path=/", "http://notevil.com/", false)
	ws_jar_store(t, &jar, "bad=1; Domain=evil.com; Path=/", "http://evil.com.evil.test/", false)
	ws_jar_store(t, &jar, "dom=1; Domain=.example.com; Path=/", "http://www.example.com/", true)
	for url in ([]string{"http://example.com/", "http://api.example.com/", "http://notexample.com/", "http://example.com.evil.test/"}) {
		cookies := client.jar_cookies_for(&jar, url, context.allocator)
		names := ws_jar_names(cookies)
		want := !strings.contains(url, "notexample.com") && !strings.contains(url, "evil.test")
		testing.expectf(t, strings.contains(names, "dom=1") == want, "%s: cookies=%q", url, names)
		client.jar_cookies_destroy(cookies, context.allocator)
	}

	// IP addresses: exact Domain match only, no suffix matching to other IPs.
	ws_jar_store(t, &jar, "ip=1; Domain=127.0.0.1; Path=/", "http://127.0.0.1/", true)
	ws_jar_store(t, &jar, "ipbad=1; Domain=0.0.1; Path=/", "http://127.0.0.1/", false)
	ws_jar_store(t, &jar, "ipbad2=1; Domain=127.0.0.2; Path=/", "http://127.0.0.1/", false)
	cookies := client.jar_cookies_for(&jar, "http://127.0.0.1/", context.allocator)
	testing.expectf(t, strings.contains(ws_jar_names(cookies), "ip=1"), "ip cookie missing")
	client.jar_cookies_destroy(cookies, context.allocator)
	cookies = client.jar_cookies_for(&jar, "http://127.0.0.2/", context.allocator)
	testing.expectf(t, !strings.contains(ws_jar_names(cookies), "ip=1"), "ip cookie leaked to other IP")
	client.jar_cookies_destroy(cookies, context.allocator)

	// Secure cookies are never sent over plain http://.
	ws_jar_store(t, &jar, "sec=s; Secure; Path=/", "https://example.com/", true)
	cookies = client.jar_cookies_for(&jar, "http://example.com/", context.allocator)
	testing.expectf(t, !strings.contains(ws_jar_names(cookies), "sec=s"), "Secure cookie sent over http")
	client.jar_cookies_destroy(cookies, context.allocator)
	cookies = client.jar_cookies_for(&jar, "https://example.com/", context.allocator)
	testing.expectf(t, strings.contains(ws_jar_names(cookies), "sec=s"), "Secure cookie missing over https")
	client.jar_cookies_destroy(cookies, context.allocator)

	// Path prefix: /app must not match /application or /app2.
	ws_jar_store(t, &jar, "app=1; Path=/app", "http://example.com/", true)
	for tc in ([]struct{url: string, want: bool}{
		{"http://example.com/app", true},
		{"http://example.com/app/x", true},
		{"http://example.com/application", false},
		{"http://example.com/app2", false},
	}) {
		cookies = client.jar_cookies_for(&jar, tc.url, context.allocator)
		testing.expectf(t, strings.contains(ws_jar_names(cookies), "app=1") == tc.want, "%s: %q", tc.url, ws_jar_names(cookies))
		client.jar_cookies_destroy(cookies, context.allocator)
	}

	// SameSite=None without Secure, invalid values, and Partitioned without Secure are rejected.
	ws_jar_store(t, &jar, "s=none; SameSite=None; Path=/", "https://example.com/", false)
	ws_jar_store(t, &jar, "p=1; Partitioned; Path=/", "https://example.com/", false)
	ws_jar_store(t, &jar, "inj=x; Path=/\r\nX: y", "http://example.com/", false)
	ws_jar_store(t, &jar, "inj=x\r\nX: y", "http://example.com/", false)
	ws_jar_store(t, &jar, "bad=x; Domain=evil.com; Path=/", "http://notevil.com/", false)

	// Max-Age <= 0 deletes; host-only cookies do not leak to subdomains.
	ws_jar_store(t, &jar, "del=1; Path=/", "http://example.com/", true)
	ws_jar_store(t, &jar, "del=; Path=/; Max-Age=0", "http://example.com/", true)
	cookies = client.jar_cookies_for(&jar, "http://example.com/", context.allocator)
	testing.expectf(t, !strings.contains(ws_jar_names(cookies), "del="), "Max-Age delete failed: %q", ws_jar_names(cookies))
	client.jar_cookies_destroy(cookies, context.allocator)

	ws_jar_store(t, &jar, "hostonly=h; Path=/", "http://example.com/", true)
	cookies = client.jar_cookies_for(&jar, "http://sub.example.com/", context.allocator)
	testing.expectf(t, !strings.contains(ws_jar_names(cookies), "hostonly=h"), "host-only cookie leaked to subdomain")
	client.jar_cookies_destroy(cookies, context.allocator)
}

// SECURITY FINDINGS (confirmed, library-level):
// 1. Cookie_Jar has no public-suffix check (client/jar.odin:69-89, 251-257): a site on
//    example.com can set `Domain=com` (or example.co.uk set `Domain=co.uk`) and the cookie is
//    then sent to unrelated registrable domains like evil.com / evil.co.uk (cookie bleed).
// 2. jar_store accepts a `Secure` cookie received over plain http:// (client/jar.odin:69-137)
//    and lets it overwrite an existing Secure cookie for the same host, which is later sent over
//    https:// (RFC 6265bis 5.6 requires ignoring Secure cookies set over an insecure scheme).
// This test documents the current vulnerable behavior so the suite stays green until fixed;
// invert these expectations when the jar is hardened.
@(test)
web_security_cookie_jar_confirmed_findings_documented :: proc(t: ^testing.T) {
	jar: client.Cookie_Jar
	client.jar_init(&jar, context.allocator)
	defer client.jar_destroy(&jar)

	ws_jar_store(t, &jar, "tld=1; Domain=com; Path=/", "http://example.com/", false)
	cookies := client.jar_cookies_for(&jar, "http://evil.com/", context.allocator)
	testing.expectf(t, !strings.contains(ws_jar_names(cookies), "tld=1"), "Domain=com cookie must not bleed to evil.com: %q", ws_jar_names(cookies))
	client.jar_cookies_destroy(cookies, context.allocator)

	ws_jar_store(t, &jar, "uk=1; Domain=co.uk; Path=/", "http://example.co.uk/", false)
	cookies = client.jar_cookies_for(&jar, "http://evil.co.uk/", context.allocator)
	testing.expectf(t, !strings.contains(ws_jar_names(cookies), "uk=1"), "Domain=co.uk cookie must not bleed to evil.co.uk: %q", ws_jar_names(cookies))
	client.jar_cookies_destroy(cookies, context.allocator)

	// Legitimate Secure cookie set over https cannot be overwritten by an http response.
	ws_jar_store(t, &jar, "sess=legit; Secure; Path=/", "https://bank.example/", true)
	ws_jar_store(t, &jar, "sess=evil; Secure; Path=/", "http://bank.example/", false)
	ws_jar_store(t, &jar, "sess=evil2; Path=/", "http://bank.example/", false)
	cookies = client.jar_cookies_for(&jar, "https://bank.example/", context.allocator)
	testing.expectf(t, strings.contains(ws_jar_names(cookies), "sess=legit") && !strings.contains(ws_jar_names(cookies), "evil"),
		"http Set-Cookie must not overwrite https Secure cookie: %q", ws_jar_names(cookies))
	client.jar_cookies_destroy(cookies, context.allocator)
}

// --- 4. Client redirect, proxy, NO_PROXY and downgrade exploits ---

@(private="file")
ws_echo_handler :: proc() -> server.Handler {
	return server.handler(proc(req: ^server.Request, res: ^server.Response) {
		ws_respond_echo(req, res)
	})
}

@(private="file")
ws_respond_echo :: proc(req: ^server.Request, res: ^server.Response) {
	auth, has_auth := http.headers_get(req.headers, "authorization")
	pauth, has_pauth := http.headers_get(req.headers, "proxy-authorization")
	cookie, has_cookie := http.headers_get(req.headers, "cookie")
	custom, _ := http.headers_get(req.headers, "x-custom")
	sb := strings.builder_make(server.response_arena(res))
	fmt.sbprintf(&sb, "path=%s auth=%v:%s pauth=%v:%s cookie=%v:%s custom=%s",
		req.url.path, has_auth, auth, has_pauth, pauth, has_cookie, cookie, custom)
	server.respond_plain(res, strings.to_string(sb))
}

@(private="file")
WS_Redirect_Ctx :: struct {
	b_port: int,
}

@(private="file")
ws_redirect_handler :: proc(ctx: ^WS_Redirect_Ctx) -> server.Handler {
	return server.Handler{
		user_data = rawptr(ctx),
		handle = proc(h: ^server.Handler, req: ^server.Request, res: ^server.Response) {
			c := (^WS_Redirect_Ctx)(h.user_data)
			path := req.url.path
			switch {
			case path == "/same":
				http.headers_set(&res.headers, "location", "/land")
				server.respond(res, http.Status.Found)
			case path == "/cross":
				http.headers_set(&res.headers, "location", fmt.tprintf("http://localhost:%d/land", c.b_port))
				server.respond(res, http.Status.Found)
			case path == "/scheme-rel":
				http.headers_set(&res.headers, "location", fmt.tprintf("//localhost:%d/land", c.b_port))
				server.respond(res, http.Status.Found)
			case path == "/set-cookie-cross":
				http.headers_set(&res.headers, "set-cookie", "poison=1; Path=/")
				http.headers_set(&res.headers, "location", fmt.tprintf("http://localhost:%d/land", c.b_port))
				server.respond(res, http.Status.Found)
			case path == "/js":
				http.headers_set(&res.headers, "location", "javascript:alert(1)")
				server.respond(res, http.Status.Found)
			case path == "/file":
				http.headers_set(&res.headers, "location", "file:///etc/passwd")
				server.respond(res, http.Status.Found)
			case path == "/userinfo":
				http.headers_set(&res.headers, "location", fmt.tprintf("http://user:pass@127.0.0.1:%d/land", c.b_port))
				server.respond(res, http.Status.Found)
			case path == "/ftp":
				http.headers_set(&res.headers, "location", "ftp://evil.example/x")
				server.respond(res, http.Status.Found)
			case path == "/http-noslash":
				http.headers_set(&res.headers, "location", "http:evil.example/x")
				server.respond(res, http.Status.Found)
			case path == "/empty":
				http.headers_set(&res.headers, "location", "")
				server.respond(res, http.Status.Found)
			case path == "/loop":
				http.headers_set(&res.headers, "location", "/loop")
				server.respond(res, http.Status.Found)
			case strings.has_prefix(path, "/hop/"):
				n, ok := http.parse_decimal(path[len("/hop/"):])
				if ok && n > 1 {
					http.headers_set(&res.headers, "location", fmt.tprintf("/hop/%d", n - 1))
				} else {
					http.headers_set(&res.headers, "location", "/land")
				}
				server.respond(res, http.Status.Found)
			case:
				ws_respond_echo(req, res)
			}
		},
	}
}

@(private="file")
ws_new_opts :: proc() -> client.Opts {
	o := client.Default_Opts
	o.disable_keep_alive = true
	o.connect_timeout = 2 * time.Second
	o.timeout = 5 * time.Second
	return o
}

@(test)
web_security_client_redirect_cross_origin_stripping :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	defer client.close_idle_connections()

	b_st := iqa_start(ws_echo_handler())
	defer iqa_stop(b_st)
	ctx := WS_Redirect_Ctx{b_port = b_st.port}
	a_st := iqa_start(ws_redirect_handler(&ctx))
	defer iqa_stop(a_st)

	jar: client.Cookie_Jar
	client.jar_init(&jar, context.allocator)
	defer client.jar_destroy(&jar)
	ws_jar_store(t, &jar, "sid=jar-secret; Path=/", fmt.tprintf("http://127.0.0.1:%d/", a_st.port), true)

	// Cross-origin (host change 127.0.0.1 -> localhost): Authorization, Proxy-Authorization,
	// explicit Cookie and jar cookies must all be stripped, while non-sensitive headers stay.
	r: client.Request
	client.request_init(&r, .Get, context.temp_allocator)
	defer client.request_destroy(&r)
	http.headers_set(&r.headers, "Authorization", "Bearer secret")
	http.headers_set(&r.headers, "Proxy-Authorization", "Basic c2VjcmV0")
	http.headers_set(&r.headers, "Cookie", "explicit=1")
	http.headers_set(&r.headers, "X-Custom", "keep")
	o := ws_new_opts()
	o.jar = &jar
	res, err := client.request(&r, fmt.tprintf("http://127.0.0.1:%d/cross", a_st.port), o)
	body := res.body
	testing.expectf(t, err == nil && res.status == .OK, "cross redirect: err=%v status=%v", err, res.status)
	testing.expectf(t, strings.contains(body, "path=/land") && strings.contains(body, "auth=false:") &&
		strings.contains(body, "pauth=false:") && strings.contains(body, "cookie=false:") && strings.contains(body, "custom=keep"),
		"cross-origin leaked sensitive headers: %q", body)
	client.response_destroy(&res)

	// Scheme-relative redirect `//localhost:port/land` is also cross-origin and stripped.
	client.request_init(&r, .Get, context.temp_allocator)
	http.headers_set(&r.headers, "Authorization", "Bearer secret")
	http.headers_set(&r.headers, "X-Custom", "keep")
	res, err = client.request(&r, fmt.tprintf("http://127.0.0.1:%d/scheme-rel", a_st.port), o)
	body = res.body
	testing.expectf(t, err == nil && res.status == .OK && strings.contains(body, "auth=false:") && strings.contains(body, "custom=keep"),
		"scheme-relative redirect leaked auth: %v %v %q", err, res.status, body)
	client.response_destroy(&res)

	// Same-origin redirect preserves Authorization, explicit cookie and jar cookie.
	client.request_init(&r, .Get, context.temp_allocator)
	http.headers_set(&r.headers, "Authorization", "Bearer secret")
	http.headers_set(&r.headers, "Cookie", "explicit=1")
	http.headers_set(&r.headers, "X-Custom", "keep")
	res, err = client.request(&r, fmt.tprintf("http://127.0.0.1:%d/same", a_st.port), o)
	body = res.body
	testing.expectf(t, err == nil && res.status == .OK && strings.contains(body, "auth=true:Bearer secret") &&
		strings.contains(body, "explicit=1") && strings.contains(body, "sid=jar-secret") && strings.contains(body, "custom=keep"),
		"same-origin redirect lost headers: %v %v %q", err, res.status, body)
	client.response_destroy(&res)

	// Set-Cookie on a cross-origin redirect response is scoped to the redirecting origin
	// (127.0.0.1), never sent to the redirect target (localhost).
	client.request_init(&r, .Get, context.temp_allocator)
	res, err = client.request(&r, fmt.tprintf("http://127.0.0.1:%d/set-cookie-cross", a_st.port), o)
	body = res.body
	testing.expectf(t, err == nil && res.status == .OK && strings.contains(body, "cookie=false:"), "cross Set-Cookie leak: %v %v %q", err, res.status, body)
	client.response_destroy(&res)
	cookies := client.jar_cookies_for(&jar, fmt.tprintf("http://localhost:%d/", b_st.port), context.allocator)
	testing.expectf(t, !strings.contains(ws_jar_names(cookies), "poison=1"), "poison cookie scoped to wrong host: %q", ws_jar_names(cookies))
	client.jar_cookies_destroy(cookies, context.allocator)
	cookies = client.jar_cookies_for(&jar, fmt.tprintf("http://127.0.0.1:%d/", a_st.port), context.allocator)
	testing.expectf(t, strings.contains(ws_jar_names(cookies), "poison=1"), "poison cookie missing on redirect origin: %q", ws_jar_names(cookies))
	client.jar_cookies_destroy(cookies, context.allocator)
}

@(test)
web_security_client_redirect_schemes_and_loops :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	defer client.close_idle_connections()

	b_st := iqa_start(ws_echo_handler())
	defer iqa_stop(b_st)
	ctx := WS_Redirect_Ctx{b_port = b_st.port}
	a_st := iqa_start(ws_redirect_handler(&ctx))
	defer iqa_stop(a_st)
	base := fmt.tprintf("http://127.0.0.1:%d", a_st.port)
	o := ws_new_opts()

	// Dangerous / unsupported Location schemes and userinfo are rejected without following.
	for tc in ([]struct{path: string, want: client.Error}{
		{"/js", .Invalid_URL},
		{"/file", .Unsupported_Scheme},
		{"/userinfo", .Invalid_URL},
		{"/ftp", .Unsupported_Scheme},
		{"/http-noslash", .Invalid_URL},
	}) {
		res, err := client.get(fmt.tprintf("%s%s", base, tc.path), o)
		testing.expectf(t, err == tc.want, "Location %s: got err %v, want %v", tc.path, err, tc.want)
		client.response_destroy(&res)
	}

	// Empty Location is not followed: the 3xx response is delivered to the caller.
	res, err := client.get(fmt.tprintf("%s/empty", base), o)
	testing.expectf(t, err == nil && res.status == .Found, "empty Location: err=%v status=%v", err, res.status)
	client.response_destroy(&res)

	// Userinfo in the initial URL is refused too.
	res, err = client.get(fmt.tprintf("http://user:pass@127.0.0.1:%d/land", b_st.port), o)
	testing.expectf(t, err == .Invalid_URL, "initial URL userinfo: got %v", err)
	client.response_destroy(&res)

	// Self-loop and 15-hop chain exceed max_redirects; max_redirects < 0 disables following.
	res, err = client.get(fmt.tprintf("%s/loop", base), {max_redirects = 5, disable_keep_alive = true, timeout = 5 * time.Second})
	testing.expectf(t, err == .Too_Many_Redirects, "redirect loop: got %v", err)
	client.response_destroy(&res)

	o_disabled := ws_new_opts()
	o_disabled.max_redirects = -1
	res, err = client.get(fmt.tprintf("%s/loop", base), o_disabled)
	testing.expectf(t, err == nil && res.status == .Found, "max_redirects=-1: err=%v status=%v", err, res.status)
	client.response_destroy(&res)

	o_ten := ws_new_opts()
	o_ten.max_redirects = 10
	res, err = client.get(fmt.tprintf("%s/hop/15", base), o_ten)
	testing.expectf(t, err == .Too_Many_Redirects, "15 hops with max_redirects=10: got %v", err)
	client.response_destroy(&res)

	o_fifteen := ws_new_opts()
	o_fifteen.max_redirects = 15
	res, err = client.get(fmt.tprintf("%s/hop/15", base), o_fifteen)
	body := res.body
	testing.expectf(t, err == nil && res.status == .OK && strings.contains(body, "path=/land"), "15 hops with max_redirects=15: err=%v status=%v body=%q", err, res.status, body)
	client.response_destroy(&res)
}

@(private="file")
WS_Count_Echo_Ctx :: struct {
	count: i32,
}

@(private="file")
ws_count_echo_handler :: proc(ctx: ^WS_Count_Echo_Ctx) -> server.Handler {
	return server.Handler{
		user_data = rawptr(ctx),
		handle = proc(h: ^server.Handler, req: ^server.Request, res: ^server.Response) {
			c := (^WS_Count_Echo_Ctx)(h.user_data)
			sync.atomic_add(&c.count, 1)
			ws_respond_echo(req, res)
		},
	}
}

@(private="file")
ws_allow_redirect :: proc(_: http.Status, _: string, _: string, _: int, _: rawptr) -> bool {
	return true
}

@(test)
web_security_client_https_downgrade_redirect :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	defer client.close_idle_connections()

	http_ctx := WS_Count_Echo_Ctx{}
	http_st := iqa_start(ws_count_echo_handler(&http_ctx))
	defer iqa_stop(http_st)

	// Reuse WS_Redirect_Ctx with b_port pointing at the plain-HTTP server: `/cross` redirects to
	// `http://localhost:<http_port>/land`, which is a scheme downgrade from https://127.0.0.1.
	tls_ctx := WS_Redirect_Ctx{b_port = http_st.port}
	tls_opts := server.Default_Server_Opts
	tls_opts.thread_count = 2
	tls_opts.tls = server.TLS_Opts{
		cert_file = WS_TLS_DIR + "server_a.pem",
		key_file  = WS_TLS_DIR + "server_a.key",
	}
	tls_st := iqa_start(ws_redirect_handler(&tls_ctx), tls_opts)
	defer iqa_stop(tls_st)

	o := ws_new_opts()
	o.tls_ca_file = WS_TLS_DIR + "ca_a.pem"
	o.timeout = 10 * time.Second
	url := fmt.tprintf("https://127.0.0.1:%d/cross", tls_st.port)

	// Default: https:// -> http:// downgrade is refused before any plaintext request is made.
	r: client.Request
	client.request_init(&r, .Get, context.temp_allocator)
	defer client.request_destroy(&r)
	http.headers_set(&r.headers, "Authorization", "Bearer secret")
	res, err := client.request(&r, url, o)
	testing.expectf(t, err == .Insecure_Redirect, "downgrade default: got %v", err)
	client.response_destroy(&res)
	testing.expectf(t, sync.atomic_load(&http_ctx.count) == 0, "downgrade still reached http target")

	// An explicit hook can allow the downgrade; sensitive headers are still stripped because the
	// scheme change is cross-origin.
	o_allow := o
	o_allow.on_redirect = ws_allow_redirect
	client.request_init(&r, .Get, context.temp_allocator)
	http.headers_set(&r.headers, "Authorization", "Bearer secret")
	http.headers_set(&r.headers, "X-Custom", "keep")
	res, err = client.request(&r, url, o_allow)
	body := res.body
	testing.expectf(t, err == nil && res.status == .OK && strings.contains(body, "auth=false:") && strings.contains(body, "custom=keep"),
		"allowed downgrade leaked auth: err=%v status=%v body=%q", err, res.status, body)
	client.response_destroy(&res)
	testing.expectf(t, sync.atomic_load(&http_ctx.count) == 1, "allowed downgrade did not reach http target")
}

@(private="file")
WS_Proxy_Ctx :: struct {
	count: i32,
}

@(private="file")
ws_proxy_handler :: proc(ctx: ^WS_Proxy_Ctx) -> server.Handler {
	return server.Handler{
		user_data = rawptr(ctx),
		handle = proc(h: ^server.Handler, req: ^server.Request, res: ^server.Response) {
			c := (^WS_Proxy_Ctx)(h.user_data)
			sync.atomic_add(&c.count, 1)
			body := strings.concatenate({"proxied:", req.url.raw}, server.response_arena(res))
			server.respond_plain(res, body)
		},
	}
}

@(private="file")
ws_check_proxy_get :: proc(t: ^testing.T, url, proxy_url, no_proxy: string, want_direct: bool, label: string) {
	o := ws_new_opts()
	o.proxy = proxy_url
	o.no_proxy = no_proxy
	res, err := client.get(url, o)
	body := res.body
	client.response_destroy(&res)
	testing.expectf(t, err == nil, "%s: err=%v", label, err)
	if want_direct {
		testing.expectf(t, body == "direct", "%s: expected direct, got %q", label, body)
	} else {
		testing.expectf(t, strings.has_prefix(body, "proxied:"), "%s: expected proxy, got %q", label, body)
	}
}

@(test)
web_security_client_no_proxy_bypass_tricks :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	defer client.close_idle_connections()

	direct_st := iqa_start(server.handler(proc(_: ^server.Request, res: ^server.Response) {
		server.respond_plain(res, "direct")
	}))
	defer iqa_stop(direct_st)
	proxy_ctx := WS_Proxy_Ctx{}
	proxy_st := iqa_start(ws_proxy_handler(&proxy_ctx))
	defer iqa_stop(proxy_st)

	proxy_url := fmt.tprintf("http://127.0.0.1:%d", proxy_st.port)
	direct_url := fmt.tprintf("http://127.0.0.1:%d/", direct_st.port)

	// Proxy baseline: absolute-form request target reaches the proxy.
	before := sync.atomic_load(&proxy_ctx.count)
	res, err := client.get("http://example.invalid:8080/x", {proxy = proxy_url, disable_keep_alive = true, timeout = 5 * time.Second})
	body := res.body
	client.response_destroy(&res)
	testing.expectf(t, err == nil && body == "proxied:http://example.invalid:8080/x", "proxy baseline: err=%v body=%q", err, body)
	testing.expectf(t, sync.atomic_load(&proxy_ctx.count) == before + 1, "proxy count baseline")

	// Exact IP / CIDR / wildcard bypasses.
	ws_check_proxy_get(t, direct_url, proxy_url, "*", true, "no_proxy=*")
	ws_check_proxy_get(t, direct_url, proxy_url, "127.0.0.1", true, "no_proxy exact IP")
	ws_check_proxy_get(t, direct_url, proxy_url, fmt.tprintf("127.0.0.1:%d", direct_st.port), true, "no_proxy IP:port match")
	ws_check_proxy_get(t, direct_url, proxy_url, "127.0.0.0/8", true, "no_proxy CIDR")
	ws_check_proxy_get(t, direct_url, proxy_url, ".localhost", false, "no_proxy .localhost vs 127.0.0.1")

	// Port and suffix traps must NOT bypass.
	ws_check_proxy_get(t, direct_url, proxy_url, "127.0.0.1:1", false, "no_proxy wrong port")
	ws_check_proxy_get(t, direct_url, proxy_url, "localhost", false, "no_proxy localhost vs 127.0.0.1")
	ws_check_proxy_get(t, fmt.tprintf("http://localhost:%d/", direct_st.port), proxy_url, "127.0.0.1", false, "no_proxy IP vs localhost")
	ws_check_proxy_get(t, fmt.tprintf("http://localhost:%d/", direct_st.port), proxy_url, "host", false, "no_proxy suffix without dot")
	ws_check_proxy_get(t, fmt.tprintf("http://localhost:%d/", direct_st.port), proxy_url, "localhost", true, "no_proxy localhost exact")
	ws_check_proxy_get(t, fmt.tprintf("http://localhost:%d/", direct_st.port), proxy_url, ".localhost", true, "no_proxy .localhost exact")
	ws_check_proxy_get(t, "http://evil127.0.0.1:8080/", proxy_url, "127.0.0.1", false, "no_proxy 127.0.0.1 vs evil127.0.0.1")
	ws_check_proxy_get(t, "http://notlocalhost:8080/", proxy_url, "localhost", false, "no_proxy localhost vs notlocalhost")
}
