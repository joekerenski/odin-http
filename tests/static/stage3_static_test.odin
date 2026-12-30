package tests_static

import "base:runtime"

import "core:fmt"
import "core:os"
import "core:path/filepath"
import "core:strings"
import "core:testing"
import "core:time"

import server "../../server"
import static "../../static"

@(private="file")
stage3_make_dir :: proc(t: ^testing.T) -> string {
	tmp, tmp_err := os.temp_directory(context.allocator)
	testing.expectf(t, tmp_err == nil, "temp_directory: %v", tmp_err)
	if tmp_err != nil { return "" }
	defer delete(tmp)

	dir, dir_err := os.make_directory_temp(tmp, "odin-http-s3-static-*", context.allocator)
	testing.expectf(t, dir_err == nil, "make_directory_temp: %v", dir_err)
	if dir_err != nil { return "" }
	return dir
}

@(private="file")
stage3_write :: proc(t: ^testing.T, dir, name, content: string) -> string {
	path, join_err := filepath.join({dir, name}, context.temp_allocator)
	testing.expectf(t, join_err == nil, "join %s: %v", name, join_err)
	if join_err != nil { return "" }
	write_err := os.write_entire_file(path, transmute([]byte)content)
	testing.expectf(t, write_err == nil, "write %s: %v", path, write_err)
	return path
}

@(private="file")
stage3_start :: proc(t: ^testing.T, dir: string) -> (ts: ^Test_Server, h: ^server.Handler) {
	h = new(server.Handler)
	h^ = static.dir_handler("/static", dir, static.Default_Opts, runtime.heap_allocator())
	ts = server_start(t, h^)
	return
}

@(private="file")
stage3_stop :: proc(ts: ^Test_Server, h: ^server.Handler) {
	server_stop(ts)
	static.dir_handler_destroy(h)
	free(h)
}

@(test)
stage3_static_preconditions_and_order :: proc(t: ^testing.T) {
	dir := stage3_make_dir(t)
	if dir == "" { return }
	defer {
		_ = os.remove_all(dir)
		delete(dir)
	}
	stage3_write(t, dir, "data.txt", "hello preconditions")
	ts, h := stage3_start(t, dir)
	defer stage3_stop(ts, h)

	resp := roundtrip(ts, "GET /static/data.txt HTTP/1.1\r\nHost: x\r\n\r\n")
	testing.expect_value(t, status_of(resp), 200)
	etag := header_val(resp, "etag")
	last_mod := header_val(resp, "last-modified")
	testing.expectf(t, len(etag) > 2 && etag[0] == '"' && etag[len(etag) - 1] == '"', "bad etag %q", etag)
	testing.expectf(t, len(last_mod) > 0 && strings.has_suffix(last_mod, " GMT"), "bad last-modified %q", last_mod)

	// If-Match uses strong comparison and applies to every method.
	r := roundtrip(ts, fmt.tprintf("GET /static/data.txt HTTP/1.1\r\nHost: x\r\nIf-Match: %s\r\n\r\n", etag))
	testing.expectf(t, status_of(r) == 200 && body_of(r) == "hello preconditions", "if-match exact: %q", r)

	r = roundtrip(ts, "GET /static/data.txt HTTP/1.1\r\nHost: x\r\nIf-Match: \"stale\"\r\n\r\n")
	testing.expectf(t, status_of(r) == 412 && body_of(r) == "" && header_val(r, "content-type") == "", "if-match mismatch: %q", r)

	r = roundtrip(ts, fmt.tprintf("GET /static/data.txt HTTP/1.1\r\nHost: x\r\nIf-Match: W/%s\r\n\r\n", etag))
	testing.expectf(t, status_of(r) == 412, "if-match weak: %q", r)

	r = roundtrip(ts, "GET /static/data.txt HTTP/1.1\r\nHost: x\r\nIf-Match: *\r\n\r\n")
	testing.expectf(t, status_of(r) == 200 && body_of(r) == "hello preconditions", "if-match star: %q", r)

	r = roundtrip(ts, fmt.tprintf("GET /static/data.txt HTTP/1.1\r\nHost: x\r\nIf-Match: \"stale\", %s\r\n\r\n", etag))
	testing.expectf(t, status_of(r) == 200, "if-match list: %q", r)

	r = roundtrip(ts, "POST /static/data.txt HTTP/1.1\r\nHost: x\r\nIf-Match: \"stale\"\r\nContent-Length: 0\r\n\r\n")
	testing.expectf(t, status_of(r) == 412, "post if-match mismatch: %q", r)

	r = roundtrip(ts, fmt.tprintf("POST /static/data.txt HTTP/1.1\r\nHost: x\r\nIf-Match: %s\r\nContent-Length: 0\r\n\r\n", etag))
	testing.expectf(t, status_of(r) == 200 && body_of(r) == "hello preconditions", "post if-match match: %q", r)

	// If-Unmodified-Since passes when the file wasn't modified after the date.
	r = roundtrip(ts, fmt.tprintf("GET /static/data.txt HTTP/1.1\r\nHost: x\r\nIf-Unmodified-Since: %s\r\n\r\n", last_mod))
	testing.expectf(t, status_of(r) == 200 && body_of(r) == "hello preconditions", "ius equal: %q", r)

	r = roundtrip(ts, "GET /static/data.txt HTTP/1.1\r\nHost: x\r\nIf-Unmodified-Since: Mon, 01 Jan 2001 00:00:00 GMT\r\n\r\n")
	testing.expectf(t, status_of(r) == 412 && body_of(r) == "", "ius old: %q", r)

	r = roundtrip(ts, "GET /static/data.txt HTTP/1.1\r\nHost: x\r\nIf-Unmodified-Since: Fri, 01 Jan 2100 00:00:00 GMT\r\n\r\n")
	testing.expectf(t, status_of(r) == 200, "ius future: %q", r)

	r = roundtrip(ts, "GET /static/data.txt HTTP/1.1\r\nHost: x\r\nIf-Unmodified-Since: garbage\r\n\r\n")
	testing.expectf(t, status_of(r) == 200, "ius invalid: %q", r)

	// If-Match makes If-Unmodified-Since ignored (RFC 9110 13.1.4).
	r = roundtrip(ts, fmt.tprintf("GET /static/data.txt HTTP/1.1\r\nHost: x\r\nIf-Match: %s\r\nIf-Unmodified-Since: Mon, 01 Jan 2001 00:00:00 GMT\r\n\r\n", etag))
	testing.expectf(t, status_of(r) == 200, "if-match ignores ius: %q", r)

	// RFC 9110 13.2.2 evaluation order.
	r = roundtrip(ts, fmt.tprintf("GET /static/data.txt HTTP/1.1\r\nHost: x\r\nIf-Match: \"stale\"\r\nIf-None-Match: %s\r\nIf-Modified-Since: %s\r\n\r\n", etag, last_mod))
	testing.expectf(t, status_of(r) == 412, "if-match before inm/ims: %q", r)

	r = roundtrip(ts, fmt.tprintf("GET /static/data.txt HTTP/1.1\r\nHost: x\r\nIf-Unmodified-Since: Mon, 01 Jan 2001 00:00:00 GMT\r\nIf-None-Match: %s\r\nIf-Modified-Since: %s\r\n\r\n", etag, last_mod))
	testing.expectf(t, status_of(r) == 412, "ius before inm/ims: %q", r)

	r = roundtrip(ts, fmt.tprintf("GET /static/data.txt HTTP/1.1\r\nHost: x\r\nIf-Match: %s\r\nIf-None-Match: %s\r\n\r\n", etag, etag))
	testing.expectf(t, status_of(r) == 304 && body_of(r) == "", "if-match + inm: %q", r)

	r = roundtrip(ts, "GET /static/data.txt HTTP/1.1\r\nHost: x\r\nIf-Match: \"stale\"\r\nRange: bytes=0-4\r\n\r\n")
	testing.expectf(t, status_of(r) == 412, "if-match before range: %q", r)
}

@(test)
stage3_static_etag_includes_inode :: proc(t: ^testing.T) {
	dir := stage3_make_dir(t)
	if dir == "" { return }
	defer {
		_ = os.remove_all(dir)
		delete(dir)
	}
	path := stage3_write(t, dir, "swap.txt", "AAAA")
	replacement := stage3_write(t, dir, "swap.new", "BBBB")
	ts, h := stage3_start(t, dir)
	defer stage3_stop(ts, h)

	resp := roundtrip(ts, "GET /static/swap.txt HTTP/1.1\r\nHost: x\r\n\r\n")
	testing.expectf(t, status_of(resp) == 200 && body_of(resp) == "AAAA", "before swap: %q", resp)
	etag_before := header_val(resp, "etag")

	tm := time.unix(1_700_000_000, 123_456_789)
	set_mtime :: proc(t: ^testing.T, p: string, tm: time.Time) {
		f, open_err := os.open(p, {.Write})
		testing.expectf(t, open_err == nil, "open %s: %v", p, open_err)
		if open_err != nil { return }
		time_err := os.fchtimes(f, tm, tm)
		testing.expectf(t, time_err == nil, "fchtimes %s: %v", p, time_err)
		_ = os.close(f)
	}
	set_mtime(t, path, tm)
	set_mtime(t, replacement, tm)

	// Both files now have the same size and mtime; only their inodes differ.
	fi_a, err_a := os.stat(path, context.temp_allocator)
	testing.expectf(t, err_a == nil, "stat a: %v", err_a)
	fi_b, err_b := os.stat(replacement, context.temp_allocator)
	testing.expectf(t, err_b == nil, "stat b: %v", err_b)
	testing.expect_value(t, fi_a.size, fi_b.size)
	testing.expectf(t, fi_a.inode != fi_b.inode, "expected different inodes")
	testing.expectf(t, time.to_unix_nanoseconds(fi_a.modification_time) == time.to_unix_nanoseconds(fi_b.modification_time), "mtime mismatch")
	os.file_info_delete(fi_a, context.temp_allocator)
	os.file_info_delete(fi_b, context.temp_allocator)

	_ = os.remove(path)
	rename_err := os.rename(replacement, path)
	testing.expectf(t, rename_err == nil, "rename: %v", rename_err)

	resp = roundtrip(ts, "GET /static/swap.txt HTTP/1.1\r\nHost: x\r\n\r\n")
	testing.expectf(t, status_of(resp) == 200 && body_of(resp) == "BBBB", "after swap: %q", resp)
	etag_after := header_val(resp, "etag")
	testing.expectf(t, etag_before != etag_after, "etag collided across inode replacement: %q", etag_after)

	resp = roundtrip(ts, fmt.tprintf("GET /static/swap.txt HTTP/1.1\r\nHost: x\r\nIf-None-Match: %s\r\n\r\n", etag_before))
	testing.expectf(t, status_of(resp) == 200 && body_of(resp) == "BBBB", "old etag should not match: %q", resp)
	resp = roundtrip(ts, fmt.tprintf("GET /static/swap.txt HTTP/1.1\r\nHost: x\r\nIf-None-Match: %s\r\n\r\n", etag_after))
	testing.expectf(t, status_of(resp) == 304, "new etag should match: %q", resp)
}
