package tests_client

import "core:bytes"
import "core:mem"
import "core:os"
import "core:strings"
import "core:testing"

import http "../.."
import "../../client"

@(private="file")
destroy_target :: proc(t: client.Target, allocator: mem.Allocator) {
	delete(t.host, allocator)
	delete(t.host_header, allocator)
	delete(t.target, allocator)
}

@(test)
stage1_parse_url_errors_do_not_leak_host :: proc(t: ^testing.T) {
	for url in ([]string{
		"http://x:0/",
		"http://x:65536/",
		"http://x:/",
		"http://x:8a/",
	}) {
		_, err := client.parse_url(url, context.allocator)
		testing.expectf(t, err == client.Error.Invalid_URL, "%q: %v", url, err)
	}
}

@(test)
stage1_resolve_url_preserves_empty_segments_and_uses_allocator :: proc(t: ^testing.T) {
	base, berr := client.parse_url("http://example.com/a/b/c", context.temp_allocator)
	testing.expect_value(t, berr, client.Error.None)

	Case :: struct { loc, want: string }
	for tc in ([]Case{
		{"/a//b", "http://example.com/a//b"},
		{"/a//b/../c", "http://example.com/a//c"},
		{"/a/./b/../c/", "http://example.com/a/c/"},
		{"../up", "http://example.com/a/up"},
		{"//other.test/x", "http://other.test/x"},
		{"#frag", "http://example.com/a/b/c"},
	}) {
		got, err := client.resolve_url(base, tc.loc, context.allocator)
		testing.expectf(t, err == nil, "%q: %v", tc.loc, err)
		if err != nil { continue }
		testing.expectf(t, client.target_url(got, context.temp_allocator) == tc.want,
			"%q: got %q, want %q", tc.loc, client.target_url(got, context.temp_allocator), tc.want)
		destroy_target(got, context.allocator)
	}
}

@(test)
stage1_request_init_destroy_reset_source :: proc(t: ^testing.T) {
	dir, derr := os.make_directory_temp("", "odin-http-client-*", context.temp_allocator)
	if !testing.expectf(t, derr == nil, "temp dir: %v", derr) { return }
	defer os.remove_all(dir)
	path := strings.concatenate({dir, "/body"}, context.temp_allocator)
	testing.expect_value(t, os.write_entire_file(path, "data"), nil)

	r: client.Request
	client.request_init(&r, .Put, context.temp_allocator)
	testing.expect(t, r.source.read == nil && r._file == nil)
	testing.expect_value(t, client.body_from_file(&r, path, context.temp_allocator), nil)
	testing.expect(t, r.source.read != nil && r._file != nil)
	client.request_destroy(&r)
	testing.expect(t, r.source.read == nil && r.source.user_data == nil && r._file == nil)

	// Initializing a destroyed request clears any stale source again.
	r.source = {length = 3}
	client.request_init(&r, .Get, context.temp_allocator)
	testing.expect(t, r.source.read == nil && r.source.user_data == nil && r._file == nil)
	client.request_destroy(&r)
}

@(test)
stage1_with_json_failure_leaves_no_partial_json :: proc(t: ^testing.T) {
	Bad :: struct {
		ok:  string,
		bad: ^int,
	}
	value := 1
	bad := Bad{ok = "partial", bad = &value}

	r: client.Request
	client.request_init(&r, .Get, context.temp_allocator)
	defer client.request_destroy(&r)
	bytes.buffer_write_string(&r.body, "keep")
	err := client.with_json(&r, bad)
	testing.expectf(t, err != nil, "expected marshal error")
	testing.expect_value(t, string(bytes.buffer_to_bytes(&r.body)), "keep")
	testing.expect_value(t, r.method, http.Method.Get)
	testing.expect(t, !http.headers_has_unsafe(r.headers, "content-type"))

	Good :: struct { x: int }
	if gerr := client.with_json(&r, Good{x = 1}); gerr != nil {
		testing.expectf(t, false, "marshal: %v", gerr)
	}
	testing.expect_value(t, r.method, http.Method.Post)
	testing.expect_value(t, string(bytes.buffer_to_bytes(&r.body)), "{\"x\":1}")
	testing.expect_value(t, http.headers_get_unsafe(r.headers, "content-type"), "application/json")
}

@(test)
stage1_parser_205_and_complete_chunk_line_limit :: proc(t: ^testing.T) {
	p := parse("HTTP/1.1 205 Reset Content\r\nContent-Length: 5\r\n\r\nhello", 0)
	testing.expectf(t, p.err == nil && p.parser.status == 205 && p.parser.state == .Done && len(p.parser.body) == 0,
		"205: err=%v status=%v state=%v body=%i", p.err, p.parser.status, p.parser.state, len(p.parser.body))
	parsed_destroy(p)
	free(p)

	complete := strings.concatenate({
		"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5;",
		strings.repeat("e", 5000, context.temp_allocator),
		"\r\n",
	}, context.temp_allocator)
	p = parse(complete, 0)
	testing.expectf(t, p.err == client.Error.Invalid_Response, "long complete chunk line: %v", p.err)
	parsed_destroy(p)
	free(p)
}

@(test)
stage1_sse_event_size_and_retry_overflow :: proc(t: ^testing.T) {
	Count :: struct { n: int }
	got: Count
	s: client.SSE
	client.sse_init(&s, proc(ev: client.SSE_Event, user_data: rawptr) -> bool {
		(^Count)(user_data).n += 1
		return true
	}, &got)
	defer client.sse_destroy(&s)
	s.max_event_size = 16
	testing.expect(t, client.sse_feed(&s, transmute([]byte)string("data: 1234567890\n")))
	testing.expect(t, !client.sse_feed(&s, transmute([]byte)string("data: 1234567890\n")) && s.too_long)
	testing.expect_value(t, got.n, 0)

	r: client.SSE
	client.sse_init(&r, proc(ev: client.SSE_Event, user_data: rawptr) -> bool { return true })
	defer client.sse_destroy(&r)
	testing.expect(t, client.sse_feed(&r, transmute([]byte)string("retry: 1500\n")))
	testing.expect_value(t, r.retry_ms, 1500)
	testing.expect(t, client.sse_feed(&r, transmute([]byte)string("retry: 999999999999999999999999999\n")))
	testing.expect_value(t, r.retry_ms, 1500)
	testing.expect(t, client.sse_feed(&r, transmute([]byte)string("retry: 12\n")))
	testing.expect_value(t, r.retry_ms, 12)
}
