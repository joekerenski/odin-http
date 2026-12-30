package tests_unit

import "core:bytes"
import "core:mem"
import "core:net"
import "core:strings"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"

import http "../.."
import middleware "../../middleware"
import router "../../router"
import server "../../server"

@(private="file")
test_noop_handler :: proc(_: ^server.Handler, _: ^server.Request, _: ^server.Response) {}

@(private="file")
test_noop := server.Handler{handle = test_noop_handler}

@(test)
router_destroy_is_leak_free_and_idempotent :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, context.allocator)
	defer mem.tracking_allocator_destroy(&track)
	alloc := mem.tracking_allocator(&track)

	before := context.allocator

	context.allocator = alloc
	defer context.allocator = before

	r: router.Router
	router.router_init(&r)
	testing.expect(t, router.route_get(&r, "/users/:id/comments/:cid", test_noop) == .None)
	testing.expect(t, router.route_get(&r, "/plain", test_noop) == .None)
	testing.expect(t, router.route_post(&r, "/users/:id", test_noop) == .None)
	testing.expect(t, router.route_get(&r, "/static/*path", test_noop) == .None)
	testing.expect(t, router.route_all(&r, "/fallback/:name", test_noop) == .None)

	route, params, ok := router.router_match(&r, .Get, "/users/42/comments/7", context.temp_allocator)
	testing.expect(t, ok && route.pattern == "/users/:id/comments/:cid")
	testing.expect(t, len(params) == 2 && params[0] == "42" && params[1] == "7")

	router.router_destroy(&r)
	context.allocator = before
	testing.expect(t, context.allocator.data == before.data && context.allocator.procedure == before.procedure,
		"router_destroy must not mutate the caller's context.allocator")
	testing.expectf(t, len(track.allocation_map) == 0, "%v tracked allocations leaked after router_destroy", len(track.allocation_map))
	testing.expect(t, len(track.bad_free_array) == 0)
	testing.expect(t, r.methods[.Get] == nil && r.any_method == nil)

	// Double-destroy is a no-op.
	router.router_destroy(&r)
	testing.expect(t, len(track.bad_free_array) == 0)
}

@(test)
query_get_percent_decoded_handles_plus :: proc(t: ^testing.T) {
	u := http.url_parse("/search?q=hello+world%21&plus=%2B&raw=hello+world")
	v, ok := http.query_get_percent_decoded(u, "q", context.temp_allocator)
	testing.expectf(t, ok && v == "hello world!", "q = %q, %v", v, ok)
	v, ok = http.query_get_percent_decoded(u, "plus", context.temp_allocator)
	testing.expectf(t, ok && v == "+", "plus = %q, %v", v, ok)
	v, ok = http.query_get_percent_decoded(u, "raw", context.temp_allocator)
	testing.expectf(t, ok && v == "hello world", "raw = %q, %v", v, ok)

	raw, raw_ok := http.query_get(u, "raw")
	testing.expect(t, raw_ok && raw == "hello+world")

	_, ok = http.query_get_percent_decoded(u, "missing", context.temp_allocator)
	testing.expect(t, !ok)
}

@(test)
rate_limit_reinit_does_not_leak_or_mutate_opts :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, context.allocator)
	defer mem.tracking_allocator_destroy(&track)
	alloc := mem.tracking_allocator(&track)

	opts := middleware.Rate_Limit_Opts{window = time.Second, max = 1}
	data: middleware.Rate_Limit_Data
	next := server.Handler{handle = test_noop_handler}

	_ = middleware.rate_limit(&data, &next, &opts, alloc)
	testing.expectf(t, opts.max_clients == 0, "opts.max_clients was mutated to %v", opts.max_clients)
	testing.expectf(t, data.max_clients == 100_000, "effective max_clients = %v", data.max_clients)

	// Re-initializing must release the previous hits map and not mutate the caller's options.
	_ = middleware.rate_limit(&data, &next, &opts, alloc)
	testing.expect(t, opts.max_clients == 0)

	middleware.rate_limit_destroy(&data)
	middleware.rate_limit_destroy(&data)
	testing.expectf(t, len(track.allocation_map) == 0, "%v tracked allocations leaked after rate_limit_destroy", len(track.allocation_map))
	testing.expect(t, len(track.bad_free_array) == 0)
}

@(test)
request_client_key_xff_scan :: proc(t: ^testing.T) {
	req: server.Request
	server.request_init(&req, context.allocator)
	defer delete(req.headers._kv)
	req.client = net.Endpoint{address = net.parse_address("9.9.9.9")}
	http.headers_set_lower(&req.headers, "x-forwarded-for", "1.2.3.4, 5.6.7.8, 2001:db8::1")

	key := middleware.request_client_key(&req, 1)
	ip6, is_ip6 := key.(net.IP6_Address)
	testing.expect(t, is_ip6 && ip6 == net.IP6_Address{0x2001, 0x0db8, 0, 0, 0, 0, 0, 0})

	key = middleware.request_client_key(&req, 2)
	ip4, is_ip4 := key.(net.IP4_Address)
	testing.expect(t, is_ip4 && ip4 == net.IP4_Address{5, 6, 7, 8})

	// Not enough X-Forwarded-For entries: fall back to the TCP peer.
	key = middleware.request_client_key(&req, 4)
	ip4, is_ip4 = key.(net.IP4_Address)
	testing.expect(t, is_ip4 && ip4 == net.IP4_Address{9, 9, 9, 9})

	// Malformed entry: also falls back to the TCP peer.
	http.headers_set_lower(&req.headers, "x-forwarded-for", "garbage, 1.2.3.4")
	key = middleware.request_client_key(&req, 1)
	ip4, is_ip4 = key.(net.IP4_Address)
	testing.expect(t, is_ip4 && ip4 == net.IP4_Address{1, 2, 3, 4})

	// The backward scan is allocation-free.
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, context.allocator)
	defer mem.tracking_allocator_destroy(&track)
	alloc := mem.tracking_allocator(&track)
	before := track.total_allocation_count
	saved := context.allocator
	context.allocator = alloc
	_ = middleware.request_client_key(&req, 2)
	context.allocator = saved
	testing.expectf(t, track.total_allocation_count == before, "request_client_key allocated %v times",
		track.total_allocation_count - before)
}

@(test)
cookie_validation_and_quoting :: proc(t: ^testing.T) {
	testing.expect(t, !http.cookie_valid({name = "s", value = "v", same_site = .None}))
	testing.expect(t, http.cookie_valid({name = "s", value = "v", same_site = .None, secure = true}))
	testing.expect(t, !http.cookie_valid({name = "s", value = "v", partitioned = true}))
	testing.expect(t, http.cookie_valid({name = "s", value = "v", partitioned = true, secure = true}))
	testing.expect(t, http.cookie_valid({name = "s", value = "v", same_site = .Lax}))
	testing.expect(t, http.cookie_valid({name = "s", value = "v", same_site = .Strict}))

	testing.expect(t, http.cookie_valid({name = "s", value = "v", domain = "example.com"}))
	testing.expect(t, http.cookie_valid({name = "s", value = "v", domain = "sub.example.co.uk"}))
	testing.expect(t, http.cookie_valid({name = "s", value = "v", domain = ".example.com"}))

	Bad_Domain :: struct { domain: string }
	for bad in ([]Bad_Domain{
		{""},
		{"ex ample.com"},
		{"example.com; Path=/"},
		{"evil\"x.com"},
		{"evil\\x.com"},
		{"example..com"},
		{"-example.com"},
		{"example-.com"},
		{"example.com\n"},
		{"exa_mple.com"},
	}) {
		testing.expectf(t, !http.cookie_valid({name = "s", value = "v", domain = bad.domain}),
			"domain %q should be rejected", bad.domain)
	}

	testing.expect(t, !http.cookie_valid({name = "s", value = "v", path = "/a;b"}))
	testing.expect(t, !http.cookie_valid({name = "s", value = "v", path = "/a\x7fb"}))
	testing.expect(t, !http.cookie_valid({name = "s", value = "v", path = "/a\tb"}))

	c, ok := http.cookie_parse("s=\"quoted\"; Path=/", context.temp_allocator)
	testing.expect(t, ok && c.name == "s" && c.value == "quoted")

	header := "s=\"quoted\"; other=\"two\""
	found := false
	count := 0
	for k, v in http.request_cookies_iter(&header) {
		if count == 0 {
			found = true
			testing.expect(t, k == "s" && v == "quoted")
		} else {
			testing.expect(t, k == "other" && v == "two")
		}
		count += 1
	}
	testing.expect(t, found && count == 2)

	c, ok = http.cookie_parse("s=v; SameSite=None")
	testing.expect(t, ok && !http.cookie_valid(c))
	c, ok = http.cookie_parse("s=v; SameSite=None; Secure")
	testing.expect(t, ok && http.cookie_valid(c))
}

@(test)
cookie_string_is_leak_free :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, context.allocator)
	defer mem.tracking_allocator_destroy(&track)
	alloc := mem.tracking_allocator(&track)

	invalid := http.cookie_string({name = "s", value = "x; y"}, alloc)
	testing.expect(t, invalid == "")
	testing.expect(t, len(track.allocation_map) == 0)

	valid := http.cookie_string({
		name      = "session",
		value     = "abc123",
		domain    = "example.com",
		path      = "/",
		same_site = .None,
		secure    = true,
		http_only = true,
	}, alloc)
	testing.expect(t, strings.has_prefix(valid, "set-cookie: session=abc123; Domain=example.com; Path=/; SameSite=None; Secure; HttpOnly"))
	delete(valid, alloc)
	testing.expectf(t, len(track.allocation_map) == 0, "%v tracked allocations leaked after deleting cookie_string", len(track.allocation_map))
	testing.expect(t, len(track.bad_free_array) == 0)
}

@(test)
mime_types_stage1_coverage :: proc(t: ^testing.T) {
	Case :: struct { path, content_type: string }
	for c in ([]Case{
		{"app.webmanifest", "application/manifest+json"},
		{"app.cjs", "text/javascript; charset=utf-8"},
		{"img.bmp", "image/bmp"},
		{"img.tif", "image/tiff"},
		{"img.TIFF", "image/tiff"},
		{"img.heic", "image/heic"},
		{"video.mov", "video/quicktime"},
		{"audio.flac", "audio/flac"},
		{"audio.m4a", "audio/mp4"},
		{"font.eot", "application/vnd.ms-fontobject"},
		{"file.gz", "application/gzip"},
		{"file.br", "application/x-brotli"},
		{"data.jsonld", "application/ld+json"},
	}) {
		got := http.mime_to_content_type(http.mime_from_extension(c.path))
		testing.expectf(t, got == c.content_type, "mime %q = %q, want %q", c.path, got, c.content_type)
	}

	testing.expect(t, http.mime_from_extension("a.verylongextension") == .Octet_Stream)
	testing.expect(t, http.mime_to_content_type(http.Mime_Type(9999)) == "application/octet-stream")
}

@(private="file")
Allow_Server :: struct {
	srv:     server.Server,
	handler: server.Handler,
	port:    int,
	ready:   sync.Sema,
	thread:  ^thread.Thread,
}

@(private="file")
allow_server_start :: proc(t: ^testing.T, handler: server.Handler) -> ^Allow_Server {
	s := new(Allow_Server)
	s.handler = handler
	s.thread = thread.create_and_start_with_poly_data(s, proc(s: ^Allow_Server) {
		opts := server.Default_Server_Opts
		opts.thread_count = 1
		err := server.listen(&s.srv, {address = net.IP4_Loopback, port = 0}, opts)
		if err != nil {
			sync.sema_post(&s.ready)
			return
		}
		ep, _ := net.bound_endpoint(s.srv.tcp_sock)
		s.port = ep.port
		sync.sema_post(&s.ready)
		server.serve(&s.srv, s.handler)
	}, context)
	sync.sema_wait(&s.ready)
	testing.expect(t, s.port != 0, "test server failed to listen")
	return s
}

@(private="file")
allow_server_stop :: proc(s: ^Allow_Server) {
	if s.port != 0 {
		server.server_shutdown(&s.srv)
	}
	thread.join(s.thread)
	thread.destroy(s.thread)
	free(s)
}

@(private="file")
allow_roundtrip :: proc(port: int, req: string) -> string {
	sock, err := net.dial_tcp(net.Endpoint{address = net.IP4_Loopback, port = port})
	if err != nil { return "" }
	defer net.close(sock)
	net.set_option(sock, .Receive_Timeout, 500 * time.Millisecond)

	sent := 0
	for sent < len(req) {
		n, serr := net.send_tcp(sock, transmute([]byte)req[sent:])
		if serr == .Interrupted { continue }
		if serr != nil { break }
		sent += n
	}

	out: bytes.Buffer
	bytes.buffer_init_allocator(&out, 0, 512, context.temp_allocator)
	buf: [4096]byte
	for {
		n, rerr := net.recv_tcp(sock, buf[:])
		if rerr == .Interrupted { continue }
		if rerr != nil || n == 0 { break }
		bytes.buffer_write(&out, buf[:n])
	}
	return bytes.buffer_to_string(&out)
}

@(test)
router_allow_header_is_canonical_and_includes_head :: proc(t: ^testing.T) {
	r: router.Router
	router.router_init(&r)
	defer router.router_destroy(&r)

	testing.expect(t, router.route_get(&r, "/thing", test_noop) == .None)
	testing.expect(t, router.route_post(&r, "/thing", test_noop) == .None)
	testing.expect(t, router.route_put(&r, "/thing", test_noop) == .None)
	testing.expect(t, router.route_delete(&r, "/other", test_noop) == .None)

	ts := allow_server_start(t, router.router_handler(&r))
	defer allow_server_stop(ts)

	resp := allow_roundtrip(ts.port, "DELETE /thing HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
	testing.expectf(t, strings.contains(resp, "HTTP/1.1 405"), "got %q", resp)
	testing.expectf(t, strings.contains(resp, "allow: GET, POST, PUT, HEAD\r\n"), "got %q", resp)

	resp = allow_roundtrip(ts.port, "GET /other HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
	testing.expectf(t, strings.contains(resp, "HTTP/1.1 405"), "got %q", resp)
	testing.expectf(t, strings.contains(resp, "allow: DELETE\r\n"), "got %q", resp)
}
