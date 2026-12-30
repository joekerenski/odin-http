package tests_middleware

import "core:strings"
import "core:testing"
import "core:time"

import http "../.."
import server "../../server"
import middleware "../../middleware"

@(private="file")
compress_big_text :: proc(allocator := context.temp_allocator) -> string {
	return strings.repeat("compress me please! ", 200, allocator)
}

@(test)
compress_gzip_get_and_head_parity :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)

	base := server.handler(proc(req: ^server.Request, res: ^server.Response) {
		server.respond_plain(res, compress_big_text())
	})
	opts := middleware.Default_Compress_Opts
	chain: middleware.Chain
	middleware.chain_init(&chain, base)
	defer middleware.chain_destroy(&chain)
	middleware.chain_push(&chain, middleware.compress(middleware.chain_inner(&chain), &opts))

	ts := server_start(t, middleware.chain_handler(&chain))
	defer server_stop(ts)

	// GET compresses.
	get_raw := roundtrip(ts, "GET / HTTP/1.1\r\nHost: x\r\nAccept-Encoding: gzip\r\nConnection: close\r\n\r\n")
	testing.expectf(t, status_of(get_raw) == 200, "get status: %q", get_raw[:min(120, len(get_raw))])
	ce, has_ce := header_value(get_raw, "content-encoding")
	testing.expectf(t, has_ce && ce == "gzip", "content-encoding = %q, %v", ce, has_ce)
	vary, has_vary := header_value(get_raw, "vary")
	testing.expectf(t, has_vary && strings.contains(vary, "Accept-Encoding"), "vary = %q, %v", vary, has_vary)
	_, get_body := split_head_body(get_raw)
	decoded, ok := gunzip(transmute([]byte)get_body)
	testing.expectf(t, ok && string(decoded) == compress_big_text(), "gunzip ok=%v len=%d", ok, len(decoded))
	testing.expect(t, len(get_body) < len(compress_big_text()) / 4)

	// HEAD gets the same representation headers, and no body.
	head_raw := roundtrip(ts, "HEAD / HTTP/1.1\r\nHost: x\r\nAccept-Encoding: gzip\r\nConnection: close\r\n\r\n")
	head_ce, head_has_ce := header_value(head_raw, "content-encoding")
	head_cl, _ := header_value(head_raw, "content-length")
	get_cl, _ := header_value(get_raw, "content-length")
	_, head_body := split_head_body(head_raw)
	testing.expectf(t, head_has_ce && head_ce == "gzip", "HEAD content-encoding = %q, %v", head_ce, head_has_ce)
	testing.expectf(t, head_cl == get_cl && head_cl != "", "HEAD content-length %q != GET %q", head_cl, get_cl)
	testing.expectf(t, len(head_body) == 0, "HEAD carried body: %q", head_body)

	// No Accept-Encoding: identity body, Vary still advertises the negotiation.
	plain_raw := roundtrip(ts, "GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
	_, plain_body := split_head_body(plain_raw)
	_, plain_has_ce := header_value(plain_raw, "content-encoding")
	plain_vary, plain_has_vary := header_value(plain_raw, "vary")
	testing.expect(t, !plain_has_ce)
	testing.expectf(t, plain_has_vary && strings.contains(plain_vary, "Accept-Encoding"), "vary = %q", plain_vary)
	testing.expectf(t, plain_body == compress_big_text(), "identity body changed: len=%d", len(plain_body))

	// q=0 explicitly refuses gzip.
	q0_raw := roundtrip(ts, "GET / HTTP/1.1\r\nHost: x\r\nAccept-Encoding: gzip;q=0\r\nConnection: close\r\n\r\n")
	_, q0_has_ce := header_value(q0_raw, "content-encoding")
	testing.expect(t, !q0_has_ce)
}

@(test)
compress_skips_ineligible_without_copying :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)

	base := server.handler(proc(req: ^server.Request, res: ^server.Response) {
		switch req.url.path {
		case "/small":
			server.respond_plain(res, "tiny")
		case "/png":
			http.headers_set_content_type(&res.headers, "image/png")
			server.body_set(res, compress_big_text())
			server.respond(res)
		case "/no-transform":
			http.headers_set(&res.headers, "cache-control", "public, no-transform")
			server.respond_plain(res, compress_big_text())
		case "/etag":
			http.headers_set(&res.headers, "etag", "\"strong-etag\"")
			server.respond_plain(res, compress_big_text())
		case "/206":
			server.respond_plain(res, compress_big_text(), .Partial_Content)
		case:
			server.respond_plain(res, "ok")
		}
	})
	opts := middleware.Default_Compress_Opts
	chain: middleware.Chain
	middleware.chain_init(&chain, base)
	defer middleware.chain_destroy(&chain)
	middleware.chain_push(&chain, middleware.compress(middleware.chain_inner(&chain), &opts))

	ts := server_start(t, middleware.chain_handler(&chain))
	defer server_stop(ts)

	req_for :: proc(path: string) -> string {
		return strings.concatenate({"GET ", path, " HTTP/1.1\r\nHost: x\r\nAccept-Encoding: gzip\r\nConnection: close\r\n\r\n"}, context.temp_allocator)
	}

	// Small body: skipped, Vary still present.
	small := roundtrip(ts, req_for("/small"))
	_, small_has_ce := header_value(small, "content-encoding")
	small_vary, small_has_vary := header_value(small, "vary")
	testing.expect(t, !small_has_ce)
	testing.expectf(t, small_has_vary && strings.contains(small_vary, "Accept-Encoding"), "small vary = %q", small_vary)

	// Non-compressible type: skipped before Vary.
	png := roundtrip(ts, req_for("/png"))
	_, png_has_ce := header_value(png, "content-encoding")
	_, png_has_vary := header_value(png, "vary")
	testing.expect(t, !png_has_ce && !png_has_vary)

	// no-transform, strong ETag, 206: skipped before Vary.
	for path in ([]string{"/no-transform", "/etag", "/206"}) {
		raw := roundtrip(ts, req_for(path))
		_, has_ce := header_value(raw, "content-encoding")
		_, has_vary := header_value(raw, "vary")
		testing.expectf(t, !has_ce && !has_vary, "%s: ce=%v vary=%v", path, has_ce, has_vary)
	}

	// Weak ETag must still compress.
	weak_base := server.handler(proc(req: ^server.Request, res: ^server.Response) {
		http.headers_set(&res.headers, "etag", "W/\"weak\"")
		server.respond_plain(res, compress_big_text())
	})
	weak_chain: middleware.Chain
	middleware.chain_init(&weak_chain, weak_base)
	defer middleware.chain_destroy(&weak_chain)
	middleware.chain_push(&weak_chain, middleware.compress(middleware.chain_inner(&weak_chain), &opts))
	ts2 := server_start(t, middleware.chain_handler(&weak_chain))
	defer server_stop(ts2)
	weak := roundtrip(ts2, "GET / HTTP/1.1\r\nHost: x\r\nAccept-Encoding: gzip\r\nConnection: close\r\n\r\n")
	weak_ce, weak_has_ce := header_value(weak, "content-encoding")
	testing.expectf(t, weak_has_ce && weak_ce == "gzip", "weak etag ce = %q, %v", weak_ce, weak_has_ce)
}

@(test)
compress_async_handler_uses_before_send :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)

	Body_State :: struct { res: ^server.Response }

	base := server.handler(proc(req: ^server.Request, res: ^server.Response) {
		st := new(Body_State, server.request_arena(req))
		st.res = res
		server.body(req, 1024, st, proc(ud: rawptr, body: server.Body, err: server.Body_Error) {
			st := (^Body_State)(ud)
			if err != nil {
				server.respond_with_status(st.res, .Bad_Request)
				return
			}
			server.respond_plain(st.res, strings.repeat("async compression! ", 200, context.temp_allocator))
		})
	})
	opts := middleware.Default_Compress_Opts
	chain: middleware.Chain
	middleware.chain_init(&chain, base)
	defer middleware.chain_destroy(&chain)
	middleware.chain_push(&chain, middleware.compress(middleware.chain_inner(&chain), &opts))

	ts := server_start(t, middleware.chain_handler(&chain))
	defer server_stop(ts)

	// Delay the body so the response is produced from the async read callback.
	raw := roundtrip_split(ts,
		"POST / HTTP/1.1\r\nHost: x\r\nAccept-Encoding: gzip\r\nContent-Length: 5\r\nConnection: close\r\n\r\n",
		"hello")
	testing.expectf(t, status_of(raw) == 200, "status %d body %q", status_of(raw), raw[:min(120, len(raw))])
	ce, has_ce := header_value(raw, "content-encoding")
	testing.expectf(t, has_ce && ce == "gzip", "async content-encoding = %q, %v", ce, has_ce)
	_, body := split_head_body(raw)
	decoded, ok := gunzip(transmute([]byte)body)
	testing.expectf(t, ok && strings.has_prefix(string(decoded), "async compression!"), "gunzip ok=%v len=%d", ok, len(decoded))
}
