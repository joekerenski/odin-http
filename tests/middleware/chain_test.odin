package tests_middleware

import "core:strings"
import "core:testing"
import "core:time"

import server "../../server"
import middleware "../../middleware"

@(test)
chain_composes_middleware_and_frees_nodes :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)

	tracker: Leak_Tracker
	alloc := leak_tracker_init(&tracker)
	defer leak_tracker_expect_clean(&tracker, t)

	base := server.handler(proc(_: ^server.Request, res: ^server.Response) {
		server.respond_plain(res, strings.repeat("chained compression! ", 200, context.temp_allocator))
	})

	compress_opts := middleware.Default_Compress_Opts
	security_opts := middleware.Default_Security_Headers_Opts

	chain: middleware.Chain
	middleware.chain_init(&chain, base, alloc)
	defer middleware.chain_destroy(&chain)

	middleware.chain_push(&chain, middleware.compress(middleware.chain_inner(&chain), &compress_opts))
	middleware.chain_push(&chain, middleware.security_headers(middleware.chain_inner(&chain), &security_opts))

	ts := server_start(t, middleware.chain_handler(&chain))
	defer server_stop(ts)

	raw := roundtrip(ts, "GET / HTTP/1.1\r\nHost: x\r\nAccept-Encoding: gzip\r\nConnection: close\r\n\r\n")
	testing.expectf(t, status_of(raw) == 200, "status %d", status_of(raw))
	ce, has_ce := header_value(raw, "content-encoding")
	testing.expectf(t, has_ce && ce == "gzip", "ce = %q, %v", ce, has_ce)
	nosniff, has_nosniff := header_value(raw, "x-content-type-options")
	testing.expectf(t, has_nosniff && nosniff == "nosniff", "nosniff = %q, %v", nosniff, has_nosniff)

	middleware.chain_destroy(&chain)
	middleware.chain_destroy(&chain)
}
