package tests_middleware

import "core:mem/virtual"
import "core:net"
import "core:strings"
import "core:testing"
import "core:time"

import http "../.."
import server "../../server"
import middleware "../../middleware"

@(private="file")
rate_limit_test_noop :: proc(_: ^server.Handler, _: ^server.Request, _: ^server.Response) {}

@(test)
rate_limit_per_client_window_and_sharding :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)

	base := server.handler(proc(_: ^server.Request, res: ^server.Response) {
		server.respond_plain(res, "ok")
	})
	opts := middleware.Rate_Limit_Opts{window = time.Second, max = 2, trusted_proxies = 1}
	data: middleware.Rate_Limit_Data
	defer middleware.rate_limit_destroy(&data)

	chain: middleware.Chain
	middleware.chain_init(&chain, base)
	defer middleware.chain_destroy(&chain)
	middleware.chain_push(&chain, middleware.rate_limit(&data, middleware.chain_inner(&chain), &opts))

	ts := server_start(t, middleware.chain_handler(&chain))
	defer server_stop(ts)

	req :: proc(xff: string) -> string {
		return strings.concatenate({"GET / HTTP/1.1\r\nHost: x\r\nX-Forwarded-For: ", xff, "\r\nConnection: close\r\n\r\n"}, context.temp_allocator)
	}

	resp1 := roundtrip(ts, req("1.2.3.4"))
	resp2 := roundtrip(ts, req("1.2.3.4"))
	testing.expectf(t, status_of(resp1) == 200 && status_of(resp2) == 200, "first two: %d %d", status_of(resp1), status_of(resp2))

	resp3 := roundtrip(ts, req("1.2.3.4"))
	testing.expectf(t, status_of(resp3) == 429, "third status %d", status_of(resp3))
	retry, has_retry := header_value(resp3, "retry-after")
	testing.expectf(t, has_retry && retry != "" && retry[0] >= '1' && retry[0] <= '9', "retry-after = %q, %v", retry, has_retry)

	// Another client has an independent bucket even though the TCP peer is the same.
	other := roundtrip(ts, req("5.6.7.8"))
	testing.expectf(t, status_of(other) == 200, "other client status %d", status_of(other))
}

@(test)
rate_limit_window_reset :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)

	base := server.handler(proc(_: ^server.Request, res: ^server.Response) {
		server.respond_plain(res, "ok")
	})
	opts := middleware.Rate_Limit_Opts{window = 120 * time.Millisecond, max = 1}
	data: middleware.Rate_Limit_Data
	defer middleware.rate_limit_destroy(&data)

	next := middleware.rate_limit(&data, &base, &opts)
	ts := server_start(t, next)
	defer server_stop(ts)

	r := "GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"
	testing.expectf(t, status_of(roundtrip(ts, r)) == 200, "first should pass")
	limited := roundtrip(ts, r)
	testing.expectf(t, status_of(limited) == 429, "second should be limited, got %d", status_of(limited))
	time.sleep(160 * time.Millisecond)
	reset := roundtrip(ts, r)
	testing.expectf(t, status_of(reset) == 200, "after window should pass, got %d", status_of(reset))
}

@(test)
rate_limit_max_clients_fails_closed :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)

	base := server.handler(proc(_: ^server.Request, res: ^server.Response) {
		server.respond_plain(res, "ok")
	})
	opts := middleware.Rate_Limit_Opts{window = time.Second, max = 100, max_clients = 1, trusted_proxies = 1}
	data: middleware.Rate_Limit_Data
	defer middleware.rate_limit_destroy(&data)

	next := middleware.rate_limit(&data, &base, &opts)
	ts := server_start(t, next)
	defer server_stop(ts)

	first := roundtrip(ts, "GET / HTTP/1.1\r\nHost: x\r\nX-Forwarded-For: 1.1.1.1\r\nConnection: close\r\n\r\n")
	second := roundtrip(ts, "GET / HTTP/1.1\r\nHost: x\r\nX-Forwarded-For: 2.2.2.2\r\nConnection: close\r\n\r\n")
	testing.expectf(t, status_of(first) == 200, "first status %d", status_of(first))
	testing.expectf(t, status_of(second) == 429, "untracked client should fail closed, got %d", status_of(second))
}

@(test)
request_client_key_xff_and_ipv6_prefix :: proc(t: ^testing.T) {
	arena: virtual.Arena
	defer virtual.arena_destroy(&arena)
	alloc := virtual.arena_allocator(&arena)

	req := new(server.Request, alloc)
	server.request_init(req, alloc)
	req.client = net.Endpoint{address = net.parse_address("9.9.9.9")}
	http.headers_set(&req.headers, "x-forwarded-for", "1.2.3.4, 5.6.7.8, 2001:db8::1")

	key := middleware.request_client_key(req, 1)
	ip6, is_ip6 := key.(net.IP6_Address)
	testing.expectf(t, is_ip6 && ip6 == net.IP6_Address{0x2001, 0x0db8, 0, 0, 0, 0, 0, 0}, "trusted_proxies=1 key = %v", key)

	key = middleware.request_client_key(req, 2)
	ip4, is_ip4 := key.(net.IP4_Address)
	testing.expectf(t, is_ip4 && ip4 == net.IP4_Address{5, 6, 7, 8}, "trusted_proxies=2 key = %v", key)

	key = middleware.request_client_key(req, 3)
	ip4, is_ip4 = key.(net.IP4_Address)
	testing.expectf(t, is_ip4 && ip4 == net.IP4_Address{1, 2, 3, 4}, "trusted_proxies=3 key = %v", key)

	// Missing entry or malformed XFF falls back to the peer.
	key = middleware.request_client_key(req, 4)
	peer, is_peer := key.(net.IP4_Address)
	testing.expectf(t, is_peer && peer == net.IP4_Address{9, 9, 9, 9}, "fallback key = %v", key)

	req_bad := new(server.Request, alloc)
	server.request_init(req_bad, alloc)
	req_bad.client = net.Endpoint{address = net.parse_address("9.9.9.9")}
	http.headers_set(&req_bad.headers, "x-forwarded-for", "not-an-ip")
	key = middleware.request_client_key(req_bad, 1)
	peer, is_peer = key.(net.IP4_Address)
	testing.expectf(t, is_peer && peer == net.IP4_Address{9, 9, 9, 9}, "malformed fallback key = %v", key)

	// IPv6 clients are grouped by /64.
	req6 := new(server.Request, alloc)
	server.request_init(req6, alloc)
	req6.client = net.Endpoint{address = net.parse_address("2001:db8:abcd:1234::1")}
	key6 := middleware.request_client_key(req6, 0)
	ip6, is_ip6 = key6.(net.IP6_Address)
	testing.expectf(t, is_ip6 && ip6 == net.IP6_Address{0x2001, 0x0db8, 0xabcd, 0x1234, 0, 0, 0, 0}, "ipv6 prefix = %v", key6)

	req6b := new(server.Request, alloc)
	server.request_init(req6b, alloc)
	req6b.client = net.Endpoint{address = net.parse_address("2001:db8:abcd:1234:dead:beef:cafe:1")}
	key6b := middleware.request_client_key(req6b, 0)
	ip6a, ok6a := key6.(net.IP6_Address)
	ip6b, ok6b := key6b.(net.IP6_Address)
	testing.expectf(t, ok6a && ok6b && ip6a == ip6b, "same /64 must group together: %v vs %v", key6, key6b)

	// Parsing must not allocate.
	tracker: Leak_Tracker
	alloc_track := leak_tracker_init(&tracker)
	orig := context.allocator
	context.allocator = alloc_track
	_ = middleware.request_client_key(req, 2)
	context.allocator = orig
	testing.expectf(t, len(tracker.track.allocation_map) == 0, "request_client_key allocated %v times", len(tracker.track.allocation_map))
	leak_tracker_expect_clean(&tracker, t)
}

@(test)
rate_limit_reinit_and_destroy_are_leak_free :: proc(t: ^testing.T) {
	tracker: Leak_Tracker
	alloc := leak_tracker_init(&tracker)
	defer leak_tracker_expect_clean(&tracker, t)

	opts := middleware.Rate_Limit_Opts{window = time.Second, max = 10}
	data: middleware.Rate_Limit_Data
	next := server.Handler{handle = rate_limit_test_noop}

	handler := middleware.rate_limit(&data, &next, &opts, alloc)
	testing.expectf(t, opts.max_clients == 0, "opts.max_clients was mutated to %v", opts.max_clients)
	testing.expectf(t, data.max_clients == 100_000, "effective max_clients = %v", data.max_clients)

	// Drive a request through so the lazily-created shard map allocates.
	arena: virtual.Arena
	defer virtual.arena_destroy(&arena)
	req := new(server.Request, virtual.arena_allocator(&arena))
	server.request_init(req, virtual.arena_allocator(&arena))
	req.client = net.Endpoint{address = net.parse_address("127.0.0.1")}
	res: server.Response
	handler.handle(&handler, req, &res)

	// Re-initializing releases the previous hit table.
	handler = middleware.rate_limit(&data, &next, &opts, alloc)
	testing.expect(t, opts.max_clients == 0)
	handler.handle(&handler, req, &res)

	middleware.rate_limit_destroy(&data)
	middleware.rate_limit_destroy(&data)
}
