package tests_middleware

import "core:fmt"
import "core:net"
import "core:strings"
import "core:testing"
import "core:thread"
import "core:time"

import server "../../server"
import middleware "../../middleware"

@(private="file")
stage3_payload :: proc(allocator := context.temp_allocator) -> string {
	return strings.repeat("pooled compression payload! ", 200, allocator)
}

@(private="file")
Pool_Worker :: struct {
	port: int,
	ok:   bool,
}

@(private="file")
pool_worker_proc :: proc(w: ^Pool_Worker) {
	w.ok = true
	for _ in 0 ..< 4 {
		sock, err := net.dial_tcp(net.Endpoint{address = net.IP4_Loopback, port = w.port})
		if err != nil { w.ok = false; return }

		req := "GET / HTTP/1.1\r\nHost: x\r\nAccept-Encoding: gzip\r\nConnection: close\r\n\r\n"
		sent := 0
		for sent < len(req) {
			n, serr := tcp_send(sock, transmute([]byte)req[sent:])
			if serr != nil { net.close(sock); w.ok = false; return }
			sent += n
		}

		buf: [8192]byte
		got := 0
		for {
			n, rerr := tcp_recv(sock, buf[got:])
			if rerr != nil || n == 0 { break }
			got += n
			if got >= len(buf) { break }
		}
		net.close(sock)

		text := string(buf[:got])
		if !strings.has_prefix(text, "HTTP/1.1 200 ") || !strings.contains(text, "content-encoding: gzip") {
			w.ok = false
			return
		}
	}
}

@(test)
stage3_compress_pool_reuse_and_destroy :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)

	pool: middleware.Compress_Pool
	middleware.compress_pool_init(&pool)

	base := server.handler(proc(_: ^server.Request, res: ^server.Response) {
		server.respond_plain(res, stage3_payload())
	})
	opts := middleware.Default_Compress_Opts
	opts.pool = &pool
	chain: middleware.Chain
	middleware.chain_init(&chain, base)
	middleware.chain_push(&chain, middleware.compress(middleware.chain_inner(&chain), &opts))

	ts := server_start(t, middleware.chain_handler(&chain), threads = 4)

	// Sequential responses reuse the cached deflater via deflateReset.
	payload := stage3_payload()
	for i in 0 ..< 12 {
		raw := roundtrip(ts, "GET / HTTP/1.1\r\nHost: x\r\nAccept-Encoding: gzip\r\nConnection: close\r\n\r\n")
		ce, has_ce := header_value(raw, "content-encoding")
		_, body := split_head_body(raw)
		st := status_of(raw)
		decoded, gz_ok := gunzip(transmute([]byte)body)
		testing.expectf(t, st == 200 && has_ce && ce == "gzip" && gz_ok && string(decoded) == payload,
			"sequential #%d status=%d ce=%q ok=%v", i, st, ce, gz_ok)
	}

	// Concurrent connections exercise the pool mutex and multiple cached streams.
	workers: [8]Pool_Worker
	threads: [8]^thread.Thread
	for i in 0 ..< len(workers) {
		workers[i] = Pool_Worker{port = ts.port}
		threads[i] = thread.create_and_start_with_poly_data(&workers[i], pool_worker_proc)
	}
	for i in 0 ..< len(threads) {
		thread.join(threads[i])
		thread.destroy(threads[i])
		testing.expectf(t, workers[i].ok, "concurrent worker %d failed", i)
	}

	server_stop(ts)
	middleware.chain_destroy(&chain)

	initialized := 0
	for slot in pool.slots {
		if slot.initialized { initialized += 1 }
		testing.expect(t, !slot.in_use, "pool slot still in use after server stopped")
	}
	testing.expectf(t, initialized >= 1, "pool cached no deflaters (initialized=%d)", initialized)

	// Re-leveling an existing pool slot exercises the reinit path.
	opts9 := middleware.Default_Compress_Opts
	opts9.level = 9
	opts9.pool = &pool
	chain9: middleware.Chain
	middleware.chain_init(&chain9, base)
	middleware.chain_push(&chain9, middleware.compress(middleware.chain_inner(&chain9), &opts9))
	ts9 := server_start(t, middleware.chain_handler(&chain9))
	raw9 := roundtrip(ts9, "GET / HTTP/1.1\r\nHost: x\r\nAccept-Encoding: gzip\r\nConnection: close\r\n\r\n")
	_, body9 := split_head_body(raw9)
	decoded9, gz_ok9 := gunzip(transmute([]byte)body9)
	testing.expectf(t, status_of(raw9) == 200 && gz_ok9 && string(decoded9) == payload, "level 9 response")
	server_stop(ts9)
	middleware.chain_destroy(&chain9)

	// Destroy releases every cached zlib stream and is idempotent.
	middleware.compress_pool_destroy(&pool)
	for slot in pool.slots {
		testing.expect(t, !slot.initialized, "pool slot still initialized after destroy")
	}
	middleware.compress_pool_destroy(&pool)
}

@(test)
stage3_csrf_trust_forwarded_proto :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)

	base := server.handler(proc(_: ^server.Request, res: ^server.Response) {
		server.respond_plain(res, "ok")
	})

	strict_opts := middleware.CSRF_Opts{}
	strict_next := middleware.csrf_protect(&base, &strict_opts)
	ts_strict := server_start(t, strict_next)
	defer server_stop(ts_strict)

	trust_opts := middleware.CSRF_Opts{trust_forwarded_proto = true}
	trust_next := middleware.csrf_protect(&base, &trust_opts)
	ts_trust := server_start(t, trust_next)
	defer server_stop(ts_trust)

	post :: proc(ts: ^Test_Server, host, origin, xfp: string) -> int {
		header := ""
		if xfp != "" {
			header = fmt.tprintf("X-Forwarded-Proto: %s\r\n", xfp)
		}
		req := fmt.tprintf("POST / HTTP/1.1\r\nHost: %s\r\nOrigin: %s\r\n%sContent-Length: 0\r\nConnection: close\r\n\r\n",
			host, origin, header)
		return status_of(roundtrip(ts, req))
	}

	// Default (false): plain-HTTP request expects http://host even if a client spoofs the header.
	testing.expect_value(t, post(ts_strict, "app.example.com", "https://app.example.com", "https"), 403)
	testing.expect_value(t, post(ts_strict, "app.example.com", "http://app.example.com", "https"), 200)

	// Behind a trusted TLS-terminating proxy, the forwarded scheme is honored.
	testing.expect_value(t, post(ts_trust, "app.example.com", "https://app.example.com", "https"), 200)
	testing.expect_value(t, post(ts_trust, "app.example.com", "https://app.example.com", "HTTPS"), 200)
	testing.expect_value(t, post(ts_trust, "app.example.com", "https://app.example.com", "https, http"), 200)
	testing.expect_value(t, post(ts_trust, "app.example.com", "http://app.example.com", "https"), 403)
	testing.expect_value(t, post(ts_trust, "app.example.com", "https://app.example.com", "http"), 403)
	testing.expect_value(t, post(ts_trust, "app.example.com", "https://evil.example", "https"), 403)

	// Missing or invalid forwarded scheme falls back to the TCP hop (plain HTTP here).
	testing.expect_value(t, post(ts_trust, "app.example.com", "http://app.example.com", ""), 200)
	testing.expect_value(t, post(ts_trust, "app.example.com", "https://app.example.com", ""), 403)
	testing.expect_value(t, post(ts_trust, "app.example.com", "http://app.example.com", "ftp"), 200)
	testing.expect_value(t, post(ts_trust, "app.example.com", "https://app.example.com", "ftp"), 403)
}
