package tests_server

// Stage 1 WebSocket/TLS hardening regressions.

import "core:c"
import "core:encoding/endian"
import "core:fmt"
import "core:net"
import "core:nbio"
import "core:os"
import "core:strings"
import "core:testing"
import "core:time"

import "../../client"
import "../../openssl"
import ws "../../websocket"
import server "../../server"

@(private="file")
s1_echo_handler :: proc() -> server.Handler {
	return server.handler(proc(req: ^server.Request, res: ^server.Response) {
		ws.upgrade(req, res, {}, {
			on_message = proc(c: ^ws.Conn, kind: ws.Message_Kind, data: []byte) {
				ws.send(c, kind, data)
			},
		})
	})
}

@(private="file")
s1_quiet_handler :: proc() -> server.Handler {
	return server.handler(proc(req: ^server.Request, res: ^server.Response) {
		ws.upgrade(req, res, {}, {})
	})
}

// Control frames from a flooding peer are capped, and the connection is failed instead of
// letting the outbound queue grow without bound.
@(test)
stage1_ws_ping_flood_bounded :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 15 * time.Second)
	ts := server_start(t, s1_echo_handler())
	defer server_stop(ts)

	c, _, ok := ws_dial_port(ts.port)
	if !testing.expect(t, ok) { return }
	defer net.close(c.sock)

	mask := [4]byte{0x12, 0x34, 0x56, 0x78}
	frames := strings.builder_make(context.temp_allocator)
	for i in 0 ..< 300 {
		payload := [1]byte{byte(i)}
		hdr: [ws.MAX_HEADER_SIZE]byte
		strings.write_bytes(&frames, ws.write_header(hdr[:], true, .Ping, len(payload), mask))
		ws.apply_mask(payload[:], mask)
		strings.write_bytes(&frames, payload[:])
	}
	raw_send({c.sock}, strings.to_string(frames))

	pongs := 0
	saw_close := false
	code: u16
	for {
		f, fok := ws_recv(&c)
		if !fok { break }
		switch f.opcode {
		case .Pong:
			pongs += 1
		case .Close:
			if len(f.payload) >= 2 { code, _ = endian.get_u16(f.payload, .Big) }
			saw_close = true
		case .Continuation, .Text, .Binary, .Ping:
		}
		if saw_close { break }
	}
	testing.expectf(t, saw_close && code == 1008, "want close 1008, got close=%v code=%v (%i pongs)", saw_close, code, pongs)
	testing.expectf(t, pongs <= 64, "queued %i pongs for a flooding peer", pongs)

	// The server is still healthy.
	c2, _, ok2 := ws_dial_port(ts.port)
	if !testing.expect(t, ok2) { return }
	defer net.close(c2.sock)
	ws_send(&c2, .Text, transmute([]byte)string("still alive"))
	f, fok := ws_recv(&c2)
	testing.expectf(t, fok && string(f.payload) == "still alive", "echo after flood: %v", f)
}

@(private="file")
Queue_Probe :: struct {
	opened:  bool,
	closed:  bool,
	full_at: int,
	code:    u16,
}

// Millions of 1-byte messages are bounded by accounting for Out_Frame and header overhead, not
// only payload bytes.
@(test)
stage1_ws_send_queue_accounts_overhead :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 15 * time.Second)
	ts := server_start(t, s1_quiet_handler())
	defer server_stop(ts)

	if !testing.expect_value(t, nbio.acquire_thread_event_loop(), nil) { return }
	defer nbio.release_thread_event_loop()

	p := Queue_Probe{full_at = -1}
	_, err := ws.dial(fmt.tprintf("ws://127.0.0.1:%i/", ts.port), {opts = {send_queue_limit = 512}}, {
		user_data = &p,
		on_open = proc(c: ^ws.Conn) {
			p := (^Queue_Probe)(c.user_data)
			p.opened = true
			for i in 0 ..< 1000 {
				if ws.send_text(c, "x") == .Queue_Full {
					p.full_at = i
					break
				}
			}
			ws.close(c)
		},
		on_close = proc(c: ^ws.Conn, code: u16, _: string) {
			p := (^Queue_Probe)(c.user_data)
			p.closed, p.code = true, code
		},
	})
	if !testing.expect_value(t, err, ws.Dial_Error.None) { return }
	for start := time.tick_now(); !p.closed && time.tick_since(start) < 10 * time.Second; {
		nbio.tick(10 * time.Millisecond)
	}
	testing.expectf(t, p.opened && p.closed, "opened=%v closed=%v", p.opened, p.closed)
	testing.expectf(t, p.full_at >= 0 && p.full_at < 128, "Queue_Full only at %i 1-byte messages (limit 512)", p.full_at)
}

@(private="file")
Subproto_Probe :: struct {
	opened:  bool,
	closed:  bool,
	matched: bool,
}

@(private="file")
s1_subproto_handler :: proc() -> server.Handler {
	return server.handler(proc(req: ^server.Request, res: ^server.Response) {
		// The caller's slice and strings are freed right after upgrade returns; the connection
		// must keep its own copies through the whole handshake and lifetime.
		subs := make([]string, 1, context.allocator)
		subs[0] = strings.clone("chat", context.allocator)
		ws.upgrade(req, res, {subprotocols = subs}, {})
		delete(subs[0], context.allocator)
		delete(subs, context.allocator)
	})
}

// `Opts.subprotocols` and the selected subprotocol outlive the caller's temporary slices.
@(test)
stage1_ws_subprotocol_cloned :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 15 * time.Second)
	ts := server_start(t, s1_subproto_handler())
	defer server_stop(ts)

	if !testing.expect_value(t, nbio.acquire_thread_event_loop(), nil) { return }
	defer nbio.release_thread_event_loop()

	subs := make([]string, 1, context.allocator)
	subs[0] = strings.clone("chat", context.allocator)
	p := Subproto_Probe{}
	_, err := ws.dial(fmt.tprintf("ws://127.0.0.1:%i/", ts.port), {opts = {subprotocols = subs}}, {
		user_data = &p,
		on_open = proc(c: ^ws.Conn) {
			p := (^Subproto_Probe)(c.user_data)
			p.opened = true
			p.matched = c.subprotocol == "chat"
			ws.close(c)
		},
		on_close = proc(c: ^ws.Conn, _: u16, _: string) {
			p := (^Subproto_Probe)(c.user_data)
			p.closed = true
		},
	})
	// Free the caller's option slice/string right after dial returns, while the handshake is
	// still in flight.
	delete(subs[0], context.allocator)
	delete(subs, context.allocator)
	if !testing.expect_value(t, err, ws.Dial_Error.None) { return }

	for start := time.tick_now(); !p.closed && time.tick_since(start) < 10 * time.Second; {
		nbio.tick(10 * time.Millisecond)
	}
	testing.expectf(t, p.opened && p.closed && p.matched, "opened=%v closed=%v matched=%v", p.opened, p.closed, p.matched)
}

// A truncated permessage-deflate payload must fail with 1007, not be accepted as a partial
// message via a swallowed zlib Z_BUF_ERROR.
@(test)
stage1_ws_truncated_deflate_rejected :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 15 * time.Second)
	h := server.handler(proc(req: ^server.Request, res: ^server.Response) {
		ws.upgrade(req, res, {compression = true, max_message_size = 1 << 20}, {})
	})
	ts := server_start(t, h)
	defer server_stop(ts)

	c, head, ok := ws_dial(t, ts, "Sec-WebSocket-Extensions: permessage-deflate\r\n")
	if !testing.expectf(t, ok && status_of(head) == 101, "handshake: %q", head) { return }
	defer net.close(c.sock)
	testing.expectf(t, strings.contains(head, "sec-websocket-extensions: permessage-deflate"), "negotiation: %q", head)

	// Raw-deflate SYNC_FLUSH output for "hello world " repeated 20x, stripped of the final
	// 00 00 FF FF and then truncated by 4 bytes: appending the tail leaves input unconsumed.
	truncated := []byte{0xca, 0x48, 0xcd, 0xc9, 0xc9, 0x57, 0x28, 0xcf, 0x2f, 0xca, 0x49, 0x51, 0xc8, 0x18}
	ws_send(&c, .Text, truncated, rsv = ws.RSV1)
	ws_expect_close(t, &c, 1007)
}

// --- TLS ---

@(private="file")
S1_TLS_DIR :: #directory + "/testdata/tls/"

@(private="file")
s1_tls_opts :: proc(cert, key: string, reload := time.Duration(0)) -> server.Server_Opts {
	opts := server.Default_Server_Opts
	opts.tls = server.TLS_Opts{cert_file = cert, key_file = key, reload_interval = reload}
	return opts
}

@(private="file")
s1_tls_ws_handler :: proc() -> server.Handler {
	return server.handler(proc(req: ^server.Request, res: ^server.Response) {
		ws.upgrade(req, res, {}, {})
	})
}

@(private="file")
S1_TLS_WS_Client :: struct {
	sock: net.TCP_Socket,
	ssl:  ^openssl.SSL,
	ctx:  ^openssl.SSL_CTX,
}

@(private="file")
s1_tls_ws_dial :: proc(port: int, ca_file: string) -> (conn: S1_TLS_WS_Client, ok: bool) {
	sock, derr := net.dial_tcp(net.Endpoint{address = net.IP4_Loopback, port = port})
	if derr != nil { return }
	_ = net.set_blocking(sock, true)
	ctx := openssl.client_ctx(ca_file)
	if ctx == nil {
		net.close(sock)
		return
	}
	ssl := openssl.SSL_new(ctx)
	if ssl == nil {
		openssl.SSL_CTX_free(ctx)
		net.close(sock)
		return
	}
	handshook := false
	defer if !handshook {
		openssl.SSL_free(ssl)
		openssl.SSL_CTX_free(ctx)
		net.close(sock)
	}

	openssl.ERR_clear_error()
	host := strings.clone_to_cstring("localhost", context.temp_allocator)
	if openssl.SSL_set_fd(ssl, c.int(i64(sock))) != 1 ||
	   openssl.SSL_set_tlsext_host_name(ssl, host) != 1 ||
	   openssl.SSL_set1_host(ssl, host) != 1 {
		return
	}
	if openssl.SSL_connect(ssl) != 1 { return }
	handshook = true
	return {sock, ssl, ctx}, true
}

@(private="file")
s1_ssl_write_all :: proc(ssl: ^openssl.SSL, data: []byte) -> bool {
	off := 0
	for off < len(data) {
		n := int(openssl.SSL_write(ssl, raw_data(data[off:]), c.int(len(data) - off)))
		if n <= 0 { return false }
		off += n
	}
	return true
}

@(private="file")
s1_tls_ws_free :: proc(c: S1_TLS_WS_Client) {
	if c.ssl != nil { openssl.SSL_free(c.ssl) }
	if c.ctx != nil { openssl.SSL_CTX_free(c.ctx) }
	if c.sock != 0 { net.close(c.sock) }
}

// A graceful WebSocket close over TLS sends a TLS close_notify before tearing down the socket.
@(test)
stage1_tls_ws_graceful_close_notify :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)
	cert := strings.concatenate({S1_TLS_DIR, "server_a.pem"}, context.temp_allocator)
	key := strings.concatenate({S1_TLS_DIR, "server_a.key"}, context.temp_allocator)
	ca := strings.concatenate({S1_TLS_DIR, "ca_a.pem"}, context.temp_allocator)
	ts := server_start(t, s1_tls_ws_handler(), s1_tls_opts(cert, key))
	defer server_stop(ts)

	wc, ok := s1_tls_ws_dial(ts.port, ca)
	if !testing.expect(t, ok) { return }
	defer s1_tls_ws_free(wc)

	req := "GET /ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
	if !testing.expect(t, s1_ssl_write_all(wc.ssl, transmute([]byte)req)) { return }

	head: [2048]byte
	head_len := 0
	for {
		n := int(openssl.SSL_read(wc.ssl, raw_data(head[head_len:]), c.int(len(head) - head_len)))
		if n <= 0 || head_len == len(head) { break }
		head_len += n
		if strings.index(string(head[:head_len]), "\r\n\r\n") >= 0 { break }
	}
	if !testing.expectf(t, strings.has_prefix(string(head[:head_len]), "HTTP/1.1 101"), "handshake response: %q", string(head[:head_len])) { return }

	// Send a masked Close frame (1000).
	payload := []byte{0x03, 0xE8}
	mask := [4]byte{0x12, 0x34, 0x56, 0x78}
	hdr: [ws.MAX_HEADER_SIZE]byte
	h := ws.write_header(hdr[:], true, .Close, len(payload), mask)
	frame: [32]byte
	n := copy(frame[:], h)
	copy(frame[n:], payload)
	ws.apply_mask(frame[n:n + len(payload)], mask)
	if !testing.expect(t, s1_ssl_write_all(wc.ssl, frame[:n + len(payload)])) { return }

	// Read the server's Close reply.
	rbuf: [128]byte
	rlen := 0
	close_seen := false
	for !close_seen {
		nr := int(openssl.SSL_read(wc.ssl, raw_data(rbuf[rlen:]), c.int(len(rbuf) - rlen)))
		if nr <= 0 { break }
		rlen += nr
		fh, hl, res := ws.parse_header(rbuf[:rlen], require_mask = false)
		if res == .Ok && rlen >= hl + fh.payload_len && fh.opcode == .Close {
			close_seen = true
		}
	}
	if !testing.expect(t, close_seen) { return }

	// The next TLS read must be the peer's clean close_notify, not a raw TCP EOF.
	openssl.ERR_clear_error()
	zero := openssl.SSL_read(wc.ssl, raw_data(rbuf[:]), 1)
	ssl_err := openssl.SSL_get_error(wc.ssl, zero)
	testing.expectf(t, zero == 0 && ssl_err == openssl.SSL_ERROR_ZERO_RETURN,
		"want TLS close_notify, got SSL_read=%i SSL_get_error=%i", int(zero), int(ssl_err))
}

@(private="file")
s1_trusts :: proc(url, ca: string) -> client.Error {
	res, err := client.get(url, {tls_ca_file = ca, disable_keep_alive = true})
	client.response_destroy(&res)
	return err
}

@(private="file")
s1_install_cert :: proc(name, cert, key: string, cert_mtime, key_mtime: time.Time) -> bool {
	for pair in ([][3]string{
		{strings.concatenate({S1_TLS_DIR, name, ".pem"}, context.temp_allocator), cert, "cert"},
		{strings.concatenate({S1_TLS_DIR, name, ".key"}, context.temp_allocator), key, "key"},
	}) {
		data, rerr := os.read_entire_file(pair[0], context.temp_allocator)
		if rerr != nil { return false }
		tmp := strings.concatenate({pair[1], ".tmp"}, context.temp_allocator)
		if os.write_entire_file(tmp, data) != nil { return false }
		if os.rename(tmp, pair[1]) != nil { return false }
		mtime := cert_mtime if pair[2] == "cert" else key_mtime
		if os.chtimes(pair[1], mtime, mtime) != nil { return false }
	}
	return true
}

// An atomic certificate replacement with the same mtime/size is picked up because the inode
// changes too.
@(test)
stage1_tls_reload_inode :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	q: Quarantine
	context.allocator = quarantine_allocator(&q)

	dir, derr := os.make_directory_temp("", "odin-http-stage1-tls-*", context.temp_allocator)
	if !testing.expect(t, derr == nil) { return }
	defer os.remove_all(dir)
	cert := strings.concatenate({dir, "/cert.pem"}, context.temp_allocator)
	key := strings.concatenate({dir, "/key.pem"}, context.temp_allocator)
	ca_a := S1_TLS_DIR + "ca_a.pem"
	ca_b := S1_TLS_DIR + "ca_b.pem"
	if !testing.expect(t, s1_install_cert("server_a", cert, key, {}, {})) { return }

	cert_fi, cert_err := os.stat(cert, context.temp_allocator)
	key_fi, key_err := os.stat(key, context.temp_allocator)
	if !testing.expect(t, cert_err == nil && key_err == nil) { return }
	cert_mtime, key_mtime := cert_fi.modification_time, key_fi.modification_time
	os.file_info_delete(cert_fi, context.temp_allocator)
	os.file_info_delete(key_fi, context.temp_allocator)

	ts := server_start(t, s1_echo_handler(), s1_tls_opts(cert, key, reload = 20 * time.Millisecond))
	defer server_stop(ts)
	url := fmt.tprintf("https://localhost:%i/", ts.port)
	if !testing.expect_value(t, s1_trusts(url, ca_a), client.Error.None) { return }

	// Replace both files with server_b's certificate, preserving the old mtimes.
	if !testing.expect(t, s1_install_cert("server_b", cert, key, cert_mtime, key_mtime)) { return }

	reloaded := false
	for start := time.tick_now(); time.tick_since(start) < 3 * time.Second; {
		time.sleep(30 * time.Millisecond)
		if s1_trusts(url, ca_b) == client.Error.None {
			reloaded = true
			break
		}
	}
	testing.expect(t, reloaded, "same-mtime atomic certificate replacement was not reloaded")
	if reloaded {
		testing.expect_value(t, s1_trusts(url, ca_a), client.Error.TLS_Verification_Failed)
	}
}
