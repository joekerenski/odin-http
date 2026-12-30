// Red-team Agent 4D IQA suite: TLS record/truncation torture, WebSocket protocol chaos, and hostile
// API lifecycle torture (hijack, streaming/body races, cross-thread handles, cancel tokens,
// double-destroy, request reuse, shutdown under mixed live sessions).
package tests_iqa

import "base:runtime"

import "core:encoding/endian"
import "core:fmt"
import "core:mem"
import "core:net"
import "core:os"
import "core:strings"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"

import http "../.."
import "../../client"
import "../../middleware"
import "../../multipart"
import _ "../../openssl"
import "../../router"
import server "../../server"
import ws "../../websocket"

// --- Shared helpers -----------------------------------------------------------------------------

@(private="file")
C4D_CA_FILE :: #directory + "/../server/testdata/tls/ca_a.pem"
@(private="file")
C4D_CERT_FILE :: #directory + "/../server/testdata/tls/server_a.pem"
@(private="file")
C4D_KEY_FILE :: #directory + "/../server/testdata/tls/server_a.key"
@(private="file")
C4D_WS_KEY :: "dGhlIHNhbXBsZSBub25jZQ=="

@(private="file")
c4d_label :: proc(prefix, suffix: string) -> string {
	return strings.concatenate({prefix, suffix}, context.temp_allocator)
}

@(private="file")
c4d_send_bytes :: proc(sock: net.TCP_Socket, data: []byte) -> bool {
	rest := data
	for len(rest) > 0 {
		n, err := net.send_tcp(sock, rest)
		if err != nil || n <= 0 { return false }
		rest = rest[n:]
	}
	return true
}

@(private="file")
c4d_recv_bytes :: proc(sock: net.TCP_Socket, wait: time.Duration) -> (data: []byte, closed: bool) {
	_ = net.set_option(sock, .Receive_Timeout, wait)
	buf: [8192]byte
	out: [dynamic]byte
	out.allocator = context.temp_allocator
	for {
		n, err := net.recv_tcp(sock, buf[:])
		if n > 0 { append(&out, ..buf[:n]) }
		if err != nil || n == 0 { return out[:], true }
		if len(out) >= 1 << 20 { return out[:], false }
	}
}

@(private="file")
c4d_raw_exchange :: proc(port: int, data: []byte, wait := 600 * time.Millisecond) -> string {
	sock, ok := iqa_dial(port)
	if !ok { return "" }
	defer net.close(sock)
	_ = c4d_send_bytes(sock, data)
	out, _ := c4d_recv_bytes(sock, wait)
	return string(out)
}

// --- A raw transport that is either plain TCP or a manually driven TLS engine session ------------

@(private="file")
C4D_Raw_Conn :: struct {
	sock:      net.TCP_Socket,
	tls_sess:  http.TLS_Session,
	tls_ctx:   http.TLS_Context,
	use_tls:   bool,
	closed:    bool,
	buf:       [dynamic]byte,
}

@(private="file")
c4d_conn_dial_plain :: proc(port: int) -> (conn: C4D_Raw_Conn, ok: bool) {
	sock, dialed := iqa_dial(port)
	if !dialed { return {}, false }
	conn.sock = sock
	conn.buf.allocator = context.temp_allocator
	return conn, true
}

@(private="file")
c4d_conn_dial_tls :: proc(port: int, ca_file: string, host := "localhost") -> (conn: C4D_Raw_Conn, ok: bool) {
	engine := http.tls_engine
	if engine == nil { return {}, false }
	ctx, _ := engine.client_context(ca_file)
	if ctx == nil { return {}, false }
	sock, dialed := iqa_dial(port)
	if !dialed {
		engine.context_free(ctx)
		return {}, false
	}
	sess := engine.client_session(ctx, host, false)
	if sess == nil {
		engine.context_free(ctx)
		net.close(sock)
		return {}, false
	}
	conn = {
		sock     = sock,
		tls_sess = sess,
		tls_ctx  = ctx,
		use_tls  = true,
	}
	conn.buf.allocator = context.temp_allocator

	out: [dynamic]byte
	out.allocator = context.temp_allocator
	rbuf: [8192]byte
	for {
		res := engine.handshake(sess)
		_ = engine.drain(sess, &out)
		if len(out) > 0 {
			if !c4d_send_bytes(sock, out[:]) {
				c4d_conn_close(&conn)
				return {}, false
			}
			clear(&out)
		}
		if res == .Ok { return conn, true }
		if res != .Want_Read {
			c4d_conn_close(&conn)
			return {}, false
		}
		_ = net.set_option(sock, .Receive_Timeout, 2 * time.Second)
		n, err := net.recv_tcp(sock, rbuf[:])
		if err != nil || n <= 0 {
			c4d_conn_close(&conn)
			return {}, false
		}
		engine.feed(sess, rbuf[:n])
	}
}

@(private="file")
c4d_conn_close :: proc(conn: ^C4D_Raw_Conn) {
	if conn == nil || conn.closed { return }
	conn.closed = true
	engine := http.tls_engine
	if engine != nil {
		if conn.tls_sess != nil {
			engine.session_free(conn.tls_sess)
			conn.tls_sess = nil
		}
		if conn.tls_ctx != nil {
			engine.context_free(conn.tls_ctx)
			conn.tls_ctx = nil
		}
	}
	net.close(conn.sock)
}

@(private="file")
c4d_conn_send :: proc(conn: ^C4D_Raw_Conn, data: []byte) -> bool {
	if conn.use_tls {
		engine := http.tls_engine
		if engine == nil || conn.tls_sess == nil { return false }
		if engine.write(conn.tls_sess, data) != .Ok { return false }
		out: [dynamic]byte
		out.allocator = context.temp_allocator
		_ = engine.drain(conn.tls_sess, &out)
		if len(out) == 0 { return true }
		return c4d_send_bytes(conn.sock, out[:])
	}
	return c4d_send_bytes(conn.sock, data)
}

@(private="file")
c4d_conn_fill :: proc(conn: ^C4D_Raw_Conn, wait: time.Duration) -> bool {
	_ = net.set_option(conn.sock, .Receive_Timeout, wait)
	cipher: [16384]byte
	if !conn.use_tls {
		n, err := net.recv_tcp(conn.sock, cipher[:])
		if err != nil || n <= 0 { return false }
		append(&conn.buf, ..cipher[:n])
		return true
	}
	engine := http.tls_engine
	plain: [8192]byte
	for {
		n, res := engine.read(conn.tls_sess, plain[:])
		if n > 0 {
			append(&conn.buf, ..plain[:n])
			return true
		}
		switch res {
		case .Want_Read:
			k, err := net.recv_tcp(conn.sock, cipher[:])
			if err != nil || k <= 0 { return false }
			engine.feed(conn.tls_sess, cipher[:k])
		case .Ok:
			// Nothing decrypted yet; loop for Want_Read or buffered plaintext.
		case .Closed, .Failed:
			return false
		}
	}
}

@(private="file")
c4d_remove_prefix :: proc(buf: ^[dynamic]byte, n: int) {
	if n <= 0 { return }
	remaining := len(buf^) - n
	if remaining > 0 {
		copy(buf^[:remaining], buf^[n:])
	}
	resize(buf, remaining)
}

@(private="file")
c4d_tls_http :: proc(port: int, req: string, wait := 1500 * time.Millisecond) -> string {
	conn, ok := c4d_conn_dial_tls(port, C4D_CA_FILE)
	if !ok { return "" }
	defer c4d_conn_close(&conn)
	if !c4d_conn_send(&conn, transmute([]byte)req) { return "" }
	out := strings.builder_make(context.temp_allocator)
	tmp: [4096]byte
	deadline := time.tick_now()
	for time.tick_since(deadline) < wait {
		n, res := http.tls_engine.read(conn.tls_sess, tmp[:])
		if n > 0 {
			strings.write_bytes(&out, tmp[:n])
			continue
		}
		if res == .Want_Read {
			_ = net.set_option(conn.sock, .Receive_Timeout, wait)
			k, err := net.recv_tcp(conn.sock, tmp[:])
			if err != nil || k <= 0 { break }
			http.tls_engine.feed(conn.tls_sess, tmp[:k])
			continue
		}
		break
	}
	return strings.to_string(out)
}

// --- Raw WebSocket client and frame builders ----------------------------------------------------

@(private="file")
C4D_Ws_Frame :: struct {
	opcode:  ws.Opcode,
	fin:     bool,
	payload: []byte,
}

@(private="file")
c4d_ws_dial :: proc(port: int, path: string, use_tls: bool, first_frames: []byte = nil) -> (conn: C4D_Raw_Conn, head: string, ok: bool) {
	if use_tls {
		conn, ok = c4d_conn_dial_tls(port, C4D_CA_FILE)
	} else {
		conn, ok = c4d_conn_dial_plain(port)
	}
	if !ok { return conn, "", false }

	ext := "Sec-WebSocket-Extensions: permessage-deflate\r\n" if path == "/wsz" else ""
	req := fmt.tprintf(
		"GET %s HTTP/1.1\r\nHost: localhost\r\nOrigin: http://localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n%s\r\n",
		path, C4D_WS_KEY, ext,
	)
	data := strings.concatenate({req, string(first_frames)}, context.temp_allocator)
	if !c4d_conn_send(&conn, transmute([]byte)data) {
		c4d_conn_close(&conn)
		return conn, "", false
	}
	deadline := time.tick_now()
	for time.tick_since(deadline) < 2 * time.Second {
		if idx := strings.index(string(conn.buf[:]), "\r\n\r\n"); idx >= 0 {
			head = strings.clone(string(conn.buf[:idx + 4]), context.temp_allocator)
			c4d_remove_prefix(&conn.buf, idx + 4)
			return conn, head, true
		}
		if !c4d_conn_fill(&conn, 500 * time.Millisecond) { break }
	}
	c4d_conn_close(&conn)
	return conn, string(conn.buf[:]), false
}

@(private="file")
c4d_ws_recv :: proc(conn: ^C4D_Raw_Conn, wait := 1000 * time.Millisecond) -> (f: C4D_Ws_Frame, ok: bool) {
	deadline := time.tick_now()
	for time.tick_since(deadline) < wait + 500 * time.Millisecond {
		h, hl, res := ws.parse_header(conn.buf[:], require_mask = false)
		if res == .Ok {
			total := hl + h.payload_len
			if len(conn.buf) >= total {
				payload := make([]byte, h.payload_len, context.temp_allocator)
				copy(payload, conn.buf[hl:total])
				c4d_remove_prefix(&conn.buf, total)
				f = {opcode = h.opcode, fin = h.fin, payload = payload}
				return f, true
			}
		} else if res == .Protocol_Error {
			return {}, false
		}
		left := wait
		if remaining := wait - time.tick_since(deadline); remaining > 0 { left = remaining }
		if !c4d_conn_fill(conn, left) { return {}, false }
	}
	return {}, false
}

@(private="file")
c4d_ws_expect_close :: proc(t: ^testing.T, port: int, path: string, use_tls: bool, frames: []byte, want: u16, label: string, loc := #caller_location) {
	conn, head, ok := c4d_ws_dial(port, path, use_tls)
	if !testing.expectf(t, ok && strings.has_prefix(head, "HTTP/1.1 101"), "%s handshake failed: %q", label, head, loc = loc) {
		c4d_conn_close(&conn)
		return
	}
	defer c4d_conn_close(&conn)
	if len(frames) > 0 {
		if !testing.expectf(t, c4d_conn_send(&conn, frames), "%s send failed", label, loc = loc) { return }
	}
	f, got := c4d_ws_recv(&conn)
	if !testing.expectf(t, got && f.opcode == .Close, "%s: want close frame, got ok=%v opcode=%v", label, got, f.opcode, loc = loc) {
		return
	}
	code: u16
	if len(f.payload) >= 2 {
		code, _ = endian.get_u16(f.payload, .Big)
	}
	testing.expectf(t, len(f.payload) >= 2 && code == want, "%s: close code %v (payload len %d), want %v", label, code, len(f.payload), want, loc = loc)
}

@(private="file")
C4D_Ws_Len_Mode :: enum {
	Minimal,
	Force_126,
	Force_127,
	Force_127_MSB,
}

@(private="file")
c4d_ws_frame :: proc(
	opcode: u8,
	payload: []byte,
	fin := true,
	rsv: u8 = 0,
	masked := true,
	mode := C4D_Ws_Len_Mode.Minimal,
	allocator := context.temp_allocator,
) -> []byte {
	out: [dynamic]byte
	out.allocator = allocator

	b0 := u8(0x80 if fin else 0) | ((rsv & 7) << 4) | (opcode & 0x0f)
	mask_bit := u8(0x80 if masked else 0)
	append(&out, b0)

	n := len(payload)
	#partial switch mode {
	case .Force_126:
		append(&out, 126 | mask_bit)
		b: [2]byte
		endian.put_u16(b[:], .Big, u16(n))
		append(&out, ..b[:])
	case .Force_127:
		append(&out, 127 | mask_bit)
		b: [8]byte
		endian.put_u64(b[:], .Big, u64(n))
		append(&out, ..b[:])
	case .Force_127_MSB:
		append(&out, 127 | mask_bit)
		b: [8]byte
		endian.put_u64(b[:], .Big, (u64(1) << 63) | u64(n))
		append(&out, ..b[:])
	case .Minimal:
		if n < 126 {
			append(&out, byte(n) | mask_bit)
		} else if n <= 0xffff {
			append(&out, 126 | mask_bit)
			b: [2]byte
			endian.put_u16(b[:], .Big, u16(n))
			append(&out, ..b[:])
		} else {
			append(&out, 127 | mask_bit)
			b: [8]byte
			endian.put_u64(b[:], .Big, u64(n))
			append(&out, ..b[:])
		}
	}

	if masked {
		mask := [4]byte{0x12, 0x34, 0x56, 0x78}
		append(&out, ..mask[:])
		start := len(out)
		append(&out, ..payload)
		ws.apply_mask(out[start:], mask)
	} else {
		append(&out, ..payload)
	}
	return out[:]
}

@(private="file")
c4d_ws_attack_all :: proc(t: ^testing.T, port: int, path: string, use_tls: bool, prefix: string) {
	// Sanity: normal masked echo works.
	{
		conn, head, ok := c4d_ws_dial(port, path, use_tls)
		if testing.expectf(t, ok && strings.has_prefix(head, "HTTP/1.1 101"), "%s echo handshake: %q", prefix, head) {
			if testing.expect(t, c4d_conn_send(&conn, c4d_ws_frame(u8(ws.Opcode.Text), transmute([]byte)string("hello")))) {
				f, got := c4d_ws_recv(&conn)
				testing.expectf(t, got && f.opcode == .Text && string(f.payload) == "hello", "%s echo: ok=%v op=%v payload=%q", prefix, got, f.opcode, string(f.payload))
			}
		}
		c4d_conn_close(&conn)
	}

	// Unmasked client frame.
	c4d_ws_expect_close(t, port, path, use_tls, c4d_ws_frame(u8(ws.Opcode.Text), transmute([]byte)string("x"), masked = false), 1002, c4d_label(prefix, " unmasked"))
	// Non-zero RSV bits without/with unrelated extension bits.
	c4d_ws_expect_close(t, port, path, use_tls, c4d_ws_frame(u8(ws.Opcode.Text), transmute([]byte)string("x"), rsv = 0b010), 1002, c4d_label(prefix, " rsv2"))
	c4d_ws_expect_close(t, port, path, use_tls, c4d_ws_frame(u8(ws.Opcode.Text), transmute([]byte)string("x"), rsv = 0b001), 1002, c4d_label(prefix, " rsv3"))
	// Reserved opcodes 3..7 and 11..15.
	for op in ([]u8{3, 4, 5, 6, 7, 11, 12, 13, 14, 15}) {
		c4d_ws_expect_close(t, port, path, use_tls, c4d_ws_frame(op, transmute([]byte)string("x")), 1002, fmt.tprintf("%s reserved opcode %d", prefix, op))
	}
	// Fragmented control frame and oversized control frame.
	c4d_ws_expect_close(t, port, path, use_tls, c4d_ws_frame(u8(ws.Opcode.Ping), transmute([]byte)string("x"), fin = false), 1002, c4d_label(prefix, " fragmented control"))
	big_ping := make([]byte, 126, context.temp_allocator)
	for &b in big_ping { b = 'a' }
	c4d_ws_expect_close(t, port, path, use_tls, c4d_ws_frame(u8(ws.Opcode.Ping), big_ping), 1002, c4d_label(prefix, " control >125"))
	// Non-minimal payload length encodings and 64-bit MSB set.
	c4d_ws_expect_close(t, port, path, use_tls, c4d_ws_frame(u8(ws.Opcode.Text), transmute([]byte)string("0123456789"), mode = .Force_126), 1002, c4d_label(prefix, " nonminimal 126"))
	small_1k := make([]byte, 1000, context.temp_allocator)
	for &b in small_1k { b = 'b' }
	c4d_ws_expect_close(t, port, path, use_tls, c4d_ws_frame(u8(ws.Opcode.Text), small_1k, mode = .Force_127), 1002, c4d_label(prefix, " nonminimal 127"))
	c4d_ws_expect_close(t, port, path, use_tls, c4d_ws_frame(u8(ws.Opcode.Text), transmute([]byte)string("x"), mode = .Force_127_MSB), 1002, c4d_label(prefix, " len64 msb"))
	// Continuation without an active fragmented message.
	c4d_ws_expect_close(t, port, path, use_tls, c4d_ws_frame(u8(ws.Opcode.Continuation), transmute([]byte)string("x")), 1002, c4d_label(prefix, " orphan continuation"))
	// Invalid UTF-8 split across continuation frames.
	first_bad := c4d_ws_frame(u8(ws.Opcode.Text), []byte{0xce}, fin = false)
	second_bad := c4d_ws_frame(u8(ws.Opcode.Continuation), []byte{0x28}, fin = true)
	split_bad := make([]byte, len(first_bad) + len(second_bad), context.temp_allocator)
	copy(split_bad, first_bad)
	copy(split_bad[len(first_bad):], second_bad)
	c4d_ws_expect_close(t, port, path, use_tls, split_bad, 1007, c4d_label(prefix, " invalid utf8 split continuation"))
	// Invalid close codes and one-byte close payload.
	for code in ([]u16{0, 999, 1004, 1005, 1006, 1015, 2999, 5000}) {
		b: [2]byte
		endian.put_u16(b[:], .Big, code)
		c4d_ws_expect_close(t, port, path, use_tls, c4d_ws_frame(u8(ws.Opcode.Close), b[:]), 1002, fmt.tprintf("%s close code %d", prefix, code))
	}
	c4d_ws_expect_close(t, port, path, use_tls, c4d_ws_frame(u8(ws.Opcode.Close), []byte{0x03}), 1002, c4d_label(prefix, " close len 1"))

	// Data frame after a valid Close must be ignored and the server still completes the close handshake.
	{
		conn, head, ok := c4d_ws_dial(port, path, use_tls)
		if testing.expectf(t, ok && strings.has_prefix(head, "HTTP/1.1 101"), "%s data-after-close handshake: %q", prefix, head) {
			b: [2]byte
			endian.put_u16(b[:], .Big, 1000)
			close_frame := c4d_ws_frame(u8(ws.Opcode.Close), b[:])
			data_frame := c4d_ws_frame(u8(ws.Opcode.Text), transmute([]byte)string("after-close"))
			both := make([]byte, len(close_frame) + len(data_frame), context.temp_allocator)
			copy(both, close_frame)
			copy(both[len(close_frame):], data_frame)
			_ = c4d_conn_send(&conn, both)
			f, got := c4d_ws_recv(&conn)
			code: u16
			if len(f.payload) >= 2 { code, _ = endian.get_u16(f.payload, .Big) }
			testing.expectf(t, got && f.opcode == .Close && code == 1000, "%s data after close: ok=%v op=%v code=%d", prefix, got, f.opcode, code)
		}
		c4d_conn_close(&conn)
	}

	// Pipelined garbage in the same TCP write as the WebSocket upgrade request.
	{
		garbage := []byte{0x81, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
		conn, head, ok := c4d_ws_dial(port, path, use_tls, garbage)
		if testing.expectf(t, ok && strings.has_prefix(head, "HTTP/1.1 101"), "%s pipelined handshake: %q", prefix, head) {
			f, got := c4d_ws_recv(&conn)
			code: u16
			if len(f.payload) >= 2 { code, _ = endian.get_u16(f.payload, .Big) }
			testing.expectf(t, got && f.opcode == .Close && code == 1002, "%s pipelined garbage: ok=%v op=%v code=%d", prefix, got, f.opcode, code)
		}
		c4d_conn_close(&conn)
	}

	// permessage-deflate-specific torture.
	if path == "/wsz" {
		// RSV1 on a control frame is always a protocol error even with compression negotiated.
		c4d_ws_expect_close(t, port, path, use_tls, c4d_ws_frame(u8(ws.Opcode.Ping), transmute([]byte)string("x"), rsv = 0b100), 1002, c4d_label(prefix, " rsv1 control"))
		// Truncated/garbage deflate payload.
		c4d_ws_expect_close(t, port, path, use_tls, c4d_ws_frame(u8(ws.Opcode.Text), []byte{0xff, 0xff, 0xff}, rsv = 0b100), 1007, c4d_label(prefix, " truncated deflate"))
	}
}

// --- TLS protocol / record torture --------------------------------------------------------------

@(private="file")
c4d_tls_chaos_handler :: proc() -> server.Handler {
	return server.handler(proc(req: ^server.Request, res: ^server.Response) {
		switch req.url.path {
		case "/echo":
			server.body(req, -1, res, proc(ud: rawptr, b: server.Body, err: server.Body_Error) {
				r := (^server.Response)(ud)
				if err != nil {
					server.respond_plain(r, "body-error")
					return
				}
				server.respond_plain(r, b)
			})
		case:
			server.respond_plain(res, "ok")
		}
	})
}

@(private="file")
c4d_legacy_hello :: proc(ver_hi, ver_lo: byte, allocator := context.temp_allocator) -> []byte {
	// A complete TLS record with a minimal ClientHello carrying the legacy version.
	out: [dynamic]byte
	out.allocator = allocator
	append(&out, 0x16, ver_hi, ver_lo)
	// Handshake length: 4 + 2 + 32 + 1 + 2 + 2 + 1 + 1 = 45
	append(&out, 0x00, 0x2d)
	append(&out, 0x01, 0x00, 0x00, 0x29)
	append(&out, ver_hi, ver_lo)
	for _ in 0 ..< 32 { append(&out, byte(0x11)) }
	append(&out, 0x00) // session id length
	append(&out, 0x00, 0x02, 0x00, 0x2f) // one cipher suite
	append(&out, 0x01, 0x00) // null compression
	return out[:]
}

@(test)
c4d_tls_protocol_record_torture :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	opts := server.Default_Server_Opts
	opts.thread_count = 1
	opts.header_timeout = 300 * time.Millisecond
	opts.body_read_timeout = 500 * time.Millisecond
	opts.idle_timeout = 2 * time.Second
	opts.write_timeout = 1 * time.Second
	opts.shutdown_timeout = 2 * time.Second
	opts.tls = server.TLS_Opts{
		cert_file       = C4D_CERT_FILE,
		key_file        = C4D_KEY_FILE,
		reload_interval = -1,
		hsts_max_age    = time.Hour,
	}
	ts := iqa_start(c4d_tls_chaos_handler(), opts)
	defer iqa_stop(ts)
	port := ts.port

	// 1. Plain HTTP to the HTTPS port.
	resp := iqa_roundtrip(port, "GET /health HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n", 600 * time.Millisecond)
	testing.expectf(t, !strings.contains(resp, "HTTP/1.1 200") && !strings.contains(resp, "\r\n\r\nok"), "plain HTTP got a response on TLS port: %q", resp)

	// 2. Garbage bytes.
	garbage := make([]byte, 256, context.temp_allocator)
	for &b, i in garbage { b = byte((i * 37 + 11) % 251) }
	resp = c4d_raw_exchange(port, garbage)
	testing.expectf(t, !strings.contains(resp, "HTTP/1.1 200") && !strings.contains(resp, "ok"), "garbage got a response: %q", resp)

	// 3. SSLv2 / TLS 1.0 / TLS 1.1 ClientHello must be rejected (server minimum is TLS 1.2).
	ssl2 := []byte{0x80, 0x2b, 0x01, 0x00, 0x02, 0x00, 0x15, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00}
	resp = c4d_raw_exchange(port, ssl2)
	testing.expectf(t, !strings.contains(resp, "HTTP/1.1 200") && !strings.contains(resp, "ok"), "SSLv2 hello accepted: %q", resp)
	for legacy in ([]struct{hi, lo: byte}{
		{0x03, 0x01},
		{0x03, 0x02},
	}) {
		resp = c4d_raw_exchange(port, c4d_legacy_hello(legacy.hi, legacy.lo))
		testing.expectf(t, !strings.contains(resp, "HTTP/1.1 200") && !strings.contains(resp, "ok"), "legacy TLS hello %02x%02x accepted: %q", legacy.hi, legacy.lo, resp)
	}

	// 4. Truncated ClientHello followed by abrupt close.
	hello := c4d_legacy_hello(0x03, 0x03)
	if sock, ok := iqa_dial(port); ok {
		_ = c4d_send_bytes(sock, hello[:len(hello) / 2])
		net.close(sock)
	}

	// 5. Half-open TLS handshake stall: server's header timeout must reclaim it promptly.
	if sock, ok := iqa_dial(port); ok {
		start := time.tick_now()
		_ = c4d_send_bytes(sock, []byte{0x16, 0x03, 0x01, 0x00, 0x50, 0x01})
		stall_data, closed := c4d_recv_bytes(sock, 1500 * time.Millisecond)
		elapsed := time.tick_since(start)
		testing.expectf(t, closed && len(stall_data) == 0 && elapsed < 1500 * time.Millisecond,
			"half-open TLS handshake not reclaimed promptly: closed=%v len=%d elapsed=%v", closed, len(stall_data), elapsed)
		net.close(sock)
	}

	// 6. Valid TLS handshake followed by raw TCP FIN without close_notify mid-POST body.
	{
		conn, ok := c4d_conn_dial_tls(port, C4D_CA_FILE)
		if testing.expect(t, ok, "valid TLS handshake failed") {
			head := fmt.tprintf("POST /echo HTTP/1.1\r\nHost: localhost\r\nContent-Length: 100000\r\n\r\n")
			body := strings.repeat("A", 100, context.temp_allocator)
			_ = c4d_conn_send(&conn, transmute([]byte)head)
			_ = c4d_conn_send(&conn, transmute([]byte)body)
			// Close the raw socket directly; no tls_engine.shutdown, hence no close_notify.
			c4d_conn_close(&conn)
			time.sleep(80 * time.Millisecond)
		}
		// Server must still answer a fresh TLS request.
		fresh := c4d_tls_http(port, "GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
		testing.expectf(t, strings.contains(fresh, "HTTP/1.1 200") && strings.has_suffix(fresh, "ok"), "server unhealthy after TLS truncation: %q", fresh)
	}

	// 7. TLS renegotiation attempt: after a valid handshake, inject a plaintext ClientHello
	// record; the server must not accept it or serve a request on that connection.
	{
		conn, ok := c4d_conn_dial_tls(port, C4D_CA_FILE)
		if testing.expect(t, ok, "TLS renegotiation setup handshake failed") {
			// Raw plaintext handshake record on the encrypted connection.
			_ = c4d_send_bytes(conn.sock, c4d_legacy_hello(0x03, 0x03))
			// Follow with encrypted bytes; the connection is either already dead or gets rejected.
			_ = c4d_conn_send(&conn, transmute([]byte)string("GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"))
			reply := c4d_tls_http(port, "GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
			testing.expectf(t, strings.contains(reply, "HTTP/1.1 200") && strings.has_suffix(reply, "ok"), "server unhealthy after renegotiation attempt: %q", reply)
			c4d_conn_close(&conn)
		}
	}

	// 8. Rapid connect/abort burst resetting mid-handshake.
	for i in 0 ..< 50 {
		sock, ok := iqa_dial(port)
		if !ok { continue }
		if i % 3 == 0 {
			_ = c4d_send_bytes(sock, []byte{0x16, 0x03, 0x01, byte(i), byte(i * 7), 0x01, 0x02})
		}
		net.close(sock)
	}
	time.sleep(80 * time.Millisecond)

	// Final health check over TLS and plain on the same listener (only TLS is enabled here).
	health := c4d_tls_http(port, "GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
	testing.expectf(t, strings.contains(health, "HTTP/1.1 200") && strings.has_suffix(health, "ok"), "TLS health after all torture: %q", health)
}

// --- WebSocket protocol chaos -------------------------------------------------------------------

@(private="file")
c4d_ws_chaos_handler :: proc() -> server.Handler {
	return server.Handler{
		handle = proc(_: ^server.Handler, req: ^server.Request, res: ^server.Response) {
			switch req.url.path {
			case "/ws":
				_ = ws.upgrade(req, res, {
					max_message_size = 1 * mem.Megabyte,
					send_queue_limit = 512 * mem.Kilobyte,
					check_origin     = ws.allow_any_origin,
				}, {
					on_message = proc(c: ^ws.Conn, kind: ws.Message_Kind, data: []byte) {
						_ = ws.send(c, kind, data)
					},
				})
			case "/wsz":
				_ = ws.upgrade(req, res, {
					max_message_size = 1 * mem.Megabyte,
					send_queue_limit = 512 * mem.Kilobyte,
					compression      = true,
					check_origin     = ws.allow_any_origin,
				}, {
					on_message = proc(c: ^ws.Conn, kind: ws.Message_Kind, data: []byte) {
						_ = ws.send(c, kind, data)
					},
				})
			case:
				server.respond_plain(res, "ok")
			}
		},
	}
}

@(test)
c4d_websocket_protocol_chaos_plain_and_tls :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 45 * time.Second)
	opts := server.Default_Server_Opts
	opts.thread_count = 2
	opts.header_timeout = 2 * time.Second
	opts.body_read_timeout = 2 * time.Second
	opts.idle_timeout = 5 * time.Second
	opts.write_timeout = 2 * time.Second
	opts.shutdown_timeout = 2 * time.Second
	plain_ts := iqa_start(c4d_ws_chaos_handler(), opts)
	defer iqa_stop(plain_ts)
	tls_opts := opts
	tls_opts.tls = server.TLS_Opts{
		cert_file       = C4D_CERT_FILE,
		key_file        = C4D_KEY_FILE,
		reload_interval = -1,
	}
	tls_ts := iqa_start(c4d_ws_chaos_handler(), tls_opts)
	defer iqa_stop(tls_ts)

	c4d_ws_attack_all(t, plain_ts.port, "/ws", false, "ws")
	c4d_ws_attack_all(t, plain_ts.port, "/wsz", false, "wsz")
	c4d_ws_attack_all(t, tls_ts.port, "/wsz", true, "wss")

	// Server stays healthy on both protocols after the protocol-violation storm.
	plain := iqa_roundtrip(plain_ts.port, "GET /health HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
	testing.expectf(t, strings.contains(plain, "HTTP/1.1 200") && strings.has_suffix(plain, "ok"), "plain health after WS chaos: %q", plain)
	secure := c4d_tls_http(tls_ts.port, "GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
	testing.expectf(t, strings.contains(secure, "HTTP/1.1 200") && strings.has_suffix(secure, "ok"), "TLS health after WS chaos: %q", secure)
}

// --- Hostile API lifecycle torture --------------------------------------------------------------

@(private="file")
C4D_Hijack_State :: struct {
	done:         sync.Sema,
	called:       bool,
	ok:           bool,
	buffered_len: int,
	first_byte:   byte,
}

@(test)
c4d_lifecycle_hijack_sync_close_buffered :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)
	state := new(C4D_Hijack_State)
	defer free(state)

	h := server.Handler{
		user_data = state,
		handle = proc(h: ^server.Handler, req: ^server.Request, res: ^server.Response) {
			st := (^C4D_Hijack_State)(h.user_data)
			if req.url.path != "/hijack" {
				server.respond_plain(res, "ok")
				return
			}
			res.status = .Switching_Protocols
			http.headers_set(&res.headers, "upgrade", "c4d")
			http.headers_set(&res.headers, "connection", "upgrade")
			server.response_hijack(res, st, proc(ud: rawptr, hij: server.Hijacked, buffered: []byte, ok: bool) {
				s := (^C4D_Hijack_State)(ud)
				s.called = true
				s.ok = ok
				s.buffered_len = len(buffered)
				if len(buffered) > 0 { s.first_byte = buffered[0] }
				if ok { server.hijacked_close(hij) } // synchronous close inside the callback
				sync.sema_post(&s.done)
			})
		},
	}
	opts := server.Default_Server_Opts
	opts.thread_count = 1
	opts.header_timeout = time.Second
	opts.shutdown_timeout = time.Second
	ts := iqa_start(h, opts)
	defer iqa_stop(ts)

	sock, ok := iqa_dial(ts.port)
	if !testing.expect(t, ok, "dial failed") { return }
	defer net.close(sock)
	req := "GET /hijack HTTP/1.1\r\nHost: x\r\n\r\nLEFTOVER-BYTES"
	_ = c4d_send_bytes(sock, transmute([]byte)req)
	resp, _ := c4d_recv_bytes(sock, 500 * time.Millisecond)
	testing.expectf(t, strings.contains(string(resp), "HTTP/1.1 101"), "want 101, got %q", string(resp))

	testing.expect(t, sync.sema_wait_with_timeout(&state.done, 2 * time.Second), "hijack callback never ran")
	testing.expectf(t, state.called && state.ok, "hijack callback called=%v ok=%v", state.called, state.ok)
	testing.expectf(t, state.buffered_len == len("LEFTOVER-BYTES") && state.first_byte == 'L', "buffered=%d first=%q", state.buffered_len, state.first_byte)

	// Server still serves requests after the synchronous close-and-free.
	health := iqa_roundtrip(ts.port, "GET /health HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
	testing.expectf(t, strings.contains(health, "HTTP/1.1 200") && strings.has_suffix(health, "\r\n\r\nok"), "health after hijack: %q", health)
}

@(private="file")
C4D_Expect_State :: struct {
	req:  ^server.Request,
	res:  ^server.Response,
	done: sync.Sema,
}

@(test)
c4d_lifecycle_response_stream_during_expect_body_stream :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)
	h := server.handler(proc(req: ^server.Request, res: ^server.Response) {
		if req.url.path != "/expect-stream" {
			server.respond_plain(res, "ok")
			return
		}
		st := new(C4D_Expect_State, server.request_arena(req))
		st.req = req
		st.res = res
		server.body_stream(req, -1, st, proc(ud: rawptr, _: []byte, done: bool, err: server.Body_Error) {
			s := (^C4D_Expect_State)(ud)
			if err != nil {
				server.respond_plain(s.res, "body-error")
				return
			}
			if done {
				server.respond_plain(s.res, "body-done")
				return
			}
			server.body_stream_next(s.req)
		})
		// Immediately begin an incremental response while the body_stream has an active
		// 100-continue/read pending.
		s := server.response_stream(res, .OK)
		_ = server.response_stream_write_string(s, "early-stream")
		server.response_stream_end(s)
	})
	opts := server.Default_Server_Opts
	opts.thread_count = 1
	opts.header_timeout = time.Second
	opts.body_read_timeout = time.Second
	opts.write_timeout = time.Second
	opts.shutdown_timeout = time.Second
	ts := iqa_start(h, opts)
	defer iqa_stop(ts)

	sock, ok := iqa_dial(ts.port)
	if !testing.expect(t, ok, "dial failed") { return }
	defer net.close(sock)
	head := "POST /expect-stream HTTP/1.1\r\nHost: x\r\nContent-Length: 4096\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n"
	_ = c4d_send_bytes(sock, transmute([]byte)head)

	// Read the interim response with a buffered reader so any early final bytes are kept.
	reader: C4D_Sock_Reader
	reader.sock = sock
	reader.buf.allocator = context.temp_allocator
	interim, got_interim := c4d_reader_until(&reader, "\r\n\r\n", 1500 * time.Millisecond)
	testing.expectf(t, got_interim && strings.has_prefix(interim, "HTTP/1.1 100"), "want 100 Continue, got %q", interim)
	if !strings.has_prefix(interim, "HTTP/1.1 100") { return }

	body := strings.repeat("Z", 4096, context.temp_allocator)
	_ = c4d_send_bytes(sock, transmute([]byte)body)
	rest, _ := c4d_reader_rest(&reader, 1500 * time.Millisecond)
	full := strings.concatenate({interim, rest}, context.temp_allocator)
	testing.expectf(t, strings.contains(rest, "HTTP/1.1 200") && strings.contains(full, "early-stream"),
		"final streamed response missing: interim=%q rest=%q", interim, rest)
	testing.expectf(t, !strings.contains(rest, "body-error") && !strings.contains(rest, "body-done"),
		"body callback should have been abandoned: %q", rest)
}

@(private="file")
C4D_Sock_Reader :: struct {
	sock: net.TCP_Socket,
	buf:  [dynamic]byte,
}

@(private="file")
c4d_reader_fill :: proc(r: ^C4D_Sock_Reader, wait: time.Duration) -> bool {
	_ = net.set_option(r.sock, .Receive_Timeout, wait)
	tmp: [4096]byte
	n, err := net.recv_tcp(r.sock, tmp[:])
	if n > 0 { append(&r.buf, ..tmp[:n]) }
	return err == nil && n > 0
}

@(private="file")
c4d_reader_until :: proc(r: ^C4D_Sock_Reader, needle: string, wait: time.Duration) -> (string, bool) {
	deadline := time.tick_now()
	for time.tick_since(deadline) < wait {
		if idx := strings.index(string(r.buf[:]), needle); idx >= 0 {
			end := idx + len(needle)
			out := strings.clone(string(r.buf[:end]), context.temp_allocator)
			c4d_remove_prefix(&r.buf, end)
			return out, true
		}
		left := wait - time.tick_since(deadline)
		if left <= 0 { break }
		if !c4d_reader_fill(r, left) { break }
	}
	return string(r.buf[:]), false
}

@(private="file")
c4d_reader_rest :: proc(r: ^C4D_Sock_Reader, wait: time.Duration) -> (string, bool) {
	closed := false
	for {
		if !c4d_reader_fill(r, wait) { closed = true; break }
	}
	out := strings.clone(string(r.buf[:]), context.temp_allocator)
	clear(&r.buf)
	return out, closed
}

@(private="file")
C4D_Cross_State :: struct {
	defer_ready:  sync.Sema,
	defer_handle: server.Response_Handle,
	stream_ready: sync.Sema,
	stream_handle: server.Stream_Handle,
}

@(test)
c4d_lifecycle_cross_thread_stale_closed_and_shutdown :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 25 * time.Second)
	state := new(C4D_Cross_State)
	defer free(state)

	h := server.Handler{
		user_data = state,
		handle = proc(h: ^server.Handler, req: ^server.Request, res: ^server.Response) {
			st := (^C4D_Cross_State)(h.user_data)
			switch req.url.path {
			case "/defer":
				st.defer_handle = server.response_handle(res)
				sync.sema_post(&st.defer_ready)
			case "/stream":
				s := server.response_stream(res, .OK)
				_ = server.response_stream_write_string(s, "stream-body")
				st.stream_handle = server.stream_handle(s)
				server.response_stream_end(s)
				sync.sema_post(&st.stream_ready)
			case:
				server.respond_plain(res, "ok")
			}
		},
	}
	opts := server.Default_Server_Opts
	opts.thread_count = 1
	opts.header_timeout = time.Second
	opts.idle_timeout = 2 * time.Second
	opts.write_timeout = time.Second
	opts.shutdown_timeout = 1500 * time.Millisecond
	ts := iqa_start(h, opts)
	stopped := false
	defer if !stopped { iqa_stop(ts) }

	answered_handle: server.Response_Handle
	// 1. After the request was already answered: second response is dropped, response count stays 1.
	{
		sock, ok := iqa_dial(ts.port)
		if !testing.expect(t, ok, "dial failed") { return }
		_ = c4d_send_bytes(sock, transmute([]byte)string("GET /defer HTTP/1.1\r\nHost: x\r\n\r\n"))
		testing.expect(t, sync.sema_wait_with_timeout(&state.defer_ready, 2 * time.Second), "defer handler never ran")
		handle := state.defer_handle
		answered_handle = handle
		testing.expect(t, server.respond_from_any_thread(handle, .OK, transmute([]byte)string("first"), "text/plain"), "first answer not queued")
		resp1, _ := c4d_recv_bytes(sock, 200 * time.Millisecond)
		testing.expectf(t, strings.contains(string(resp1), "HTTP/1.1 200") && strings.has_suffix(string(resp1), "first"), "first response: %q", string(resp1))

		// Answer same handle again while the keep-alive connection is still open.
		testing.expect(t, server.respond_from_any_thread(handle, .OK, transmute([]byte)string("second"), "text/plain"), "duplicate answer not queued")
		resp2, _ := c4d_recv_bytes(sock, 200 * time.Millisecond)
		testing.expectf(t, len(resp2) == 0, "duplicate answer was delivered: %q", string(resp2))

		// Stale handle must not answer the next request on the same connection.
		_ = c4d_send_bytes(sock, transmute([]byte)string("GET /defer HTTP/1.1\r\nHost: x\r\n\r\n"))
		testing.expect(t, sync.sema_wait_with_timeout(&state.defer_ready, 2 * time.Second), "second defer handler never ran")
		new_handle := state.defer_handle
		testing.expect(t, server.respond_from_any_thread(handle, .OK, transmute([]byte)string("stale"), "text/plain"), "stale answer not queued")
		stale_reply, _ := c4d_recv_bytes(sock, 150 * time.Millisecond)
		testing.expectf(t, len(stale_reply) == 0, "stale handle answered the next request: %q", string(stale_reply))
		testing.expect(t, server.respond_from_any_thread(new_handle, .OK, transmute([]byte)string("fresh"), "text/plain"), "fresh answer not queued")
		fresh_reply, _ := c4d_recv_bytes(sock, 200 * time.Millisecond)
		testing.expectf(t, strings.contains(string(fresh_reply), "HTTP/1.1 200") && strings.has_suffix(string(fresh_reply), "fresh"), "fresh response: %q", string(fresh_reply))
		net.close(sock)
	}

	// 2. After the client connection closed: queued answer is dropped safely, server carries on.
	{
		sock, ok := iqa_dial(ts.port)
		if !testing.expect(t, ok, "dial failed") { return }
		_ = c4d_send_bytes(sock, transmute([]byte)string("GET /defer HTTP/1.1\r\nHost: x\r\n\r\n"))
		testing.expect(t, sync.sema_wait_with_timeout(&state.defer_ready, 2 * time.Second), "closed defer handler never ran")
		handle := state.defer_handle
		net.close(sock)
		time.sleep(60 * time.Millisecond)
		_ = server.respond_from_any_thread(handle, .OK, transmute([]byte)string("nobody"), "text/plain")
		time.sleep(120 * time.Millisecond)
	}

	// 3. Stream handle after the stream ended and connection closed, then after server shutdown.
	stream_handle: server.Stream_Handle
	{
		sock, ok := iqa_dial(ts.port)
		if !testing.expect(t, ok, "dial failed") { return }
		_ = c4d_send_bytes(sock, transmute([]byte)string("GET /stream HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"))
		testing.expect(t, sync.sema_wait_with_timeout(&state.stream_ready, 2 * time.Second), "stream handler never ran")
		stream_handle = state.stream_handle
		resp, _ := c4d_recv_bytes(sock, 300 * time.Millisecond)
		testing.expectf(t, strings.contains(string(resp), "stream-body"), "stream response: %q", string(resp))
		net.close(sock)
		time.sleep(80 * time.Millisecond)
		// Sends after the stream ended / connection closed are dropped safely.
		_ = server.stream_send_from_any_thread(stream_handle, transmute([]byte)string("after-end"))
		_ = server.stream_close_from_any_thread(stream_handle)
		time.sleep(50 * time.Millisecond)
	}

	// Health check before shutdown.
	health := iqa_roundtrip(ts.port, "GET /health HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
	testing.expectf(t, strings.contains(health, "HTTP/1.1 200") && strings.has_suffix(health, "\r\n\r\nok"), "health before shutdown: %q", health)

	// 4. After server_shutdown: handles must not be deliverable/queueable.
	iqa_stop(ts)
	stopped = true
	testing.expect(t, !server.respond_from_any_thread(answered_handle, .OK, transmute([]byte)string("too late"), "text/plain"), "respond_from_any_thread queued after shutdown")
	testing.expect(t, !server.stream_send_from_any_thread(stream_handle, transmute([]byte)string("too late")), "stream_send_from_any_thread queued after shutdown")
	testing.expect(t, !server.stream_sse_from_any_thread(stream_handle, {data = "too late"}), "stream_sse_from_any_thread queued after shutdown")
	testing.expect(t, !server.stream_close_from_any_thread(stream_handle), "stream_close_from_any_thread queued after shutdown")
}

// --- Cancel token race -------------------------------------------------------------------------

@(private="file")
C4D_Cancel_Race :: struct {
	tok:  ^client.Cancel_Token,
	go:   sync.Sema,
	done: sync.Sema,
}

@(private="file")
c4d_cancel_racer :: proc(r: ^C4D_Cancel_Race) {
	sync.sema_wait(&r.go)
	client.cancel_token_cancel(r.tok)
	sync.sema_post(&r.done)
}

@(private="file")
c4d_race_cancel_four :: proc(tok: ^client.Cancel_Token) {
	race: C4D_Cancel_Race
	race.tok = tok
	threads: [4]^thread.Thread
	for i in 0 ..< 4 {
		threads[i] = thread.create_and_start_with_poly_data(&race, c4d_cancel_racer, context)
	}
	for _ in 0 ..< 4 { sync.sema_post(&race.go) }
	for _ in 0 ..< 4 { sync.sema_wait(&race.done) }
	for th in threads {
		thread.join(th)
		thread.destroy(th)
	}
}

@(private="file")
C4D_Get_Job :: struct {
	url:     string,
	opts:    client.Opts,
	res:     client.Response,
	err:     client.Error,
	elapsed: time.Duration,
	done:    sync.Sema,
}

@(private="file")
c4d_get_job_thread :: proc(j: ^C4D_Get_Job) {
	start := time.tick_now()
	j.res, j.err = client.get(j.url, j.opts)
	j.elapsed = time.tick_since(start)
	sync.sema_post(&j.done)
}

@(private="file")
C4D_Stream_Probe :: struct {
	first: sync.Sema,
	calls: int,
}

@(private="file")
C4D_Stream_Job :: struct {
	url:     string,
	opts:    client.Opts,
	probe:   C4D_Stream_Probe,
	res:     client.Response,
	err:     client.Error,
	elapsed: time.Duration,
	done:    sync.Sema,
}

@(private="file")
c4d_stream_job_thread :: proc(j: ^C4D_Stream_Job) {
	start := time.tick_now()
	req: client.Request
	client.request_init(&req, .Get, context.allocator)
	defer client.request_destroy(&req)
	stream := client.Stream{
		on_body = proc(_: []byte, ud: rawptr) -> bool {
			p := (^C4D_Stream_Probe)(ud)
			if sync.atomic_add(&p.calls, 1) == 0 {
				sync.sema_post(&p.first)
			}
			return true
		},
	}
	j.res, j.err = client.request_stream(&req, j.url, stream, &j.probe, j.opts)
	j.elapsed = time.tick_since(start)
	sync.sema_post(&j.done)
}

@(private="file")
C4D_Raw_Server_Mode :: enum {
	Stall,
	Drip,
}

@(private="file")
C4D_Raw_Server :: struct {
	listen:   net.TCP_Socket,
	port:     int,
	thread:   ^thread.Thread,
	mode:     C4D_Raw_Server_Mode,
	accepted: sync.Sema,
	release:  sync.Sema,
}

@(private="file")
c4d_raw_server_thread :: proc(s: ^C4D_Raw_Server) {
	conn, _, err := net.accept_tcp(s.listen)
	if err != nil {
		sync.sema_post(&s.accepted)
		sync.sema_wait(&s.release)
		return
	}
	defer net.close(conn)
	_ = net.set_option(conn, .Receive_Timeout, 2 * time.Second)
	if s.mode == .Drip {
		head: [dynamic]byte
		head.allocator = context.temp_allocator
		tmp: [2048]byte
		for {
			n, rerr := net.recv_tcp(conn, tmp[:])
			if n > 0 { append(&head, ..tmp[:n]) }
			if rerr != nil || n <= 0 { break }
			if strings.contains(string(head[:]), "\r\n\r\n") { break }
		}
		_ = c4d_send_bytes(conn, transmute([]byte)string("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n"))
	}
	sync.sema_post(&s.accepted)
	_ = sync.sema_wait_with_timeout(&s.release, 5 * time.Second)
}

@(private="file")
c4d_raw_server_start :: proc(mode: C4D_Raw_Server_Mode) -> ^C4D_Raw_Server {
	s := new(C4D_Raw_Server)
	s.mode = mode
	err: net.Network_Error
	s.listen, err = net.listen_tcp({address = net.IP4_Loopback, port = 0})
	assert(err == nil)
	ep, _ := net.bound_endpoint(s.listen)
	s.port = ep.port
	_ = net.set_option(s.listen, .Receive_Timeout, 5 * time.Second)
	s.thread = thread.create_and_start_with_poly_data(s, c4d_raw_server_thread, context)
	return s
}

@(private="file")
c4d_raw_server_stop :: proc(s: ^C4D_Raw_Server) {
	net.close(s.listen)
	sync.sema_post(&s.release)
	thread.join(s.thread)
	thread.destroy(s.thread)
	free(s)
}

@(test)
c4d_lifecycle_cancel_token_four_threads_all_phases :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 35 * time.Second)
	defer client.close_idle_connections()

	// 1. Mid-DNS: unresolvable host; concurrent cancel from 4 threads.
	{
		tok: client.Cancel_Token
		client.cancel_token_init(&tok)
		job: C4D_Get_Job
		job.url = "http://c4d-no-such-host.invalid/"
		job.opts = client.Default_Opts
		job.opts.timeout = 3 * time.Second
		job.opts.disable_keep_alive = true
		job.opts.cancel = &tok
		th := thread.create_and_start_with_poly_data(&job, c4d_get_job_thread, context)
		time.sleep(1 * time.Millisecond)
		c4d_race_cancel_four(&tok)
		sync.sema_wait(&job.done)
		thread.join(th)
		thread.destroy(th)
		testing.expectf(t, job.err == .Cancelled || job.err == .Resolve_Failed,
			"mid-DNS cancel: err=%v elapsed=%v", job.err, job.elapsed)
		client.response_destroy(&job.res)
	}

	// 2. Mid-TLS handshake: accept TCP, never answer the ClientHello.
	{
		srv := c4d_raw_server_start(.Stall)
		defer c4d_raw_server_stop(srv)
		tok: client.Cancel_Token
		client.cancel_token_init(&tok)
		job: C4D_Get_Job
		job.url = fmt.tprintf("https://127.0.0.1:%i/", srv.port)
		job.opts = client.Default_Opts
		job.opts.timeout = 10 * time.Second
		job.opts.disable_keep_alive = true
		job.opts.tls_ca_file = C4D_CA_FILE
		job.opts.cancel = &tok
		th := thread.create_and_start_with_poly_data(&job, c4d_get_job_thread, context)
		sync.sema_wait(&srv.accepted)
		time.sleep(40 * time.Millisecond)
		c4d_race_cancel_four(&tok)
		sync.sema_wait(&job.done)
		thread.join(th)
		thread.destroy(th)
		testing.expectf(t, job.err == .Cancelled, "mid-TLS cancel: err=%v elapsed=%v", job.err, job.elapsed)
		testing.expectf(t, job.elapsed < 2 * time.Second, "mid-TLS cancel slow: %v", job.elapsed)
		client.response_destroy(&job.res)
	}

	// 3. Mid-stream: server sends one chunk then hangs; cancel from 4 threads.
	{
		srv := c4d_raw_server_start(.Drip)
		defer c4d_raw_server_stop(srv)
		tok: client.Cancel_Token
		client.cancel_token_init(&tok)
		job: C4D_Stream_Job
		job.url = fmt.tprintf("http://127.0.0.1:%i/stream", srv.port)
		job.opts = client.Default_Opts
		job.opts.timeout = 5 * time.Second
		job.opts.stall_timeout = 5 * time.Second
		job.opts.disable_keep_alive = true
		job.opts.cancel = &tok
		th := thread.create_and_start_with_poly_data(&job, c4d_stream_job_thread, context)
		sync.sema_wait(&srv.accepted)
		testing.expect(t, sync.sema_wait_with_timeout(&job.probe.first, 2 * time.Second), "first stream chunk never arrived")
		time.sleep(30 * time.Millisecond)
		c4d_race_cancel_four(&tok)
		sync.sema_wait(&job.done)
		thread.join(th)
		thread.destroy(th)
		testing.expectf(t, job.err == .Cancelled, "mid-stream cancel: err=%v elapsed=%v", job.err, job.elapsed)
		testing.expectf(t, job.elapsed < 2 * time.Second, "mid-stream cancel slow: %v", job.elapsed)
		testing.expectf(t, job.probe.calls >= 1, "stream body callback never fired")
		client.response_destroy(&job.res)
	}
}

// --- Double-destroy and request reuse ----------------------------------------------------------

@(private="file")
c4d_noop_handle :: proc(_: ^server.Handler, _: ^server.Request, _: ^server.Response) {}

@(private="file")
c4d_worker_inc :: proc(ud: rawptr) {
	p := (^int)(ud)
	sync.atomic_add(p, 1)
}

@(test)
c4d_lifecycle_double_destroy_objects :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 25 * time.Second)

	// Router under a tracking allocator.
	{
		track: mem.Tracking_Allocator
		mem.tracking_allocator_init(&track, context.allocator)
		alloc := mem.tracking_allocator(&track)
		prev := context.allocator
		context.allocator = alloc
		r: router.Router
		router.router_init(&r)
		testing.expect_value(t, router.route_get(&r, "/a/:id", server.Handler{handle = c4d_noop_handle}), router.Route_Error.None)
		router.router_destroy(&r)
		router.router_destroy(&r)
		context.allocator = prev
		testing.expectf(t, len(track.allocation_map) == 0, "router double destroy leaked %d allocations", len(track.allocation_map))
		testing.expectf(t, len(track.bad_free_array) == 0, "router double destroy had %d bad frees", len(track.bad_free_array))
		mem.tracking_allocator_destroy(&track)
	}

	// Middleware chain.
	{
		track: mem.Tracking_Allocator
		mem.tracking_allocator_init(&track, context.allocator)
		alloc := mem.tracking_allocator(&track)
		prev := context.allocator
		context.allocator = alloc
		chain: middleware.Chain
		base := server.Handler{handle = c4d_noop_handle}
		middleware.chain_init(&chain, base, alloc)
		opts := middleware.Default_Compress_Opts
		middleware.chain_push(&chain, middleware.compress(middleware.chain_inner(&chain), &opts))
		_ = middleware.chain_handler(&chain)
		middleware.chain_destroy(&chain)
		middleware.chain_destroy(&chain)
		context.allocator = prev
		testing.expectf(t, len(track.allocation_map) == 0, "chain double destroy leaked %d allocations", len(track.allocation_map))
		testing.expectf(t, len(track.bad_free_array) == 0, "chain double destroy had %d bad frees", len(track.bad_free_array))
		mem.tracking_allocator_destroy(&track)
	}

	// Rate limiter data.
	{
		track: mem.Tracking_Allocator
		mem.tracking_allocator_init(&track, context.allocator)
		alloc := mem.tracking_allocator(&track)
		prev := context.allocator
		context.allocator = alloc
		data: middleware.Rate_Limit_Data
		next := server.Handler{handle = c4d_noop_handle}
		opts := middleware.Rate_Limit_Opts{window = time.Second, max = 2}
		_ = middleware.rate_limit(&data, &next, &opts, alloc)
		middleware.rate_limit_destroy(&data)
		middleware.rate_limit_destroy(&data)
		context.allocator = prev
		testing.expectf(t, len(track.allocation_map) == 0, "rate_limit double destroy leaked %d allocations", len(track.allocation_map))
		testing.expectf(t, len(track.bad_free_array) == 0, "rate_limit double destroy had %d bad frees", len(track.bad_free_array))
		mem.tracking_allocator_destroy(&track)
	}

	// Compress pool.
	{
		pool: middleware.Compress_Pool
		middleware.compress_pool_init(&pool)
		middleware.compress_pool_destroy(&pool)
		middleware.compress_pool_destroy(&pool)
		middleware.compress_pool_destroy(nil)
	}

	// Worker pool: drain a job, double destroy, submit after destroy is rejected.
	{
		pool: server.Worker_Pool
		if testing.expect(t, server.worker_pool_init(&pool, worker_count = 1, max_queue = 4), "worker pool init failed") {
			count: int
			testing.expect(t, server.worker_pool_submit(&pool, c4d_worker_inc, &count), "worker job submit failed")
			server.worker_pool_destroy(&pool)
			server.worker_pool_destroy(&pool)
			testing.expectf(t, sync.atomic_load(&count) == 1, "worker job did not run before destroy: count=%d", count)
			testing.expect(t, !server.worker_pool_submit(&pool, c4d_worker_inc, &count), "submit after destroy succeeded")
		}
	}

	// Cookie jar.
	{
		track: mem.Tracking_Allocator
		mem.tracking_allocator_init(&track, context.allocator)
		alloc := mem.tracking_allocator(&track)
		prev := context.allocator
		context.allocator = alloc
		jar: client.Cookie_Jar
		client.jar_init(&jar, alloc)
		cookie := http.Cookie{name = "sid", value = "abc", path = "/"}
		testing.expect(t, client.jar_store(&jar, cookie, "http://example.com/a/b"), "jar_store failed")
		client.jar_destroy(&jar)
		client.jar_destroy(&jar)
		context.allocator = prev
		testing.expectf(t, len(track.allocation_map) == 0, "cookie jar double destroy leaked %d allocations", len(track.allocation_map))
		testing.expectf(t, len(track.bad_free_array) == 0, "cookie jar double destroy had %d bad frees", len(track.bad_free_array))
		mem.tracking_allocator_destroy(&track)
	}

	// Multipart writer.
	{
		track: mem.Tracking_Allocator
		mem.tracking_allocator_init(&track, context.allocator)
		alloc := mem.tracking_allocator(&track)
		prev := context.allocator
		context.allocator = alloc
		w: multipart.Writer
		multipart.writer_init(&w, "", alloc)
		testing.expect(t, multipart.write_field(&w, "title", "hello"), "write_field failed")
		_ = multipart.writer_close(&w)
		multipart.writer_destroy(&w)
		multipart.writer_destroy(&w)
		context.allocator = prev
		testing.expectf(t, len(track.allocation_map) == 0, "multipart writer double destroy leaked %d allocations", len(track.allocation_map))
		testing.expectf(t, len(track.bad_free_array) == 0, "multipart writer double destroy had %d bad frees", len(track.bad_free_array))
		mem.tracking_allocator_destroy(&track)
	}
}

@(test)
c4d_lifecycle_request_reuse_after_body_from_file :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)
	h := server.handler(proc(req: ^server.Request, res: ^server.Response) {
		if req.url.path == "/echo" {
			server.body(req, -1, res, proc(ud: rawptr, b: server.Body, err: server.Body_Error) {
				r := (^server.Response)(ud)
				if err != nil { server.respond_plain(r, "body-error"); return }
				server.respond_plain(r, b)
			})
			return
		}
		server.respond_plain(res, "ok")
	})
	opts := server.Default_Server_Opts
	opts.thread_count = 1
	opts.header_timeout = time.Second
	opts.body_read_timeout = time.Second
	opts.shutdown_timeout = time.Second
	ts := iqa_start(h, opts)
	defer iqa_stop(ts)

	path := "/tmp/odin-http-c4d-reuse-body.bin"
	payload := "file-body-payload-1234567890"
	_ = os.remove(path)
	testing.expect(t, os.write_entire_file(path, transmute([]byte)payload) == nil, "could not write temp body file")
	defer _ = os.remove(path)

	// Use a tracking allocator with a request that stays allocation-empty apart from the file source,
	// so destroy + init + reuse (including body_from_file) is exercised without leaking.
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, context.allocator)
	alloc := mem.tracking_allocator(&track)
	prev := context.allocator
	context.allocator = alloc

	req: client.Request
	client.request_init(&req, .Post, alloc)
	ferr := client.body_from_file(&req, path, alloc)
	testing.expectf(t, ferr == nil, "body_from_file failed: %v", ferr)

	url := fmt.tprintf("http://127.0.0.1:%i/echo", ts.port)
	res, err := client.request(&req, url, {disable_keep_alive = true}, alloc)
	testing.expectf(t, err == nil && res.status == .OK && res.body == payload, "body_from_file request: err=%v status=%v body=%q", err, res.status, res.body)
	client.response_destroy(&res)

	// request_destroy closes the file source and frees request buffers; request_init reinitializes.
	client.request_destroy(&req)
	client.request_init(&req, .Get, alloc)
	res2, err2 := client.request(&req, fmt.tprintf("http://127.0.0.1:%i/health", ts.port), {disable_keep_alive = true}, alloc)
	testing.expectf(t, err2 == nil && res2.status == .OK && res2.body == "ok", "reused request: err=%v status=%v body=%q", err2, res2.status, res2.body)
	client.response_destroy(&res2)
	client.request_destroy(&req)

	context.allocator = prev
	testing.expectf(t, len(track.allocation_map) == 0, "request reuse leaked %d allocations", len(track.allocation_map))
	testing.expectf(t, len(track.bad_free_array) == 0, "request reuse had %d bad frees", len(track.bad_free_array))
	mem.tracking_allocator_destroy(&track)
}

// --- Shutdown with SSE, WebSocket, Worker_Pool and upload active together -----------------------

@(private="file")
C4D_Sse_State :: struct {
	stream: ^server.Response_Stream,
}

@(private="file")
c4d_sse_on_shutdown :: proc(ud: rawptr) {
	st := (^C4D_Sse_State)(ud)
	if st.stream != nil {
		server.response_stream_end(st.stream)
		st.stream = nil
	}
}

@(private="file")
C4D_Worker_Job :: struct {
	handle:     server.Response_Handle,
	started:    ^sync.Sema,
}

@(private="file")
c4d_worker_job_proc :: proc(ud: rawptr) {
	j := (^C4D_Worker_Job)(ud)
	defer free(j, runtime.heap_allocator())
	sync.sema_post(j.started)
	time.sleep(80 * time.Millisecond)
	_ = server.respond_from_any_thread(j.handle, .OK, transmute([]byte)string("worker-done"), "text/plain")
}

@(private="file")
C4D_Shutdown_State :: struct {
	pool:           ^server.Worker_Pool,
	worker_started: sync.Sema,
}

@(private="file")
c4d_shutdown_state_handler :: proc(state: ^C4D_Shutdown_State) -> server.Handler {
	return server.Handler{
		user_data = state,
		handle = proc(h: ^server.Handler, req: ^server.Request, res: ^server.Response) {
			st := (^C4D_Shutdown_State)(h.user_data)
			switch req.url.path {
			case "/sse":
				ss := new(C4D_Sse_State, server.request_arena(req))
				s := server.sse_start(res, {user_data = ss, on_shutdown = c4d_sse_on_shutdown})
				ss.stream = s
				_ = server.sse_send(s, {event = "tick", data = "hello-sse"})
			case "/ws":
				_ = ws.upgrade(req, res, {
					max_message_size = 64 * mem.Kilobyte,
					close_timeout    = 300 * time.Millisecond,
					check_origin     = ws.allow_any_origin,
				}, {})
			case "/worker":
				job := new(C4D_Worker_Job, runtime.heap_allocator())
				job.handle = server.response_handle(res)
				job.started = &st.worker_started
				if !server.worker_pool_submit(st.pool, c4d_worker_job_proc, job) {
					free(job, runtime.heap_allocator())
					server.respond_status(res, .Service_Unavailable)
				}
			case "/upload":
				us := new(C4D_Upload_State, server.request_arena(req))
				us.req = req
				us.res = res
				server.body_stream(req, -1, us, proc(ud: rawptr, _: []byte, done: bool, err: server.Body_Error) {
					u := (^C4D_Upload_State)(ud)
					if err != nil {
						server.respond_plain(u.res, "upload-error")
						return
					}
					if done {
						server.respond_plain(u.res, "upload-done")
						return
					}
					server.body_stream_next(u.req)
				})
			case:
				server.respond_plain(res, "ok")
			}
		},
	}
}

@(private="file")
C4D_Upload_State :: struct {
	req: ^server.Request,
	res: ^server.Response,
}

@(test)
c4d_lifecycle_shutdown_mid_sse_ws_worker_upload :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 25 * time.Second)

	pool: server.Worker_Pool
	if !testing.expect(t, server.worker_pool_init(&pool, worker_count = 2, max_queue = 8), "worker pool init failed") {
		return
	}
	defer server.worker_pool_destroy(&pool)

	state: C4D_Shutdown_State
	state.pool = &pool
	opts := server.Default_Server_Opts
	opts.thread_count = 2
	opts.header_timeout = 2 * time.Second
	opts.body_read_timeout = 3 * time.Second
	opts.idle_timeout = 5 * time.Second
	opts.write_timeout = time.Second
	opts.shutdown_timeout = 400 * time.Millisecond
	ts := iqa_start(c4d_shutdown_state_handler(&state), opts)
	stopped := false
	defer if !stopped { iqa_stop(ts) }
	port := ts.port

	// 1. Active SSE stream with an on_shutdown callback.
	sse_sock, ok1 := iqa_dial(port)
	if !testing.expect(t, ok1, "SSE dial failed") { return }
	defer net.close(sse_sock)
	_ = c4d_send_bytes(sse_sock, transmute([]byte)string("GET /sse HTTP/1.1\r\nHost: x\r\n\r\n"))
	sse_reader: C4D_Sock_Reader
	sse_reader.sock = sse_sock
	sse_reader.buf.allocator = context.temp_allocator
	sse_head, got_sse_head := c4d_reader_until(&sse_reader, "\r\n\r\n", 2 * time.Second)
	testing.expectf(t, got_sse_head && strings.contains(sse_head, "HTTP/1.1 200") && strings.contains(sse_head, "text/event-stream"), "SSE head: %q", sse_head)

	// 2. Active WebSocket session.
	ws_conn, ws_head, ws_ok := c4d_ws_dial(port, "/ws", false)
	if !testing.expect(t, ws_ok && strings.has_prefix(ws_head, "HTTP/1.1 101"), "WS dial failed: %q", ws_head) {
		c4d_conn_close(&ws_conn)
		return
	}
	defer c4d_conn_close(&ws_conn)
	_ = c4d_conn_send(&ws_conn, c4d_ws_frame(u8(ws.Opcode.Text), transmute([]byte)string("ping-session")))

	// 3. Active Worker_Pool job sleeping before its cross-thread response.
	worker_sock, ok3 := iqa_dial(port)
	if !testing.expect(t, ok3, "worker dial failed") { return }
	defer net.close(worker_sock)
	_ = c4d_send_bytes(worker_sock, transmute([]byte)string("GET /worker HTTP/1.1\r\nHost: x\r\n\r\n"))
	testing.expect(t, sync.sema_wait_with_timeout(&state.worker_started, 2 * time.Second), "worker job never started")

	// 4. Active upload with body_stream waiting for the rest of Content-Length.
	upload_sock, ok4 := iqa_dial(port)
	if !testing.expect(t, ok4, "upload dial failed") { return }
	defer net.close(upload_sock)
	_ = c4d_send_bytes(upload_sock, transmute([]byte)string("POST /upload HTTP/1.1\r\nHost: x\r\nContent-Length: 100000\r\n\r\npartial-body"))
	time.sleep(30 * time.Millisecond)

	// Shut down while all four are in flight simultaneously.
	start := time.tick_now()
	iqa_stop(ts)
	stopped = true
	elapsed := time.tick_since(start)
	testing.expectf(t, elapsed < 5 * time.Second, "shutdown under mixed sessions took %v", elapsed)

	// Worker response should still have made it out during graceful/forced shutdown.
	worker_reply, _ := c4d_recv_bytes(worker_sock, 500 * time.Millisecond)
	testing.expectf(t, strings.contains(string(worker_reply), "HTTP/1.1 200") && strings.has_suffix(string(worker_reply), "worker-done"),
		"worker response during shutdown: %q", string(worker_reply))

	// SSE stream was ended by on_shutdown and its final chunk delivered.
	sse_tail, _ := c4d_reader_rest(&sse_reader, 300 * time.Millisecond)
	sse_full := strings.concatenate({sse_head, sse_tail}, context.temp_allocator)
	testing.expectf(t, strings.contains(sse_full, "hello-sse") && strings.has_suffix(sse_full, "0\r\n\r\n"),
		"SSE stream not closed cleanly on shutdown: %q", sse_full)

	// After stop, draining the WS socket should terminate (close/EOF), not hang forever.
	_ = net.set_option(ws_conn.sock, .Receive_Timeout, 500 * time.Millisecond)
	ws_tail: [1024]byte
	_, _ = net.recv_tcp(ws_conn.sock, ws_tail[:])

	// Second destroy of the worker pool is a no-op.
	server.worker_pool_destroy(&pool)
}

@(test)
c4d_client_request_double_destroy_and_header_reuse :: proc(t: ^testing.T) {
	r: client.Request
	client.request_init(&r, .Post, context.allocator)
	k1 := http.headers_set(&r.headers, "X-Test", "value")
	client.request_destroy(&r)
	delete(k1, context.allocator)
	// Double destroy must be a safe no-op.
	client.request_destroy(&r)

	// Re-initializing after destroy must start with a clean empty header map.
	client.request_init(&r, .Get, context.allocator)
	k2 := http.headers_set(&r.headers, "Y-Test", "value2")
	testing.expect_value(t, http.headers_count(r.headers), 1)
	v, ok := http.headers_get(r.headers, "y-test")
	testing.expect(t, ok && v == "value2")
	client.request_destroy(&r)
	delete(k2, context.allocator)
}
