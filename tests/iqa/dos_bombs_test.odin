// Red-team 4B: asymmetric DoS, resource exhaustion and zip/chunk/ping/SSE/mailbox bombs.
//
// Regression coverage for the bounds that keep tiny-chunk uploads, slowloris headers/bodies,
// hung handlers, WebSocket control-queue floods, oversized/stalled frames, permessage-deflate
// zip bombs, fragmented frame storms, client gzip/SSE bombs, cross-thread mailbox floods and
// spoofed X-Forwarded-For rate-limit bursts from collapsing or leaking.
package tests_iqa

import "base:runtime"
import "core:fmt"
import "core:mem"
import "core:net"
import "core:strings"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"

import zlib "vendor:zlib"

import http "../.."
import "../../client"
import "../../middleware"
import "../../server"
import ws "../../websocket"

// ---------------------------------------------------------------------------------------------
// Generators

@(private="file")
dos_gzip_zeros :: proc(expand: int, allocator := context.allocator) -> []byte {
	strm: zlib.z_stream
	assert(zlib.deflateInit2(&strm, 6, zlib.DEFLATED, 15 + 16, 8, zlib.DEFAULT_STRATEGY) == zlib.OK)
	defer zlib.deflateEnd(&strm)

	out := make([dynamic]byte, 0, 64 * mem.Kilobyte, allocator)
	chunk := make([]byte, 64 * mem.Kilobyte, context.temp_allocator)
	for i in 0 ..< len(chunk) { chunk[i] = 0 }

	remaining := expand
	for remaining > 0 {
		n := min(len(chunk), remaining)
		remaining -= n
		strm.next_in = raw_data(chunk)
		strm.avail_in = zlib.uInt(n)
		for strm.avail_in > 0 {
			buf: [4096]byte
			strm.next_out = raw_data(buf[:])
			strm.avail_out = zlib.uInt(len(buf))
			assert(zlib.deflate(&strm, zlib.NO_FLUSH) == zlib.OK)
			produced := len(buf) - int(strm.avail_out)
			if produced > 0 { append(&out, ..buf[:produced]) }
		}
	}
	for {
		buf: [4096]byte
		strm.next_out = raw_data(buf[:])
		strm.avail_out = zlib.uInt(len(buf))
		r := zlib.deflate(&strm, zlib.FINISH)
		assert(r == zlib.OK || r == zlib.STREAM_END)
		produced := len(buf) - int(strm.avail_out)
		if produced > 0 { append(&out, ..buf[:produced]) }
		if r == zlib.STREAM_END { break }
	}
	return out[:]
}

// Raw deflate (no zlib/gzip wrapper), flushed with SYNC_FLUSH and with the RFC 7692 trailing
// 00 00 FF FF removed: a valid permessage-deflate payload that expands enormously.
@(private="file")
dos_raw_deflate_zeros :: proc(expand: int, allocator := context.allocator) -> []byte {
	strm: zlib.z_stream
	assert(zlib.deflateInit2(&strm, 9, zlib.DEFLATED, -15, 8, zlib.DEFAULT_STRATEGY) == zlib.OK)
	defer zlib.deflateEnd(&strm)

	out := make([dynamic]byte, 0, 8192, allocator)
	chunk := make([]byte, 64 * mem.Kilobyte, context.temp_allocator)
	for i in 0 ..< len(chunk) { chunk[i] = 0 }

	remaining := expand
	for remaining > 0 {
		n := min(len(chunk), remaining)
		remaining -= n
		strm.next_in = raw_data(chunk)
		strm.avail_in = zlib.uInt(n)
		for strm.avail_in > 0 {
			buf: [4096]byte
			strm.next_out = raw_data(buf[:])
			strm.avail_out = zlib.uInt(len(buf))
			assert(zlib.deflate(&strm, zlib.NO_FLUSH) == zlib.OK)
			produced := len(buf) - int(strm.avail_out)
			if produced > 0 { append(&out, ..buf[:produced]) }
		}
	}
	for {
		buf: [4096]byte
		strm.next_out = raw_data(buf[:])
		strm.avail_out = zlib.uInt(len(buf))
		assert(zlib.deflate(&strm, zlib.SYNC_FLUSH) == zlib.OK)
		produced := len(buf) - int(strm.avail_out)
		if produced > 0 { append(&out, ..buf[:produced]) }
		if strm.avail_out != 0 { break }
	}
	n := len(out)
	if n >= 4 && out[n - 4] == 0 && out[n - 3] == 0 && out[n - 2] == 0xFF && out[n - 1] == 0xFF {
		resize(&out, n - 4)
	}
	return out[:]
}

// ---------------------------------------------------------------------------------------------
// 1. Tiny-chunk stack/CPU bomb (20,000 one-byte chunks on /echo and /stream-echo)

@(private="file")
Dos_Body_State :: struct {
	res:   ^server.Response,
	total: int,
}

@(private="file")
dos_echo_handler :: proc(req: ^server.Request, res: ^server.Response) {
	switch req.url.path {
	case "/echo":
		server.body(req, -1, res, proc(ud: rawptr, b: server.Body, err: server.Body_Error) {
			res := (^server.Response)(ud)
			if err != nil {
				server.respond_plain(res, fmt.tprintf("body_err=%v", err), server.body_error_status(err))
				return
			}
			server.respond_plain(res, fmt.tprintf("body_len=%d", len(b)))
		})
	case "/stream-echo":
		st := new(Dos_Body_State, server.request_arena(req))
		st.res = res
		server.body_stream(req, 4 * mem.Megabyte, st, proc(ud: rawptr, data: []byte, done: bool, err: server.Body_Error) {
			st := (^Dos_Body_State)(ud)
			if err != nil {
				server.respond_plain(st.res, fmt.tprintf("stream_err=%v", err), server.body_error_status(err))
				return
			}
			st.total += len(data)
			if done {
				server.respond_plain(st.res, fmt.tprintf("stream_bytes=%d", st.total))
				return
			}
			server.body_stream_next(server.response_request(st.res))
		})
	case:
		server.respond_plain(res, "ok")
	}
}

@(private="file")
dos_tiny_chunks_request :: proc(path: string, count: int) -> string {
	b := strings.builder_make(0, count * 6 + 128, context.temp_allocator)
	fmt.sbprintf(&b, "POST %s HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n", path)
	for _ in 0 ..< count {
		strings.write_string(&b, "1\r\nA\r\n")
	}
	strings.write_string(&b, "0\r\n\r\n")
	return strings.to_string(b)
}

@(test)
dos_tiny_chunk_stack_bomb :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	opts := server.Default_Server_Opts
	opts.thread_count = 1
	opts.max_body_size = 2 * mem.Megabyte
	opts.header_timeout = 2 * time.Second
	opts.body_read_timeout = 2 * time.Second
	opts.idle_timeout = 5 * time.Second
	opts.write_timeout = 2 * time.Second
	opts.shutdown_timeout = 2 * time.Second
	opts.handler_timeout = 3 * time.Second

	st := iqa_start(server.handler(dos_echo_handler), opts)
	defer iqa_stop(st)

	req := dos_tiny_chunks_request("/echo", 20_000)
	start := time.tick_now()
	resp := iqa_roundtrip(st.port, req, 2 * time.Second)
	testing.expectf(t, iqa_status(resp) == 200 && strings.contains(resp, "body_len=20000"),
		"/echo tiny chunks: status=%d resp=%.120q", iqa_status(resp), resp)
	testing.expectf(t, time.tick_since(start) < 2 * time.Second, "/echo tiny chunks took %v", time.tick_since(start))

	req2 := dos_tiny_chunks_request("/stream-echo", 20_000)
	start = time.tick_now()
	resp2 := iqa_roundtrip(st.port, req2, 2 * time.Second)
	testing.expectf(t, iqa_status(resp2) == 200 && strings.contains(resp2, "stream_bytes=20000"),
		"/stream-echo tiny chunks: status=%d resp=%.120q", iqa_status(resp2), resp2)
	testing.expectf(t, time.tick_since(start) < 2 * time.Second, "/stream-echo tiny chunks took %v", time.tick_since(start))
}

// ---------------------------------------------------------------------------------------------
// 2. Slowloris: leading CRLF, header trickle, body trickle, handler timeout

@(private="file")
dos_wait_closed :: proc(sock: net.TCP_Socket, max_wait: time.Duration) -> (closed: bool, got: string) {
	_ = net.set_option(sock, .Receive_Timeout, 25 * time.Millisecond)
	start := time.tick_now()
	sb := strings.builder_make(0, 512, context.temp_allocator)
	buf: [2048]byte
	for time.tick_since(start) < max_wait {
		n, err := net.recv_tcp(sock, buf[:])
		if n > 0 { strings.write_bytes(&sb, buf[:n]) }
		if n == 0 && err == nil { return true, strings.to_string(sb) }
		#partial switch err {
		case .Timeout, .Would_Block, .Interrupted: continue
		case .None:
			if n == 0 { return true, strings.to_string(sb) }
		case:
			return true, strings.to_string(sb)
		}
	}
	return false, strings.to_string(sb)
}

@(private="file")
dos_crlf_trickle_closed :: proc(port: int, send_crlf: bool, max_wait: time.Duration) -> (closed: bool, elapsed: time.Duration) {
	sock, ok := iqa_dial(port)
	if !ok { return true, 0 }
	defer net.close(sock)
	_ = net.set_option(sock, .Send_Timeout, 200 * time.Millisecond)
	if send_crlf {
		if !iqa_send_all(sock, "\r\n") { return true, 0 }
	}
	start := time.tick_now()
	req := "GET /health HTTP/1.1\r\nHost: x\r\n"
	pos := 0
	_ = net.set_option(sock, .Receive_Timeout, 15 * time.Millisecond)
	buf: [256]byte
	for time.tick_since(start) < max_wait {
		if pos >= len(req) { pos = 0 }
		if !iqa_send_all(sock, req[pos:pos + 1]) {
			return true, time.tick_since(start)
		}
		pos += 1
		time.sleep(50 * time.Millisecond)
		n, err := net.recv_tcp(sock, buf[:])
		if n == 0 && err == nil { return true, time.tick_since(start) }
		if err != nil && err != .Timeout && err != .Would_Block && err != .Interrupted {
			return true, time.tick_since(start)
		}
		if n > 0 && pos > 3 {
			// A response (e.g. 408) before the connection closes is fine; keep draining briefly.
			if c2, _ := dos_wait_closed(sock, 100 * time.Millisecond); c2 {
				return true, time.tick_since(start)
			}
		}
	}
	return false, time.tick_since(start)
}

@(test)
dos_slowloris_leading_crlf_and_body_trickle :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	opts := server.Default_Server_Opts
	opts.thread_count = 1
	opts.header_timeout = 250 * time.Millisecond
	opts.body_read_timeout = 250 * time.Millisecond
	opts.body_min_rate = 1000
	opts.idle_timeout = 1500 * time.Millisecond
	opts.write_timeout = 500 * time.Millisecond
	opts.shutdown_timeout = time.Second
	opts.handler_timeout = -1 // disable, so the body defense is tested on its own.

	st := iqa_start(server.handler(dos_echo_handler), opts)
	defer iqa_stop(st)

	// Fresh connection: leading CRLF then 1-byte trickle must be killed by header_timeout,
	// not sit until idle_timeout.
	closed, elapsed := dos_crlf_trickle_closed(st.port, true, 1200 * time.Millisecond)
	testing.expectf(t, closed && elapsed < 1200 * time.Millisecond,
		"leading CRLF fresh: closed=%v elapsed=%v", closed, elapsed)

	// Keep-alive connection: after a completed request, the leading CRLF must switch the
	// deadline from idle_timeout to header_timeout.
	{
		sock, ok := iqa_dial(st.port)
		testing.expect(t, ok, "dial keep-alive")
		if ok {
			_ = iqa_send_all(sock, "GET /health HTTP/1.1\r\nHost: x\r\n\r\n")
			first := iqa_recv_all(sock, 200 * time.Millisecond)
			testing.expectf(t, iqa_status(first) == 200, "keep-alive first request: %.80q", first)
			_ = net.set_option(sock, .Send_Timeout, 200 * time.Millisecond)
			_ = iqa_send_all(sock, "\r\n")
			start := time.tick_now()
			_ = net.set_option(sock, .Receive_Timeout, 15 * time.Millisecond)
			req := "GET /health HTTP/1.1\r\nHost: x\r\n"
			pos := 0
			kclosed := false
			buf: [256]byte
			for time.tick_since(start) < 1200 * time.Millisecond {
				if pos >= len(req) { pos = 0 }
				if !iqa_send_all(sock, req[pos:pos + 1]) { kclosed = true; break }
				pos += 1
				time.sleep(50 * time.Millisecond)
				n, err := net.recv_tcp(sock, buf[:])
				if n == 0 && err == nil { kclosed = true; break }
				if err != nil && err != .Timeout && err != .Would_Block && err != .Interrupted { kclosed = true; break }
			}
			testing.expectf(t, kclosed && time.tick_since(start) < 1200 * time.Millisecond,
				"leading CRLF keep-alive: closed=%v elapsed=%v", kclosed, time.tick_since(start))
			net.close(sock)
		}
	}

	// Body trickle: 1 byte every 80ms is far under body_min_rate (1000 B/s) and would hold
	// the connection for minutes without the limit.
	{
		sock, ok := iqa_dial(st.port)
		testing.expect(t, ok, "dial body trickle")
		if ok {
			_ = net.set_option(sock, .Send_Timeout, 200 * time.Millisecond)
			_ = iqa_send_all(sock, "POST /echo HTTP/1.1\r\nHost: x\r\nContent-Length: 1000\r\n\r\n")
			start := time.tick_now()
			_ = net.set_option(sock, .Receive_Timeout, 15 * time.Millisecond)
			bclosed := false
			got := ""
			buf: [512]byte
			for time.tick_since(start) < 1500 * time.Millisecond {
				if !iqa_send_all(sock, "x") { bclosed = true; break }
				time.sleep(80 * time.Millisecond)
				n, err := net.recv_tcp(sock, buf[:])
				if n > 0 { got = strings.concatenate({got, string(buf[:n])}, context.temp_allocator) }
				if n == 0 && err == nil { bclosed = true; break }
				if err != nil && err != .Timeout && err != .Would_Block && err != .Interrupted { bclosed = true; break }
			}
			testing.expectf(t, bclosed && time.tick_since(start) < 1500 * time.Millisecond,
				"body trickle: closed=%v elapsed=%v", bclosed, time.tick_since(start))
			testing.expectf(t, strings.contains(got, "400"), "body trickle status: %.120q", got)
			net.close(sock)
		}
	}

	// No body byte at all after the head must time out via body_read_timeout.
	{
		sock, ok := iqa_dial(st.port)
		testing.expect(t, ok, "dial body stall")
		if ok {
			_ = iqa_send_all(sock, "POST /echo HTTP/1.1\r\nHost: x\r\nContent-Length: 100\r\n\r\na")
			start := time.tick_now()
			closed2, got2 := dos_wait_closed(sock, 1200 * time.Millisecond)
			testing.expectf(t, closed2 && time.tick_since(start) < 1200 * time.Millisecond,
				"body stall: closed=%v elapsed=%v", closed2, time.tick_since(start))
			testing.expectf(t, strings.contains(got2, "400"), "body stall status: %.120q", got2)
			net.close(sock)
		}
	}
}

@(private="file")
dos_hang_handler :: proc(req: ^server.Request, res: ^server.Response) {
	switch req.url.path {
	case "/hang":
		// Deliberately never responds.
	case:
		server.respond_plain(res, "ok")
	}
}

@(test)
dos_handler_timeout_reclaims_hang :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)
	opts := server.Default_Server_Opts
	opts.thread_count = 1
	opts.header_timeout = time.Second
	opts.body_read_timeout = time.Second
	opts.idle_timeout = 2 * time.Second
	opts.write_timeout = time.Second
	opts.shutdown_timeout = time.Second
	opts.handler_timeout = 250 * time.Millisecond

	st := iqa_start(server.handler(dos_hang_handler), opts)
	defer iqa_stop(st)

	sock, ok := iqa_dial(st.port)
	testing.expect(t, ok, "dial /hang")
	if ok {
		_ = iqa_send_all(sock, "GET /hang HTTP/1.1\r\nHost: x\r\n\r\n")
		start := time.tick_now()
		closed, _ := dos_wait_closed(sock, 1200 * time.Millisecond)
		testing.expectf(t, closed && time.tick_since(start) < 1200 * time.Millisecond,
			"/hang not reclaimed: closed=%v elapsed=%v", closed, time.tick_since(start))
		net.close(sock)
	}

	resp := iqa_roundtrip(st.port, "GET /health HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n", 800 * time.Millisecond)
	testing.expectf(t, iqa_status(resp) == 200, "server unhealthy after /hang: %.80q", resp)
}

// ---------------------------------------------------------------------------------------------
// WebSocket test helpers

@(private="file")
Dos_WS_Reader :: struct {
	sock:      net.TCP_Socket,
	buf:       [dynamic]byte,
	allocator: mem.Allocator,
}

@(private="file")
Dos_WS_Frame :: struct {
	fin:     bool,
	rsv:     u8,
	opcode:  u8,
	payload: []byte,
}

@(private="file")
Dos_WS_Read_Status :: enum {
	Ok,
	Timeout,
	Eof,
}

@(private="file")
dos_ws_reader_init :: proc(r: ^Dos_WS_Reader, sock: net.TCP_Socket, allocator := context.temp_allocator) {
	r.sock = sock
	r.allocator = allocator
	r.buf = make([dynamic]byte, 0, 4096, allocator)
}

@(private="file")
dos_ws_reader_destroy :: proc(r: ^Dos_WS_Reader) {
	delete(r.buf)
}

@(private="file")
dos_ws_fill :: proc(r: ^Dos_WS_Reader, need: int, timeout: time.Duration) -> Dos_WS_Read_Status {
	tmp: [8192]byte
	for len(r.buf) < need {
		_ = net.set_option(r.sock, .Receive_Timeout, timeout)
		n, err := net.recv_tcp(r.sock, tmp[:])
		if n > 0 {
			append(&r.buf, ..tmp[:n])
			continue
		}
		#partial switch err {
		case .Timeout, .Would_Block: return .Timeout
		case .Interrupted: continue
		case .None:
			if n == 0 { return .Eof }
		case:
			return .Eof
		}
	}
	return .Ok
}

@(private="file")
dos_ws_build_frame :: proc(
	opcode: u8,
	payload: []byte,
	fin := true,
	rsv := u8(0),
	mask := [4]byte{1, 2, 3, 4},
	allocator := context.temp_allocator,
) -> []byte {
	out := make([dynamic]byte, 0, 14 + len(payload), allocator)
	b0 := (0x80 if fin else 0) | ((rsv & 0x7) << 4) | (opcode & 0x0F)
	append(&out, b0)
	n := len(payload)
	switch {
	case n < 126:
		append(&out, 0x80 | u8(n))
	case n <= 0xFFFF:
		append(&out, 0x80 | 126, u8(n >> 8), u8(n))
	case:
		append(&out, 0x80 | 127)
		for i := 7; i >= 0; i -= 1 {
			append(&out, u8(u64(n) >> uint(i * 8)))
		}
	}
	m := mask
	append(&out, ..m[:])
	for b, i in payload {
		append(&out, b ~ mask[i & 3])
	}
	return out[:]
}

@(private="file")
dos_ws_build_header :: proc(
	opcode: u8,
	payload_len: int,
	fin := true,
	rsv := u8(0),
	mask := [4]byte{1, 2, 3, 4},
	allocator := context.temp_allocator,
) -> []byte {
	out := make([dynamic]byte, 0, 14, allocator)
	b0 := (0x80 if fin else 0) | ((rsv & 0x7) << 4) | (opcode & 0x0F)
	append(&out, b0)
	switch {
	case payload_len < 126:
		append(&out, 0x80 | u8(payload_len))
	case payload_len <= 0xFFFF:
		append(&out, 0x80 | 126, u8(payload_len >> 8), u8(payload_len))
	case:
		append(&out, 0x80 | 127)
		for i := 7; i >= 0; i -= 1 {
			append(&out, u8(u64(payload_len) >> uint(i * 8)))
		}
	}
	m := mask
	append(&out, ..m[:])
	return out[:]
}

@(private="file")
dos_send_bytes :: proc(sock: net.TCP_Socket, data: []byte) -> bool {
	sent := 0
	for sent < len(data) {
		n, err := net.send_tcp(sock, data[sent:])
		if err == .Interrupted { continue }
		if err != nil || n <= 0 { return false }
		sent += n
	}
	return true
}

@(private="file")
dos_ws_handshake :: proc(
	port: int,
	path: string,
	deflate := false,
	rcvbuf := 0,
	timeout := 2 * time.Second,
) -> (sock: net.TCP_Socket, rest: string, head: string, ok: bool) {
	s, dialed := iqa_dial(port)
	if !dialed { return {}, "", "", false }
	_ = net.set_option(s, .Receive_Timeout, timeout)
	_ = net.set_option(s, .Send_Timeout, timeout)
	if rcvbuf > 0 {
		_ = net.set_option(s, .Receive_Buffer_Size, i32(rcvbuf))
	}

	req_b := strings.builder_make(0, 256, context.temp_allocator)
	fmt.sbprintf(&req_b, "GET %s HTTP/1.1\r\n", path)
	fmt.sbprintf(&req_b, "Host: 127.0.0.1:%d\r\n", port)
	strings.write_string(&req_b, "Upgrade: websocket\r\nConnection: Upgrade\r\n")
	strings.write_string(&req_b, "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n")
	if deflate {
		strings.write_string(&req_b, "Sec-WebSocket-Extensions: permessage-deflate; client_max_window_bits\r\n")
	}
	strings.write_string(&req_b, "\r\n")
	if !dos_send_bytes(s, transmute([]byte)strings.to_string(req_b)) {
		net.close(s)
		return {}, "", "", false
	}

	hb := make([dynamic]byte, 0, 512, context.temp_allocator)
	tmp: [4096]byte
	for !strings.contains(string(hb[:]), "\r\n\r\n") {
		n, err := net.recv_tcp(s, tmp[:])
		if err == .Interrupted { continue }
		if err != nil || n <= 0 {
			net.close(s)
			return {}, "", "", false
		}
		append(&hb, ..tmp[:n])
		if len(hb) > 16384 {
			net.close(s)
			return {}, "", "", false
		}
	}
	all := string(hb[:])
	idx := strings.index(all, "\r\n\r\n")
	if idx < 0 || !strings.has_prefix(all, "HTTP/1.1 101") {
		net.close(s)
		return {}, "", "", false
	}
	return s, all[idx + 4:], all[:idx], true
}

@(private="file")
dos_ws_read_frame :: proc(r: ^Dos_WS_Reader, timeout: time.Duration) -> (frame: Dos_WS_Frame, status: Dos_WS_Read_Status) {
	if st := dos_ws_fill(r, 2, timeout); st != .Ok { return {}, st }

	b0 := r.buf[0]
	b1 := r.buf[1]
	fin := b0 & 0x80 != 0
	rsv := (b0 >> 4) & 0x7
	opcode := b0 & 0x0F
	masked := b1 & 0x80 != 0
	plen := int(b1 & 0x7F)
	hdr := 2
	switch plen {
	case 126:
		if st := dos_ws_fill(r, 4, timeout); st != .Ok { return {}, st }
		plen = int(r.buf[2]) << 8 | int(r.buf[3])
		hdr = 4
	case 127:
		if st := dos_ws_fill(r, 10, timeout); st != .Ok { return {}, st }
		plen = 0
		for i in 0 ..< 8 {
			plen = plen << 8 | int(r.buf[2 + i])
		}
		hdr = 10
	}
	mask_off := 0
	if masked {
		if st := dos_ws_fill(r, hdr + 4, timeout); st != .Ok { return {}, st }
		mask_off = hdr
		hdr += 4
	}
	total := hdr + plen
	if st := dos_ws_fill(r, total, timeout); st != .Ok { return {}, st }
	payload := make([]byte, plen, r.allocator)
	copy(payload, r.buf[hdr:total])
	if masked {
		m: [4]byte
		copy(m[:], r.buf[mask_off:mask_off + 4])
		for i in 0 ..< plen {
			payload[i] ~= m[i & 3]
		}
	}
	remove_range(&r.buf, 0, total)
	return {fin = fin, rsv = rsv, opcode = opcode, payload = payload}, .Ok
}

@(private="file")
dos_ws_close_code :: proc(payload: []byte) -> int {
	if len(payload) < 2 { return 0 }
	return int(payload[0]) << 8 | int(payload[1])
}

// ---------------------------------------------------------------------------------------------
// 3. WebSocket bombs: ping flood, oversized/stalled frames, deflate zip bomb, fragment storm

@(private="file")
dos_ws_opts :: proc(
	max_message_size := 1 * mem.Megabyte,
	send_queue_limit := 512 * mem.Kilobyte,
	compression := false,
	ping_interval := 5 * time.Second,
	pong_timeout := 5 * time.Second,
	close_timeout := 500 * time.Millisecond,
) -> ws.Opts {
	return {
		max_message_size = max_message_size,
		send_queue_limit = send_queue_limit,
		compression      = compression,
		ping_interval    = ping_interval,
		pong_timeout     = pong_timeout,
		close_timeout    = close_timeout,
		check_origin     = ws.allow_any_origin,
	}
}

@(private="file")
dos_ws_echo_callbacks :: proc() -> ws.Callbacks {
	return {
		on_message = proc(c: ^ws.Conn, kind: ws.Message_Kind, data: []byte) {
			_ = ws.send(c, kind, data)
		},
	}
}

@(private="file")
dos_ws_server_handler :: proc(req: ^server.Request, res: ^server.Response) {
	switch req.url.path {
	case "/ws":
		_ = ws.upgrade(req, res, dos_ws_opts(), dos_ws_echo_callbacks())
	case "/wsz":
		_ = ws.upgrade(req, res, dos_ws_opts(compression = true), dos_ws_echo_callbacks())
	case "/ws-stall":
		_ = ws.upgrade(req, res, dos_ws_opts(
			max_message_size = 64 * mem.Kilobyte,
			ping_interval    = 150 * time.Millisecond,
			pong_timeout     = 150 * time.Millisecond,
			close_timeout    = 200 * time.Millisecond,
		), dos_ws_echo_callbacks())
	case:
		server.respond_plain(res, "ok")
	}
}

@(test)
dos_ws_ping_flood_control_queue_cap :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	opts := server.Default_Server_Opts
	opts.thread_count = 1
	opts.header_timeout = 2 * time.Second
	opts.body_read_timeout = 2 * time.Second
	opts.idle_timeout = 5 * time.Second
	opts.write_timeout = 2 * time.Second
	opts.shutdown_timeout = time.Second
	opts.handler_timeout = 3 * time.Second

	st := iqa_start(server.handler(dos_ws_server_handler), opts)
	defer iqa_stop(st)

	sock, rest, head, ok := dos_ws_handshake(st.port, "/ws", rcvbuf = 1024)
	testing.expectf(t, ok && strings.contains(head, "101"), "ws handshake: ok=%v head=%.80q", ok, head)
	if !ok { return }
	defer net.close(sock)
	_ = rest

	r: Dos_WS_Reader
	dos_ws_reader_init(&r, sock)
	defer dos_ws_reader_destroy(&r)

	ping := dos_ws_build_frame(0x9, transmute([]byte)strings.repeat("p", 125, context.temp_allocator))
	block := make([dynamic]byte, 0, len(ping) * 32, context.temp_allocator)
	for _ in 0 ..< 32 { append(&block, ..ping) }

	_ = net.set_option(sock, .Send_Timeout, 100 * time.Millisecond)
	sent_pings := 0
	for sent_pings < 20_000 {
		if !dos_send_bytes(sock, block[:]) { break }
		sent_pings += 32
	}
	testing.expectf(t, sent_pings > 0, "sent no pings")

	_ = net.set_option(sock, .Receive_Timeout, 100 * time.Millisecond)
	start := time.tick_now()
	pongs := 0
	close_code := 0
	saw_eof := false
	for time.tick_since(start) < 3 * time.Second {
		f, status := dos_ws_read_frame(&r, 100 * time.Millisecond)
		switch status {
		case .Ok:
			switch f.opcode {
			case 0xA: pongs += 1
			case 0x8:
				close_code = dos_ws_close_code(f.payload)
			}
			if close_code != 0 { break }
		case .Eof:
			saw_eof = true
		case .Timeout:
		}
		if close_code != 0 || saw_eof { break }
	}
	testing.expectf(t, close_code == 1008, "ping flood close code=%d (want 1008 Policy_Violation), pongs=%d eof=%v",
		close_code, pongs, saw_eof)
	testing.expectf(t, pongs < sent_pings, "pongs=%d sent=%d (control queue did not cap?)", pongs, sent_pings)

	// The server stays healthy and echoes on a new connection.
	health := iqa_roundtrip(st.port, "GET /health HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n", 800 * time.Millisecond)
	testing.expectf(t, iqa_status(health) == 200, "health after ping flood: %.80q", health)
}

@(test)
dos_ws_huge_frame_claim_and_stall_timeout :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	opts := server.Default_Server_Opts
	opts.thread_count = 1
	opts.header_timeout = 2 * time.Second
	opts.body_read_timeout = 2 * time.Second
	opts.idle_timeout = 5 * time.Second
	opts.write_timeout = 2 * time.Second
	opts.shutdown_timeout = time.Second
	opts.handler_timeout = 3 * time.Second

	st := iqa_start(server.handler(dos_ws_server_handler), opts)
	defer iqa_stop(st)

	// (a) A frame advertising more than max_frame_size is rejected immediately with 1009.
	{
		sock, _, head, ok := dos_ws_handshake(st.port, "/ws-stall")
		testing.expectf(t, ok && strings.contains(head, "101"), "handshake claim: %q", head)
		if ok {
			defer net.close(sock)
			r: Dos_WS_Reader
			dos_ws_reader_init(&r, sock)
			defer dos_ws_reader_destroy(&r)

			hdr := dos_ws_build_header(0x2, 2 * 64 * mem.Kilobyte)
			_ = dos_send_bytes(sock, hdr)
			close_code := 0
			start := time.tick_now()
			for time.tick_since(start) < time.Second {
				f, status := dos_ws_read_frame(&r, 100 * time.Millisecond)
				if status == .Ok && f.opcode == 0x8 {
					close_code = dos_ws_close_code(f.payload)
					break
				}
				if status == .Eof { break }
			}
			testing.expectf(t, close_code == 1009, "oversize frame claim close=%d (want 1009)", close_code)
		}
	}

	// (b) A frame claiming max_frame_size but delivering only 10 bytes must be reaped by the
	// keepalive ping/pong timeout rather than pinning memory indefinitely.
	{
		sock, _, head, ok := dos_ws_handshake(st.port, "/ws-stall")
		testing.expectf(t, ok && strings.contains(head, "101"), "handshake stall: %q", head)
		if ok {
			defer net.close(sock)
			r: Dos_WS_Reader
			dos_ws_reader_init(&r, sock)
			defer dos_ws_reader_destroy(&r)

			hdr := dos_ws_build_header(0x2, 64 * mem.Kilobyte)
			partial := []byte{0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4A}
			_ = dos_send_bytes(sock, hdr)
			_ = dos_send_bytes(sock, partial)

			start := time.tick_now()
			saw_ping := false
			saw_eof := false
			for time.tick_since(start) < 1500 * time.Millisecond {
				f, status := dos_ws_read_frame(&r, 50 * time.Millisecond)
				switch status {
				case .Ok:
					if f.opcode == 0x9 { saw_ping = true }
				case .Eof:
					saw_eof = true
				case .Timeout:
				}
				if saw_eof { break }
			}
			elapsed := time.tick_since(start)
			testing.expectf(t, saw_ping && saw_eof && elapsed < 1500 * time.Millisecond,
				"stalled frame: ping=%v eof=%v elapsed=%v", saw_ping, saw_eof, elapsed)
		}
	}

	health := iqa_roundtrip(st.port, "GET /health HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n", 800 * time.Millisecond)
	testing.expectf(t, iqa_status(health) == 200, "health after huge frame tests: %.80q", health)
}

@(test)
dos_ws_deflate_zip_bomb_and_fragment_storm :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	opts := server.Default_Server_Opts
	opts.thread_count = 1
	opts.header_timeout = 2 * time.Second
	opts.body_read_timeout = 2 * time.Second
	opts.idle_timeout = 5 * time.Second
	opts.write_timeout = 2 * time.Second
	opts.shutdown_timeout = time.Second
	opts.handler_timeout = 3 * time.Second

	st := iqa_start(server.handler(dos_ws_server_handler), opts)
	defer iqa_stop(st)

	// (a) permessage-deflate zip bomb: ~5KB of compressed zeros expanding to 5MiB (> 1MiB max).
	{
		compressed := dos_raw_deflate_zeros(5 * mem.Megabyte)
		defer delete(compressed)
		testing.expectf(t, len(compressed) < 16 * mem.Kilobyte,
			"zip bomb compressed size %d (expected tiny)", len(compressed))

		sock, _, head, ok := dos_ws_handshake(st.port, "/wsz", deflate = true)
		testing.expectf(t, ok && strings.contains(head, "101") && strings.contains(head, "permessage-deflate"),
			"wsz handshake: ok=%v head=%.200q", ok, head)
		if ok {
			defer net.close(sock)
			r: Dos_WS_Reader
			dos_ws_reader_init(&r, sock)
			defer dos_ws_reader_destroy(&r)

			// RSV1 is the 0b100 field -> b0 bit 6 (0x40).
			frame := dos_ws_build_frame(0x2, compressed, fin = true, rsv = 0b100)
			_ = dos_send_bytes(sock, frame)
			close_code := 0
			start := time.tick_now()
			for time.tick_since(start) < 1500 * time.Millisecond {
				f, status := dos_ws_read_frame(&r, 100 * time.Millisecond)
				if status == .Ok && f.opcode == 0x8 {
					close_code = dos_ws_close_code(f.payload)
					break
				}
				if status == .Eof { break }
			}
			testing.expectf(t, close_code == 1009, "zip bomb close=%d (want 1009)", close_code)
		}
	}

	// (b) 5,000 tiny 1-byte continuation frames with interleaved Pings.
	{
		sock, rest, head, ok := dos_ws_handshake(st.port, "/ws")
		testing.expectf(t, ok && strings.contains(head, "101"), "frag handshake: %q", head)
		if ok {
			defer net.close(sock)
			r: Dos_WS_Reader
			dos_ws_reader_init(&r, sock)
			defer dos_ws_reader_destroy(&r)
			if len(rest) > 0 { append(&r.buf, ..transmute([]byte)rest) }

			N :: 5000
			PING_EVERY :: 100
			first := dos_ws_build_frame(0x2, []byte{'A'}, fin = false)
			cont := dos_ws_build_frame(0x0, []byte{'A'}, fin = false)
			cont_fin := dos_ws_build_frame(0x0, []byte{'A'}, fin = true)
			ping := dos_ws_build_frame(0x9, transmute([]byte)string("ping"))

			blob := make([dynamic]byte, 0, 64 * mem.Kilobyte, context.temp_allocator)
			append(&blob, ..first)
			for i in 0 ..< N - 1 {
				if i == N - 2 {
					append(&blob, ..cont_fin)
				} else {
					append(&blob, ..cont)
				}
				if (i + 1) % PING_EVERY == 0 { append(&blob, ..ping) }
			}
			testing.expect(t, dos_send_bytes(sock, blob[:]), "send fragment storm")

			start := time.tick_now()
			pongs := 0
			data_bytes := 0
			saw_close := false
			for time.tick_since(start) < 3 * time.Second {
				f, status := dos_ws_read_frame(&r, 100 * time.Millisecond)
				switch status {
				case .Ok:
					switch f.opcode {
					case 0xA: pongs += 1
					case 0x8: saw_close = true
					case 0x0, 0x1, 0x2: data_bytes += len(f.payload)
					}
				case .Eof: saw_close = true
				case .Timeout:
				}
				if data_bytes == N && pongs >= (N - 1) / PING_EVERY { break }
			}
			testing.expectf(t, data_bytes == N && pongs == (N - 1) / PING_EVERY && !saw_close,
				"fragment storm: data=%d pongs=%d close=%v", data_bytes, pongs, saw_close)
		}
	}

	health := iqa_roundtrip(st.port, "GET /health HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n", 800 * time.Millisecond)
	testing.expectf(t, iqa_status(health) == 200, "health after ws bombs: %.80q", health)
}

// ---------------------------------------------------------------------------------------------
// 4. Client-side decompression & SSE bombs (hostile mock servers)

@(private="file")
Dos_Mock_Mode :: enum {
	Zip_Bomb,
	SSE_Endless,
}

@(private="file")
Dos_Mock_Server :: struct {
	listen:  net.TCP_Socket,
	port:    int,
	th:      ^thread.Thread,
	mode:    Dos_Mock_Mode,
	response: string,
	chunk:   string,
	chunks:  int,
}

@(private="file")
dos_send_str :: proc(sock: net.TCP_Socket, s: string) -> bool {
	data := transmute([]byte)s
	sent := 0
	for sent < len(data) {
		n, err := net.send_tcp(sock, data[sent:])
		if err == .Interrupted { continue }
		if err != nil || n <= 0 { return false }
		sent += n
	}
	return true
}

@(private="file")
dos_mock_thread :: proc(s: ^Dos_Mock_Server) {
	conn, _, err := net.accept_tcp(s.listen)
	if err != nil { return }
	defer net.close(conn)
	_ = net.set_option(conn, .Receive_Timeout, 2 * time.Second)
	_ = net.set_option(conn, .Send_Timeout, 500 * time.Millisecond)

	head: [8192]byte
	head_len := 0
	for !strings.contains(string(head[:head_len]), "\r\n\r\n") {
		if head_len >= len(head) { return }
		n, rerr := net.recv_tcp(conn, head[head_len:])
		if n > 0 {
			head_len += n
			continue
		}
		if rerr == .Interrupted { continue }
		return
	}

	switch s.mode {
	case .Zip_Bomb:
		_ = dos_send_str(conn, s.response)
	case .SSE_Endless:
		if !dos_send_str(conn, s.response) { return }
		for _ in 0 ..< s.chunks {
			if !dos_send_str(conn, s.chunk) { return }
		}
	}
}

@(private="file")
dos_mock_start :: proc(mode: Dos_Mock_Mode, response, chunk: string, chunks := 0) -> ^Dos_Mock_Server {
	s := new(Dos_Mock_Server)
	s.mode = mode
	s.response = response
	s.chunk = chunk
	s.chunks = chunks
	err: net.Network_Error
	s.listen, err = net.listen_tcp({net.IP4_Loopback, 0})
	assert(err == nil)
	ep, _ := net.bound_endpoint(s.listen)
	s.port = ep.port
	_ = net.set_option(s.listen, .Receive_Timeout, 5 * time.Second)
	s.th = thread.create_and_start_with_poly_data(s, dos_mock_thread, context)
	return s
}

@(private="file")
dos_mock_stop :: proc(s: ^Dos_Mock_Server) {
	if s == nil { return }
	net.close(s.listen)
	thread.join(s.th)
	thread.destroy(s.th)
	free(s)
}

@(private="file")
Dos_SSE_State :: struct {
	sse:    http.SSE,
	events: int,
}

@(private="file")
dos_sse_on_event :: proc(ev: http.SSE_Event, user_data: rawptr) -> bool {
	s := (^Dos_SSE_State)(user_data)
	_ = ev
	s.events += 1
	return true
}

@(test)
dos_client_gzip_zip_bomb_aborts :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)

	gz := dos_gzip_zeros(50 * mem.Megabyte)
	defer delete(gz)
	testing.expectf(t, len(gz) < 64 * mem.Kilobyte,
		"gzip bomb compressed size %d (want < 64KiB so the Content-Length check passes)", len(gz))

	sb := strings.builder_make(0, len(gz) + 128, context.temp_allocator)
	fmt.sbprintf(&sb, "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: %d\r\nConnection: close\r\n\r\n", len(gz))
	strings.write_bytes(&sb, gz)

	srv := dos_mock_start(.Zip_Bomb, strings.to_string(sb), "")
	defer dos_mock_stop(srv)

	url := fmt.tprintf("http://127.0.0.1:%d/", srv.port)
	opts := client.Default_Opts
	opts.max_body_size = 64 * mem.Kilobyte
	opts.connect_timeout = 2 * time.Second
	opts.timeout = 5 * time.Second
	opts.disable_keep_alive = true

	start := time.tick_now()
	res, err := client.get(url, opts)
	defer client.response_destroy(&res)
	elapsed := time.tick_since(start)
	testing.expectf(t, err == .Response_Too_Large,
		"gzip zip bomb must abort with Response_Too_Large, got err=%v status=%v", err, res.status)
	testing.expectf(t, elapsed < 2 * time.Second, "gzip zip bomb abort took %v", elapsed)
}

@(test)
dos_client_sse_endless_stream_trips_too_long :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)

	// A 1024-byte "data: ...\n" line inside a chunked response, repeated without any blank line.
	line := strings.concatenate({"data: ", strings.repeat("a", 1017, context.temp_allocator), "\n"}, context.temp_allocator)
	chunk_frame := fmt.tprintf("400\r\n%s\r\n", line)
	headers := "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
	srv := dos_mock_start(.SSE_Endless, headers, chunk_frame, 64)
	defer dos_mock_stop(srv)

	url := fmt.tprintf("http://127.0.0.1:%d/", srv.port)
	r: client.Request
	client.request_init(&r, .Get, context.temp_allocator)
	defer client.request_destroy(&r)

	state: Dos_SSE_State
	http.sse_init(&state.sse, dos_sse_on_event, &state, context.temp_allocator)
	defer http.sse_destroy(&state.sse)
	state.sse.max_event_size = 16 * mem.Kilobyte

	stream := client.Stream{
		on_body = proc(data: []byte, user_data: rawptr) -> bool {
			s := (^Dos_SSE_State)(user_data)
			return http.sse_feed(&s.sse, data)
		},
	}
	opts := client.Default_Opts
	opts.timeout = 5 * time.Second
	opts.stall_timeout = 2 * time.Second
	opts.disable_keep_alive = true

	start := time.tick_now()
	res, err := client.request_stream(&r, url, stream, &state, opts)
	defer client.response_destroy(&res)
	elapsed := time.tick_since(start)
	testing.expectf(t, err == .Cancelled, "endless SSE must be cancelled, got err=%v status=%v", err, res.status)
	testing.expectf(t, state.sse.too_long, "SSE max_event_size did not trip too_long")
	testing.expectf(t, state.events == 0, "endless SSE dispatched %d events", state.events)
	testing.expectf(t, elapsed < 2 * time.Second, "endless SSE abort took %v", elapsed)
}

// ---------------------------------------------------------------------------------------------
// 5. Cross-thread 0-byte mailbox floods

@(private="file")
Dos_Http_Mailbox_State :: struct {
	ready:   sync.Sema,
	unblock: i32,
	handle:  server.Response_Handle,
}

@(private="file")
Dos_Http_Mailbox_Server :: struct {
	srv:     server.Server,
	st:      ^Dos_Http_Mailbox_State,
	th:      ^thread.Thread,
	handler: server.Handler,
	port:    int,
}

@(test)
dos_http_mailbox_zero_byte_flood_caps :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	st := new(Dos_Http_Mailbox_State)
	ctx := new(Dos_Http_Mailbox_Server)
	ctx.st = st
	ctx.handler = server.Handler{
		user_data = st,
		handle = proc(h: ^server.Handler, req: ^server.Request, res: ^server.Response) {
			s := (^Dos_Http_Mailbox_State)(h.user_data)
			if req.url.path == "/health" {
				server.respond_plain(res, "ok")
				return
			}
			s.handle = server.response_handle(res)
			sync.sema_post(&s.ready)
			// Block the event loop so the mailbox can accumulate instead of draining.
			for sync.atomic_load(&s.unblock) == 0 {
				time.sleep(time.Millisecond)
			}
		},
	}
	opts := server.Default_Server_Opts
	opts.thread_count = 1
	opts.header_timeout = 2 * time.Second
	opts.body_read_timeout = 2 * time.Second
	opts.idle_timeout = 5 * time.Second
	opts.write_timeout = 2 * time.Second
	opts.shutdown_timeout = 2 * time.Second
	opts.body_min_rate = -1
	ctx.srv.opts = opts

	ctx.th = thread.create_and_start_with_poly_data(ctx, proc(c: ^Dos_Http_Mailbox_Server) {
		context.allocator = runtime.heap_allocator()
		err := server.listen(&c.srv, {address = net.IP4_Loopback, port = 0}, c.srv.opts)
		if err != nil {
			sync.sema_post(&c.st.ready)
			return
		}
		ep, _ := net.bound_endpoint(c.srv.tcp_sock)
		c.port = ep.port
		sync.sema_post(&c.st.ready)
		_ = server.serve(&c.srv, c.handler)
	})
	sync.sema_wait(&st.ready)
	defer {
		server.server_shutdown(&ctx.srv)
		thread.join(ctx.th)
		thread.destroy(ctx.th)
		free(ctx)
		free(st)
	}

	sock, ok := iqa_dial(ctx.port)
	testing.expect(t, ok, "dial mailbox flood")
	if !ok { return }
	defer net.close(sock)
	_ = net.set_option(sock, .Send_Timeout, 2 * time.Second)
	_ = iqa_send_all(sock, "GET /flood HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
	sync.sema_wait(&st.ready)

	// Keep the first queued response tiny (it is the one delivered after unblocking), then fill
	// most of the 256MiB mailbox with a few large bodies so the 0-byte flood reaches the cap
	// without making the dynamic array alone grow to ~500MiB.
	first_ok := server.respond_from_any_thread(st.handle, .OK, nil, "")
	fill := make([]byte, 16 * mem.Megabyte, runtime.heap_allocator())
	prefill_ok := true
	for _ in 0 ..< 15 {
		if !server.respond_from_any_thread(st.handle, .OK, fill, "") {
			prefill_ok = false
			break
		}
	}
	delete(fill, runtime.heap_allocator())
	testing.expect(t, first_ok && prefill_ok, "mailbox prefill rejected before the cap")

	accepted := 0
	total := 0
	last_ok := true
	for total < 5_000_000 {
		last_ok = server.respond_from_any_thread(st.handle, .OK, nil, "")
		total += 1
		if last_ok {
			accepted += 1
		} else {
			break
		}
	}
	testing.expectf(t, !last_ok && accepted > 0 && accepted < 5_000_000,
		"HTTP mailbox zero-byte flood never hit its cap: accepted=%d total=%d", accepted, total)

	sync.atomic_store(&st.unblock, i32(1))
	resp := iqa_recv_all(sock, 2 * time.Second)
	testing.expectf(t, iqa_status(resp) == 200, "mailbox flood response: %.100q", resp)
	health := iqa_roundtrip(ctx.port, "GET /health HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n", 2 * time.Second)
	testing.expectf(t, iqa_status(health) == 200, "health after HTTP mailbox flood: %.80q", health)
}

@(private="file")
g_dos_ws_mb_callbacks: i64

@(private="file")
dos_ws_mb_on_result :: proc(h: ws.Handle, res: ws.Send_Result) {
	_ = h
	_ = res
	sync.atomic_add(&g_dos_ws_mb_callbacks, 1)
}

@(private="file")
Dos_WS_Mailbox_State :: struct {
	ready:   sync.Sema,
	unblock: i32,
	handle:  ws.Handle,
}

@(test)
dos_ws_mailbox_zero_byte_flood_caps :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	sync.atomic_store(&g_dos_ws_mb_callbacks, i64(0))

	state := new(Dos_WS_Mailbox_State)
	h := server.Handler{
		user_data = state,
		handle = proc(h: ^server.Handler, req: ^server.Request, res: ^server.Response) {
			s := (^Dos_WS_Mailbox_State)(h.user_data)
			if req.url.path == "/health" {
				server.respond_plain(res, "ok")
				return
			}
			cb := ws.Callbacks{
				user_data = s,
				on_open = proc(c: ^ws.Conn) {
					s := (^Dos_WS_Mailbox_State)(c.user_data)
					s.handle = ws.handle(c)
					sync.sema_post(&s.ready)
					// Block the loop so the mailbox fills instead of draining immediately.
					for sync.atomic_load(&s.unblock) == 0 {
						time.sleep(time.Millisecond)
					}
				},
			}
			_ = ws.upgrade(req, res, dos_ws_opts(ping_interval = 10 * time.Second, pong_timeout = 10 * time.Second), cb)
		},
	}
	opts := server.Default_Server_Opts
	opts.thread_count = 1
	opts.header_timeout = 2 * time.Second
	opts.body_read_timeout = 2 * time.Second
	opts.idle_timeout = 5 * time.Second
	opts.write_timeout = 2 * time.Second
	opts.shutdown_timeout = 500 * time.Millisecond
	opts.body_min_rate = -1

	st := iqa_start(h, opts)
	defer {
		iqa_stop(st)
		free(state)
	}

	sock, _, head, ok := dos_ws_handshake(st.port, "/ws")
	testing.expectf(t, ok && strings.contains(head, "101"), "ws mailbox handshake: %q", head)
	if !ok { return }
	defer net.close(sock)
	sync.sema_wait(&state.ready)

	FLOOD :: 1_500_000
	start := time.tick_now()
	for _ in 0 ..< FLOOD {
		ws.send_from_any_thread(state.handle, .Binary, nil, dos_ws_mb_on_result)
	}
	flood_elapsed := time.tick_since(start)
	sync.atomic_store(&state.unblock, i32(1))

	last := i64(0)
	stable := 0
	for _ in 0 ..< 100 {
		time.sleep(20 * time.Millisecond)
		cur := sync.atomic_load(&g_dos_ws_mb_callbacks)
		if cur == last {
			stable += 1
			if stable >= 5 { break }
		} else {
			stable = 0
			last = cur
		}
	}
	callbacks := sync.atomic_load(&g_dos_ws_mb_callbacks)
	testing.expectf(t, callbacks > 0 && callbacks < FLOOD,
		"WS mailbox did not cap: callbacks=%d of %d (flood %v)", callbacks, FLOOD, flood_elapsed)

	health := iqa_roundtrip(st.port, "GET /health HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n", 2 * time.Second)
	testing.expectf(t, iqa_status(health) == 200, "health after WS mailbox flood: %.80q", health)
}

// ---------------------------------------------------------------------------------------------
// 6. Rate limiter burst with spoofed X-Forwarded-For

@(test)
dos_rate_limit_xff_spoof_burst :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)
	rl_data: middleware.Rate_Limit_Data
	inner := new(server.Handler)
	inner^ = server.handler(proc(req: ^server.Request, res: ^server.Response) {
		_ = req
		server.respond_plain(res, "rl-ok")
	})
	rl_opts := middleware.Rate_Limit_Opts{window = 2 * time.Second, max = 5, max_clients = 1024}
	h := middleware.rate_limit(&rl_data, inner, &rl_opts)
	defer {
		middleware.rate_limit_destroy(&rl_data)
		free(inner)
	}

	opts := server.Default_Server_Opts
	opts.thread_count = 1
	opts.header_timeout = 2 * time.Second
	opts.body_read_timeout = 2 * time.Second
	opts.idle_timeout = 5 * time.Second
	opts.write_timeout = 2 * time.Second
	opts.shutdown_timeout = time.Second
	opts.handler_timeout = 3 * time.Second

	st := iqa_start(h, opts)
	defer iqa_stop(st)

	ok_count := 0
	limited_count := 0
	retry_after_seen := false
	for i in 0 ..< 12 {
		raw := fmt.tprintf(
			"GET /limited HTTP/1.1\r\nHost: x\r\nX-Forwarded-For: 10.0.%d.%d\r\nConnection: close\r\n\r\n",
			i / 250, i % 250,
		)
		resp := iqa_roundtrip(st.port, raw, 800 * time.Millisecond)
		switch iqa_status(resp) {
		case 200: ok_count += 1
		case 429:
			limited_count += 1
			if strings.contains(resp, "retry-after:") { retry_after_seen = true }
		}
	}
	testing.expectf(t, ok_count == 5 && limited_count == 7 && retry_after_seen,
		"rate limit with spoofed XFF: ok=%d limited=%d retry_after=%v", ok_count, limited_count, retry_after_seen)
}
