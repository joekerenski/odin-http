// Live-server test harness for the middleware package.
package tests_middleware

import "core:bytes"
import "core:mem"
import "core:net"
import "core:strings"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"

import http "../.."
import server "../../server"

import zlib "vendor:zlib"

Test_Server :: struct {
	srv:     server.Server,
	handler: server.Handler,
	opts:    server.Server_Opts,
	port:    int,
	ready:   sync.Sema,
	thread:  ^thread.Thread,
}

tcp_recv :: proc(sock: net.TCP_Socket, buf: []byte) -> (n: int, err: net.TCP_Recv_Error) {
	for {
		n, err = net.recv_tcp(sock, buf)
		if err != .Interrupted { return }
	}
}

tcp_send :: proc(sock: net.TCP_Socket, buf: []byte) -> (n: int, err: net.TCP_Send_Error) {
	for {
		n, err = net.send_tcp(sock, buf)
		if err != .Interrupted { return }
	}
}

server_start :: proc(t: ^testing.T, handler: server.Handler, opts := server.Default_Server_Opts, threads := 1) -> ^Test_Server {
	ts := new(Test_Server)
	ts.handler = handler
	ts.opts = opts
	ts.opts.thread_count = threads

	ts.thread = thread.create_and_start_with_poly_data(ts, proc(ts: ^Test_Server) {
		err := server.listen(&ts.srv, {address = net.IP4_Loopback, port = 0}, ts.opts)
		if err != nil {
			sync.sema_post(&ts.ready)
			return
		}
		ep, _ := net.bound_endpoint(ts.srv.tcp_sock)
		ts.port = ep.port
		sync.sema_post(&ts.ready)
		server.serve(&ts.srv, ts.handler)
	}, context)

	sync.sema_wait(&ts.ready)
	testing.expect(t, ts.port != 0, "test server failed to listen")
	return ts
}

server_stop :: proc(ts: ^Test_Server) {
	if ts.port != 0 {
		server.server_shutdown(&ts.srv)
	}
	thread.join(ts.thread)
	thread.destroy(ts.thread)
	free(ts)
}

roundtrip :: proc(ts: ^Test_Server, req: string, wait := 300 * time.Millisecond, allocator := context.temp_allocator) -> string {
	sock, err := net.dial_tcp(net.Endpoint{address = net.IP4_Loopback, port = ts.port})
	if err != nil { return "<dial failed>" }
	defer net.close(sock)
	net.set_option(sock, .Receive_Timeout, wait)

	sent := 0
	for sent < len(req) {
		n, serr := tcp_send(sock, transmute([]byte)req[sent:])
		if serr != nil { break }
		sent += n
	}

	out: bytes.Buffer
	bytes.buffer_init_allocator(&out, 0, 512, allocator)
	buf: [4096]byte
	for {
		n, rerr := tcp_recv(sock, buf[:])
		if rerr != nil || n == 0 { break }
		bytes.buffer_write(&out, buf[:n])
	}
	return bytes.buffer_to_string(&out)
}

// Sends `part1`, waits, then sends `part2` (for exercising async body callbacks).
roundtrip_split :: proc(ts: ^Test_Server, part1, part2: string, delay := 20 * time.Millisecond, wait := 500 * time.Millisecond, allocator := context.temp_allocator) -> string {
	sock, err := net.dial_tcp(net.Endpoint{address = net.IP4_Loopback, port = ts.port})
	if err != nil { return "<dial failed>" }
	defer net.close(sock)
	net.set_option(sock, .Receive_Timeout, wait)

	sent := 0
	for sent < len(part1) {
		n, serr := tcp_send(sock, transmute([]byte)part1[sent:])
		if serr != nil { break }
		sent += n
	}
	time.sleep(delay)
	sent = 0
	for sent < len(part2) {
		n, serr := tcp_send(sock, transmute([]byte)part2[sent:])
		if serr != nil { break }
		sent += n
	}

	out: bytes.Buffer
	bytes.buffer_init_allocator(&out, 0, 512, allocator)
	buf: [4096]byte
	for {
		n, rerr := tcp_recv(sock, buf[:])
		if rerr != nil || n == 0 { break }
		bytes.buffer_write(&out, buf[:n])
	}
	return bytes.buffer_to_string(&out)
}

status_of :: proc(resp: string) -> int {
	if len(resp) < 12 || resp[:9] != "HTTP/1.1 " { return 0 }
	return int(resp[9] - '0') * 100 + int(resp[10] - '0') * 10 + int(resp[11] - '0')
}

split_head_body :: proc(resp: string) -> (head, body: string) {
	i := strings.index(resp, "\r\n\r\n")
	if i < 0 { return resp, "" }
	return resp[:i], resp[i + 4:]
}

header_value :: proc(resp, name: string) -> (value: string, ok: bool) {
	head, _ := split_head_body(resp)
	s := head
	// Skip the status line.
	if nl := strings.index(s, "\r\n"); nl >= 0 { s = s[nl + 2:] } else { return "", false }
	for len(s) > 0 {
		line := s
		if nl := strings.index(s, "\r\n"); nl >= 0 {
			line = s[:nl]
			s = s[nl + 2:]
		} else {
			s = ""
		}
		colon := strings.index_byte(line, ':')
		if colon <= 0 { continue }
		if http.ascii_equal_fold(http.trim_ows(line[:colon]), name) {
			return http.trim_ows(line[colon + 1:]), true
		}
	}
	return "", false
}

gunzip :: proc(data: []byte, allocator := context.temp_allocator) -> (out: []byte, ok: bool) {
	strm: zlib.z_stream
	if zlib.inflateInit2(&strm, 15 + 16) != zlib.OK { return nil, false }
	defer zlib.inflateEnd(&strm)

	out = make([]byte, 1 << 20, allocator)
	strm.next_in   = raw_data(data)
	strm.avail_in  = zlib.uInt(len(data))
	strm.next_out  = raw_data(out)
	strm.avail_out = zlib.uInt(len(out))

	if zlib.inflate(&strm, zlib.FINISH) != zlib.STREAM_END { return nil, false }
	return out[:len(out) - int(strm.avail_out)], true
}

// Tracks allocations for leak-checking middleware-owned state.
Leak_Tracker :: struct {
	track: mem.Tracking_Allocator,
}

leak_tracker_init :: proc(t: ^Leak_Tracker) -> mem.Allocator {
	mem.tracking_allocator_init(&t.track, context.allocator)
	return mem.tracking_allocator(&t.track)
}

leak_tracker_expect_clean :: proc(t: ^Leak_Tracker, testing_t: ^testing.T) {
	testing.expectf(testing_t, len(t.track.allocation_map) == 0, "%v tracked allocations leaked", len(t.track.allocation_map))
	testing.expect(testing_t, len(t.track.bad_free_array) == 0)
	mem.tracking_allocator_destroy(&t.track)
}
