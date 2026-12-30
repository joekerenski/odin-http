// Minimal black-box test server harness for the static package tests.
package tests_static

import "core:bytes"
import "core:net"
import "core:strings"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"

import server "../../server"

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

roundtrip :: proc(ts: ^Test_Server, req: string, wait := 500 * time.Millisecond, allocator := context.temp_allocator) -> string {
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

status_of :: proc(resp: string) -> int {
	if len(resp) < 12 || resp[:9] != "HTTP/1.1 " { return 0 }
	return int(resp[9] - '0') * 100 + int(resp[10] - '0') * 10 + int(resp[11] - '0')
}

count_responses :: proc(resp: string) -> (n: int) {
	s := resp
	for {
		i := index(s, "HTTP/1.1 ")
		if i < 0 { return }
		n += 1
		s = s[i + 1:]
	}
}

@(private)
index :: proc(s, sub: string) -> int {
	for i := 0; i + len(sub) <= len(s); i += 1 {
		if s[i:i + len(sub)] == sub { return i }
	}
	return -1
}

header_val :: proc(resp: string, name: string) -> string {
	head := resp
	if i := index(resp, "\r\n\r\n"); i >= 0 { head = resp[:i] }
	prefix := strings.concatenate({"\r\n", name, ": "}, context.temp_allocator)
	if idx := index(head, prefix); idx >= 0 {
		rest := head[idx + len(prefix):]
		if end := index(rest, "\r\n"); end >= 0 { return rest[:end] }
		return rest
	}
	return ""
}

body_of :: proc(resp: string) -> string {
	if i := index(resp, "\r\n\r\n"); i >= 0 { return resp[i + 4:] }
	return ""
}

