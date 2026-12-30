// Shared test harness for the permanent IQA ("Insane QA") adversarial test suite.
// Runs self-contained against local ephemeral ports under ASan + Quarantine + ODIN_TEST_FAIL_ON_BAD_MEMORY.
package tests_iqa

import "base:runtime"
import "core:fmt"
import "core:mem"
import "core:net"
import "core:strings"
import "core:sync"
import "core:thread"
import "core:time"

import server "../../server"

IQA_Server :: struct {
	srv:     server.Server,
	port:    int,
	th:      ^thread.Thread,
	handler: server.Handler,
	ready:   sync.Sema,
}

iqa_start :: proc(h: server.Handler, opts := server.Default_Server_Opts) -> ^IQA_Server {
	o := opts
	if o.thread_count <= 0 { o.thread_count = 2 }
	if o.header_timeout == 0 { o.header_timeout = 2 * time.Second }
	if o.body_read_timeout == 0 { o.body_read_timeout = 2 * time.Second }
	if o.idle_timeout == 0 { o.idle_timeout = 5 * time.Second }
	if o.write_timeout == 0 { o.write_timeout = 2 * time.Second }
	if o.shutdown_timeout == 0 { o.shutdown_timeout = 3 * time.Second }

	st := new(IQA_Server, runtime.heap_allocator())
	st.handler = h
	st.srv.opts = o
	st.th = thread.create_and_start_with_poly_data(st, proc(s: ^IQA_Server) {
		context.allocator = runtime.heap_allocator()
		err := server.listen(&s.srv, {address = net.IP4_Loopback, port = 0}, s.srv.opts)
		if err != nil {
			sync.sema_post(&s.ready)
			return
		}
		ep, _ := net.bound_endpoint(s.srv.tcp_sock)
		s.port = ep.port
		sync.sema_post(&s.ready)
		_ = server.serve(&s.srv, s.handler)
	})
	sync.sema_wait(&st.ready)
	return st
}

iqa_stop :: proc(st: ^IQA_Server) {
	if st == nil { return }
	server.server_shutdown(&st.srv)
	if st.th != nil {
		thread.join(st.th)
		thread.destroy(st.th)
	}
	free(st, runtime.heap_allocator())
}

iqa_dial :: proc(port: int) -> (sock: net.TCP_Socket, ok: bool) {
	s, err := net.dial_tcp({address = net.IP4_Loopback, port = port})
	if err != nil { return {}, false }
	_ = net.set_option(s, .Receive_Timeout, 2 * time.Second)
	_ = net.set_option(s, .Send_Timeout, 2 * time.Second)
	return s, true
}

iqa_send_all :: proc(sock: net.TCP_Socket, data: string) -> bool {
	b := transmute([]byte)data
	for len(b) > 0 {
		n, err := net.send_tcp(sock, b)
		if err != nil || n <= 0 { return false }
		b = b[n:]
	}
	return true
}

iqa_recv_all :: proc(sock: net.TCP_Socket, timeout := 600 * time.Millisecond, allocator := context.temp_allocator) -> string {
	_ = net.set_option(sock, .Receive_Timeout, timeout)
	buf: [8192]byte
	sb := strings.builder_make(0, 1024, allocator)
	for {
		n, err := net.recv_tcp(sock, buf[:])
		if n > 0 {
			strings.write_bytes(&sb, buf[:n])
		}
		if err != nil || n <= 0 { break }
	}
	return strings.to_string(sb)
}

iqa_roundtrip :: proc(port: int, raw_req: string, timeout := 600 * time.Millisecond, allocator := context.temp_allocator) -> string {
	s, ok := iqa_dial(port)
	if !ok { return "" }
	defer net.close(s)
	_ = iqa_send_all(s, raw_req)
	return iqa_recv_all(s, timeout, allocator)
}

iqa_status :: proc(resp: string) -> int {
	if !strings.has_prefix(resp, "HTTP/1.") || len(resp) < 12 { return 0 }
	s := resp[9:12]
	if s[0] < '0' || s[0] > '9' || s[1] < '0' || s[1] > '9' || s[2] < '0' || s[2] > '9' { return 0 }
	return int(s[0]-'0')*100 + int(s[1]-'0')*10 + int(s[2]-'0')
}

// Keep unused imports clean for callers.
_iqa_keep :: proc() { _ = fmt.tprint(""); _ = mem.Kilobyte }
