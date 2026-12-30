package tests_websocket

// Stage 3 WebSocket performance/regression tests: SIMD masking/copy_and_mask and the O(1)
// ring-buffer send queue under growth, wrap-around, drain and shrink.

import "core:fmt"
import "core:net"
import "core:nbio"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"

import ws "../../websocket"
import server "../../server"

// --- Masking ---

// Reference byte-by-byte XOR of `src` with the rotated mask (data[0] is at `offset`).
@(private="file")
s3_ref_mask :: proc(dst, src: []byte, mask: [4]byte, offset := 0) {
	for i in 0 ..< len(src) {
		dst[i] = src[i] ~ mask[(offset + i) & 3]
	}
}

@(test)
stage3_ws_mask_simd_and_copy :: proc(t: ^testing.T) {
	mask := [4]byte{0x9e, 0x37, 0x79, 0xb9}
	src_store: [1400]byte
	dst_store: [1400]byte
	ref_store: [1400]byte
	for &b, i in src_store { b = byte((i * 37 + 11) % 251) }

	for n in 0 ..= 1025 {
		// Unaligned sub-slices at several starting offsets.
		for trial in 0 ..< 3 {
			src_off := (n + trial * 3) % 13
			dst_off := (n * 5 + trial * 7 + 2) % 17
			off := (n + trial) & 3
			src := src_store[src_off:src_off + n]
			dst := dst_store[dst_off:dst_off + n]
			ref := ref_store[:n]

			s3_ref_mask(ref, src, mask, off)

			// apply_mask in place.
			copy(dst, src)
			ws.apply_mask(dst, mask, off)
			bad := -1
			for i in 0 ..< n {
				if dst[i] != ref[i] { bad = i; break }
			}
			if bad >= 0 {
				testing.expectf(t, false, "apply_mask len=%i off=%i src_off=%i dst_off=%i trial=%i: byte %i got %02x want %02x",
					n, off, src_off, dst_off, trial, bad, dst[bad], ref[bad])
				return
			}

			// copy_and_mask from a different (unaligned) source to destination.
			for &b in dst { b = 0x5a } // poison destination
			ws.copy_and_mask(dst, src, mask)
			bad = -1
			for i in 0 ..< n {
				if dst[i] != src[i] ~ mask[i & 3] { bad = i; break }
			}
			if bad >= 0 {
				testing.expectf(t, false, "copy_and_mask len=%i src_off=%i dst_off=%i trial=%i: byte %i got %02x want %02x",
					n, src_off, dst_off, trial, bad, dst[bad], src[bad] ~ mask[bad & 3])
				return
			}
		}
	}

	// copy_and_mask also works in place and on truncated/zero-length slices.
	buf: [64]byte
	for &b, i in buf { b = byte(i) }
	want: [64]byte
	s3_ref_mask(want[:], buf[:], mask)
	ws.copy_and_mask(buf[:], buf[:], mask)
	testing.expect(t, string(buf[:]) == string(want[:]))
	ws.copy_and_mask(nil, buf[:], mask)
	ws.copy_and_mask(buf[:0], buf[:], mask)
}

// --- Ring-buffer send queue stress ---

@(private="file")
S3_Test_Server :: struct {
	srv:     server.Server,
	handler: server.Handler,
	opts:    server.Server_Opts,
	port:    int,
	ready:   sync.Sema,
	thread:  ^thread.Thread,
}

@(private="file")
s3_server_start :: proc(t: ^testing.T, handler: server.Handler, opts := server.Default_Server_Opts) -> ^S3_Test_Server {
	ts := new(S3_Test_Server)
	ts.handler = handler
	ts.opts = opts
	ts.opts.thread_count = 1
	ts.thread = thread.create_and_start_with_poly_data(ts, proc(ts: ^S3_Test_Server) {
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

@(private="file")
s3_server_stop :: proc(ts: ^S3_Test_Server) {
	if ts.port != 0 { server.server_shutdown(&ts.srv) }
	thread.join(ts.thread)
	thread.destroy(ts.thread)
	free(ts)
}

@(private="file")
s3_echo_handler :: proc() -> server.Handler {
	return server.handler(proc(req: ^server.Request, res: ^server.Response) {
		ws.upgrade(req, res, {max_message_size = 1 << 20, send_queue_limit = 16 << 20}, {
			on_message = proc(c: ^ws.Conn, kind: ws.Message_Kind, data: []byte) {
				if ws.send(c, kind, data) != .Ok { ws.close(c, .Internal_Error, "send failed") }
			},
		})
	})
}

@(private="file")
S3_Ring_State :: struct {
	t:        ^testing.T,
	received: int,
	opened:   bool,
	closed:   bool,
	ok:       bool,
	code:     u16,
}

@(private="file")
S3_RING_FRAMES :: 400 // First 300 in on_open (grow/wrap), then 100 more after the queue drained/shrunk.

@(private="file")
s3_ring_callbacks :: proc(s: ^S3_Ring_State) -> ws.Callbacks {
	s.ok = true
	return {
		user_data = s,
		on_open = proc(c: ^ws.Conn) {
			s := (^S3_Ring_State)(c.user_data)
			s.opened = true
			// Frames 0..299 are all queued before the event loop can run: the ring grows from 8 to 512.
			for i in 0 ..< 300 {
				if ws.send_text(c, fmt.tprintf("frame-%i", i)) != .Ok { s.ok = false }
			}
		},
		on_message = proc(c: ^ws.Conn, kind: ws.Message_Kind, data: []byte) {
			s := (^S3_Ring_State)(c.user_data)
			if kind != .Text { s.ok = false }
			want := fmt.tprintf("frame-%i", s.received)
			if string(data) != want { s.ok = false }
			s.received += 1
			if s.received == 300 {
				// The queue has emptied and shrunk (>64 slots): queue another batch to grow again.
				for i in 300 ..< S3_RING_FRAMES {
					if ws.send_text(c, fmt.tprintf("frame-%i", i)) != .Ok { s.ok = false }
				}
			} else if s.received == S3_RING_FRAMES {
				ws.close(c, .Normal)
			}
		},
		on_close = proc(c: ^ws.Conn, code: u16, _: string) {
			s := (^S3_Ring_State)(c.user_data)
			s.closed = true
			s.code = code
		},
	}
}

@(test)
stage3_ws_ring_queue_stress :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)
	ts := s3_server_start(t, s3_echo_handler())
	defer s3_server_stop(ts)

	if !testing.expect_value(t, nbio.acquire_thread_event_loop(), nil) { return }
	defer nbio.release_thread_event_loop()

	s := S3_Ring_State{t = t}
	_, err := ws.dial(fmt.tprintf("ws://127.0.0.1:%i/", ts.port), {opts = {
		max_message_size = 1 << 20,
		send_queue_limit = 16 << 20,
	}}, s3_ring_callbacks(&s))
	if !testing.expectf(t, err == ws.Dial_Error.None, "dial: %v", err) { return }

	for start := time.tick_now(); !s.closed && time.tick_since(start) < 15 * time.Second; {
		nbio.tick(10 * time.Millisecond)
	}
	testing.expectf(t, s.opened && s.closed, "opened=%v closed=%v received=%i", s.opened, s.closed, s.received)
	testing.expectf(t, s.received == S3_RING_FRAMES, "echoed %i/%i frames", s.received, S3_RING_FRAMES)
	testing.expectf(t, s.ok, "message payloads/order differed")
	testing.expectf(t, s.code == 1000, "close code %v", s.code)
}
