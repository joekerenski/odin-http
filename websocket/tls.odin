// The connection's transport: plain TCP, or TLS (wss:// client side, and server connections hijacked
// from an HTTPS server) through `http.tls_engine` working on memory, with nbio moving the ciphertext.
package websocket

import "core:log"
import "core:nbio"
import "core:net"
import "core:strings"
import "core:time"

import http ".."

@(private)
IO_Error :: enum u8 {
	None,
	// The peer closed the connection (or sent a TLS close_notify).
	Closed,
	Timeout,
	Failed,
}

@(private)
Recv_Done :: #type proc(c: ^Conn, received: int, err: IO_Error)
@(private)
Send_Done :: #type proc(c: ^Conn, sent: int, err: IO_Error)

// Ciphertext read at once.
@(private)
TLS_READ_SIZE :: 32 * 1024

@(private)
Tls :: struct {
	session:  http.TLS_Session,
	cin:      []byte,
	// Ciphertext waiting to be written, and the part being written.
	out:      [dynamic]byte,
	sending:  [dynamic]byte,
	// Reusable buffer to coalesce several small plaintext frames into one TLS record/write.
	scratch:  [dynamic]byte,
	// An nbio operation is in flight; the connection can't be freed until it completes.
	reading:  bool,
	writing:  bool,
	// Graceful TLS shutdown: close_notify queued, socket shutdown waits for it to flush.
	closing:  bool,
	// Sticky: once the transport failed, everything fails.
	failed:   IO_Error,

	// The pending receive of the connection.
	recv_buf:     []byte,
	recv_done:    Recv_Done,
	recv_timeout: time.Duration,

	// The pending send of the connection: done once the ciphertext up to `send_mark` is written.
	send_done:    Send_Done,
	send_plain:   int,
	send_mark:    int,
	sending_pos:  int,
	queued_total: int,
	written_total: int,
}

// --- Transport, used by the connection ---

// Reads into `buf`; `done` gets the byte count, 0 with `.Closed` at the end of the stream.
// With TLS, `done` may be called before this returns (data that was already decrypted).
@(private)
transport_recv :: proc(c: ^Conn, buf: []byte, timeout: time.Duration, done: Recv_Done) {
	if c._tls != nil {
		t := c._tls
		t.recv_buf, t.recv_done, t.recv_timeout = buf, done, timeout
		tls_pump_recv(c)
		return
	}
	c._plain_recv_done = done
	nbio.recv_poly(c._socket, {buf}, c, proc(op: ^nbio.Operation, c: ^Conn) {
		err := io_error(op.recv.err)
		if err == .None && op.recv.received == 0 { err = .Closed }
		c._plain_recv_done(c, op.recv.received, err)
	}, timeout = timeout)
}

// Writes `bufs` (in order); `done` gets how much was written, which is everything unless it failed.
// With TLS, `done` may be called before this returns (when encrypting fails).
@(private)
transport_send :: proc(c: ^Conn, bufs: [][]byte, timeout: time.Duration, done: Send_Done, all := false) {
	if c._tls != nil {
		tls_send(c, bufs, timeout, done)
		return
	}
	c._plain_send_done = done
	nbio.send_poly(c._socket, bufs, c, proc(op: ^nbio.Operation, c: ^Conn) {
		c._plain_send_done(c, op.send.sent, io_error(op.send.err))
	}, all = all, timeout = timeout)
}

// Operations of the transport that are still in flight (besides the connection's own recv/send).
@(private)
transport_busy :: proc(c: ^Conn) -> bool {
	return c._tls != nil && (c._tls.reading || c._tls.writing)
}

@(private)
io_error :: proc {
	io_error_recv,
	io_error_send,
}

@(private)
io_error_recv :: proc(err: net.Recv_Error) -> IO_Error {
	if err == nil { return .None }
	#partial switch err.(net.TCP_Recv_Error) {
	case .Timeout:           return .Timeout
	case .Connection_Closed: return .Closed
	}
	return .Failed
}

@(private)
io_error_send :: proc(err: net.Send_Error) -> IO_Error {
	if err == nil { return .None }
	#partial switch err.(net.TCP_Send_Error) {
	case .Timeout:           return .Timeout
	case .Connection_Closed: return .Closed
	}
	return .Failed
}

// --- TLS ---

// Sets up TLS for a client connection to `host` (a name or an IP address, without brackets), with
// a context from `http.tls_engine.client_context`.
@(private)
tls_init :: proc(c: ^Conn, ctx: http.TLS_Context, host: string, is_ip: bool) -> bool {
	session := http.tls_engine.client_session(ctx, host, is_ip)
	if session == nil { return false }
	tls_adopt(c, session)
	return true
}

// Takes over an established TLS session (client: after `tls_init`; server: handed over by the
// HTTP server's hijack), `c` owns and frees it from now on.
@(private)
tls_adopt :: proc(c: ^Conn, session: http.TLS_Session) {
	t := new(Tls, c._allocator)
	t.session = session
	t.cin = make([]byte, TLS_READ_SIZE, c._allocator)
	t.out.allocator = c._allocator
	t.sending.allocator = c._allocator
	t.scratch.allocator = c._allocator
	c._tls = t
}

@(private)
tls_destroy :: proc(c: ^Conn) {
	t := c._tls
	if t == nil { return }
	assert(!t.reading && !t.writing)
	http.tls_engine.session_free(t.session)
	delete(t.cin, c._allocator)
	delete(t.out)
	delete(t.sending)
	delete(t.scratch)
	free(t, c._allocator)
	c._tls = nil
}

/*
The TLS handshake, then `done(c, "")`, or `done(c, why)` when it failed. Runs strictly one
operation at a time (write what OpenSSL produced, then read), so nothing is in flight when `done`
is called.
*/
@(private)
tls_handshake :: proc(c: ^Conn, done: proc(c: ^Conn, why: string)) {
	c._tls_handshake_done = done
	tls_handshake_step(c)
}

@(private)
tls_handshake_step :: proc(c: ^Conn) {
	t := c._tls
	res := http.tls_engine.handshake(t.session)
	tls_drain(t)

	// First write whatever the handshake produced.
	if len(t.out) > 0 {
		t.sending, t.out = t.out, t.sending
		t.writing = true
		nbio.send_poly(c._socket, {t.sending[:]}, c, proc(op: ^nbio.Operation, c: ^Conn) {
			t := c._tls
			t.writing = false
			t.written_total += len(t.sending)
			clear(&t.sending)
			if op.send.err != nil {
				c._tls_handshake_done(c, "TLS handshake: sending failed")
				return
			}
			tls_handshake_step(c)
		}, all = true, timeout = handshake_time_left(c))
		return
	}

	switch res {
	case .Ok:
		c._tls_handshake_done(c, "")
	case .Want_Read:
		t.reading = true
		nbio.recv_poly(c._socket, {t.cin}, c, proc(op: ^nbio.Operation, c: ^Conn) {
			t := c._tls
			t.reading = false
			switch {
			case op.recv.err == net.TCP_Recv_Error.Timeout:
				c._tls_handshake_done(c, "TLS handshake timed out")
			case op.recv.err != nil, op.recv.received == 0:
				c._tls_handshake_done(c, "TLS handshake: the server closed the connection")
			case:
				http.tls_engine.feed(t.session, t.cin[:op.recv.received])
				tls_handshake_step(c)
			}
		}, timeout = handshake_time_left(c))
	case .Closed, .Failed:
		if v := http.tls_engine.verify_error(t.session); v != "" {
			c._tls_handshake_done(c, strings.concatenate({"TLS: certificate verification failed: ", v}, context.temp_allocator))
		} else {
			c._tls_handshake_done(c, strings.concatenate({"TLS handshake failed: ", http.tls_engine.error_string()}, context.temp_allocator))
		}
	}
}

// Moves the ciphertext the engine produced to `out`.
@(private)
tls_drain :: proc(t: ^Tls) {
	t.queued_total += http.tls_engine.drain(t.session, &t.out)
}

// Decrypts what's available into the pending receive, reading more ciphertext when needed.
@(private)
tls_pump_recv :: proc(c: ^Conn) {
	t := c._tls
	for {
		if t.recv_done == nil { return }

		n := 0
		res := http.TLS_Result.Ok
		for n < len(t.recv_buf) {
			r: int
			r, res = http.tls_engine.read(t.session, t.recv_buf[n:])
			if res != .Ok { break }
			n += r
		}
		// Reading can make the engine answer (e.g. a key update).
		tls_flush(c)

		done := t.recv_done
		if n > 0 {
			t.recv_done, t.recv_buf = nil, nil
			done(c, n, .None)
			return
		}

		switch res {
		case .Ok, .Want_Read:
			// .Ok: only with an empty buffer, which isn't read into.
			if t.failed != .None {
				t.recv_done, t.recv_buf = nil, nil
				done(c, 0, t.failed)
				return
			}
			if t.reading { return }
			t.reading = true
			nbio.recv_poly(c._socket, {t.cin}, c, tls_on_cipher_recv, timeout = t.recv_timeout)
			return
		case .Closed:
			t.recv_done, t.recv_buf = nil, nil
			done(c, 0, .Closed)
			return
		case .Failed:
			log.debugf("websocket: TLS read failed: %s", http.tls_engine.error_string())
			t.failed = .Failed
			t.recv_done, t.recv_buf = nil, nil
			done(c, 0, .Failed)
			return
		}
	}
}

/*
While the connection is still `.Connecting` (the HTTP handshake), the callbacks are the client's
handshake steps, which free the connection when it fails (`handshake_failed`): the completions
must not touch it after calling them. Afterwards the connection's `enter`/`leave` protect it.
*/
@(private)
tls_on_cipher_recv :: proc(op: ^nbio.Operation, c: ^Conn) {
	t := c._tls
	t.reading = false
	connecting := c.state == .Connecting
	if connecting {
		if c._client.failing != "" {
			if !transport_busy(c) { handshake_failed(c, c._client.failing) }
			return
		}
	} else {
		enter(c)
	}
	defer if !connecting { leave(c) }

	err := io_error(op.recv.err)
	if err == .None && op.recv.received == 0 { err = .Closed }
	if err == .Closed {
		// A raw TCP EOF is a truncation, not a clean TLS close_notify (which comes from the engine).
		err = .Failed
	}
	if err != .None {
		if t.failed == .None { t.failed = err }
		if done := t.recv_done; done != nil {
			t.recv_done, t.recv_buf = nil, nil
			done(c, 0, err)
		}
		return
	}

	http.tls_engine.feed(t.session, t.cin[:op.recv.received])
	tls_pump_recv(c)
}

@(private)
TLS_BUF_SHRINK :: 64 * 1024

@(private)
shrink_tls_buf :: proc(buf: ^[dynamic]byte) {
	if len(buf^) != 0 || cap(buf^) <= TLS_BUF_SHRINK { return }
	allocator := buf.allocator
	delete(buf^)
	buf^ = {}
	buf.allocator = allocator
}

@(private)
tls_send_chunk :: proc(c: ^Conn) {
	t := c._tls
	timeout := c._tls_write_timeout if c._tls_write_timeout > 0 else nbio.NO_TIMEOUT
	nbio.send_poly(c._socket, {t.sending[t.sending_pos:]}, c, tls_on_cipher_sent, all = false, timeout = timeout)
}

@(private)
tls_finish_closing :: proc(c: ^Conn) {
	t := c._tls
	if t == nil || !t.closing { return }
	t.closing = false
	net.shutdown(c._socket, .Both)
	maybe_finalize(c)
}

// A close that is stuck waiting for close_notify to flush: force the socket down.
@(private)
tls_force_shutdown :: proc(c: ^Conn) {
	t := c._tls
	if t == nil { return }
	t.closing = false
	net.shutdown(c._socket, .Both)
	maybe_finalize(c)
}

// Queue a TLS close_notify and flush it before shutting the socket down. Returns true when the
// shutdown is still pending (the send completion finishes it).
@(private)
tls_begin_shutdown :: proc(c: ^Conn) -> bool {
	t := c._tls
	if t == nil || t.failed != .None { return false }
	if t.closing { return true }
	t.closing = true
	http.tls_engine.shutdown(t.session)
	tls_drain(t)
	tls_flush(c)
	if !t.writing && len(t.out) == 0 && len(t.sending) == 0 {
		if t.closing { t.closing = false }
		return false
	}
	return true
}

// Frames up to this total are coalesced into one TLS write instead of one write per frame.
@(private)
TLS_COALESCE_LIMIT :: 64 * 1024

@(private)
tls_send :: proc(c: ^Conn, bufs: [][]byte, timeout: time.Duration, done: Send_Done) {
	t := c._tls
	assert(t.send_done == nil)
	if t.failed != .None || t.closing {
		done(c, 0, t.failed if t.failed != .None else .Closed)
		return
	}

	total := 0
	non_empty := 0
	for b in bufs {
		if len(b) == 0 { continue }
		total += len(b)
		non_empty += 1
	}

	failed := false
	if non_empty > 1 && total <= TLS_COALESCE_LIMIT {
		// Many small queued frames: one copy into the reusable scratch buffer, then one record.
		clear(&t.scratch)
		reserve(&t.scratch, total)
		for b in bufs {
			if len(b) > 0 { append(&t.scratch, ..b) }
		}
		failed = http.tls_engine.write(t.session, t.scratch[:]) != .Ok
	} else if total > 0 {
		// A single frame (or a large batch): write directly, no extra copy.
		for b in bufs {
			if len(b) == 0 { continue }
			// The engine works on memory, so the whole buffer is taken.
			if http.tls_engine.write(t.session, b) != .Ok {
				failed = true
				break
			}
		}
	}
	if failed {
		log.debugf("websocket: TLS write failed: %s", http.tls_engine.error_string())
		t.failed = .Failed
		done(c, 0, .Failed)
		return
	}

	tls_drain(t)
	t.send_done, t.send_plain, t.send_mark = done, total, t.queued_total
	c._tls_write_timeout = timeout
	tls_flush(c)
}

// Writes the queued ciphertext, one partial-progress send at a time, in order.
@(private)
tls_flush :: proc(c: ^Conn) {
	t := c._tls
	tls_drain(t)
	if t.writing { return }
	if t.failed != .None || (c._aborting && !t.closing) {
		if t.closing { tls_finish_closing(c) }
		return
	}
	if len(t.out) == 0 {
		shrink_tls_buf(&t.sending)
		if t.closing { tls_finish_closing(c) }
		return
	}

	t.sending, t.out = t.out, t.sending
	t.sending_pos = 0
	shrink_tls_buf(&t.out)
	t.writing = true
	tls_send_chunk(c)
}

@(private)
tls_on_cipher_sent :: proc(op: ^nbio.Operation, c: ^Conn) {
	t := c._tls
	t.writing = false
	connecting := c.state == .Connecting
	if connecting {
		if c._client.failing != "" {
			if !transport_busy(c) { handshake_failed(c, c._client.failing) }
			return
		}
	} else {
		enter(c)
	}
	defer if !connecting { leave(c) }

	if err := io_error(op.send.err); err != .None {
		if t.failed == .None { t.failed = err }
		clear(&t.sending)
		t.sending_pos = 0
		shrink_tls_buf(&t.sending)
		if done := t.send_done; done != nil {
			t.send_done = nil
			done(c, 0, err)
		}
		if !connecting && t.closing { tls_finish_closing(c) }
		return
	}

	remaining := len(t.sending) - t.sending_pos
	sent := min(op.send.sent, remaining)
	if sent <= 0 {
		if t.failed == .None { t.failed = .Failed }
		clear(&t.sending)
		t.sending_pos = 0
		shrink_tls_buf(&t.sending)
		if done := t.send_done; done != nil {
			t.send_done = nil
			done(c, 0, .Failed)
		}
		if !connecting && t.closing { tls_finish_closing(c) }
		return
	}
	t.sending_pos += sent
	if t.sending_pos < len(t.sending) {
		t.writing = true
		tls_send_chunk(c)
		return
	}

	t.written_total += len(t.sending)
	clear(&t.sending)
	t.sending_pos = 0
	shrink_tls_buf(&t.sending)
	if done := t.send_done; done != nil && t.written_total >= t.send_mark {
		t.send_done = nil
		done(c, t.send_plain, .None)
		if connecting { return } // See above.
	}
	tls_flush(c)
}
