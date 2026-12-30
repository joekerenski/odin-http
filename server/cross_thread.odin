package server

import "base:runtime"

import "core:log"
import "core:mem"
import "core:mem/virtual"
import "core:nbio"
import "core:net"
import "core:strings"
import "core:sync"

import http ".."

/*
Responding from another thread.

A handler that hands its work to another thread (an app's main loop, a worker pool) takes a handle
with `response_handle` and returns without responding. The other thread later answers with
`respond_from_any_thread`, which copies the response and queues it on the request's event loop; the
response is built and sent there.

	handle :: proc(_: ^Handler, req: ^Request, res: ^Response) {
		job := Job{handle = response_handle(res)}
		// Copy what the other thread needs out of `req`: it and `context.temp_allocator` belong
		// to the request's thread.
		worker_pool_submit(&pool, job_proc, &job)
	}

	// On the other thread:
	respond_from_any_thread(job.handle, .OK, json_bytes, "application/json")

Headers the handler set before taking the handle are kept; the handler must not have written the
body. A handle is good for one response: a second one, one for a connection that closed or was
taken over (`response_hijack`), or one after its server thread stopped is dropped, and
`respond_from_any_thread` returns false when it can already tell.

Connections waiting for such a response count as in flight: a graceful shutdown waits for them (up
to `Server_Opts.shutdown_timeout`), so answers that arrive in time are still sent.
*/
Response_Handle :: struct {
	loop:   ^nbio.Event_Loop,
	socket: net.TCP_Socket,
	id:     u64,
}

// Most bytes of responses (and cross-thread stream messages) waiting for one event loop; more are
// refused.
RESPONSE_MAILBOX_LIMIT :: 256 * mem.Megabyte

/*
Takes a handle to `r` for `respond_from_any_thread`. Call it on the request's thread (in the handler
or one of its callbacks).
*/
response_handle :: proc(r: ^Response, loc := #caller_location) -> Response_Handle {
	assert_has_td(loc)
	assert(!r.sent, "the response has already been sent", loc)
	return {loop = td.event_loop, socket = r._conn.socket, id = r._id}
}

/*
Responds to the request of `h` from any thread: `body` and `content_type` are copied, the response is
sent from the request's event loop. Returns false when the response can't be queued: the server
thread stopped, or `RESPONSE_MAILBOX_LIMIT` bytes are already waiting. True means queued, not
delivered: a connection that closed in the meantime drops it.
*/
respond_from_any_thread :: proc(h: Response_Handle, status: http.Status, body: []byte = nil, content_type := "") -> bool {
	allocator := runtime.heap_allocator()
	payload := len(body) + len(content_type)
	size := size_of(Mail) + payload
	if size > RESPONSE_MAILBOX_LIMIT { return false }

	// One allocation for both, cloned before taking the lock so slow copies don't block the
	// event loop's mailbox drain.
	data, err := make([]byte, payload, allocator)
	if err != nil { return false }
	copy(data, body)
	copy(data[len(body):], content_type)

	m := Mail{
		kind     = .Response,
		loop     = h.loop,
		socket   = h.socket,
		id       = h.id,
		status   = status,
		body_len = len(body),
		data     = data,
	}
	return mailbox_enqueue(m)
}

// --- Mailbox internals -----------------------------------------------------------------------------

@(private="package")
Mail_Kind :: enum u8 {
	Response,
	Stream_Send,
	Stream_SSE,
	Stream_Close,
}

@(private="package")
Mail :: struct {
	kind:     Mail_Kind,
	loop:     ^nbio.Event_Loop,
	socket:   net.TCP_Socket,
	id:       u64,
	status:   http.Status,
	body_len: int,
	// For Response: body followed by content type.
	// For Stream_Send: the bytes to write.
	// For Stream_SSE: packed event/id/data strings addressed by `sse`.
	data:     []byte,
	sse:      SSE_Event,
}

/*
One mailbox per server thread, like the WebSocket one (`websocket/handle.odin`): at most one wake-up
queued on the loop however fast other threads send, so the loop's operation queue can't fill.
Open from the thread's start until its connections are drained at shutdown.
*/
@(private="package")
Mailbox :: struct {
	// Guards `mail`, `bytes`, `waking` and `closed`. Taken after `response_mailboxes_mu` (never
	// the other way around); `response_mailbox_close` waits for it before releasing the loop.
	mu:     sync.Mutex,
	loop:   ^nbio.Event_Loop,
	mail:   [dynamic]Mail,
	bytes:  int,
	waking: bool, // A drain is queued on the loop.
	closed: bool, // Out of the map, the queued drain drops the mail and frees it.
}

// Guards the map (and the `closed` flag while it is being set); per-mailbox data uses `mb.mu`.
@(private="package")
response_mailboxes_mu: sync.Mutex
@(private="package")
response_mailboxes: map[^nbio.Event_Loop]^Mailbox

// A unique id for every request, so a handle can't answer a later request on the same connection.
@(private)
next_response_id: u64

@(private="package")
response_next_id :: proc() -> u64 {
	return sync.atomic_add(&next_response_id, 1) + 1
}

// On a server thread, once its event loop is acquired.
@(private="package")
response_mailbox_open :: proc(loop: ^nbio.Event_Loop) {
	allocator := runtime.heap_allocator()
	sync.guard(&response_mailboxes_mu)
	if response_mailboxes == nil {
		response_mailboxes = make(map[^nbio.Event_Loop]^Mailbox, 16, allocator)
	}
	mb := new(Mailbox, allocator)
	mb.loop = loop
	response_mailboxes[loop] = mb
}

// On a server thread at shutdown, after its connections are drained and before its loop runs dry
// and is released.
@(private="package")
response_mailbox_close :: proc(loop: ^nbio.Event_Loop) {
	mb: ^Mailbox
	free_now := false

	sync.mutex_lock(&response_mailboxes_mu)
	mb = response_mailboxes[loop] if response_mailboxes != nil else nil
	if mb == nil {
		sync.mutex_unlock(&response_mailboxes_mu)
		return
	}
	delete_key(&response_mailboxes, loop)
	if len(response_mailboxes) == 0 {
		delete(response_mailboxes)
		response_mailboxes = nil
	}
	// Waiting for the mailbox lock also waits for any enqueue that found `mb` before removal
	// (and may be scheduling a drain on its loop) to finish.
	sync.mutex_lock(&mb.mu)
	sync.mutex_unlock(&response_mailboxes_mu)
	if mb.waking {
		mb.closed = true // The queued drain drops what's left and frees it.
	} else {
		free_now = true
	}
	sync.mutex_unlock(&mb.mu)

	if free_now { response_mailbox_free(mb) }
}

@(private="file")
response_mailbox_free :: proc(mb: ^Mailbox) {
	allocator := runtime.heap_allocator()
	for m in mb.mail { delete(m.data, allocator) }
	delete(mb.mail)
	free(mb, allocator)
}

// Enqueues `m` on its event loop's mailbox from any thread. Takes ownership of `m.data` (heap
// allocated) and frees it when the message can't be queued.
@(private="package")
mailbox_enqueue :: proc(m: Mail) -> bool {
	allocator := runtime.heap_allocator()
	cost := size_of(Mail) + len(m.data)
	keep := false
	if cost <= RESPONSE_MAILBOX_LIMIT {
		sync.mutex_lock(&response_mailboxes_mu)
		mb := response_mailboxes[m.loop] if m.loop != nil && response_mailboxes != nil else nil
		if mb != nil && !mb.closed {
			sync.mutex_lock(&mb.mu)
			sync.mutex_unlock(&response_mailboxes_mu)
			if cost <= RESPONSE_MAILBOX_LIMIT - mb.bytes {
				if mb.mail.allocator.procedure == nil { mb.mail.allocator = allocator }
				append(&mb.mail, m)
				mb.bytes += cost
				if !mb.waking {
					mb.waking = true
					// Holding `mb.mu` keeps `response_mailbox_close` from releasing the loop until
					// the drain is scheduled; the drain itself runs before the release (`nbio.run`).
					nbio.timeout_poly(0, mb, response_mailbox_drain, l = mb.loop)
				}
				keep = true
			}
			sync.mutex_unlock(&mb.mu)
		} else {
			sync.mutex_unlock(&response_mailboxes_mu)
		}
	}
	if !keep {
		if m.data != nil { delete(m.data, allocator) }
	}
	return keep
}

// Runs on the mailbox's loop.
@(private="file")
response_mailbox_drain :: proc(_: ^nbio.Operation, mb: ^Mailbox) {
	allocator := runtime.heap_allocator()

	mail: [dynamic]Mail
	closed: bool
	{
		sync.guard(&mb.mu)
		mail = mb.mail
		mb.mail = {}
		mb.bytes = 0
		mb.waking = false
		closed = mb.closed
	}

	for m in mail {
		// Closed: the connections were drained and the rest abandoned, the loop is winding down.
		if !closed {
			switch m.kind {
			case .Response:              response_deliver(m)
			case .Stream_Send, .Stream_SSE, .Stream_Close: stream_deliver(m)
			}
		}
		if m.data != nil { delete(m.data, allocator) }
	}
	delete(mail)

	if closed { free(mb, allocator) }
}

@(private="file")
response_deliver :: proc(m: Mail) {
	// The connection is looked up, never dereferenced from the handle: it may be gone.
	c := td.conns[m.socket] or_else nil
	if c == nil || (c.state != .Active && c.state != .Will_Close) {
		log.debugf("respond_from_any_thread: connection %i closed, response dropped", m.socket)
		return
	}
	r := &c.loop.res
	if r._id != m.id || r.sent {
		log.warnf("respond_from_any_thread: the request of this handle was already answered, response dropped")
		return
	}

	context.temp_allocator = virtual.arena_allocator(&c.temp_allocator)
	r.status = m.status
	if content_type := string(m.data[m.body_len:]); content_type != "" {
		http.headers_set_content_type(&r.headers, strings.clone(content_type, context.temp_allocator))
	}
	body_set(r, m.data[:m.body_len])
	respond(r)
}

