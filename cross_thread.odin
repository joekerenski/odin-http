package http

import "base:runtime"

import "core:log"
import "core:mem"
import "core:mem/virtual"
import "core:nbio"
import "core:net"
import "core:strings"
import "core:sync"

/*
Responding from another thread.

A handler that hands its work to another thread (an app's main loop, a worker) takes a handle with
`response_handle` and returns without responding. The other thread later answers with
`respond_from_any_thread`, which copies the response and queues it on the request's event loop; the
response is built and sent there.

	handle :: proc(_: ^http.Handler, req: ^http.Request, res: ^http.Response) {
		job := Job{handle = http.response_handle(res)}
		// Copy what the other thread needs out of `req`: it and `context.temp_allocator` belong
		// to the request's thread.
		queue_push(&jobs, job)
	}

	// On the other thread:
	http.respond_from_any_thread(job.handle, .OK, json_bytes, "application/json")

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

// Most bytes of responses waiting for one event loop, more are refused.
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
respond_from_any_thread :: proc(h: Response_Handle, status: Status, body: []byte = nil, content_type := "") -> bool {
	allocator := runtime.heap_allocator()
	payload := len(body) + len(content_type)
	size := size_of(Response_Mail) + payload
	if size > RESPONSE_MAILBOX_LIMIT { return false }

	// One allocation for both, cloned before taking the lock so slow copies don't block the
	// event loop's mailbox drain.
	data, err := make([]byte, payload, allocator)
	if err != nil { return false }
	copy(data, body)
	copy(data[len(body):], content_type)

	sync.guard(&response_mailboxes_mu)
	mb := response_mailboxes[h.loop]
	if mb == nil || mb.bytes + size > RESPONSE_MAILBOX_LIMIT {
		delete(data, allocator)
		return false
	}

	if mb.mail.allocator.procedure == nil { mb.mail.allocator = allocator }
	if _, err = append(&mb.mail, Response_Mail{h.socket, h.id, status, data, len(body)}); err != nil {
		delete(data, allocator)
		return false
	}
	mb.bytes += size

	if !mb.waking {
		mb.waking = true
		// While the mailbox is in the map its loop is alive (it's closed before the loop is
		// released, under this lock), and the drain runs before the release (`nbio.run`).
		nbio.timeout_poly(0, mb, response_mailbox_drain, l = mb.loop)
	}
	return true
}

/*
One mailbox per server thread, like the WebSocket one (`websocket/handle.odin`): at most one wake-up
queued on the loop however fast other threads respond, so the loop's operation queue can't fill.
Open from the thread's start until its connections are drained at shutdown.
*/
@(private)
Response_Mailbox :: struct {
	loop:   ^nbio.Event_Loop,
	mail:   [dynamic]Response_Mail,
	bytes:  int,
	waking: bool, // A drain is queued on the loop.
	closed: bool, // Out of the map, the queued drain drops the mail and frees it.
}

@(private)
Response_Mail :: struct {
	socket:   net.TCP_Socket,
	id:       u64,
	status:   Status,
	// The body, then the content type.
	data:     []byte,
	body_len: int,
}

// Guards `response_mailboxes` and every mailbox's fields.
@(private)
response_mailboxes_mu: sync.Mutex
@(private)
response_mailboxes: map[^nbio.Event_Loop]^Response_Mailbox

// A unique id for every request, so a handle can't answer a later request on the same connection.
@(private)
next_response_id: u64

@(private)
response_next_id :: proc() -> u64 {
	return sync.atomic_add(&next_response_id, 1) + 1
}

// On a server thread, once its event loop is acquired.
@(private)
response_mailbox_open :: proc(loop: ^nbio.Event_Loop) {
	allocator := runtime.heap_allocator()
	sync.guard(&response_mailboxes_mu)
	if response_mailboxes == nil {
		response_mailboxes = make(map[^nbio.Event_Loop]^Response_Mailbox, 16, allocator)
	}
	mb := new(Response_Mailbox, allocator)
	mb.loop = loop
	response_mailboxes[loop] = mb
}

// On a server thread at shutdown, after its connections are drained and before its loop runs dry
// and is released.
@(private)
response_mailbox_close :: proc(loop: ^nbio.Event_Loop) {
	sync.guard(&response_mailboxes_mu)
	mb := response_mailboxes[loop] or_else nil
	if mb == nil { return }
	delete_key(&response_mailboxes, loop)
	if len(response_mailboxes) == 0 {
		delete(response_mailboxes)
		response_mailboxes = nil
	}
	if mb.waking {
		mb.closed = true // The queued drain drops what's left and frees it.
	} else {
		response_mailbox_free(mb)
	}
}

@(private="file")
response_mailbox_free :: proc(mb: ^Response_Mailbox) {
	allocator := runtime.heap_allocator()
	for m in mb.mail { delete(m.data, allocator) }
	delete(mb.mail)
	free(mb, allocator)
}

// Runs on the mailbox's loop.
@(private="file")
response_mailbox_drain :: proc(_: ^nbio.Operation, mb: ^Response_Mailbox) {
	allocator := runtime.heap_allocator()

	mail: [dynamic]Response_Mail
	closed: bool
	{
		sync.guard(&response_mailboxes_mu)
		mail = mb.mail
		mb.mail = {}
		mb.bytes = 0
		mb.waking = false
		closed = mb.closed
	}

	for m in mail {
		// Closed: the connections were drained and the rest abandoned, the loop is winding down.
		if !closed { response_deliver(m) }
		delete(m.data, allocator)
	}
	delete(mail)

	if closed { free(mb, allocator) }
}

@(private="file")
response_deliver :: proc(m: Response_Mail) {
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
	if r._heading_written {
		log.errorf("respond_from_any_thread: the handler wrote the body already, response dropped")
		return
	}

	context.temp_allocator = virtual.arena_allocator(&c.temp_allocator)
	r.status = m.status
	if content_type := string(m.data[m.body_len:]); content_type != "" {
		headers_set_content_type(&r.headers, strings.clone(content_type, context.temp_allocator))
	}
	body_set(r, m.data[:m.body_len])
	respond(r)
}
