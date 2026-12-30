package client

import "base:runtime"

import "core:nbio"
import "core:sync"

/*
A cancellation token for client requests. Pass it in `Opts.cancel`; `cancel_token_cancel` may be
called from any thread (and more than once) and aborts every request using the token with
`.Cancelled`, waking its event loop and shutting down its socket. One token can be shared by any
number of requests.

The token must outlive all requests that use it (it may be initialized again after they finished).
*/
Cancel_Token :: struct {
	cancelled: i32,
	mu:        sync.Mutex,
	head:      ^Cancel_Link,
}

@(private)
Cancel_Link :: struct {
	token:    ^Cancel_Token,
	conn:     ^Conn,
	loop:     ^nbio.Event_Loop,
	notified: bool,
	prev:     ^Cancel_Link,
	next:     ^Cancel_Link,
	refs:     i32,
}

// Initializes an uncancelled token.
cancel_token_init :: proc(t: ^Cancel_Token) {
	t^ = {}
}

// Whether the token has been cancelled.
cancel_token_is_cancelled :: proc(t: ^Cancel_Token) -> bool {
	if t == nil { return false }
	return sync.atomic_load(&t.cancelled) != 0
}

// Cancels the token and every request using it. Safe to call from any thread.
cancel_token_cancel :: proc(t: ^Cancel_Token) {
	if t == nil { return }
	if sync.atomic_exchange(&t.cancelled, 1) != 0 { return }

	notify: [dynamic]^Cancel_Link
	notify.allocator = runtime.heap_allocator()
	defer delete(notify)

	sync.mutex_lock(&t.mu)
	for link := t.head; link != nil; link = link.next {
		if link.conn == nil || link.notified { continue }
		link.notified = true
		sync.atomic_add(&link.refs, 1)
		append(&notify, link)
	}
	sync.mutex_unlock(&t.mu)

	for link in notify {
		// Runs on the request's event loop thread, where cancelling the connection is safe.
		nbio.timeout_poly(0, link, cancel_wake, l = link.loop)
	}
}

// Registers `c` with `token`. Returns false if the token is already cancelled.
@(private)
cancel_register :: proc(c: ^Conn, token: ^Cancel_Token) -> bool {
	if token == nil { return true }
	link := new(Cancel_Link, runtime.heap_allocator())
	if link == nil { return false }
	link.token = token
	link.conn = c
	link.loop = nbio.current_thread_event_loop()
	link.refs = 1

	sync.mutex_lock(&token.mu)
	defer sync.mutex_unlock(&token.mu)
	if sync.atomic_load(&token.cancelled) != 0 {
		free(link, runtime.heap_allocator())
		return false
	}
	link.next = token.head
	if token.head != nil { token.head.prev = link }
	token.head = link
	c.cancel_link = link
	return true
}

// Unregisters a connection's link (on the event loop thread, before the connection is freed).
@(private)
cancel_unregister :: proc(link: ^Cancel_Link) {
	if link == nil { return }
	token := link.token
	sync.mutex_lock(&token.mu)
	if link.conn != nil {
		link.conn = nil
		if link.prev != nil {
			link.prev.next = link.next
		} else {
			token.head = link.next
		}
		if link.next != nil { link.next.prev = link.prev }
		link.prev, link.next = nil, nil
	}
	sync.mutex_unlock(&token.mu)
	cancel_link_unref(link)
}

@(private="file")
cancel_link_unref :: proc(link: ^Cancel_Link) {
	if sync.atomic_sub(&link.refs, 1) == 1 {
		free(link, runtime.heap_allocator())
	}
}

@(private="file")
cancel_wake :: proc(_: ^nbio.Operation, link: ^Cancel_Link) {
	c: ^Conn
	{
		sync.mutex_lock(&link.token.mu)
		c = link.conn
		sync.mutex_unlock(&link.token.mu)
	}
	if c != nil {
		cancel_active_conn(c)
	}
	cancel_link_unref(link)
}
