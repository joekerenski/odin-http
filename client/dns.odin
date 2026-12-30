#+private
package client

import "base:runtime"

import "core:nbio"
import "core:net"
import "core:sync"
import "core:thread"
import "core:time"

/*
Blocking `net.resolve` runs on a small, lazily-started pool of Odin threads instead of on the
nbio event loop thread that owns the connection. The result is posted back to the requesting loop
with `nbio.timeout_poly`. A timeout timer runs on the loop: if it expires first the request
completes with `.Timeout` and the late worker result is discarded. The request is reference
counted between the timer and the worker completion, and freed only when both are done.
*/

@(private="file")
DNS_WORKER_COUNT :: 2

@(private)
DNS_Result :: struct {
	ep4: net.Endpoint,
	ep6: net.Endpoint,
	err: Error,
}

@(private)
DNS_Callback :: #type proc(user_data: rawptr, res: DNS_Result)

@(private="file")
DNS_PENDING :: i32(0)
@(private="file")
DNS_READY :: i32(1)
@(private="file")
DNS_TIMED_OUT :: i32(2)
@(private="file")
DNS_CANCELLED :: i32(3)

@(private)
DNS_Request :: struct {
	next:        ^DNS_Request,
	host:        string,
	loop:        ^nbio.Event_Loop,
	user_data:   rawptr,
	cb:          DNS_Callback,
	timer:       ^nbio.Operation,
	refs:        int,
	state:       i32,
	ep4:         net.Endpoint,
	ep6:         net.Endpoint,
	resolve_err: Error,
}

@(private="file")
dns_pool: struct {
	once: sync.Once,
	mu:   sync.Mutex,
	sema: sync.Sema,
	head: ^DNS_Request,
	tail: ^DNS_Request,
	ok:   bool,
}

@(private="file")
dns_clone_heap :: proc(s: string) -> string {
	b := make([]byte, len(s), runtime.heap_allocator())
	copy(b, s)
	return string(b)
}

@(private="file")
dns_release :: proc(req: ^DNS_Request) {
	if sync.atomic_sub(&req.refs, 1) == 1 {
		delete(req.host, runtime.heap_allocator())
		free(req, runtime.heap_allocator())
	}
}

@(private="file")
dns_noop_cb :: proc(_: ^nbio.Operation) {}

@(private="file")
dns_posted :: proc(_: ^nbio.Operation, req: ^DNS_Request) {
	state := sync.atomic_load(&req.state)
	if state == DNS_TIMED_OUT {
		// The timer already completed the request; discard the late result.
		dns_release(req)
		return
	}
	if state == DNS_CANCELLED {
		// The request was cancelled; detach the timer and drop both references without a callback.
		if timer := req.timer; timer != nil {
			req.timer = nil
			timer.cb = dns_noop_cb
			timer.user_data = {}
			dns_release(req) // the timer's reference
		}
		dns_release(req) // the worker's reference
		return
	}

	res := DNS_Result{ep4 = req.ep4, ep6 = req.ep6, err = req.resolve_err}
	if timer := req.timer; timer != nil {
		// The timer is still pending: detach it so it won't touch `req` when it fires.
		req.timer = nil
		timer.cb = dns_noop_cb
		timer.user_data = {}
		dns_release(req) // the timer's reference
	}
	cb, user_data := req.cb, req.user_data
	dns_release(req) // the worker's reference (may free `req`)
	cb(user_data, res)
}

@(private="file")
dns_timer_fired :: proc(_: ^nbio.Operation, req: ^DNS_Request) {
	if _, timed_out := sync.atomic_compare_exchange_strong(&req.state, DNS_PENDING, DNS_TIMED_OUT); timed_out {
		cb, user_data := req.cb, req.user_data
		req.timer = nil
		dns_release(req) // the timer's reference
		cb(user_data, DNS_Result{err = .Timeout})
	} else {
		// The worker already won and will post the result; just drop the timer's reference.
		req.timer = nil
		dns_release(req)
	}
}

@(private="file")
dns_worker :: proc(_: ^thread.Thread) {
	context.allocator = runtime.heap_allocator()
	for {
		sync.sema_wait(&dns_pool.sema)

		req: ^DNS_Request
		{
			sync.guard(&dns_pool.mu)
			req = dns_pool.head
			if req == nil { continue }
			dns_pool.head = req.next
			if dns_pool.head == nil { dns_pool.tail = nil }
			req.next = nil
		}

		ep4, ep6, rerr := net.resolve(req.host)
		req.ep4 = ep4
		req.ep6 = ep6
		req.resolve_err = .Resolve_Failed if rerr != nil || (ep4 == {} && ep6 == {}) else .None
		free_all(context.temp_allocator)

		if _, won := sync.atomic_compare_exchange_strong(&req.state, DNS_PENDING, DNS_READY); !won {
			// The timer already timed out the request.
			dns_release(req)
			continue
		}
		nbio.timeout_poly(0, req, dns_posted, l = req.loop)
	}
}

@(private="file")
dns_pool_start :: proc() -> bool {
	sync.once_do(&dns_pool.once, proc() {
		context.allocator = runtime.heap_allocator()
		started := 0
		for _ in 0 ..< DNS_WORKER_COUNT {
			t := thread.create(dns_worker)
			if t == nil { continue }
			t.init_context = runtime.default_context()
			thread.start(t)
			started += 1
		}
		dns_pool.ok = started > 0
	})
	return dns_pool.ok
}

/*
Starts resolving `host` on the resolver pool. On completion (or timeout) exactly one callback is
invoked on `loop`'s thread. Returns the pending request and true, or nil and false if the resolver
pool could not be started. The request can be cancelled on `loop`'s thread with `dns_cancel`.
*/
@(private)
dns_resolve :: proc(host: string, loop: ^nbio.Event_Loop, user_data: rawptr, timeout: time.Duration, cb: DNS_Callback) -> (req: ^DNS_Request, ok: bool) {
	if !dns_pool_start() { return nil, false }
	req = new(DNS_Request, runtime.heap_allocator())
	if req == nil { return nil, false }
	req.host = dns_clone_heap(host)
	req.loop = loop
	req.user_data = user_data
	req.cb = cb
	req.refs = 2
	req.state = DNS_PENDING

	wait := timeout
	if wait < time.Millisecond { wait = time.Millisecond }
	req.timer = nbio.timeout_poly(wait, req, dns_timer_fired, l = loop)

	sync.mutex_lock(&dns_pool.mu)
	if dns_pool.tail == nil {
		dns_pool.head = req
		dns_pool.tail = req
	} else {
		dns_pool.tail.next = req
		dns_pool.tail = req
	}
	sync.mutex_unlock(&dns_pool.mu)
	sync.sema_post(&dns_pool.sema)
	return req, true
}

/*
Cancels a pending resolution. Called on the request's loop thread: the callback will not be invoked
and the request is freed once the worker/timer finish. A late result is discarded.
*/
@(private)
dns_cancel :: proc(req: ^DNS_Request) {
	if req == nil { return }
	for {
		state := sync.atomic_load(&req.state)
		if state != DNS_PENDING && state != DNS_READY { return }
		if _, won := sync.atomic_compare_exchange_strong(&req.state, state, DNS_CANCELLED); won { return }
	}
}
