package server

import "base:runtime"

import "core:bufio"
import "core:c/libc"
import "core:log"
import "core:mem"
import "core:mem/virtual"
import "core:nbio"
import "core:net"
import "core:os"
import "core:slice"
import "core:strings"
import "core:sync"
import "core:thread"
import "core:time"

import http ".."


@(private)
Atomic :: struct($T: typeid) {
	raw: T,
}

@(private)
atomic_store :: #force_inline proc(a: ^Atomic($T), val: T) {
	sync.atomic_store(&a.raw, val)
}

@(private)
atomic_load :: #force_inline proc(a: ^Atomic($T)) -> T {
	return sync.atomic_load(&a.raw)
}

Server_Opts :: struct {
	// Whether the server should accept every request that sends a "Expect: 100-continue" header automatically.
	// The interim 100 response is sent when the handler starts reading the body.
	// Defaults to true.
	auto_expect_continue:    bool,
	// When this is true, any HEAD request is automatically redirected to the handler as a GET request.
	// The body is never sent for a HEAD request.
	// Defaults to true.
	redirect_head_to_get:    bool,
	// Limit the maximum number of bytes to read for the request line (first line of request containing the URI).
	// The HTTP spec does not specify any limits but in practice it is safer.
	// RFC 9112 3: It is RECOMMENDED that all HTTP senders and recipients support,
	// at a minimum, request-line lengths of 8000 octets.
	// defaults to 8000.
	limit_request_line:      int,
	// Limit the total size of the header section (and, separately, of the trailer section), in bytes,
	// including line endings.
	// The HTTP spec does not specify any limits but in practice it is safer.
	// defaults to 8000.
	limit_headers:           int,
	// Limit the number of header (and trailer) field lines, defaults to 100.
	limit_header_count:      int,
	// The maximum request body size the server will read, in bytes. A handler can ask for less
	// with the `max_length` argument of `body`, but never for more.
	// Bodies over the limit get a 413 and the connection is closed. Defaults to 8MiB.
	max_body_size:           int,
	// The thread count to use, defaults to your core count.
	thread_count:            int,
	// The maximum number of open connections, across all threads. When reached, the server stops
	// accepting (new connections wait in the kernel's backlog) until a connection closes.
	// 0 means no limit other than the operating system's.
	max_connections:         int,

	// Timeouts. A zero value means the default, a negative value disables the timeout.
	// They are checked periodically, so one fires up to a quarter of the shortest timeout late (at most a
	// second).
	//
	// How long a keep-alive connection may sit idle waiting for the next request. Defaults to 3 minutes.
	// When the server runs behind a reverse proxy that pools connections, keep this above the
	// proxy's idle timeout (Caddy: 2 minutes), so the proxy is the one closing idle connections.
	idle_timeout:            time.Duration,
	// How long the client may take to send a request head (request line + headers). Exceeding
	// it gets a 408 and the connection is closed. Defaults to 30 seconds.
	header_timeout:          time.Duration,
	// How long a body read may go without receiving any data. Defaults to 30 seconds.
	body_read_timeout:       time.Duration,
	// The slowest a body may arrive on average, in bytes per second, so a client can't hold a
	// connection by trickling a byte every few seconds. A body gets `body_read_timeout` of grace
	// at the start, and can bank at most that much ahead by sending faster. Time a handler spends
	// on a piece of a streamed body (see `body_stream`) doesn't count. Defaults to 500.
	body_min_rate:           int,
	// How long a response write may go without making any progress. Defaults to 30 seconds.
	write_timeout:           time.Duration,
	// How long a graceful shutdown waits for active requests before forcefully closing their
	// connections. Defaults to 30 seconds.
	shutdown_timeout:        time.Duration,
	// How long a handler may take to send a response (or start streaming/hijacking), measured from
	// when the handler is entered. When it expires the connection is closed and reclaimed.
	// 0 (default) disables the timeout, so long-lived streams are unaffected unless configured.
	handler_timeout:         time.Duration,

	// Number of reverse proxies in front of the server trusted to set `X-Forwarded-For`,
	// `X-Forwarded-Proto` and `X-Forwarded-Host` (see `request_client_ip`, `request_scheme`,
	// `request_host`). 0 (default) ignores those headers and uses the direct connection.
	trusted_proxies:         int,

	// Serve HTTPS: the certificate and key files, see `TLS_Opts`. Plain HTTP when nil.
	tls:                     Maybe(TLS_Opts),
}

Default_Server_Opts := Server_Opts {
	auto_expect_continue    = true,
	redirect_head_to_get    = true,
	limit_request_line      = 8000,
	limit_headers           = 8000,
	limit_header_count      = 100,
	max_body_size           = 8 * mem.Megabyte,
	idle_timeout            = 3 * time.Minute,
	header_timeout          = 30 * time.Second,
	body_read_timeout       = 30 * time.Second,
	body_min_rate           = 500,
	write_timeout           = 30 * time.Second,
	shutdown_timeout        = 30 * time.Second,
}

Server_State :: enum {
	Uninitialized,
	Idle,
	Listening,
	Serving,
	Running,
	Closing,
	Cleaning,
	Closed,
}

Server :: struct {
	opts:           Server_Opts,
	tcp_sock:       net.TCP_Socket,
	conn_allocator: mem.Allocator,
	handler:        Handler,

	threads:        []Server_Thread,
	// Once the server starts closing/shutdown this is set to true, all threads will check it
	// and start their thread local shutdown procedure.
	closing:        Atomic(bool),
	// Threads will decrement the wait group when they have fully closed/shutdown.
	// The main thread waits on this to clean up global data and return.
	threads_closed: sync.Wait_Group,
	// Open connections across all threads, used for `max_connections`.
	conn_count:     Atomic(int),
	// The listening socket was shut down (Linux, see `_server_thread_shutdown`).
	listener_shut:  Atomic(bool),
	// Guards the threads' `event_loop` against `server_shutdown` waking a loop that is going away.
	wake_mu:        sync.Mutex,
	tls:            Server_TLS,
}

// Most closed connections kept per thread for reuse by new connections.
@(private)
MAX_POOLED_CONNS :: 128

Server_Thread :: struct {
	server:       ^Server,
	thread:       ^thread.Thread,
	event_loop:   ^nbio.Event_Loop,
	conns:        map[net.TCP_Socket]^Connection,
	// Closed connections kept for reuse (arena + scanner buffer already set up).
	conn_pool:    [dynamic]^Connection,
	state:        Server_State,
	accept:       ^nbio.Operation,
	// A pending timer that re-arms accepting (back-off after errors, or waiting for room under
	// `max_connections`).
	accept_retry: ^nbio.Operation,

	// Updated every second with an updated date, this speeds up the server considerably
	// because it would otherwise need to call time.now() and format the date on each response.
	// Every thread has its own, so no synchronization is needed.
	date:         Server_Date,
	date_timer:   ^nbio.Operation,
	signal_timer: ^nbio.Operation,
	sweep_timer:  ^nbio.Operation,
	// Checks the TLS certificate files for changes (first thread only).
	tls_timer:    ^nbio.Operation,
}

@(private, disabled = ODIN_DISABLE_ASSERT)
assert_has_td :: #force_inline proc(loc := #caller_location) {
	assert(td != nil && td.state != .Uninitialized, "The thread you are calling from is not a server/handler thread", loc)
}

@(thread_local)
td: ^Server_Thread

Default_Endpoint := net.Endpoint {
	address = net.IP4_Any,
	port    = 8080,
}

listen :: proc(
	s: ^Server,
	endpoint: net.Endpoint = Default_Endpoint,
	opts: Server_Opts = Default_Server_Opts,
) -> (err: Listen_Error) {
	atomic_store(&s.closing, false)
	atomic_store(&s.listener_shut, false)
	s.opts = opts
	// Zero values mean "use the default", so a partially filled `Server_Opts{...}` stays safe.
	if s.opts.limit_request_line <= 0 { s.opts.limit_request_line = Default_Server_Opts.limit_request_line }
	if s.opts.limit_headers      <= 0 { s.opts.limit_headers      = Default_Server_Opts.limit_headers }
	if s.opts.limit_header_count <= 0 { s.opts.limit_header_count = Default_Server_Opts.limit_header_count }
	if s.opts.max_body_size      <= 0 { s.opts.max_body_size      = Default_Server_Opts.max_body_size }
	if s.opts.max_connections    <  0 { s.opts.max_connections    = 0 }
	if s.opts.idle_timeout       == 0 { s.opts.idle_timeout       = Default_Server_Opts.idle_timeout }
	if s.opts.header_timeout     == 0 { s.opts.header_timeout     = Default_Server_Opts.header_timeout }
	if s.opts.body_read_timeout  == 0 { s.opts.body_read_timeout  = Default_Server_Opts.body_read_timeout }
	if s.opts.body_min_rate      == 0 { s.opts.body_min_rate      = Default_Server_Opts.body_min_rate }
	if s.opts.write_timeout      == 0 { s.opts.write_timeout      = Default_Server_Opts.write_timeout }
	if s.opts.shutdown_timeout   == 0 { s.opts.shutdown_timeout   = Default_Server_Opts.shutdown_timeout }
	s.conn_allocator = context.allocator

	if tls_opts, has_tls := s.opts.tls.?; has_tls {
		server_tls_init(s, tls_opts) or_return
	}

	if acquire_err := nbio.acquire_thread_event_loop(); acquire_err != nil {
		// The enum holds raw OS error codes, most have no name, so log the number.
		when ODIN_OS == .Linux {
			if acquire_err == .Allocation_Failed {
				log.errorf("could not acquire event loop (ENOMEM): io_uring rings count against the locked-memory limit (`ulimit -l`)")
			} else {
				log.errorf("could not acquire event loop (os error %i): io_uring may be unavailable or blocked, e.g. by a container seccomp profile", i32(acquire_err))
			}
		} else {
			log.errorf("could not acquire event loop (os error %i)", i32(acquire_err))
		}
		server_tls_destroy(s)
		return net.Network_Error(net.Create_Socket_Error.Insufficient_Resources)
	}

	sock, listen_err := nbio.listen_tcp(endpoint)
	if listen_err != nil {
		nbio.release_thread_event_loop()
		server_tls_destroy(s)
		return listen_err
	}
	s.tcp_sock = sock
	return
}

serve :: proc(s: ^Server, h: Handler) -> (err: net.Network_Error) {
	orig_temp := context.temp_allocator
	defer context.temp_allocator = orig_temp

	if atomic_load(&s.closing) {
		// Never started (shut down before serving): release what `listen` acquired so it doesn't
		// leak or leave the socket open.
		net.shutdown(s.tcp_sock, .Both)
		net.close(s.tcp_sock)
		server_tls_destroy(s)
		nbio.release_thread_event_loop()
		return
	}
	s.handler = h

	if s.opts.thread_count <= 0 {
		s.opts.thread_count = os.get_processor_core_count()
	}

	thread_count := max(1, s.opts.thread_count)
	s.threads = make([]Server_Thread, thread_count, s.conn_allocator)
	sync.wait_group_add(&s.threads_closed, 1) // The main thread below.
	for &td in s.threads[1:] {
		// Add before starting: the thread may finish before this loop continues.
		sync.wait_group_add(&s.threads_closed, 1)
		td.thread = thread.create_and_start_with_poly_data2(s, &td, _server_thread_init, context)
		if td.thread == nil {
			log.error("could not create server thread")
			sync.wait_group_done(&s.threads_closed)
		}
	}

	_server_thread_init(s, &s.threads[0])

	sync.wait(&s.threads_closed)

	log.info("shutdown: done")

	net.shutdown(s.tcp_sock, .Both)
	net.close(s.tcp_sock)
	for t in s.threads[1:] {
		if t.thread != nil { thread.destroy(t.thread) }
	}
	delete(s.threads, s.conn_allocator)
	s.threads = nil
	server_tls_destroy(s)

	return nil
}

listen_and_serve :: proc(
	s: ^Server,
	h: Handler,
	endpoint: net.Endpoint = Default_Endpoint,
	opts: Server_Opts = Default_Server_Opts,
) -> (err: Listen_Error) {
	listen(s, endpoint, opts) or_return
	if serr := serve(s, h); serr != nil { return serr }
	return nil
}

_server_thread_init :: proc(s: ^Server, ttd: ^Server_Thread) {
	orig_temp := context.temp_allocator
	td = ttd
	td.server = s

	td.conns = make(map[net.TCP_Socket]^Connection)
	td.conn_pool.allocator = s.conn_allocator

	if nbio.current_thread_event_loop() == nil {
		if err := nbio.acquire_thread_event_loop(); err != nil {
			// Can't serve on this thread, the others carry on.
			when ODIN_OS == .Linux {
				if err == .Allocation_Failed {
					log.errorf("server thread could not acquire an event loop (ENOMEM): io_uring rings count against the locked-memory limit (`ulimit -l`)")
				} else {
					log.errorf("server thread could not acquire an event loop: %v", err)
				}
			} else {
				log.errorf("server thread could not acquire an event loop: %v", err)
			}
			delete(td.conns)
			context.temp_allocator = orig_temp
			if td != &s.threads[0] && orig_temp.procedure == runtime.default_temp_allocator_proc {
				runtime.default_temp_allocator_destroy(auto_cast orig_temp.data)
			}
			sync.wait_group_done(&s.threads_closed)
			return
		}
	}

	loop := nbio.current_thread_event_loop()
	{
		sync.guard(&s.wake_mu)
		td.event_loop = loop
	}
	response_mailbox_open(loop)

	// Start keeping track of and caching the date for the required date header.
	server_date_start(td)
	server_sweep_start(td)
	if s.tls.enabled && td == &s.threads[0] {
		server_tls_reload_start(td)
	}

	if td == &s.threads[0] && atomic_load(&on_interrupt_server) == s {
		_server_watch_interrupts(td)
	}

	log.debug("accepting connections")
	server_accept(td)

	log.debug("starting event loop")
	td.state = .Serving
	for td.state != .Closed {
		if atomic_load(&s.closing) {
			_server_thread_shutdown(s)
			break
		}

		err := nbio.tick()
		if err != nil {
			log.errorf("non-blocking io tick error: %v", err)
			_server_thread_shutdown(s)
			break
		}
	}

	log.debug("event loop end")

	// Callbacks replaced `context.temp_allocator` with a connection arena (which is already gone).
	// Restore this thread's allocator before destroying the thread's default temp allocator.
	context.temp_allocator = orig_temp
	if td != &s.threads[0] && orig_temp.procedure == runtime.default_temp_allocator_proc {
		runtime.default_temp_allocator_destroy(auto_cast orig_temp.data)
	}
	sync.wait_group_done(&s.threads_closed)
}

// The time between checks and closes of connections in a graceful shutdown.
@(private)
SHUTDOWN_INTERVAL :: time.Millisecond * 100

// Starts a graceful shutdown.
//
// 1. Stops 'serve' from accepting new connections.
// 2. Close and free non-active connections.
// 3. Repeat 2 every SHUTDOWN_INTERVAL until no more connections are open.
//    After `Server_Opts.shutdown_timeout`, active connections are shut down forcefully.
// 4. Close the main socket.
// 5. Signal 'serve' it can return.
//
// Safe to call from any thread.
server_shutdown :: proc(s: ^Server) {
	// A thread can see `closing` on its own and finish before it's woken here: it clears its
	// `event_loop` under the same lock before releasing the loop, so none is woken after it's gone.
	sync.guard(&s.wake_mu)
	atomic_store(&s.closing, true)
	for t in s.threads {
		if t.event_loop != nil {
			nbio.wake_up(t.event_loop)
		}
	}
}

_server_thread_shutdown :: proc(s: ^Server, loc := #caller_location) {
	assert_has_td(loc)

	td.state = .Closing
	defer delete(td.conns)

	when ODIN_OS == .Linux {
		// Not `nbio.remove`: with io_uring the kernel may have accepted a connection already, and a
		// cancelled accept drops it without a callback (the client would wait on a socket nobody
		// owns). Shutting the listening socket down makes pending accepts fail instead; one that
		// accepted in the meantime is closed in `on_accept`.
		if !sync.atomic_exchange(&s.listener_shut.raw, true) {
			net.shutdown(s.tcp_sock, .Both)
		}
	} else {
		// kqueue only accepts once the socket is readable: removing the operation loses nothing.
		nbio.remove(td.accept)
		td.accept = nil
	}
	nbio.remove(td.accept_retry); td.accept_retry = nil
	nbio.remove(td.date_timer);   td.date_timer   = nil
	nbio.remove(td.signal_timer); td.signal_timer = nil
	nbio.remove(td.sweep_timer);  td.sweep_timer  = nil
	nbio.remove(td.tls_timer);    td.tls_timer    = nil

	start  := time.tick_now()
	forced := false
	for len(td.conns) > 0 {
		force := s.opts.shutdown_timeout > 0 && time.tick_since(start) > s.opts.shutdown_timeout

		for sock, conn in td.conns {
			#partial switch conn.state {
			case .Active, .Will_Close:
				if conn.response_stream != nil {
					response_stream_on_shutdown(conn, force && !forced)
				} else if force && !forced {
					// Shutting the socket down makes the pending operations of the connection
					// fail, which runs the normal cleanup path.
					log.warnf("shutdown: forcefully closing active connection %i", sock)
					net.shutdown(sock, .Both)
				} else {
					log.debugf("shutdown: connection %i still active", sock)
				}
			case .Hijacked:
				hijacked_on_server_shutdown(conn, force && !forced)
			case .New, .Idle, .Pending:
				log.debugf("shutdown: closing connection %i", sock)
				// The connection waits for a request: shutting down the read side too ends that
				// read, which would otherwise wait for a keep-alive client that stays quiet (and
				// with it the event loop, which runs until no operation is pending). No response
				// is in flight, so close without waiting `Conn_Close_Delay`.
				net.shutdown(sock, .Both)
				connection_close(conn, immediate = true)
			case .Closing:
				log.debugf("shutdown: connection %i is closing", sock)
				// Don't wait for a lingering client.
				if conn.lingering { net.shutdown(sock, .Receive) }
			case .Closed:
				log.warn("closed connection in connections map, maybe a race or logic error")
			}
		}
		if force { forced = true }

		server_sweep_conns(td)

		// Give up on connections that don't finish even after being shut down: their handler never
		// responded and has no I/O pending.
		if forced && time.tick_since(start) > 2 * s.opts.shutdown_timeout + 2 * Conn_Close_Delay {
			abandoned := make([dynamic]net.TCP_Socket, 0, len(td.conns), context.allocator)
			pending := 0
			for sock, conn in td.conns {
				if connection_has_pending_io(conn) {
					// Closing a socket with an operation still in flight can make nbio act on a
					// recycled descriptor; leave it to the loop's final cleanup instead.
					pending += 1
					continue
				}
				append(&abandoned, sock)
			}
			log.warnf("shutdown: abandoning %i connections whose handlers never responded (%i still have pending I/O)", len(td.conns), pending)
			for sock in abandoned {
				conn := td.conns[sock]
				delete_key(&td.conns, sock)
				net.close(sock)
				connection_destroy_abandoned(conn)
			}
			delete(abandoned)
			break
		}

		if err := nbio.tick(SHUTDOWN_INTERVAL); err != nil {
			log.errorf("IO tick error during shutdown: %v", err)
			break
		}
	}

	td.state = .Cleaning

	// Free connections kept in the pool: they no longer count as open.
	for c in td.conn_pool {
		connection_destroy(c)
	}
	delete(td.conn_pool)
	td.conn_pool = nil

	// Before `nbio.run`: a drain queued until now runs in it, nothing is queued after.
	response_mailbox_close(td.event_loop)
	nbio.run()
	{
		sync.guard(&s.wake_mu)
		td.event_loop = nil
	}
	nbio.release_thread_event_loop()

	td.state = .Closed

	log.debug("shutdown: done")
}

@(private)
on_interrupt_server: Atomic(^Server)
@(private)
interrupt_count: Atomic(int)

// Registers SIGINT and SIGTERM handlers to shutdown the server gracefully. A second signal exits immediately.
//
// Call this before `serve`. Only one server can be registered.
server_shutdown_on_interrupt :: proc(s: ^Server) {
	atomic_store(&on_interrupt_server, s)

	// Only async-signal-safe things happen here: an atomic increment and _Exit. The server
	// notices the interrupt from a timer on its first thread.
	signal_handler :: proc "c" (_: i32) {
		if sync.atomic_add(&interrupt_count.raw, 1) >= 1 {
			libc._Exit(1)
		}
	}
	libc.signal(libc.SIGINT, signal_handler)
	libc.signal(libc.SIGTERM, signal_handler)
}

@(private)
_server_watch_interrupts :: proc(td: ^Server_Thread) {
	td.signal_timer = nbio.timeout_poly(25 * time.Millisecond, td, proc(_: ^nbio.Operation, td: ^Server_Thread) {
		td.signal_timer = nil
		if atomic_load(&interrupt_count) > 0 {
			log.info("interrupt received, shutting down")
			server_shutdown(td.server)
			return
		}
		_server_watch_interrupts(td)
	})
}

// Taken from Go's implementation,
// The maximum amount of bytes we will read (if handler did not)
// in order to get the connection ready for the next request.
@(private)
Max_Post_Handler_Discard_Bytes :: 256 << 10

// How long to wait before actually closing a connection.
// This is to make sure the client can fully receive the response.
@(private)
Conn_Close_Delay :: time.Millisecond * 500

// How long a closing connection reads and discards what the client still sends, see
// `connection_close`.
@(private)
Conn_Linger_Time :: 2 * time.Second

Connection_State :: enum {
	Pending, // Pending a client to attach.
	New, // Got client, waiting to service first request.
	Active, // Servicing request.
	Idle, // Waiting for next request.
	Hijacked, // Taken over by another protocol (see `response_hijack`).
	Will_Close, // Closing after the current response is sent.
	Closing, // Going to close, cleaning up.
	Closed, // Fully closed.
}

@(private)
connection_set_state :: proc(c: ^Connection, s: Connection_State) -> bool {
	if s < .Closing && c.state >= .Closing {
		return false
	}

	if s == .Closing && c.state == .Closed {
		return false
	}

	c.state = s
	return true
}

Connection :: struct {
	server:         ^Server,
	socket:         net.TCP_Socket,
	state:          Connection_State,
	scanner:        Scanner,
	temp_allocator: virtual.Arena,
	loop:           Loop,

	// The in-flight write, see `connection_send`.
	send_bufs:      [4][]byte,
	send_buf_count: int,
	send_done:      proc(c: ^Connection, ok: bool),
	// Response bytes accepted by the socket for the current request (for finish hooks).
	res_bytes_sent: int,

	// Deadlines of the pending read / write, zero for none. The thread's sweeper (`server_sweep`)
	// shuts the socket down once one passes, which fails the pending operation, and sets the
	// matching `_expired` flag so the failure is reported as a timeout.
	read_deadline:    time.Time,
	write_deadline:   time.Time,
	handler_deadline: time.Time,
	read_expired:     bool,
	write_expired:    bool,

	// TLS state, nil for plain HTTP (and once hijacked: the new owner has it).
	tls:            ^TLS_Conn,
	// The pending plain read, see `connection_recv`.
	recv_done:      Recv_Done,
	// Closing: reading and discarding until the client closes too, see `connection_close`.
	lingering:      bool,
	// State of a pending "100 Continue" write.
	continue_state:  rawptr,
	// Set once the connection is hijacked, see `response_hijack`.
	hijack:          ^Hijack_State,
	// Set while streaming a response incrementally, see `response_stream`.
	response_stream: ^Response_Stream,
}

// Loop/request cycle state.
@(private)
Loop :: struct {
	conn:              ^Connection,
	req:               Request,
	res:               Response,
	header_bytes_left: int,
	header_count:      int,
}

// Writes all of `bufs` to the connection, failing if no progress is made for `write_timeout`.
// Only one write can be in flight per connection. Plain TCP uses one vectored send for all buffers.
@(private="package")
connection_send :: proc(c: ^Connection, buf: []byte, done: proc(c: ^Connection, ok: bool)) {
	connection_send_bufs(c, {buf}, done)
}

@(private="package")
connection_send_bufs :: proc(c: ^Connection, bufs: [][]byte, done: proc(c: ^Connection, ok: bool)) {
	assert(c.send_done == nil && c.send_buf_count == 0, "a write is already in flight on this connection")

	count := 0
	for b in bufs {
		if len(b) == 0 { continue }
		assert(count < len(c.send_bufs), "too many buffers in connection_send_bufs")
		c.send_bufs[count] = b
		count += 1
	}
	if count == 0 {
		done(c, true)
		return
	}
	if c.tls != nil {
		tls_send_bufs(c, c.send_bufs[:count], done)
		return
	}

	c.send_buf_count = count
	c.send_done = done

	send :: proc(c: ^Connection) {
		wt := c.server.opts.write_timeout
		c.write_deadline = time.time_add(nbio.now(), wt) if wt > 0 else {}
		nbio.send_poly(c.socket, c.send_bufs[:c.send_buf_count], c, on_sent, all = false)
	}
	send(c)

	on_sent :: proc(op: ^nbio.Operation, c: ^Connection) {
		c.write_deadline = {}
		if op.send.err != nil || c.write_expired {
			if c.write_expired || op.send.err == net.TCP_Send_Error.Timeout {
				log.infof("write timed out on connection %i", c.socket)
			} else {
				log.debugf("could not send on connection %i: %v", c.socket, op.send.err)
			}
			done := c.send_done
			c.send_done = nil
			c.send_buf_count = 0
			done(c, false)
			return
		}

		sent := op.send.sent
		total := 0
		for i in 0 ..< c.send_buf_count { total += len(c.send_bufs[i]) }
		if sent <= 0 || sent > total {
			done := c.send_done
			c.send_done = nil
			c.send_buf_count = 0
			done(c, false)
			return
		}
		c.res_bytes_sent += sent

		remaining := sent
		out_i := 0
		for i in 0 ..< c.send_buf_count {
			b := c.send_bufs[i]
			if remaining >= len(b) {
				remaining -= len(b)
				continue
			}
			if remaining > 0 {
				b = b[remaining:]
				remaining = 0
			}
			c.send_bufs[out_i] = b
			out_i += 1
		}
		c.send_buf_count = out_i

		if c.send_buf_count > 0 {
			send(c)
			return
		}

		done := c.send_done
		c.send_done = nil
		done(c, true)
	}
}

@(private)
connection_close :: proc(c: ^Connection, immediate := false, loc := #caller_location) {
	assert_has_td(loc)

	if c.state >= .Closing {
		log.debugf("connection %i already closing/closed", c.socket)
		return
	}

	log.debugf("closing connection: %i", c.socket)

	c.state = .Closing

	// RFC 9112 9.6: close the write side first, then wait a little bit, allowing the client
	// to process the closing and receive any remaining data. With TLS, a close_notify goes first.
	if c.tls != nil {
		tls_close(c)
	} else {
		net.shutdown(c.socket, net.Shutdown_Manner.Send)
	}

	if immediate {
		if !tls_busy(c) && c.recv_done == nil && c.send_done == nil && c.send_buf_count == 0 {
			connection_finish_close(nil, c)
		} else {
			// Let the pending recv/TLS op observe the shutdown EOF on the next tick before closing the fd.
			nbio.timeout_poly(1 * time.Millisecond, c, connection_finish_close)
		}
		return
	}

	/*
	A lingering close (RFC 9112 9.6): read and discard what the client still sends until it closes
	too, for a while. Closing a socket with unread data makes the kernel reset the connection, and
	a reset can wipe out the response before the client read it: e.g. a 413 for an upload the client
	is still sending. Not while a read is pending (it's an idle connection then, nothing to wait
	for) or the server is shutting down.
	*/
	reading := c.recv_done != nil || (c.tls != nil && c.tls.reading)
	if !reading && !atomic_load(&c.server.closing) {
		if c.tls == nil && len(c.scanner.buf) == 0 {
			// A hijacked connection's scanner is gone: the same allocator as `scanner_init`.
			if c.scanner.buf.allocator.procedure == nil { c.scanner.buf.allocator = c.server.conn_allocator }
			resize(&c.scanner.buf, INIT_BUF_SIZE)
		}
		c.lingering = true
		connection_linger(c, time.time_add(nbio.now(), Conn_Linger_Time))
		return
	}

	nbio.timeout_poly(Conn_Close_Delay, c, connection_finish_close)
}

@(private)
connection_linger :: proc(c: ^Connection, until: time.Time) {
	left := time.diff(nbio.now(), until)
	if left <= 0 {
		connection_linger_done(c)
		return
	}
	if c.tls != nil {
		connection_linger_tls(c, until)
		return
	}
	nbio.recv_poly2(c.socket, {c.scanner.buf[:]}, c, until, proc(op: ^nbio.Operation, c: ^Connection, until: time.Time) {
		if op.recv.err != nil || op.recv.received == 0 {
			connection_linger_done(c)
			return
		}
		connection_linger(c, until)
	}, timeout = left)
}

// TLS-aware lingering close: drain ciphertext through the TLS session and discard the decrypted
// data, instead of reading raw plaintext bytes off a TLS connection.
@(private)
connection_linger_tls :: proc(c: ^Connection, until: time.Time) {
	left := time.diff(nbio.now(), until)
	t := c.tls
	if left <= 0 || t == nil || !c.lingering {
		connection_linger_done(c)
		return
	}
	nbio.recv_poly2(c.socket, {t.cin}, c, until, proc(op: ^nbio.Operation, c: ^Connection, until: time.Time) {
		t := c.tls
		if !c.lingering || t == nil { return }
		if op.recv.err != nil || op.recv.received <= 0 {
			connection_linger_done(c)
			return
		}
		http.tls_engine.feed(t.session, t.cin[:op.recv.received])
		discard: [4096]byte
		for {
			n, res := http.tls_engine.read(t.session, discard[:])
			if n > 0 { continue }
			if res == .Closed || res == .Failed {
				connection_linger_done(c)
				return
			}
			break
		}
		tls_flush(c)
		connection_linger_tls(c, until)
	}, timeout = left)
}

@(private="file")
connection_linger_done :: proc(c: ^Connection) {
	// Cleared before the socket is closed: from then on its descriptor can belong to another
	// connection, which the shutdown (that ends lingering, see `_server_thread_shutdown`) must not touch.
	c.lingering = false
	connection_finish_close(nil, c)
}

// Whether the connection has an nbio operation (or a close timer) that could still reference it.
@(private)
connection_has_pending_io :: proc(c: ^Connection) -> bool {
	if c.hijack != nil { return true }
	if c.recv_done != nil || c.send_done != nil || c.send_buf_count > 0 || c.lingering { return true }
	if c.continue_state != nil { return true }
	if c.response_stream != nil && c.response_stream._sending { return true }
	if t := c.tls; t != nil {
		if t.reading || t.writing || t.recv_done != nil || t.send_done != nil { return true }
	}
	if _, has_file := c.loop.res._file.?; has_file { return true }
	// Closing connections may have a close/timeout operation pending.
	if c.state >= .Closing { return true }
	return false
}

// Completely frees a connection and its resources (does not touch `server.conn_count`).
@(private)
connection_destroy :: proc(c: ^Connection) {
	server := c.server
	if c.hijack != nil {
		free(c.hijack, server.conn_allocator)
		c.hijack = nil
	}
	if s := c.response_stream; s != nil {
		delete(s._out)
		delete(s._inflight)
		delete(s._scratch)
		delete(s._trailers)
		c.response_stream = nil
	}
	if file, has_file := c.loop.res._file.?; has_file {
		nbio.close(file.handle)
		c.loop.res._file = nil
	}
	tls_conn_destroy(c)
	virtual.arena_destroy(&c.temp_allocator)
	scanner_destroy(&c.scanner)
	free(c, server.conn_allocator)
}

// Puts a closed connection back in the thread's pool, or frees it when the pool is full.
// The caller already removed it from `td.conns` and decremented `conn_count`.
@(private)
connection_recycle :: proc(c: ^Connection) {
	assert_has_td()
	server := c.server
	if len(td.conn_pool) >= MAX_POOLED_CONNS {
		connection_destroy(c)
		return
	}

	if c.hijack != nil {
		free(c.hijack, server.conn_allocator)
		c.hijack = nil
	}
	if s := c.response_stream; s != nil {
		delete(s._out)
		delete(s._inflight)
		delete(s._scratch)
		delete(s._trailers)
		c.response_stream = nil
	}
	if file, has_file := c.loop.res._file.?; has_file {
		nbio.close(file.handle)
		c.loop.res._file = nil
	}
	tls_conn_destroy(c)

	// Reset the per-request arena in place, keeping its chunk allocated.
	free_all(virtual.arena_allocator(&c.temp_allocator))

	if c.scanner.buf.allocator.procedure == nil {
		c.scanner.buf.allocator = server.conn_allocator
	}
	scanner_reset_for_pool(&c.scanner)

	arena := c.temp_allocator
	buf := c.scanner.buf
	c^ = {}
	c.server = server
	c.temp_allocator = arena
	scanner_init(&c.scanner, c, server.conn_allocator)
	c.scanner.buf = buf
	append(&td.conn_pool, c)
}

// Takes a connection from the pool or allocates and initializes a fresh one.
@(private)
connection_acquire :: proc(td: ^Server_Thread, server: ^Server) -> ^Connection {
	if len(td.conn_pool) > 0 {
		c := pop(&td.conn_pool)
		c.server = server
		c.scanner.connection = c
		return c
	}
	c := new(Connection, server.conn_allocator)
	if err := virtual.arena_init_growing(&c.temp_allocator); err != nil {
		log.errorf("could not allocate connection arena: %v", err)
		free(c, server.conn_allocator)
		return nil
	}
	c.server = server
	scanner_init(&c.scanner, c, server.conn_allocator)
	return c
}

// Frees a connection abandoned during shutdown; only called when no I/O is pending.
@(private)
connection_destroy_abandoned :: proc(c: ^Connection) {
	c.state = .Closed
	server := c.server
	connection_destroy(c)
	sync.atomic_sub(&server.conn_count.raw, 1)
}

// Closes the socket and frees the connection, once all pending I/O has completed.
@(private)
connection_finish_close :: proc(_: ^nbio.Operation, c: ^Connection) {
	if tls_busy(c) || c.recv_done != nil || c.send_done != nil || c.send_buf_count > 0 {
		// Make any pending I/O operation fail (e.g. an idle recv or a close_notify the client doesn't read), then retry.
		net.shutdown(c.socket, .Both)
		nbio.timeout_poly(5 * time.Millisecond, c, connection_finish_close)
		return
	}
	tls_conn_destroy(c)

	{
		nbio.close_poly(c.socket, c, proc(_: ^nbio.Operation, c: ^Connection) {
			log.debugf("closed connection: %i", c.socket)

			c.state = .Closed
			delete_key(&td.conns, c.socket)
			server := c.server
			connection_recycle(c)

			sync.atomic_sub(&server.conn_count.raw, 1)
			if td.accept == nil && td.accept_retry == nil && td.state == .Serving {
				server_accept(td)
			}
		})
	}
}

// Starts accepting a connection on the given server thread, unless the connection limit is reached,
// then it checks again shortly.
@(private)
server_accept :: proc(td: ^Server_Thread) {
	s := td.server
	if td.state > .Serving && td.state != .Uninitialized { return }
	if atomic_load(&s.closing) { return }

	if s.opts.max_connections > 0 && atomic_load(&s.conn_count) >= s.opts.max_connections {
		server_accept_retry(td, 50 * time.Millisecond)
		return
	}

	td.accept = nbio.accept_poly(s.tcp_sock, s, on_accept)
}

@(private)
server_accept_retry :: proc(td: ^Server_Thread, after: time.Duration) {
	if td.accept_retry != nil { return }
	td.accept_retry = nbio.timeout_poly(after, td, proc(_: ^nbio.Operation, td: ^Server_Thread) {
		td.accept_retry = nil
		server_accept(td)
	})
}

@(private)
on_accept :: proc(op: ^nbio.Operation, server: ^Server) {
	td.accept = nil

	if op.accept.err != nil {
		#partial switch op.accept.err {
		case .Aborted, .Interrupted, .Would_Block, .Timeout:
			// Transient, the client went away or we got interrupted.
			log.debugf("accept: %v, retrying", op.accept.err)
			server_accept(td)
		case .Insufficient_Resources:
			log.error("accept: out of resources (file descriptors?), trying again in a bit")
			server_accept_retry(td, 100 * time.Millisecond)
		case .Not_Listening, .Invalid_Argument, .Unsupported_Socket:
			// The listening socket is gone (shutdown) or unusable, nothing to retry.
			if !atomic_load(&server.closing) {
				log.errorf("accept: %v, this thread stops accepting connections", op.accept.err)
			}
		case:
			log.errorf("accept: %v, retrying in a second", op.accept.err)
			server_accept_retry(td, time.Second)
		}
		return
	}

	if atomic_load(&server.closing) {
		// Accepted while the server shuts down: the client gets a closed connection, not a hang.
		net.close(op.accept.client)
		return
	}

	sync.atomic_add(&server.conn_count.raw, 1)

	// Accept next connection.
	server_accept(td)

	// Responses are written in as few sends as possible already; without this, a heading and body
	// sent separately (files, 100-continue) hit Nagle + delayed ACK stalls of ~40ms.
	net.set_option(op.accept.client, .TCP_Nodelay, true)

	c := connection_acquire(td, server)
	if c == nil {
		net.close(op.accept.client)
		sync.atomic_sub(&server.conn_count.raw, 1)
		return
	}
	c.state = .New
	c.socket = op.accept.client
	c.loop.req.client = op.accept.client_endpoint

	if server.tls.enabled {
		c.tls = tls_conn_new(c)
		if c.tls == nil {
			log.errorf("TLS: could not set up connection %i: %s", c.socket, http.tls_engine.error_string())
			net.close(c.socket)
			connection_destroy(c)
			sync.atomic_sub(&server.conn_count.raw, 1)
			return
		}
	}

	td.conns[c.socket] = c

	log.debugf("new connection with thread, got %d conns", len(td.conns))
	conn_handle_reqs(c)
}

@(private)
conn_handle_reqs :: proc(c: ^Connection) {
	context.temp_allocator = virtual.arena_allocator(&c.temp_allocator)
	conn_handle_req(c, context.temp_allocator)
}

@(private)
conn_handle_req :: proc(c: ^Connection, allocator := context.temp_allocator) {
	// Rejects the request with the given status and closes the connection after responding.
	reject :: proc(l: ^Loop, status: http.Status) {
		http.headers_set_close(&l.res.headers)
		l.req._close_after = true
		l.res.status = status
		respond(&l.res)
	}

	on_rline1 :: proc(loop: rawptr, token: string, err: bufio.Scanner_Error) {
		l := cast(^Loop)loop

		if !connection_set_state(l.conn, .Active) { return }

		if err != nil {
			if l.conn.scanner.timed_out {
				// Nothing received: an idle connection timing out, close quietly. Part of a request
				// received: tell the client.
				if l.conn.scanner.end > l.conn.scanner.start {
					log.info("request-line timed out")
					l.req.line = http.Requestline{version = {1, 1}}
					l.req.version = {1, 1}
					l.req.method = .Get
					reject(l, .Request_Timeout)
					return
				}
				log.debug("idle connection timed out")
			} else if err == .EOF {
				log.debugf("client disconnected (EOF)")
			} else if l.conn.tls != nil && l.conn.tls.failed {
				// Not TLS (plain HTTP on the HTTPS port, a scanner) or a client that hung up mid-handshake.
				log.debug("TLS failed, closing")
			} else if err == .Too_Long {
				log.info("request-line too long")
				l.req.line = http.Requestline{version = {1, 1}}
				l.req.version = {1, 1}
				l.req.method = .Get
				reject(l, .URI_Too_Long)
				return
			} else {
				log.warnf("request scanner error: %v", err)
			}

			clean_request_loop(l.conn, close = true)
			return
		}

		// In the interest of robustness, a server that is expecting to receive
		// and parse a request-line SHOULD ignore at least one empty line (CRLF)
		// received prior to the request-line.
		if len(token) == 0 {
			log.debug("first request line empty, skipping in interest of robustness")
			// The skipped CRLF must not reset the head timeout back to the idle timeout.
			opts := l.conn.server.opts
			l.conn.scanner.deadline = time.time_add(nbio.now(), opts.header_timeout) if opts.header_timeout > 0 else {}
			scanner_scan(&l.conn.scanner, loop, on_rline2)
			return
		}

		// The rest of the request head has to arrive within `header_timeout` from now.
		opts := l.conn.server.opts
		l.conn.scanner.deadline = time.time_add(nbio.now(), opts.header_timeout) if opts.header_timeout > 0 else {}

		on_rline2(loop, token, err)
	}

	on_rline2 :: proc(loop: rawptr, token: string, err: bufio.Scanner_Error) {
		l := cast(^Loop)loop

		if err != nil {
			log.warnf("request scanning error: %v", err)
			if err == .Too_Long {
				// We can't know the version of a request we couldn't read, so answer as 1.1.
				l.req.line = http.Requestline{version = {1, 1}}
				l.req.version = {1, 1}
				l.req.method = .Get
				reject(l, .URI_Too_Long)
				return
			}
			clean_request_loop(l.conn, close = true)
			return
		}

		rline, rerr := http.requestline_parse(token, context.temp_allocator)
		switch rerr {
		case .None:
			l.req.line = rline
			l.req.method = rline.method
			l.req.version = rline.version
			l.req.is_head = rline.method == .Head
		case .Method_Not_Implemented:
			log.infof("request-line %q invalid method", token)
			l.req.line = http.Requestline{version = {1, 1}}
			l.req.version = {1, 1}
			l.req.method = .Get
			reject(l, .Not_Implemented)
			return
		case .Invalid_Version_Format, .Not_Enough_Fields, .Invalid_Method, .Invalid_Target:
			log.infof("request-line %q invalid: %s", token, rerr)
			l.req.line = http.Requestline{version = {1, 1}}
			l.req.version = {1, 1}
			l.req.method = .Get
			reject(l, .Bad_Request)
			return
		}

		// RFC 9112 2.3: a 1.x message with a higher minor version is processed as the highest
		// minor version we support. Other major versions are not supported.
		if rline.version.major != 1 {
			log.infof("request http version not supported %v", rline.version)
			l.req.line = http.Requestline{version = {1, 1}}
			l.req.version = {1, 1}
			l.req.method = .Get
			reject(l, .HTTP_Version_Not_Supported)
			return
		}
		if rline.version.minor > 1 {
			l.req.line.version.minor = 1
			l.req.version.minor = 1
		}

		// RFC 9112 3.2: origin-form ("/path?query") is what clients send to servers; absolute-form
		// ("http://host/path") must be accepted too; asterisk-form only for OPTIONS; authority-form
		// ("host:port") only for CONNECT. Anything else, or a fragment, is a bad request.
		target := rline.target.(string)
		target_ok: bool
		is_absolute := false
		switch {
		case strings.index_byte(target, '#') >= 0: target_ok = false
		case rline.method == .Connect:             target_ok = is_valid_authority_port(target)
		case target[0] == '/':                     target_ok = true
		case target == "*":                        target_ok = rline.method == .Options
		case:
			scheme_end := strings.index(target, "://")
			target_ok = scheme_end > 0 && (http.ascii_equal_fold(target[:scheme_end], "http") || http.ascii_equal_fold(target[:scheme_end], "https"))
			is_absolute = target_ok
		}
		if !target_ok {
			log.infof("request-target %q invalid for %v", target, rline.method)
			reject(l, .Bad_Request)
			return
		}

		l.req.url = http.url_parse(target)
		if is_absolute && !is_valid_host_header(l.req.url.host) {
			log.infof("absolute request-target %q has invalid authority %q", target, l.req.url.host)
			reject(l, .Bad_Request)
			return
		}
		if len(l.req.url.path) == 0 && target != "*" && rline.method != .Connect {
			// "http://host" without a path means "/".
			l.req.url.path = "/"
		}

		l.header_bytes_left = l.conn.server.opts.limit_headers
		l.header_count      = 0
		l.conn.scanner.max_token_size = l.header_bytes_left
		scanner_scan(&l.conn.scanner, loop, on_header_line)
	}

	on_header_line :: proc(loop: rawptr, token: string, err: bufio.Scanner_Error) {
		l := cast(^Loop)loop

		if err != nil {
			if l.conn.scanner.timed_out {
				log.info("request headers timed out")
				reject(l, .Request_Timeout)
				return
			}
			log.infof("request scanning error: %v", err)
			if err == .Too_Long {
				reject(l, .Request_Header_Fields_Too_Large)
				return
			}
			clean_request_loop(l.conn, close = true)
			return
		}

		// The first empty line denotes the end of the headers section.
		if len(token) == 0 {
			on_headers_end(l)
			return
		}

		// Account for the line ending too, so the limit is on bytes received.
		l.header_bytes_left -= len(token) + 2
		l.header_count      += 1
		if l.header_bytes_left < 0 || l.header_count > l.conn.server.opts.limit_header_count {
			log.warn("request headers too large")
			reject(l, .Request_Header_Fields_Too_Large)
			return
		}

		if _, ok := http.header_parse(&l.req.headers, token); !ok {
			log.infof("header-line %q is invalid", token)
			reject(l, .Bad_Request)
			return
		}

		l.conn.scanner.max_token_size = max(l.header_bytes_left, 1)
		scanner_scan(&l.conn.scanner, loop, on_header_line)
	}

	on_headers_end :: proc(l: ^Loop) {
		if status, ok := request_prepare(&l.req, l.conn.server.opts); !ok {
			log.infof("request rejected: %v", status)
			reject(l, status)
			return
		}

		l.req.headers.readonly = true

		l.conn.scanner.max_token_size = bufio.DEFAULT_MAX_SCAN_TOKEN_SIZE

		// Body reads are bound by a per-read timeout instead of a deadline, so large uploads
		// work as long as data keeps flowing.
		l.conn.scanner.deadline     = {}
		l.conn.scanner.read_timeout = l.conn.server.opts.body_read_timeout

		rline := &l.req.line
		// An options request with the "*" is a no-op/ping request to
		// check for server capabilities and should not be sent to handlers.
		if rline.method == .Options && rline.target.(string) == "*" {
			l.res.status = .OK
			respond(&l.res)
		} else {
			// Give the handler this request as a GET, since the HTTP spec
			// says a HEAD is identical to a GET but just without writing the body,
			// handlers shouldn't have to worry about it.
			l.req.is_head = rline.method == .Head
			if l.req.is_head && l.conn.server.opts.redirect_head_to_get {
				rline.method = .Get
				l.req.method = .Get
			}

			if timeout := l.conn.server.opts.handler_timeout; timeout > 0 {
				l.conn.handler_deadline = time.time_add(nbio.now(), timeout)
			}
			l.conn.server.handler.handle(&l.conn.server.handler, &l.req, &l.res)
		}
	}

	c.loop.conn = c
	c.loop.res._conn = c
	c.loop.req._scanner = &c.scanner
	request_init(&c.loop.req, allocator)
	c.loop.req.tls = c.tls != nil
	response_init(&c.loop.res, allocator)
	c.loop.res._id = response_next_id()

	// A fresh connection has `header_timeout` to send its first request, a keep-alive connection
	// may wait `idle_timeout` for the next one.
	wait := c.server.opts.idle_timeout if c.state == .Idle else c.server.opts.header_timeout
	c.scanner.deadline = time.time_add(nbio.now(), wait) if wait > 0 else {}

	c.scanner.max_token_size = c.server.opts.limit_request_line
	scanner_scan(&c.scanner, &c.loop, on_rline1)
}

/*
Timeouts are deadlines on the connection (`read_deadline`, `write_deadline`), checked by a timer per
thread, instead of a timeout on every read and write: those cost an extra timer operation per I/O
(io_uring: a linked timeout and its completion), measured at 10-25% of the throughput of small
requests.

A deadline fires up to `sweep_interval` late: a quarter of the shortest configured timeout, at most
a second.
*/
@(private)
server_sweep_start :: proc(td: ^Server_Thread) {
	td.sweep_timer = nbio.timeout_poly(sweep_interval(td.server.opts), td, proc(_: ^nbio.Operation, td: ^Server_Thread) {
		td.sweep_timer = nil
		if td.state != .Serving { return }
		server_sweep_conns(td)
		server_sweep_start(td)
	})
}

@(private)
sweep_interval :: proc(opts: Server_Opts) -> time.Duration {
	interval := time.Second
	for t in ([]time.Duration{opts.idle_timeout, opts.header_timeout, opts.body_read_timeout, opts.write_timeout, opts.handler_timeout}) {
		if t > 0 { interval = min(interval, t / 4) }
	}
	return max(interval, 5 * time.Millisecond)
}

// Shuts down the sockets of connections whose pending read or write is past its deadline.
@(private)
server_sweep_conns :: proc(td: ^Server_Thread) {
	now := nbio.now()
	for sock, c in td.conns {
		if c.state == .Hijacked || c.state >= .Closing { continue }

		if c.write_deadline != {} && time.diff(now, c.write_deadline) <= 0 {
			c.write_deadline = {}
			c.write_expired  = true
			// Nothing more can be written (or read) usefully.
			net.shutdown(sock, .Both)
		}
		if c.read_deadline != {} && time.diff(now, c.read_deadline) <= 0 {
			c.read_deadline = {}
			c.read_expired  = true
			// Only the read side, so a 408 can still be sent.
			net.shutdown(sock, .Receive)
		}
		if c.state == .Active && c.handler_deadline != {} && time.diff(now, c.handler_deadline) <= 0 {
			c.handler_deadline = {}
			if !c.loop.res.sent {
				log.warnf("handler timed out on connection %i", sock)
				// Fail any pending I/O and let the normal close path reclaim the connection.
				net.shutdown(sock, .Both)
				connection_close(c)
			}
		}
	}
}

// A buffer that will contain the date header for the current second.
@(private)
SERVER_DATE_LENGTH :: len("Fri, 05 Feb 2023 09:01:10 GMT")

@(private)
Server_Date :: struct {
	buf: [SERVER_DATE_LENGTH]byte,
}

@(private)
server_date_start :: proc(td: ^Server_Thread) {
	server_date_update(nil, td)
}

// Updates the time and schedules itself for after a second.
@(private)
server_date_update :: proc(_: ^nbio.Operation, td: ^Server_Thread) {
	td.date_timer = nil
	if atomic_load(&td.server.closing) { return }

	td.date_timer = nbio.timeout_poly(time.Second, td, server_date_update)

	b: strings.Builder
	b.buf = slice.into_dynamic(td.date.buf[:])
	http.date_write(strings.to_writer(&b), time.now())
}

// The cached date of the calling server thread.
@(private)
server_date :: proc(_: ^Server) -> string {
	assert_has_td()
	return string(td.date.buf[:])
}


/*
A handler for the plain HTTP port that sends every request to the same URL over HTTPS, with a 308
(the method and body are kept). `https_port` is the port the HTTPS server listens on as seen by
clients (left out of the URL when it's 443).
*/
redirect_to_https :: proc(https_port := 443) -> Handler {
	return Handler{
		user_data = rawptr(uintptr(https_port)),
		handle = proc(h: ^Handler, req: ^Request, res: ^Response) {
			port := int(uintptr(h.user_data))
			host := request_host(req)
			// The host without its port, an IPv6 literal with its brackets.
			if len(host) > 0 && host[0] == '[' {
				if end := strings.index_byte(host, ']'); end > 0 { host = host[:end + 1] } else { host = "" }
			} else if colon := strings.last_index_byte(host, ':'); colon >= 0 {
				host = host[:colon]
			}
			if !is_host_name(host) {
				respond(res, http.Status.Bad_Request)
				return
			}

			b := strings.builder_make(context.temp_allocator)
			strings.write_string(&b, "https://")
			strings.write_string(&b, host)
			if port != 443 {
				strings.write_byte(&b, ':')
				strings.write_int(&b, port)
			}
			target := req.url.path
			if target == "" || target[0] != '/' { target = "/" }
			strings.write_string(&b, target)
			if req.url.query != "" {
				strings.write_byte(&b, '?')
				strings.write_string(&b, req.url.query)
			}
			http.headers_set(&res.headers, "location", strings.to_string(b))
			respond(res, http.Status.Permanent_Redirect)
		},
	}
}

// Validates a Host header value or URI authority (`host` or `host:port`, no userinfo/path/spaces).
@(private="package")
is_valid_host_header :: proc(s: string) -> bool {
	if len(s) == 0 { return false }
	host := s
	port := ""
	if s[0] == '[' {
		close := strings.index_byte(s, ']')
		if close <= 1 { return false }
		host = s[:close + 1]
		rest := s[close + 1:]
		if len(rest) > 0 {
			if rest[0] != ':' || len(rest) == 1 { return false }
			port = rest[1:]
		}
	} else if colon := strings.index_byte(s, ':'); colon >= 0 {
		host = s[:colon]
		port = s[colon + 1:]
		if len(port) == 0 { return false }
	}
	if !is_host_name(host) { return false }
	if len(port) > 0 {
		if len(port) > 5 { return false }
		p := 0
		for i in 0 ..< len(port) {
			c := port[i]
			if c < '0' || c > '9' { return false }
			p = p * 10 + int(c - '0')
		}
		if p <= 0 || p > 65535 { return false }
	}
	return true
}

// Validates RFC 9110 authority-form (`host:port`) required by CONNECT.
@(private="package")
is_valid_authority_port :: proc(s: string) -> bool {
	if !is_valid_host_header(s) { return false }
	if s[0] == '[' {
		close := strings.index_byte(s, ']')
		return close > 1 && close + 2 <= len(s) && s[close + 1] == ':'
	}
	return strings.index_byte(s, ':') > 0
}

// Letters, digits, '-', '.', or an IPv6 literal in brackets.
@(private)
is_host_name :: proc(s: string) -> bool {
	if len(s) == 0 { return false }
	if s[0] == '[' {
		if len(s) < 3 || s[len(s) - 1] != ']' { return false }
		_, ok := net.parse_ip6_address(s[1:len(s) - 1])
		return ok
	}
	for i in 0 ..< len(s) {
		switch s[i] {
		case 'a' ..= 'z', 'A' ..= 'Z', '0' ..= '9', '-', '.':
		case:
			return false
		}
	}
	return true
}
