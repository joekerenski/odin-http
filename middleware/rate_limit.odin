package middleware

import "base:runtime"

import "core:net"
import "core:strconv"
import "core:sync"
import "core:time"

import http ".."
import server "../server"

// Shards spread the lock/hit-table across worker threads; the shard key is a hash of the client
// address (IPv4 address, or IPv6 /64 prefix).
RATE_LIMIT_SHARDS :: 16

Rate_Limit_On_Limit :: struct {
	user_data: rawptr,
	on_limit:  proc(req: ^server.Request, res: ^server.Response, user_data: rawptr),
}

// Convenience method to create a Rate_Limit_On_Limit that writes the given message.
rate_limit_message :: proc(message: ^string) -> Rate_Limit_On_Limit {
	return Rate_Limit_On_Limit{
		user_data = message,
		on_limit  = proc(_: ^server.Request, res: ^server.Response, user_data: rawptr) {
			message := (^string)(user_data)
			server.body_set(res, message^)
			server.respond(res)
		},
	}
}

Rate_Limit_Opts :: struct {
	window:      time.Duration,
	// Requests allowed per client per window.
	max:         int,

	// Optional handler to call when a request is being rate-limited, allows you to customize the response.
	on_limit:    Maybe(Rate_Limit_On_Limit),

	// The most clients tracked per window, defaults to 100_000. Once full, requests from clients that
	// aren't tracked yet are limited (fail closed) until the window ends, so the table can't be used
	// to exhaust memory.
	max_clients: int,

	// How many reverse proxies, that each append to X-Forwarded-For, are in front of the server.
	// 0 (default) uses the TCP peer address. With 1 (e.g. Caddy), the right-most X-Forwarded-For entry
	// is used, which the proxy set to the address it saw. Only set this when clients can't reach the
	// server directly, otherwise they can pick their own key.
	trusted_proxies: int,
}

Default_Rate_Limit_Opts :: Rate_Limit_Opts{
	window = time.Minute,
	max    = 60,
}

Rate_Limit_Shard :: struct {
	mu:         sync.Mutex,
	hits:       map[net.Address]int,
	next_sweep: time.Time,
}

Rate_Limit_Data :: struct {
	opts:         Rate_Limit_Opts,
	allocator:    runtime.Allocator,
	// Effective limit, after applying the default when `opts.max_clients` is zero.
	max_clients:  int,
	shards:       [RATE_LIMIT_SHARDS]Rate_Limit_Shard,
	client_count: int,
	initialized:  bool,
}

rate_limit_destroy :: proc(data: ^Rate_Limit_Data) {
	if data == nil { return }
	for i in 0 ..< RATE_LIMIT_SHARDS {
		shard := &data.shards[i]
		sync.guard(&shard.mu)
		if shard.hits != nil {
			delete(shard.hits)
			shard.hits = nil
		}
		shard.next_sweep = {}
	}
	data.client_count = 0
	data.initialized = false
}

// Returns the `n`-th comma-separated entry from the right, or false if there aren't that many.
@(private="file")
xff_entry_from_right :: proc(xff: string, n: int) -> (entry: string, found: bool) {
	end := len(xff)
	commas := 0
	for i := len(xff) - 1; i >= 0; i -= 1 {
		if xff[i] != ',' { continue }
		if commas + 1 == n {
			return xff[i + 1:end], true
		}
		commas += 1
		end = i
	}
	if commas + 1 == n {
		return xff[:end], true
	}
	return "", false
}

// The address a request is attributed to: the TCP peer, or with `trusted_proxies > 0` the matching
// X-Forwarded-For entry (falling back to the peer when the header is missing or malformed).
// IPv6 addresses are reduced to their /64 prefix, a single client typically controls a whole /64.
request_client_key :: proc(req: ^server.Request, trusted_proxies: int) -> net.Address {
	addr := req.client.address

	if trusted_proxies > 0 {
		if xff, has := http.headers_get(req.headers, "x-forwarded-for"); has {
			// The proxies each appended one entry, the one we want is `trusted_proxies` from the right.
			// Scan backwards instead of splitting, and parse without allocating.
			entry, found := xff_entry_from_right(xff, trusted_proxies)
			if found {
				if parsed := net.parse_address(http.trim_ows(entry)); parsed != nil {
					addr = parsed
				}
			}
		}
	}

	if ip6, is_ip6 := addr.(net.IP6_Address); is_ip6 {
		for i in 4 ..< 8 { ip6[i] = 0 }
		addr = ip6
	}
	return addr
}

@(private="file")
client_key_hash :: proc(addr: net.Address) -> u32 {
	h: u32 = 2166136261
	hash_byte :: proc(h: u32, b: byte) -> u32 {
		return (h ~ u32(b)) * 16777619
	}
	if ip4, ok := addr.(net.IP4_Address); ok {
		for b in ip4 { h = hash_byte(h, b) }
	} else if ip6, ok6 := addr.(net.IP6_Address); ok6 {
		for v in ip6 {
			v16 := u16(v)
			h = hash_byte(h, byte(v16 & 0xff))
			h = hash_byte(h, byte(v16 >> 8))
		}
	}
	return h
}

// Fixed-window, per-client rate limit, sharded across `RATE_LIMIT_SHARDS` independent tables.
// `opts` is copied (never mutated), and re-initializing `data` releases the previous state.
rate_limit :: proc(data: ^Rate_Limit_Data, next: ^server.Handler, opts: ^Rate_Limit_Opts = nil, allocator := context.allocator) -> server.Handler {
	assert(next != nil)

	rate_limit_destroy(data)

	if opts != nil {
		data.opts = opts^
	} else {
		data.opts = Default_Rate_Limit_Opts
	}
	if data.opts.window <= 0 { data.opts.window = Default_Rate_Limit_Opts.window }
	if data.opts.max <= 0    { data.opts.max    = Default_Rate_Limit_Opts.max }
	data.max_clients = data.opts.max_clients if data.opts.max_clients > 0 else 100_000
	data.allocator = allocator
	for i in 0 ..< RATE_LIMIT_SHARDS {
		data.shards[i].hits = nil
		data.shards[i].next_sweep = {}
	}
	data.client_count = 0
	data.initialized = true

	h := server.middleware_proc(next, proc(h: ^server.Handler, req: ^server.Request, res: ^server.Response) {
		data := (^Rate_Limit_Data)(h.user_data)
		key := request_client_key(req, data.opts.trusted_proxies)
		shard := &data.shards[client_key_hash(key) % RATE_LIMIT_SHARDS]

		limited: bool
		retry_after: time.Duration
		{
			sync.guard(&shard.mu)

			now := time.now()
			if shard.hits == nil || time.diff(shard.next_sweep, now) >= 0 {
				old_count := len(shard.hits)
				if shard.hits != nil { delete(shard.hits) }
				// Re-make instead of clear, so a burst of clients doesn't pin the map's capacity.
				shard.hits = make(map[net.Address]int, 16, data.allocator)
				shard.next_sweep = time.time_add(now, data.opts.window)
				if old_count > 0 { sync.atomic_sub(&data.client_count, old_count) }
			}

			if hits, tracked := &shard.hits[key]; tracked {
				hits^ += 1
				limited = hits^ > data.opts.max
			} else {
				prev := sync.atomic_add(&data.client_count, 1)
				if prev >= data.max_clients {
					sync.atomic_sub(&data.client_count, 1)
					limited = true
				} else {
					shard.hits[key] = 1
					limited = 1 > data.opts.max
				}
			}
			retry_after = time.diff(now, shard.next_sweep)
		}

		if limited {
			res.status = .Too_Many_Requests

			// Round up, and never tell a client to retry "now".
			secs := max(1, i64((retry_after + time.Second - 1) / time.Second))
			buf := make([]byte, 32, server.response_arena(res))
			http.headers_set(&res.headers, "retry-after", strconv.write_int(buf, secs, 10))

			if on, ok := data.opts.on_limit.(Rate_Limit_On_Limit); ok {
				on.on_limit(req, res, on.user_data)
			} else {
				server.respond(res)
			}
			return
		}

		n := h.next.(^server.Handler)
		n.handle(n, req, res)
	})
	h.user_data = rawptr(data)
	return h
}
