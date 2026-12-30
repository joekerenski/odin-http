package server

import "core:mem"
import "core:mem/virtual"
import "core:net"

import http ".."

// A middleware-local value attached to a request for the duration of the request.
Local_Entry :: struct {
	key:   string,
	value: rawptr,
}

Request :: struct {
	// Parsed request line. Always present for a request passed to a handler.
	line:        http.Requestline,
	method:      http.Method,
	version:     http.Version,
	// True if the request actually arrived as HEAD. With `Server_Opts.redirect_head_to_get`,
	// `method` is `.Get` while `is_head` stays true; the response never sends a body either way.
	is_head:     bool,

	headers:     http.Headers,
	// Trailer fields received after a chunked body. Only populated once the body has been read.
	// Kept separate from `headers` so a trailer can never override a routed header.
	trailers:    http.Headers,
	url:         http.URL,
	client:      net.Endpoint,
	// True when the request arrived over the server's TLS listener.
	tls:         bool,

	// Route params/captures, in order, as received (not percent-decoded). Populated by routers.
	url_params:  []string,
	// Optional names matching `url_params` (e.g. `["id", "cid"]`).
	param_names: []string,

	// Per-request middleware locals, allocated from the request arena.
	locals:      [dynamic]Local_Entry,

	// Internal usage only.
	_scanner:        ^Scanner,
	_body_ok:        Maybe(bool),
	_stream:         ^Body_Stream,
	_framing:        Body_Framing,
	_content_length: int,
	// The client sent `Expect: 100-continue` and we have not answered it yet.
	_expect_continue: bool,
	// The request framing was suspicious (e.g. both Transfer-Encoding and Content-Length), or the
	// request body was not fully read: close the connection after responding.
	_close_after:    bool,
}

Body_Framing :: enum u8 {
	None,
	Length,
	Chunked,
}

request_init :: proc(r: ^Request, allocator := context.allocator) {
	http.headers_init(&r.headers, allocator)
	http.headers_init(&r.trailers, allocator)
	r.locals.allocator = allocator
}

// Stores a typed pointer/value in the request's middleware locals. Replaces an existing entry with
// the same key. `key` should be a stable/static string; `value` must live as long as the request
// (the request arena is a good place).
request_local_set :: proc(req: ^Request, key: string, value: rawptr) {
	for &entry in req.locals {
		if entry.key == key {
			entry.value = value
			return
		}
	}
	append(&req.locals, Local_Entry{key = key, value = value})
}

// Gets a middleware-local value set with `request_local_set`.
request_local_get :: proc(req: ^Request, key: string) -> (value: rawptr, ok: bool) #optional_ok {
	for entry in req.locals {
		if entry.key == key {
			return entry.value, true
		}
	}
	return nil, false
}

// The request-scoped arena allocator (freed after the response is sent).
request_arena :: proc(req: ^Request) -> mem.Allocator {
	assert(req._scanner != nil, "request_arena called on a request without a connection")
	return virtual.arena_allocator(&req._scanner.connection.temp_allocator)
}

// Determines how the request body is delimited (RFC 9112 6) and validates the headers that
// influence it. Returns the status to respond with when the request has to be rejected; such a
// response must always close the connection.
@(private)
request_prepare :: proc(req: ^Request, opts: Server_Opts) -> (reject: http.Status, ok: bool) {
	rline := req.line

	// RFC 9112 3.2: A server MUST respond with a 400 (Bad Request) status code to any
	// HTTP/1.1 request message that lacks a Host header field, or carries an invalid Host value,
	// or disagrees with the authority of an absolute-form target.
	host, has_host := http.headers_get(req.headers, "host")
	if rline.version == {1, 1} && !has_host {
		return .Bad_Request, false
	}
	if has_host {
		if !is_valid_host_header(host) {
			return .Bad_Request, false
		}
		if req.url.scheme != "" && req.url.host != "" && !http.ascii_equal_fold(host, req.url.host) {
			return .Bad_Request, false
		}
	}

	if te, has_te := http.headers_get(req.headers, "transfer-encoding"); has_te {
		// RFC 9112 6.1: Transfer-Encoding was added in HTTP/1.1, a 1.0 message carrying it has
		// faulty framing.
		if rline.version == {1, 0} { return .Bad_Request, false }

		switch http.parse_transfer_encoding(te) {
		case .Invalid:     return .Bad_Request, false
		case .Unsupported: return .Not_Implemented, false
		case .Chunked:
		}
		req._framing = .Chunked

		// RFC 9112 6.1: Transfer-Encoding overrides Content-Length. Such a message might indicate an
		// attempt at request smuggling, so the connection is closed after responding.
		if http.headers_has(req.headers, "content-length") {
			http.headers_delete(&req.headers, "content-length")
			req._close_after = true
		}
	} else if cl, has_cl := http.headers_get(req.headers, "content-length"); has_cl {
		n, cl_ok := http.parse_content_length(cl)
		if !cl_ok { return .Bad_Request, false }
		if n > 0 {
			req._framing = .Length
			req._content_length = n
		}
	}

	if expect, has_expect := http.headers_get(req.headers, "expect"); has_expect {
		// RFC 9110 10.1.1: 100-continue is the only expectation defined.
		if !http.ascii_equal_fold(expect, "100-continue") { return .Expectation_Failed, false }

		// A 1.0 client can't understand a 100 response, and without a body there's nothing to wait for.
		if rline.version == {1, 1} && req._framing != .None {
			if opts.auto_expect_continue {
				req._expect_continue = true
			} else {
				// We won't send the interim response the client is waiting for, so reject the
				// expectation instead of making it wait for a timeout (RFC 9110 10.1.1).
				return .Expectation_Failed, false
			}
		}
	}

	return nil, true
}

// Validates the headers of a request, from the point of view of the server.
headers_validate_for_server :: proc(headers: ^http.Headers) -> bool {
	if !http.headers_has(headers^, "host") {
		return false
	}
	return http.headers_validate(headers)
}
