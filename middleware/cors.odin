package middleware

import "core:strconv"
import "core:strings"

import http ".."
import server "../server"

CORS_Opts :: struct {
	// Origins allowed to make cross-origin requests (e.g. "https://app.example.com"), or "*".
	// Empty when `opts` is non-nil denies all cross-origin requests.
	allowed_origins:   []string,
	// Methods allowed in preflight responses. Empty defaults to GET, HEAD, POST, OPTIONS.
	allowed_methods:   []string,
	// Headers allowed in preflight responses. Empty echoes `Access-Control-Request-Headers`.
	allowed_headers:   []string,
	// Response headers exposed to browser scripts.
	exposed_headers:   []string,
	// Sends `Access-Control-Allow-Credentials: true` and reflects the concrete origin. A wildcard
	// entry is rejected when this is set (the `*` + credentials footgun).
	allow_credentials: bool,
	// `Access-Control-Max-Age` in seconds; omitted when <= 0.
	max_age:           int,
}

/*
CORS middleware. Adds `Vary: Origin*` on every response (including errors), answers preflight
`OPTIONS` requests with `204` or `403`, and reflects allowed origins on actual requests.

`opts` must outlive the server.
*/
cors :: proc(next: ^server.Handler, opts: ^CORS_Opts = nil) -> server.Handler {
	assert(next != nil)

	h := server.middleware_proc(next, proc(h: ^server.Handler, req: ^server.Request, res: ^server.Response) {
		opts := (^CORS_Opts)(h.user_data)
		server.response_before_send(res, h.user_data, cors_before_send)

		// A CORS preflight is an OPTIONS request carrying `Access-Control-Request-Method`.
		if req.method == .Options && http.headers_has(req.headers, "access-control-request-method") {
			cors_handle_preflight(res, opts)
			return
		}

		n := h.next.(^server.Handler)
		n.handle(n, req, res)
	})
	h.user_data = rawptr(opts)
	return h
}

@(private)
cors_before_send :: proc(req: ^server.Request, res: ^server.Response, user_data: rawptr) {
	opts := (^CORS_Opts)(user_data)
	arena := server.response_arena(res)
	append_vary(res, "Origin", arena)

	origin, has_origin := http.headers_get(req.headers, "origin")
	if !has_origin { return }
	allowed_origin, ok := cors_allow_origin(opts, origin)
	if !ok { return }

	http.headers_set(&res.headers, "access-control-allow-origin", allowed_origin)
	if opts != nil && opts.allow_credentials {
		http.headers_set(&res.headers, "access-control-allow-credentials", "true")
	}
	if opts != nil && len(opts.exposed_headers) > 0 {
		http.headers_set(&res.headers, "access-control-expose-headers", strings.join(opts.exposed_headers, ", ", arena))
	}
}

@(private="file")
cors_handle_preflight :: proc(res: ^server.Response, opts: ^CORS_Opts) {
	req := server.response_request(res)
	arena := server.response_arena(res)
	append_vary(res, "Access-Control-Request-Method", arena)
	append_vary(res, "Access-Control-Request-Headers", arena)

	origin, has_origin := http.headers_get(req.headers, "origin")
	if !has_origin {
		server.respond_with_status(res, .Forbidden)
		return
	}
	if _, ok := cors_allow_origin(opts, origin); !ok {
		server.respond_with_status(res, .Forbidden)
		return
	}

	requested_method, has_method := http.headers_get(req.headers, "access-control-request-method")
	if !has_method || !cors_method_allowed(opts, requested_method) {
		server.respond_with_status(res, .Forbidden)
		return
	}

	if opts != nil && len(opts.allowed_methods) > 0 {
		http.headers_set(&res.headers, "access-control-allow-methods", strings.join(opts.allowed_methods, ", ", arena))
	} else {
		http.headers_set(&res.headers, "access-control-allow-methods", "GET, HEAD, POST, OPTIONS")
	}

	if opts != nil && len(opts.allowed_headers) > 0 {
		http.headers_set(&res.headers, "access-control-allow-headers", strings.join(opts.allowed_headers, ", ", arena))
	} else if requested_headers, has := http.headers_get(req.headers, "access-control-request-headers"); has {
		http.headers_set(&res.headers, "access-control-allow-headers", requested_headers)
	}

	if opts != nil && opts.max_age > 0 {
		buf := make([]byte, 32, arena)
		http.headers_set(&res.headers, "access-control-max-age", strconv.write_int(buf, i64(opts.max_age), 10))
	}

	server.respond_with_status(res, .No_Content)
}

@(private="file")
cors_allow_origin :: proc(opts: ^CORS_Opts, origin: string) -> (value: string, ok: bool) {
	if opts == nil {
		return "*", true
	}
	for allowed in opts.allowed_origins {
		if allowed == "*" {
			// Reflecting `*` together with credentials is invalid; reject the wildcard instead.
			if opts.allow_credentials { continue }
			return "*", true
		}
		if http.ascii_equal_fold(allowed, origin) {
			return origin, true
		}
	}
	return "", false
}

@(private="file")
cors_method_allowed :: proc(opts: ^CORS_Opts, method: string) -> bool {
	if opts == nil || len(opts.allowed_methods) == 0 {
		return http.ascii_equal_fold(method, "GET") ||
		       http.ascii_equal_fold(method, "HEAD") ||
		       http.ascii_equal_fold(method, "POST") ||
		       http.ascii_equal_fold(method, "OPTIONS")
	}
	for allowed in opts.allowed_methods {
		if allowed == "*" || http.ascii_equal_fold(allowed, method) { return true }
	}
	return false
}
