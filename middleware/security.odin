package middleware

import "core:strings"

import http ".."
import server "../server"

Security_Headers_Opts :: struct {
	x_content_type_options:     string,
	x_frame_options:            string,
	referrer_policy:            string,
	// Omitted when empty.
	content_security_policy:    string,
	cross_origin_opener_policy: string,
}

Default_Security_Headers_Opts :: Security_Headers_Opts{
	x_content_type_options     = "nosniff",
	x_frame_options            = "DENY",
	referrer_policy            = "strict-origin-when-cross-origin",
	cross_origin_opener_policy = "same-origin",
}

/*
Adds defensive response headers in `response_before_send`, so they apply to every response including
errors and streamed/file responses. Existing headers set by the handler win. Empty non-CSP fields
fall back to `Default_Security_Headers_Opts`.

`opts` must outlive the server.
*/
security_headers :: proc(next: ^server.Handler, opts: ^Security_Headers_Opts = nil) -> server.Handler {
	assert(next != nil)

	h := server.middleware_proc(next, proc(h: ^server.Handler, req: ^server.Request, res: ^server.Response) {
		server.response_before_send(res, h.user_data, security_headers_before_send)
		n := h.next.(^server.Handler)
		n.handle(n, req, res)
	})
	h.user_data = rawptr(opts)
	return h
}

@(private)
security_headers_before_send :: proc(_: ^server.Request, res: ^server.Response, user_data: rawptr) {
	eff := Default_Security_Headers_Opts
	if user_data != nil {
		o := (^Security_Headers_Opts)(user_data)^
		if o.x_content_type_options     != "" { eff.x_content_type_options     = o.x_content_type_options }
		if o.x_frame_options            != "" { eff.x_frame_options            = o.x_frame_options }
		if o.referrer_policy            != "" { eff.referrer_policy            = o.referrer_policy }
		if o.cross_origin_opener_policy != "" { eff.cross_origin_opener_policy = o.cross_origin_opener_policy }
		eff.content_security_policy = o.content_security_policy
	}

	set_if_absent :: proc(res: ^server.Response, name, value: string) {
		if value == "" || http.headers_has(res.headers, name) { return }
		http.headers_set(&res.headers, name, value)
	}

	set_if_absent(res, "x-content-type-options", eff.x_content_type_options)
	set_if_absent(res, "x-frame-options", eff.x_frame_options)
	set_if_absent(res, "referrer-policy", eff.referrer_policy)
	set_if_absent(res, "content-security-policy", eff.content_security_policy)
	set_if_absent(res, "cross-origin-opener-policy", eff.cross_origin_opener_policy)
}

CSRF_Opts :: struct {
	// Additional full origins trusted for unsafe requests (e.g. "https://app.example.com").
	trusted_origins: []string,
	// Derive the expected scheme from `X-Forwarded-Proto` (https/http) instead of `req.tls`. Only
	// enable this when all traffic reaches the server through a trusted reverse proxy that
	// terminates TLS (e.g. Caddy), so browsers see `https://host` while the TCP hop is plain HTTP.
	// Direct clients can spoof the header when this is enabled, so leave it off otherwise.
	trust_forwarded_proto: bool,
}

/*
Fetch-Metadata CSRF protection (modeled on Go 1.25's `CrossOriginProtection`) for unsafe methods
(POST, PUT, PATCH, DELETE). Safe methods (GET, HEAD, OPTIONS, TRACE) always pass.

For unsafe methods, a trusted `Origin` passes; otherwise `Sec-Fetch-Site: cross-site` / `same-site`
is rejected, `same-origin` / `none` passes, and a remaining `Origin` must match the request's own
scheme and Host header. With `opts.trust_forwarded_proto`, a trusted proxy's `X-Forwarded-Proto`
(first value, `https`/`http`) determines the request scheme.

`opts` must outlive the server.
*/
csrf_protect :: proc(next: ^server.Handler, opts: ^CSRF_Opts = nil) -> server.Handler {
	assert(next != nil)

	h := server.middleware_proc(next, proc(h: ^server.Handler, req: ^server.Request, res: ^server.Response) {
		opts := (^CSRF_Opts)(h.user_data)
		if req.method == .Get || req.method == .Head || req.method == .Options || req.method == .Trace {
			n := h.next.(^server.Handler)
			n.handle(n, req, res)
			return
		}

		origin, has_origin := http.headers_get(req.headers, "origin")
		if has_origin && csrf_is_trusted(http.trim_ows(origin), opts) {
			n := h.next.(^server.Handler)
			n.handle(n, req, res)
			return
		}

		if site, has_site := http.headers_get(req.headers, "sec-fetch-site"); has_site {
			site_val := http.trim_ows(site)
			if http.ascii_equal_fold(site_val, "cross-site") || http.ascii_equal_fold(site_val, "same-site") {
				server.respond_with_status(res, .Forbidden)
				return
			}
		}

		if has_origin && !csrf_origin_matches_host(req, http.trim_ows(origin), opts) {
			server.respond_with_status(res, .Forbidden)
			return
		}

		n := h.next.(^server.Handler)
		n.handle(n, req, res)
	})
	h.user_data = rawptr(opts)
	return h
}

@(private="file")
csrf_is_trusted :: proc(origin: string, opts: ^CSRF_Opts) -> bool {
	if opts == nil { return false }
	for trusted in opts.trusted_origins {
		if http.ascii_equal_fold(trusted, origin) { return true }
	}
	return false
}

@(private="file")
csrf_origin_matches_host :: proc(req: ^server.Request, origin: string, opts: ^CSRF_Opts) -> bool {
	host, has_host := http.headers_get(req.headers, "host")
	if !has_host || host == "" { return false }

	scheme := "https" if req.tls else "http"
	if opts != nil && opts.trust_forwarded_proto {
		if xfp, has_xfp := http.headers_get(req.headers, "x-forwarded-proto"); has_xfp {
			first := xfp
			if comma := strings.index_byte(first, ','); comma >= 0 {
				first = first[:comma]
			}
			first = http.trim_ows(first)
			if http.ascii_equal_fold(first, "https") {
				scheme = "https"
			} else if http.ascii_equal_fold(first, "http") {
				scheme = "http"
			}
		}
	}

	expected := strings.concatenate({scheme, "://", host}, server.request_arena(req))
	return http.ascii_equal_fold(expected, origin)
}
