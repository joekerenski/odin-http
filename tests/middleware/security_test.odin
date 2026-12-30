package tests_middleware

import "core:testing"
import "core:time"

import http "../.."
import server "../../server"
import middleware "../../middleware"

@(test)
security_headers_apply_to_normal_and_error_responses :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)

	base := server.handler(proc(req: ^server.Request, res: ^server.Response) {
		if req.url.path == "/error" {
			server.respond_with_status(res, .Not_Found)
			return
		}
		server.respond_plain(res, "ok")
	})
	next := middleware.security_headers(&base)
	ts := server_start(t, next)
	defer server_stop(ts)

	check_headers :: proc(t: ^testing.T, raw: string) {
		for name in ([]string{"x-content-type-options", "x-frame-options", "referrer-policy", "cross-origin-opener-policy"}) {
			val, ok := header_value(raw, name)
			testing.expectf(t, ok && val != "", "missing %s in %q", name, raw[:min(200, len(raw))])
		}
		nosniff, _ := header_value(raw, "x-content-type-options")
		testing.expect(t, nosniff == "nosniff")
	}

	ok_raw := roundtrip(ts, "GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
	testing.expectf(t, status_of(ok_raw) == 200, "ok status %d", status_of(ok_raw))
	check_headers(t, ok_raw)

	err_raw := roundtrip(ts, "GET /error HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
	testing.expectf(t, status_of(err_raw) == 404, "error status %d", status_of(err_raw))
	check_headers(t, err_raw)
	_, has_csp := header_value(err_raw, "content-security-policy")
	testing.expect(t, !has_csp)

	// Custom options add CSP, and a handler-set header wins.
	opts := middleware.Default_Security_Headers_Opts
	opts.content_security_policy = "default-src 'self'"
	opts.x_frame_options = "SAMEORIGIN"
	custom_base := server.handler(proc(_: ^server.Request, res: ^server.Response) {
		http.headers_set(&res.headers, "x-frame-options", "ALLOW-FROM handler")
		server.respond_plain(res, "ok")
	})
	custom_next := middleware.security_headers(&custom_base, &opts)
	ts2 := server_start(t, custom_next)
	defer server_stop(ts2)
	raw := roundtrip(ts2, "GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
	csp, has_csp2 := header_value(raw, "content-security-policy")
	testing.expectf(t, has_csp2 && csp == "default-src 'self'", "csp = %q, %v", csp, has_csp2)
	frame, _ := header_value(raw, "x-frame-options")
	testing.expectf(t, frame == "ALLOW-FROM handler", "handler header should win, got %q", frame)
}

@(test)
csrf_fetch_metadata_protection :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)

	base := server.handler(proc(_: ^server.Request, res: ^server.Response) {
		server.respond_plain(res, "ok")
	})
	opts := middleware.CSRF_Opts{trusted_origins = {"https://trusted.example"}}
	next := middleware.csrf_protect(&base, &opts)
	ts := server_start(t, next)
	defer server_stop(ts)

	send_status :: proc(ts: ^Test_Server, req: string) -> int {
		return status_of(roundtrip(ts, req))
	}

	// Safe methods always pass.
	testing.expectf(t, send_status(ts, "GET / HTTP/1.1\r\nHost: x\r\nSec-Fetch-Site: cross-site\r\nConnection: close\r\n\r\n") == 200, "GET safe")
	testing.expectf(t, send_status(ts, "OPTIONS / HTTP/1.1\r\nHost: x\r\nSec-Fetch-Site: cross-site\r\nConnection: close\r\n\r\n") == 200, "OPTIONS safe")

	// Unsafe same-origin / none pass.
	testing.expectf(t, send_status(ts, "POST / HTTP/1.1\r\nHost: x\r\nSec-Fetch-Site: same-origin\r\nContent-Length: 0\r\nConnection: close\r\n\r\n") == 200, "same-origin POST")
	testing.expectf(t, send_status(ts, "POST / HTTP/1.1\r\nHost: x\r\nSec-Fetch-Site: none\r\nContent-Length: 0\r\nConnection: close\r\n\r\n") == 200, "none POST")

	// Cross-site and same-site unsafe requests are blocked.
	testing.expectf(t, send_status(ts, "POST / HTTP/1.1\r\nHost: x\r\nSec-Fetch-Site: cross-site\r\nContent-Length: 0\r\nConnection: close\r\n\r\n") == 403, "cross-site POST")
	testing.expectf(t, send_status(ts, "DELETE / HTTP/1.1\r\nHost: x\r\nSec-Fetch-Site: cross-site\r\nConnection: close\r\n\r\n") == 403, "cross-site DELETE")
	testing.expectf(t, send_status(ts, "POST / HTTP/1.1\r\nHost: x\r\nSec-Fetch-Site: same-site\r\nContent-Length: 0\r\nConnection: close\r\n\r\n") == 403, "same-site POST")

	// Origin fallback: matching host passes, mismatching host is blocked.
	testing.expectf(t, send_status(ts, "POST / HTTP/1.1\r\nHost: example.com\r\nOrigin: http://example.com\r\nContent-Length: 0\r\nConnection: close\r\n\r\n") == 200, "matching origin")
	testing.expectf(t, send_status(ts, "POST / HTTP/1.1\r\nHost: example.com\r\nOrigin: https://evil.example\r\nContent-Length: 0\r\nConnection: close\r\n\r\n") == 403, "mismatched origin")

	// No browser metadata at all is allowed (non-browser clients).
	testing.expectf(t, send_status(ts, "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\nConnection: close\r\n\r\n") == 200, "no metadata POST")

	// Configured trusted origins bypass the cross-site check.
	testing.expectf(t, send_status(ts, "POST / HTTP/1.1\r\nHost: x\r\nOrigin: https://trusted.example\r\nSec-Fetch-Site: cross-site\r\nContent-Length: 0\r\nConnection: close\r\n\r\n") == 200, "trusted origin POST")
}
