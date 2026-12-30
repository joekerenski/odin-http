package tests_middleware

import "core:strings"
import "core:testing"
import "core:time"

import http "../.."
import server "../../server"
import middleware "../../middleware"

@(test)
cors_preflight_and_actual_request :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)

	base := server.handler(proc(_: ^server.Request, res: ^server.Response) {
		http.headers_set(&res.headers, "x-total", "7")
		server.respond_plain(res, "ok")
	})
	opts := middleware.CORS_Opts{
		allowed_origins   = {"https://example.com"},
		allowed_methods   = {"GET", "POST"},
		allowed_headers   = {"Content-Type", "Authorization"},
		exposed_headers   = {"X-Total"},
		allow_credentials = true,
		max_age           = 600,
	}
	chain: middleware.Chain
	middleware.chain_init(&chain, base)
	defer middleware.chain_destroy(&chain)
	middleware.chain_push(&chain, middleware.cors(middleware.chain_inner(&chain), &opts))
	ts := server_start(t, middleware.chain_handler(&chain))
	defer server_stop(ts)

	// Valid preflight.
	preflight := roundtrip(ts, "OPTIONS /api HTTP/1.1\r\nHost: x\r\nOrigin: https://example.com\r\nAccess-Control-Request-Method: POST\r\nAccess-Control-Request-Headers: Content-Type\r\nConnection: close\r\n\r\n")
	testing.expectf(t, status_of(preflight) == 204, "preflight status %d: %q", status_of(preflight), preflight[:min(160, len(preflight))])
	acao, has_acao := header_value(preflight, "access-control-allow-origin")
	testing.expectf(t, has_acao && acao == "https://example.com", "preflight ACAO = %q, %v", acao, has_acao)
	acac, has_acac := header_value(preflight, "access-control-allow-credentials")
	testing.expectf(t, has_acac && acac == "true", "preflight credentials = %q, %v", acac, has_acac)
	acm, has_acm := header_value(preflight, "access-control-allow-methods")
	testing.expectf(t, has_acm && strings.contains(acm, "POST") && strings.contains(acm, "GET"), "allow-methods = %q", acm)
	ach, has_ach := header_value(preflight, "access-control-allow-headers")
	testing.expectf(t, has_ach && strings.contains(ach, "Content-Type") && strings.contains(ach, "Authorization"), "allow-headers = %q", ach)
	max_age, has_max_age := header_value(preflight, "access-control-max-age")
	testing.expectf(t, has_max_age && max_age == "600", "max-age = %q, %v", max_age, has_max_age)
	vary, has_vary := header_value(preflight, "vary")
	testing.expectf(t, has_vary && strings.contains(vary, "Origin"), "preflight vary = %q, %v", vary, has_vary)

	// Disallowed origin and method are rejected.
	bad_origin := roundtrip(ts, "OPTIONS /api HTTP/1.1\r\nHost: x\r\nOrigin: https://evil.example\r\nAccess-Control-Request-Method: POST\r\nConnection: close\r\n\r\n")
	testing.expectf(t, status_of(bad_origin) == 403, "bad origin preflight status %d", status_of(bad_origin))
	_, bad_origin_acao := header_value(bad_origin, "access-control-allow-origin")
	testing.expect(t, !bad_origin_acao)

	bad_method := roundtrip(ts, "OPTIONS /api HTTP/1.1\r\nHost: x\r\nOrigin: https://example.com\r\nAccess-Control-Request-Method: DELETE\r\nConnection: close\r\n\r\n")
	testing.expectf(t, status_of(bad_method) == 403, "bad method preflight status %d", status_of(bad_method))

	// Actual request from an allowed origin gets CORS + exposed headers.
	actual := roundtrip(ts, "GET /api HTTP/1.1\r\nHost: x\r\nOrigin: https://example.com\r\nConnection: close\r\n\r\n")
	testing.expectf(t, status_of(actual) == 200, "actual status %d", status_of(actual))
	actual_acao, actual_has_acao := header_value(actual, "access-control-allow-origin")
	testing.expectf(t, actual_has_acao && actual_acao == "https://example.com", "actual ACAO = %q, %v", actual_acao, actual_has_acao)
	exposed, has_exposed := header_value(actual, "access-control-expose-headers")
	testing.expectf(t, has_exposed && exposed == "X-Total", "exposed = %q, %v", exposed, has_exposed)
	actual_vary, actual_has_vary := header_value(actual, "vary")
	testing.expectf(t, actual_has_vary && strings.contains(actual_vary, "Origin"), "actual vary = %q", actual_vary)

	// Actual request from an unknown origin still reaches the handler, without ACAO.
	unknown := roundtrip(ts, "GET /api HTTP/1.1\r\nHost: x\r\nOrigin: https://evil.example\r\nConnection: close\r\n\r\n")
	testing.expectf(t, status_of(unknown) == 200, "unknown origin status %d", status_of(unknown))
	_, unknown_acao := header_value(unknown, "access-control-allow-origin")
	testing.expect(t, !unknown_acao)
}

@(test)
cors_wildcard_rejects_credentials_footgun :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)

	base := server.handler(proc(_: ^server.Request, res: ^server.Response) {
		server.respond_plain(res, "ok")
	})

	// Plain wildcard is fine and emits `*`.
	wild_opts := middleware.CORS_Opts{allowed_origins = {"*"}}
	wild_next := middleware.cors(&base, &wild_opts)
	ts1 := server_start(t, wild_next)
	defer server_stop(ts1)
	raw := roundtrip(ts1, "GET / HTTP/1.1\r\nHost: x\r\nOrigin: https://any.example\r\nConnection: close\r\n\r\n")
	acao, has_acao := header_value(raw, "access-control-allow-origin")
	testing.expectf(t, status_of(raw) == 200 && has_acao && acao == "*", "wildcard ACAO = %q, %v", acao, has_acao)

	// `*` together with credentials is rejected rather than reflected insecurely.
	cred_opts := middleware.CORS_Opts{allowed_origins = {"*"}, allow_credentials = true}
	cred_next := middleware.cors(&base, &cred_opts)
	ts2 := server_start(t, cred_next)
	defer server_stop(ts2)
	raw2 := roundtrip(ts2, "GET / HTTP/1.1\r\nHost: x\r\nOrigin: https://evil.example\r\nConnection: close\r\n\r\n")
	_, has_acao2 := header_value(raw2, "access-control-allow-origin")
	_, has_creds2 := header_value(raw2, "access-control-allow-credentials")
	testing.expectf(t, status_of(raw2) == 200 && !has_acao2 && !has_creds2, "credentials wildcard leaked headers: %q", raw2[:min(200, len(raw2))])
}
