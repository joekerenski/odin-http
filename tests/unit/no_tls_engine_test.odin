package tests_unit

import "core:log"
import "core:net"
import "core:testing"

import http "../.."

// This package doesn't import a TLS engine: HTTPS must fail to start, not serve plain text.
@(test)
listen_tls_without_engine :: proc(t: ^testing.T) {
	testing.expect(t, http.tls_engine == nil, "a TLS engine is installed in a package that imports none")
	// The missing engine is logged as an error, which would fail the test.
	context.logger = log.nil_logger()
	s: http.Server
	opts := http.Default_Server_Opts
	opts.tls = http.TLS_Opts{cert_file = "cert.pem", key_file = "key.pem"}
	err := http.listen(&s, {address = net.IP4_Loopback, port = 0}, opts)
	testing.expectf(t, err == http.TLS_Error.Unavailable, "want TLS_Error.Unavailable, got %v", err)
}
