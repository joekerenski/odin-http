package tests_server

// Stage 3 TLS/WebSocket tests: extended OpenSSL server/client contexts (SNI multi-cert, mTLS,
// ALPN, custom CA context cache) and coalesced WebSocket-over-TLS batch writes.

import "core:fmt"
import "core:os"
import "core:strings"
import "core:sync"
import "core:testing"
import "core:time"
import "core:nbio"

import http "../.."
import "../../openssl"
import ws "../../websocket"
import server "../../server"

@(private="file")
S3_TLS_DIR :: #directory + "/testdata/tls/"

// --- Embedded test-only certificates (valid until 2126; never use outside tests) ---

@(private="file")
S3_CA_PEM :: `-----BEGIN CERTIFICATE-----
MIIBjTCCATKgAwIBAgIUAdr5RefY49hBmrW3AsgxMg9lIwIwCgYIKoZIzj0EAwIw
IzEhMB8GA1UEAwwYb2Rpbi1odHRwIHN0YWdlMyB0ZXN0IENBMCAXDTI2MTIzMDEz
MTM0OFoYDzIxMjYxMjA2MTMxMzQ4WjAjMSEwHwYDVQQDDBhvZGluLWh0dHAgc3Rh
Z2UzIHRlc3QgQ0EwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAARvsemSa9EicjCQ
FxD4I6qzMvtRGolFhc6P9HY4M+oXd0WhGbOlh0Fu51Y8yj6KPf58C2gvI/bn3Gqc
bSz1Wwrno0IwQDAdBgNVHQ4EFgQUW1QeTOiW7hevvGCAH9dFl3PDIPEwDwYDVR0T
AQH/BAUwAwEB/zAOBgNVHQ8BAf8EBAMCAQYwCgYIKoZIzj0EAwIDSQAwRgIhAPGv
EpGStncinYEf+3HrLoxJ5WTQjycd/6/HAS85Q6fmAiEA29IL92ISgYy8ymgnKBYR
jZhJAQZGJtMYx5TIpWzgWts=
-----END CERTIFICATE-----
`

@(private="file")
S3_A_CERT_PEM :: `-----BEGIN CERTIFICATE-----
MIIBgzCCASqgAwIBAgIULcBhURW8dfuAt9TOkzoGYK1HBWwwCgYIKoZIzj0EAwIw
IzEhMB8GA1UEAwwYb2Rpbi1odHRwIHN0YWdlMyB0ZXN0IENBMCAXDTI2MTIzMDEz
MTM0OVoYDzIxMjYxMjA2MTMxMzQ5WjAWMRQwEgYDVQQDDAtob3N0LWEudGVzdDBZ
MBMGByqGSM49AgEGCCqGSM49AwEHA0IABONDvHKnrCtYI3k7/rnLrSmiY0djpXxJ
QLOtVnoCZbt7CddDQusUJeb/RYbytJPKFpSw8h0XdSAljb+comhQseSjRzBFMBYG
A1UdEQQPMA2CC2hvc3QtYS50ZXN0MAkGA1UdEwQCMAAwCwYDVR0PBAQDAgeAMBMG
A1UdJQQMMAoGCCsGAQUFBwMBMAoGCCqGSM49BAMCA0cAMEQCIDpSNbv3RvNrC3GD
I9oTmKsQwT/T2YM7nW011R63QPdNAiBi7DMfM7WChlnevniZbOcq4jsJUWun2plQ
n7nLrPnlCQ==
-----END CERTIFICATE-----
`

@(private="file")
S3_A_KEY_PEM :: `-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgP4dvpR14pxndBGvD
P9Ynrf69UHW2TdD3vAm7pRmU2FChRANCAATjQ7xyp6wrWCN5O/65y60pomNHY6V8
SUCzrVZ6AmW7ewnXQ0LrFCXm/0WG8rSTyhaUsPIdF3UgJY2/nKJoULHk
-----END PRIVATE KEY-----
`

@(private="file")
S3_B_CERT_PEM :: `-----BEGIN CERTIFICATE-----
MIIBgzCCASqgAwIBAgIULcBhURW8dfuAt9TOkzoGYK1HBW0wCgYIKoZIzj0EAwIw
IzEhMB8GA1UEAwwYb2Rpbi1odHRwIHN0YWdlMyB0ZXN0IENBMCAXDTI2MTIzMDEz
MTM0OVoYDzIxMjYxMjA2MTMxMzQ5WjAWMRQwEgYDVQQDDAtob3N0LWIudGVzdDBZ
MBMGByqGSM49AgEGCCqGSM49AwEHA0IABCOrSJSpGoFGvjTdzv8sVOTI1YxzQEkF
uzuHi+w5YVk4iI9vN4eE1qioC9T9LsCbgMLFbAdAVvFxJazKT8/uPFajRzBFMBYG
A1UdEQQPMA2CC2hvc3QtYi50ZXN0MAkGA1UdEwQCMAAwCwYDVR0PBAQDAgeAMBMG
A1UdJQQMMAoGCCsGAQUFBwMBMAoGCCqGSM49BAMCA0cAMEQCIAwGtvZENkR2L+Ot
yuWt0xtYSmecuXe1+BpN6U7WCTtyAiBnSapt6ygxZAznGEgFCq3kd+NOXn8CKwP+
7TgF7N7QLg==
-----END CERTIFICATE-----
`

@(private="file")
S3_B_KEY_PEM :: `-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgXLKd3rZEXojCIhdy
e3ofKPGhz6HHhrGxRdQR6dhkBT2hRANCAAQjq0iUqRqBRr403c7/LFTkyNWMc0BJ
Bbs7h4vsOWFZOIiPbzeHhNaoqAvU/S7Am4DCxWwHQFbxcSWsyk/P7jxW
-----END PRIVATE KEY-----
`

@(private="file")
S3_CLIENT_CA_PEM :: `-----BEGIN CERTIFICATE-----
MIIBkDCCATagAwIBAgIUOCZov1VKILk3KAh/Wm2hdKsqIDYwCgYIKoZIzj0EAwIw
JTEjMCEGA1UEAwwab2Rpbi1odHRwIHN0YWdlMyBjbGllbnQgQ0EwIBcNMjYxMjMw
MTMxMzQ5WhgPMjEyNjEyMDYxMzEzNDlaMCUxIzAhBgNVBAMMGm9kaW4taHR0cCBz
dGFnZTMgY2xpZW50IENBMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEsycaWngx
7JsxBQqdSq5MunSPPgbcx5jE53HVq91s3W3c0AxFU4Y6Zp+jyBB/Y9fQUoHX3RMn
+aK9aC5KQBo5SaNCMEAwHQYDVR0OBBYEFJAJG6AD0JgVPCfW6t54imG4ydVwMA8G
A1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/BAQDAgEGMAoGCCqGSM49BAMCA0gAMEUC
IQCnkKrlKDEM1pW29ZONeWuuaqOCVVt+CSXsi8hDtYwF0gIgN+xdanECiy0JOFY5
lyLclA9Uwy0NUZEl38otayLydww=
-----END CERTIFICATE-----
`

@(private="file")
S3_CLIENT_CERT_PEM :: `-----BEGIN CERTIFICATE-----
MIIBcDCCARagAwIBAgIUYlgjkrQDkEwy6KufBS+9EI3dMF0wCgYIKoZIzj0EAwIw
JTEjMCEGA1UEAwwab2Rpbi1odHRwIHN0YWdlMyBjbGllbnQgQ0EwIBcNMjYxMjMw
MTMxMzQ5WhgPMjEyNjEyMDYxMzEzNDlaMBgxFjAUBgNVBAMMDXN0YWdlMy1jbGll
bnQwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAQrK5ogjGwt8vHK8wTWb2QdDoCJ
225yfJRWxWV9H/Ax/kXVCqq0fFi+Mh0mszagRfyk/sY469+lo8MpMxUknBL5oy8w
LTAJBgNVHRMEAjAAMAsGA1UdDwQEAwIHgDATBgNVHSUEDDAKBggrBgEFBQcDAjAK
BggqhkjOPQQDAgNIADBFAiEAyrck32VQ4nl2R4vzhKbY1fedFM+LgH6YcivbTaaO
7UECIEUGsqaMr/Np6cHYiNnYVpTXMjoBBdRUiQV3+AJ93eUz
-----END CERTIFICATE-----
`

@(private="file")
S3_CLIENT_KEY_PEM :: `-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgVh9ih1zhQo1tIbQa
8xTK8h00aHK+Rr+0GyxjH5eSVvmhRANCAAQrK5ogjGwt8vHK8wTWb2QdDoCJ225y
fJRWxWV9H/Ax/kXVCqq0fFi+Mh0mszagRfyk/sY469+lo8MpMxUknBL5
-----END PRIVATE KEY-----
`

@(private="file")
S3_OTHER_CA_PEM :: `-----BEGIN CERTIFICATE-----
MIIBjjCCATSgAwIBAgIUWwxlmTvxiuIYd76x97DGD2cB7dEwCgYIKoZIzj0EAwIw
JDEiMCAGA1UEAwwZb2Rpbi1odHRwIHN0YWdlMyBvdGhlciBDQTAgFw0yNjEyMzAx
MzEzNDlaGA8yMTI2MTIwNjEzMTM0OVowJDEiMCAGA1UEAwwZb2Rpbi1odHRwIHN0
YWdlMyBvdGhlciBDQTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABIFdV32gwyqE
PDR2yncHpj5/TnLXmfz4HXDXxxLEM7bXPavIJVNxdX8A1pMzvVyqxrK5Gw7KHo7P
VZw7FtdoNF2jQjBAMB0GA1UdDgQWBBSreUIDLGfpaTeVx/U8iztKAVCC+TAPBgNV
HRMBAf8EBTADAQH/MA4GA1UdDwEB/wQEAwIBBjAKBggqhkjOPQQDAgNIADBFAiEA
9uIeFigeKu1nOqJJkLU7ProCRRUPWC5vAYVr7melz/gCIGDQKAYh2kwhouCJ8+v0
6Kuq7BZpwt1sUUxFRLWWLOFK
-----END CERTIFICATE-----
`

@(private="file")
S3_WRONG_CERT_PEM :: `-----BEGIN CERTIFICATE-----
MIIBbjCCARSgAwIBAgIUUa8HR/UX5bBqcIPP4cUfyh5AXc0wCgYIKoZIzj0EAwIw
JDEiMCAGA1UEAwwZb2Rpbi1odHRwIHN0YWdlMyBvdGhlciBDQTAgFw0yNjEyMzAx
MzEzNDlaGA8yMTI2MTIwNjEzMTM0OVowFzEVMBMGA1UEAwwMd3JvbmctY2xpZW50
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEzvf99MZqwhSolS22u6b7yI4B4fMQ
WQ3bNjhtlF/8Pl6xoKR2b54W4a/XG75k7VJ95HFn05Pb6o9Ny8t2nQ+0+qMvMC0w
CQYDVR0TBAIwADALBgNVHQ8EBAMCB4AwEwYDVR0lBAwwCgYIKwYBBQUHAwIwCgYI
KoZIzj0EAwIDSAAwRQIgeK3zXtwWUQZthaAixkL1nCqEG6aXf2xyJAVNcy9Dbi0C
IQC1PVTeZtRdog2lTe38vznDb3G9nFkiE8G/BPf2QoPySg==
-----END CERTIFICATE-----
`

@(private="file")
S3_WRONG_KEY_PEM :: `-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgpOOGVtzsBEV9a74e
ZpEZhUjuXCp8ibADFOTUJd55C3KhRANCAATO9/30xmrCFKiVLba7pvvIjgHh8xBZ
Dds2OG2UX/w+XrGgpHZvnhbhr9cbvmTtUn3kcWfTk9vqj03Ly3adD7T6
-----END PRIVATE KEY-----
`

@(private="file")
S3_Cert_Files :: struct {
	dir:         string,
	ca:          string,
	a_cert:      string,
	a_key:       string,
	b_cert:      string,
	b_key:       string,
	client_ca:   string,
	client_cert: string,
	client_key:  string,
	other_ca:    string,
	wrong_cert:  string,
	wrong_key:   string,
}

@(private="file")
s3_write_text :: proc(path, text: string) -> bool {
	return os.write_entire_file(path, transmute([]byte)text) == nil
}

@(private="file")
s3_write_cert_files :: proc(t: ^testing.T) -> (f: S3_Cert_Files, ok: bool) {
	dir, derr := os.make_directory_temp("", "odin-http-stage3-certs-*", context.temp_allocator)
	if !testing.expect(t, derr == nil, "make temp cert dir") { return }
	f.dir = dir
	f.ca = strings.concatenate({dir, "/ca.pem"}, context.temp_allocator)
	f.a_cert = strings.concatenate({dir, "/a.pem"}, context.temp_allocator)
	f.a_key = strings.concatenate({dir, "/a.key"}, context.temp_allocator)
	f.b_cert = strings.concatenate({dir, "/b.pem"}, context.temp_allocator)
	f.b_key = strings.concatenate({dir, "/b.key"}, context.temp_allocator)
	f.client_ca = strings.concatenate({dir, "/client_ca.pem"}, context.temp_allocator)
	f.client_cert = strings.concatenate({dir, "/client.pem"}, context.temp_allocator)
	f.client_key = strings.concatenate({dir, "/client.key"}, context.temp_allocator)
	f.other_ca = strings.concatenate({dir, "/other_ca.pem"}, context.temp_allocator)
	f.wrong_cert = strings.concatenate({dir, "/wrong.pem"}, context.temp_allocator)
	f.wrong_key = strings.concatenate({dir, "/wrong.key"}, context.temp_allocator)

	ok = s3_write_text(f.ca, S3_CA_PEM) &&
		s3_write_text(f.a_cert, S3_A_CERT_PEM) &&
		s3_write_text(f.a_key, S3_A_KEY_PEM) &&
		s3_write_text(f.b_cert, S3_B_CERT_PEM) &&
		s3_write_text(f.b_key, S3_B_KEY_PEM) &&
		s3_write_text(f.client_ca, S3_CLIENT_CA_PEM) &&
		s3_write_text(f.client_cert, S3_CLIENT_CERT_PEM) &&
		s3_write_text(f.client_key, S3_CLIENT_KEY_PEM) &&
		s3_write_text(f.other_ca, S3_OTHER_CA_PEM) &&
		s3_write_text(f.wrong_cert, S3_WRONG_CERT_PEM) &&
		s3_write_text(f.wrong_key, S3_WRONG_KEY_PEM)
	testing.expect(t, ok, "write temp certificate files")
	return
}

// --- Engine handshake helpers over memory BIOs ---

@(private="file")
S3_TLS_Pair :: struct {
	server: http.TLS_Session,
	client: http.TLS_Session,
	ok:     bool,
}

@(private="file")
s3_drain_feed :: proc(from, to: http.TLS_Session) -> int {
	out: [dynamic]byte
	defer delete(out)
	n := http.tls_engine.drain(from, &out)
	if n > 0 { http.tls_engine.feed(to, out[:]) }
	return n
}

@(private="file")
s3_pump_handshake :: proc(server_s, client_s: http.TLS_Session) -> bool {
	for _ in 0 ..< 64 {
		cs := http.tls_engine.handshake(client_s)
		moved := s3_drain_feed(client_s, server_s)
		ss := http.tls_engine.handshake(server_s)
		moved += s3_drain_feed(server_s, client_s)
		if cs == .Ok && ss == .Ok { return true }
		if cs == .Failed || cs == .Closed || ss == .Failed || ss == .Closed { return false }
		if moved == 0 { return false }
	}
	return false
}

@(private="file")
s3_tls_connect :: proc(server_ctx, client_ctx: http.TLS_Context, host: string, is_ip := false) -> S3_TLS_Pair {
	p: S3_TLS_Pair
	p.server = http.tls_engine.server_session(server_ctx)
	p.client = http.tls_engine.client_session(client_ctx, host, is_ip)
	if p.server == nil || p.client == nil { return p }
	p.ok = s3_pump_handshake(p.server, p.client)
	return p
}

@(private="file")
s3_tls_pair_destroy :: proc(p: ^S3_TLS_Pair) {
	if p.server != nil { http.tls_engine.session_free(p.server) }
	if p.client != nil { http.tls_engine.session_free(p.client) }
	p^ = {}
}

// Exchanges a small request/response over an established pair to prove the session works.
@(private="file")
s3_expect_tls_echo :: proc(t: ^testing.T, p: ^S3_TLS_Pair, loc := #caller_location) {
	msg := "stage3-ping"
	if !testing.expect_value(t, http.tls_engine.write(p.client, transmute([]byte)msg), http.TLS_Result.Ok) { return }
	_ = s3_drain_feed(p.client, p.server)
	buf: [64]byte
	n, res := http.tls_engine.read(p.server, buf[:])
	testing.expectf(t, res == .Ok && n == len(msg) && string(buf[:n]) == msg, "server read: n=%i res=%v %q", n, res, string(buf[:n]), loc = loc)

	if !testing.expect_value(t, http.tls_engine.write(p.server, transmute([]byte)string("stage3-pong")), http.TLS_Result.Ok) { return }
	_ = s3_drain_feed(p.server, p.client)
	m, res2 := http.tls_engine.read(p.client, buf[:])
	testing.expectf(t, res2 == .Ok && m == 11 && string(buf[:m]) == "stage3-pong", "client read: n=%i res=%v %q", m, res2, string(buf[:m]), loc = loc)
}

@(test)
stage3_tls_sni_multicert :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)
	if !testing.expect(t, http.tls_engine != nil && http.tls_engine.server_context_ex != nil &&
		http.tls_engine.client_context_ex != nil && http.tls_engine.alpn_protocol != nil,
		"openssl engine with extended contexts not installed") { return }
	f, ok := s3_write_cert_files(t)
	if !ok { return }
	defer os.remove_all(f.dir)

	server_ctx, swhy := http.tls_engine.server_context_ex({
		cert_file = f.a_cert,
		key_file  = f.a_key,
		sni_certs = []http.TLS_SNI_Cert{
			{host = "host-b.test", cert_file = f.b_cert, key_file = f.b_key},
		},
		alpn = []string{"h2", "http/1.1"},
	})
	if !testing.expectf(t, server_ctx != nil, "server_context_ex: %s", swhy) { return }
	defer http.tls_engine.context_free(server_ctx)

	client_ctx, cwhy := http.tls_engine.client_context_ex({
		ca_file = f.ca,
		alpn    = []string{"http/1.1", "h2"},
	})
	if !testing.expectf(t, client_ctx != nil, "client_context_ex: %s", cwhy) { return }
	defer http.tls_engine.context_free(client_ctx)

	// Default/primary certificate (host-a.test).
	pa := s3_tls_connect(server_ctx, client_ctx, "host-a.test")
	if !testing.expect(t, pa.ok, "host-a.test handshake failed") {
		s3_tls_pair_destroy(&pa)
		return
	}
	testing.expect_value(t, http.tls_engine.alpn_protocol(pa.client), "h2")
	testing.expect_value(t, http.tls_engine.alpn_protocol(pa.server), "h2")
	s3_expect_tls_echo(t, &pa)
	s3_tls_pair_destroy(&pa)

	// SNI secondary certificate (host-b.test): only verifies if the server switched to cert B.
	pb := s3_tls_connect(server_ctx, client_ctx, "host-b.test")
	if !testing.expect(t, pb.ok, "host-b.test SNI handshake failed") {
		s3_tls_pair_destroy(&pb)
		return
	}
	testing.expect_value(t, http.tls_engine.alpn_protocol(pb.client), "h2")
	s3_expect_tls_echo(t, &pb)
	s3_tls_pair_destroy(&pb)

	// An unknown SNI name falls back to the primary cert, which doesn't match host-c.test.
	pc := s3_tls_connect(server_ctx, client_ctx, "host-c.test")
	testing.expect(t, !pc.ok, "host-c.test should not match any certificate")
	s3_tls_pair_destroy(&pc)
}

@(test)
stage3_tls_mtls :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)
	if !testing.expect(t, http.tls_engine != nil && http.tls_engine.server_context_ex != nil, "openssl engine not installed") { return }
	f, ok := s3_write_cert_files(t)
	if !ok { return }
	defer os.remove_all(f.dir)

	server_ctx, swhy := http.tls_engine.server_context_ex({
		cert_file           = f.a_cert,
		key_file            = f.a_key,
		client_ca_file      = f.client_ca,
		require_client_cert = true,
		alpn                = []string{"http/1.1"},
	})
	if !testing.expectf(t, server_ctx != nil, "server_context_ex: %s", swhy) { return }
	defer http.tls_engine.context_free(server_ctx)

	// Good client certificate: accepted.
	good_ctx, gwhy := http.tls_engine.client_context_ex({
		ca_file          = f.ca,
		client_cert_file = f.client_cert,
		client_key_file  = f.client_key,
		alpn             = []string{"http/1.1"},
	})
	if !testing.expectf(t, good_ctx != nil, "client_context_ex good: %s", gwhy) { return }
	defer http.tls_engine.context_free(good_ctx)
	pg := s3_tls_connect(server_ctx, good_ctx, "host-a.test")
	testing.expect(t, pg.ok, "mTLS with a valid client certificate failed")
	if pg.ok {
		testing.expect_value(t, http.tls_engine.alpn_protocol(pg.client), "http/1.1")
		s3_expect_tls_echo(t, &pg)
	}
	s3_tls_pair_destroy(&pg)

	// No client certificate: rejected (require_client_cert).
	none_ctx, nwhy := http.tls_engine.client_context_ex({
		ca_file = f.ca,
		alpn    = []string{"http/1.1"},
	})
	if !testing.expectf(t, none_ctx != nil, "client_context_ex none: %s", nwhy) { return }
	defer http.tls_engine.context_free(none_ctx)
	pn := s3_tls_connect(server_ctx, none_ctx, "host-a.test")
	testing.expect(t, !pn.ok, "mTLS without a client certificate was accepted")
	s3_tls_pair_destroy(&pn)

	// A client certificate from another CA: rejected.
	wrong_ctx, wwhy := http.tls_engine.client_context_ex({
		ca_file          = f.ca,
		client_cert_file = f.wrong_cert,
		client_key_file  = f.wrong_key,
		alpn             = []string{"http/1.1"},
	})
	if !testing.expectf(t, wrong_ctx != nil, "client_context_ex wrong: %s", wwhy) { return }
	defer http.tls_engine.context_free(wrong_ctx)
	pw := s3_tls_connect(server_ctx, wrong_ctx, "host-a.test")
	testing.expect(t, !pw.ok, "mTLS with an untrusted client certificate was accepted")
	s3_tls_pair_destroy(&pw)

	// Half-specified client identity is a configuration error.
	bad_ctx, bad_why := http.tls_engine.client_context_ex({
		ca_file          = f.ca,
		client_cert_file = f.client_cert,
	})
	testing.expectf(t, bad_ctx == nil && bad_why != "", "cert without key: ctx=%v why=%q", bad_ctx, bad_why)
}

@(test)
stage3_tls_alpn_negotiation :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)
	if !testing.expect(t, http.tls_engine != nil && http.tls_engine.server_context_ex != nil, "openssl engine not installed") { return }
	f, ok := s3_write_cert_files(t)
	if !ok { return }
	defer os.remove_all(f.dir)

	// Server preference is h2 over stage3/1 even though the client lists stage3/1 first.
	server_ctx, swhy := http.tls_engine.server_context_ex({
		cert_file = f.a_cert,
		key_file  = f.a_key,
		alpn      = []string{"h2", "stage3/1"},
	})
	if !testing.expectf(t, server_ctx != nil, "server_context_ex: %s", swhy) { return }
	defer http.tls_engine.context_free(server_ctx)

	client_ctx, cwhy := http.tls_engine.client_context_ex({
		ca_file = f.ca,
		alpn    = []string{"stage3/1", "h2"},
	})
	if !testing.expectf(t, client_ctx != nil, "client_context_ex: %s", cwhy) { return }
	defer http.tls_engine.context_free(client_ctx)

	p := s3_tls_connect(server_ctx, client_ctx, "host-a.test")
	if testing.expect(t, p.ok, "ALPN negotiation handshake failed") {
		testing.expect_value(t, http.tls_engine.alpn_protocol(p.client), "h2")
		testing.expect_value(t, http.tls_engine.alpn_protocol(p.server), "h2")
	}
	s3_tls_pair_destroy(&p)

	// Default server ALPN (empty config) negotiates http/1.1 when the client offers it.
	def_ctx, dwhy := http.tls_engine.server_context_ex({cert_file = f.a_cert, key_file = f.a_key})
	if !testing.expectf(t, def_ctx != nil, "server_context_ex default: %s", dwhy) { return }
	defer http.tls_engine.context_free(def_ctx)

	h1_ctx, h1why := http.tls_engine.client_context_ex({ca_file = f.ca, alpn = []string{"http/1.1"}})
	if !testing.expectf(t, h1_ctx != nil, "client_context_ex http/1.1: %s", h1why) { return }
	defer http.tls_engine.context_free(h1_ctx)
	ph := s3_tls_connect(def_ctx, h1_ctx, "host-a.test")
	if testing.expect(t, ph.ok, "default ALPN handshake failed") {
		testing.expect_value(t, http.tls_engine.alpn_protocol(ph.client), "http/1.1")
		testing.expect_value(t, http.tls_engine.alpn_protocol(ph.server), "http/1.1")
	}
	s3_tls_pair_destroy(&ph)

	// A client offering only an unsupported protocol still connects, with no ALPN selected.
	h2_ctx, h2why := http.tls_engine.client_context_ex({ca_file = f.ca, alpn = []string{"h2"}})
	if !testing.expectf(t, h2_ctx != nil, "client_context_ex h2: %s", h2why) { return }
	defer http.tls_engine.context_free(h2_ctx)
	pn := s3_tls_connect(def_ctx, h2_ctx, "host-a.test")
	if testing.expect(t, pn.ok, "ALPN no-overlap handshake failed") {
		testing.expect_value(t, http.tls_engine.alpn_protocol(pn.client), "")
		testing.expect_value(t, http.tls_engine.alpn_protocol(pn.server), "")
	}
	s3_tls_pair_destroy(&pn)
}

@(test)
stage3_tls_custom_ca_cache :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)
	f, ok := s3_write_cert_files(t)
	if !ok { return }
	defer os.remove_all(f.dir)

	ctx1 := openssl.client_ctx(f.ca)
	if !testing.expect(t, ctx1 != nil, "client_ctx(custom CA) failed") { return }
	ctx2 := openssl.client_ctx(f.ca)
	testing.expectf(t, ctx2 == ctx1, "custom CA context was not cached: %p vs %p", ctx1, ctx2)
	openssl.SSL_CTX_free(ctx2)

	for _ in 0 ..< 32 {
		c := openssl.client_ctx(f.ca)
		testing.expectf(t, c == ctx1, "cache returned a different context: %p vs %p", c, ctx1)
		if c == nil { return }
		openssl.SSL_CTX_free(c)
	}
	openssl.SSL_CTX_free(ctx1)

	// The cache owns a reference: it stays usable after callers release theirs.
	ctx3 := openssl.client_ctx(f.ca)
	if !testing.expect(t, ctx3 == ctx1, "cached context was freed with the last caller reference") { return }
	ssl := openssl.SSL_new(ctx3)
	testing.expect(t, ssl != nil, "SSL_new on cached custom CA context failed")
	if ssl != nil { openssl.SSL_free(ssl) }
	openssl.SSL_CTX_free(ctx3)

	// The engine's client_context_ex uses the same cached context when no extra config is needed.
	if testing.expect(t, http.tls_engine != nil && http.tls_engine.client_context_ex != nil, "openssl engine not installed") {
		tc1, why1 := http.tls_engine.client_context_ex({ca_file = f.ca})
		tc2, why2 := http.tls_engine.client_context_ex({ca_file = f.ca})
		testing.expectf(t, tc1 != nil && why1 == "", "engine client_context_ex 1: %s", why1)
		testing.expectf(t, tc2 != nil && why2 == "", "engine client_context_ex 2: %s", why2)
		if tc1 != nil { http.tls_engine.context_free(tc1) }
		if tc2 != nil { http.tls_engine.context_free(tc2) }
	}
}

// --- Coalesced WebSocket-over-TLS batch writes ---

// Only sessions from this test's unique cert/CA paths are counted, so other tests running in
// parallel (using the shared engine) don't affect the write count.
@(private="file")
S3_Count_State :: struct {
	mu:           sync.Mutex,
	target_cert:  string,
	target_ca:    string,
	server_ctx:   http.TLS_Context,
	client_ctx:   http.TLS_Context,
	sessions:     [32]http.TLS_Session,
	session_len:  int,
	writes:       int,
}

@(private="file")
s3_count: S3_Count_State
@(private="file")
s3_real_engine: http.TLS_Engine
@(private="file")
s3_count_engine: http.TLS_Engine

@(private="file")
s3_count_mark_ctx :: proc(ctx: http.TLS_Context, server_side: bool) {
	if ctx == nil { return }
	sync.guard(&s3_count.mu)
	if server_side { s3_count.server_ctx = ctx } else { s3_count.client_ctx = ctx }
}

@(private="file")
s3_count_mark_session :: proc(ctx: http.TLS_Context, s: http.TLS_Session, server_side: bool) {
	if ctx == nil || s == nil { return }
	sync.guard(&s3_count.mu)
	target := s3_count.server_ctx if server_side else s3_count.client_ctx
	if target == nil || ctx != target { return }
	if s3_count.session_len < len(s3_count.sessions) {
		s3_count.sessions[s3_count.session_len] = s
		s3_count.session_len += 1
	}
}

@(private="file")
s3_count_server_context :: proc(cert_file, key_file: string) -> (ctx: http.TLS_Context, why: string) {
	ctx, why = s3_real_engine.server_context(cert_file, key_file)
	if ctx != nil {
		matched := false
		{
			sync.guard(&s3_count.mu)
			matched = len(s3_count.target_cert) > 0 && cert_file == s3_count.target_cert
		}
		if matched { s3_count_mark_ctx(ctx, true) }
	}
	return
}

@(private="file")
s3_count_client_context :: proc(ca_file: string) -> (ctx: http.TLS_Context, why: string) {
	ctx, why = s3_real_engine.client_context(ca_file)
	if ctx != nil {
		matched := false
		{
			sync.guard(&s3_count.mu)
			matched = len(s3_count.target_ca) > 0 && ca_file == s3_count.target_ca
		}
		if matched { s3_count_mark_ctx(ctx, false) }
	}
	return
}

@(private="file")
s3_count_server_session :: proc(ctx: http.TLS_Context) -> http.TLS_Session {
	s := s3_real_engine.server_session(ctx)
	s3_count_mark_session(ctx, s, true)
	return s
}

@(private="file")
s3_count_client_session :: proc(ctx: http.TLS_Context, host: string, is_ip: bool) -> http.TLS_Session {
	s := s3_real_engine.client_session(ctx, host, is_ip)
	s3_count_mark_session(ctx, s, false)
	return s
}

@(private="file")
s3_count_write :: proc(s: http.TLS_Session, buf: []byte) -> http.TLS_Result {
	{
		sync.guard(&s3_count.mu)
		for i in 0 ..< s3_count.session_len {
			if s3_count.sessions[i] == s {
				s3_count.writes += 1
				break
			}
		}
	}
	return s3_real_engine.write(s, buf)
}

@(private="file")
s3_count_reset :: proc() {
	sync.guard(&s3_count.mu)
	s3_count.writes = 0
}

@(private="file")
s3_count_writes :: proc() -> int {
	sync.guard(&s3_count.mu)
	return s3_count.writes
}

@(private="file")
s3_copy_file_to :: proc(src, dst: string) -> bool {
	data, err := os.read_entire_file(src, context.temp_allocator)
	if err != nil { return false }
	return os.write_entire_file(dst, data) == nil
}

@(private="file")
S3_Coalesce_Run :: struct {
	t:        ^testing.T,
	send:     int,
	received: int,
	opened:   bool,
	closed:   bool,
	ok:       bool,
	code:     u16,
	writes:   int,
}

@(private="file")
s3_coalesce_callbacks :: proc(r: ^S3_Coalesce_Run) -> ws.Callbacks {
	r.ok = true
	return {
		user_data = r,
		on_open = proc(c: ^ws.Conn) {
			r := (^S3_Coalesce_Run)(c.user_data)
			r.opened = true
			// Ignore anything counted during the TLS/HTTP handshake, then queue many small frames
			// at once: send_next hands them to tls_send as one batch and TLS coalesces them.
			s3_count_reset()
			for i in 0 ..< r.send {
				if ws.send_text(c, fmt.tprintf("batch-%i", i)) != .Ok { r.ok = false }
			}
		},
		on_message = proc(c: ^ws.Conn, kind: ws.Message_Kind, data: []byte) {
			r := (^S3_Coalesce_Run)(c.user_data)
			if kind != .Text { r.ok = false }
			want := fmt.tprintf("batch-%i", r.received)
			if string(data) != want { r.ok = false }
			r.received += 1
			if r.received == r.send {
				r.writes = s3_count_writes()
				ws.close(c, .Normal)
			}
		},
		on_close = proc(c: ^ws.Conn, code: u16, _: string) {
			r := (^S3_Coalesce_Run)(c.user_data)
			r.closed = true
			r.code = code
		},
	}
}

@(test)
stage3_tls_ws_coalesced_batch_echo :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 20 * time.Second)
	if !testing.expect(t, http.tls_engine != nil && openssl.ENGINE.write != nil, "openssl engine not installed") { return }

	dir, derr := os.make_directory_temp("", "odin-http-stage3-ws-*", context.temp_allocator)
	if !testing.expect(t, derr == nil, "make temp dir") { return }
	defer os.remove_all(dir)
	// Unique copies of the localhost cert/CA so only this test's sessions are counted.
	cert := strings.concatenate({dir, "/localhost.pem"}, context.temp_allocator)
	key := strings.concatenate({dir, "/localhost.key"}, context.temp_allocator)
	ca := strings.concatenate({dir, "/ca.pem"}, context.temp_allocator)
	if !testing.expect(t, s3_copy_file_to(S3_TLS_DIR + "server_a.pem", cert) &&
		s3_copy_file_to(S3_TLS_DIR + "server_a.key", key) &&
		s3_copy_file_to(S3_TLS_DIR + "ca_a.pem", ca), "copy test certs") { return }

	old_engine := http.tls_engine
	s3_real_engine = old_engine^
	s3_count_engine = s3_real_engine
	s3_count_engine.server_context = s3_count_server_context
	s3_count_engine.client_context = s3_count_client_context
	s3_count_engine.server_session = s3_count_server_session
	s3_count_engine.client_session = s3_count_client_session
	s3_count_engine.write = s3_count_write
	{
		sync.guard(&s3_count.mu)
		s3_count.target_cert = cert
		s3_count.target_ca = ca
		s3_count.server_ctx = nil
		s3_count.client_ctx = nil
		s3_count.session_len = 0
		s3_count.writes = 0
	}
	http.tls_engine = &s3_count_engine
	defer http.tls_engine = old_engine

	handler := server.handler(proc(req: ^server.Request, res: ^server.Response) {
		ws.upgrade(req, res, {max_message_size = 1 << 20}, {
			on_message = proc(c: ^ws.Conn, kind: ws.Message_Kind, data: []byte) {
				ws.send(c, kind, data)
			},
		})
	})
	opts := server.Default_Server_Opts
	opts.tls = server.TLS_Opts{cert_file = cert, key_file = key}
	ts := server_start(t, handler, opts)
	defer server_stop(ts)

	if !testing.expect_value(t, nbio.acquire_thread_event_loop(), nil) { return }
	defer nbio.release_thread_event_loop()

	N :: 24
	r := S3_Coalesce_Run{t = t, send = N}
	_, err := ws.dial(fmt.tprintf("wss://localhost:%i/", ts.port), {
		opts = {max_message_size = 1 << 20},
		tls_ca_file = ca,
	}, s3_coalesce_callbacks(&r))
	if !testing.expectf(t, err == ws.Dial_Error.None, "dial: %v", err) { return }

	for start := time.tick_now(); !r.closed && time.tick_since(start) < 15 * time.Second; {
		nbio.tick(10 * time.Millisecond)
	}
	testing.expectf(t, r.opened && r.closed, "opened=%v closed=%v received=%i", r.opened, r.closed, r.received)
	testing.expectf(t, r.received == N && r.ok, "received %i/%i ok=%v", r.received, N, r.ok)
	testing.expectf(t, r.code == 1000, "close code %v", r.code)
	// Without coalescing this would be at least N client writes + N server echo writes. With
	// coalescing the whole batch takes one client write plus one or two server echo writes.
	testing.expectf(t, r.writes >= 1 && r.writes <= 6, "expected coalesced writes (<=6), got %i for %i echoed frames", r.writes, N)
}
