package openssl

import http ".."

// odin-http's TLS engine over this package, see `http.TLS_Engine`. Installed when the package is
// imported.
ENGINE := http.TLS_Engine{
	name           = "OpenSSL",
	server_context = engine_server_context,
	client_context = engine_client_context,
	context_free   = engine_context_free,
	server_session = engine_server_session,
	client_session = engine_client_session,
	session_free   = engine_session_free,
	feed           = engine_feed,
	drain          = engine_drain,
	handshake      = engine_handshake,
	read           = engine_read,
	peek           = engine_peek,
	write          = engine_write,
	shutdown       = engine_shutdown,
	buffered       = engine_buffered,
	error_string   = engine_error_string,
	verify_error   = engine_verify_error,

	server_context_ex = engine_server_context_ex,
	client_context_ex = engine_client_context_ex,
	alpn_protocol     = engine_alpn_protocol,
}

@(private, init)
install_engine :: proc "contextless" () {
	http.tls_engine = &ENGINE
}

// A session is the `SSL`, which owns its memory BIOs (`SSL_get_rbio` / `SSL_get_wbio`).
@(private="file")
ssl_of :: #force_inline proc(s: http.TLS_Session) -> ^SSL { return (^SSL)(s) }

@(private="file")
engine_server_context :: proc(cert_file, key_file: string) -> (http.TLS_Context, string) {
	ctx, why := server_ctx(cert_file, key_file)
	return http.TLS_Context(ctx), why
}

@(private="file")
engine_client_context :: proc(ca_file: string) -> (http.TLS_Context, string) {
	ERR_clear_error()
	ctx := client_ctx(ca_file)
	if ctx == nil { return nil, error_string() }
	return http.TLS_Context(ctx), ""
}

@(private="file")
engine_server_context_ex :: proc(cfg: http.TLS_Server_Config) -> (http.TLS_Context, string) {
	ctx, why := server_ctx_ex(cfg)
	return http.TLS_Context(ctx), why
}

@(private="file")
engine_client_context_ex :: proc(cfg: http.TLS_Client_Config) -> (http.TLS_Context, string) {
	ctx, why := client_ctx_ex(cfg)
	if ctx == nil { return nil, why }
	return http.TLS_Context(ctx), ""
}

@(private="file")
engine_context_free :: proc(ctx: http.TLS_Context) {
	SSL_CTX_free((^SSL_CTX)(ctx))
}

@(private="file")
engine_server_session :: proc(ctx: http.TLS_Context) -> http.TLS_Session {
	ERR_clear_error()
	ssl, _, _, ok := server_ssl((^SSL_CTX)(ctx))
	return http.TLS_Session(ssl) if ok else nil
}

@(private="file")
engine_client_session :: proc(ctx: http.TLS_Context, host: string, is_ip: bool) -> http.TLS_Session {
	ERR_clear_error()
	ssl, _, _, ok := client_ssl((^SSL_CTX)(ctx), host, is_ip)
	return http.TLS_Session(ssl) if ok else nil
}

@(private="file")
engine_session_free :: proc(s: http.TLS_Session) {
	SSL_free(ssl_of(s))
}

@(private="file")
engine_feed :: proc(s: http.TLS_Session, ciphertext: []byte) {
	// Memory BIOs grow as needed: everything is taken.
	for rest := ciphertext; len(rest) > 0; {
		chunk := min(len(rest), int(max(i32)))
		n := BIO_write(SSL_get_rbio(ssl_of(s)), raw_data(rest), i32(chunk))
		if n <= 0 || int(n) > chunk { return }
		rest = rest[int(n):]
	}
}

@(private="file")
engine_drain :: proc(s: http.TLS_Session, out: ^[dynamic]byte) -> int {
	return drain_bio(SSL_get_wbio(ssl_of(s)), out)
}

// The result of an SSL call that returned `r` <= 0. Right after the call: `SSL_get_error` looks at
// the thread's error queue, which every operation clears first.
@(private="file")
result_of :: proc(ssl: ^SSL, r: i32) -> http.TLS_Result {
	switch SSL_get_error(ssl, r) {
	case SSL_ERROR_WANT_READ:   return .Want_Read
	case SSL_ERROR_ZERO_RETURN: return .Closed
	}
	return .Failed
}

@(private="file")
engine_handshake :: proc(s: http.TLS_Session) -> http.TLS_Result {
	ssl := ssl_of(s)
	ERR_clear_error()
	r := SSL_do_handshake(ssl)
	if r == 1 { return .Ok }
	return result_of(ssl, r)
}

@(private="file")
engine_read :: proc(s: http.TLS_Session, buf: []byte) -> (int, http.TLS_Result) {
	ssl := ssl_of(s)
	ERR_clear_error()
	r := SSL_read(ssl, raw_data(buf), i32(min(len(buf), int(max(i32)))))
	if r > 0 { return int(r), .Ok }
	return 0, result_of(ssl, r)
}

@(private="file")
engine_peek :: proc(s: http.TLS_Session, buf: []byte) -> (int, http.TLS_Result) {
	ssl := ssl_of(s)
	ERR_clear_error()
	r := SSL_peek(ssl, raw_data(buf), i32(min(len(buf), int(max(i32)))))
	if r > 0 { return int(r), .Ok }
	return 0, result_of(ssl, r)
}

@(private="file")
engine_write :: proc(s: http.TLS_Session, buf: []byte) -> http.TLS_Result {
	ssl := ssl_of(s)
	ERR_clear_error()
	// Memory BIOs grow as needed, so all of it is taken unless it fails.
	want_write_retries := 0
	for rest := buf; len(rest) > 0; {
		chunk := min(len(rest), int(max(i32)))
		r := SSL_write(ssl, raw_data(rest), i32(chunk))
		if r > 0 {
			if int(r) > chunk { return .Failed }
			rest = rest[int(r):]
			want_write_retries = 0
			continue
		}
		switch SSL_get_error(ssl, r) {
		case SSL_ERROR_WANT_WRITE:
			// A memory BIO never blocks; retry a bounded number of times after clearing errors.
			want_write_retries += 1
			if want_write_retries > 8 { return .Failed }
			ERR_clear_error()
			continue
		case SSL_ERROR_WANT_READ:
			return .Want_Read
		case SSL_ERROR_ZERO_RETURN:
			return .Closed
		case:
			return .Failed
		}
	}
	return .Ok
}

@(private="file")
engine_shutdown :: proc(s: http.TLS_Session) {
	ERR_clear_error()
	SSL_shutdown(ssl_of(s))
}

@(private="file")
engine_buffered :: proc(s: http.TLS_Session) -> bool {
	ssl := ssl_of(s)
	return SSL_pending(ssl) > 0 || BIO_ctrl_pending(SSL_get_rbio(ssl)) > 0
}

@(private="file")
engine_error_string :: proc() -> string {
	return error_string()
}

@(private="file")
engine_verify_error :: proc(s: http.TLS_Session) -> string {
	return verify_error(ssl_of(s))
}

@(private="file")
engine_alpn_protocol :: proc(s: http.TLS_Session) -> string {
	return alpn_selected(ssl_of(s))
}
