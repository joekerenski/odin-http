package openssl

import "base:runtime"

import "core:c"
import "core:strings"
import "core:sync"

import http ".."

// Client-side TLS shared by the HTTP client and the WebSocket client: always verifying, used
// non-blocking over memory BIOs (the callers move the ciphertext with nbio).

@(private)
default_client_ctx: ^SSL_CTX
@(private)
default_client_ctx_once: sync.Once

// Custom-CA contexts are cached by `ca_file`: each cache entry owns one reference and every
// `client_ctx` call returns its own reference (`SSL_CTX_up_ref`), so PEM files are parsed once.
@(private)
custom_ca_mu: sync.Mutex
@(private)
custom_ca_cache: map[string]^SSL_CTX

/*
A client context that verifies the server: its certificate chain against the system's trust store,
or the CA certificates in `ca_file` (PEM) when given. TLS 1.2 at least. The host name is checked per
connection, see `client_ssl`.

Returns a reference the caller releases with `SSL_CTX_free`, nil when the context can't be set up
(the reason is in `error_string`).
*/
client_ctx :: proc(ca_file := "") -> ^SSL_CTX {
	if ca_file != "" {
		{
			sync.guard(&custom_ca_mu)
			if custom_ca_cache != nil {
				if cached, ok := custom_ca_cache[ca_file]; ok {
					SSL_CTX_up_ref(cached)
					return cached
				}
			}
		}

		ctx := make_client_ctx(ca_file, "", "", nil)
		if ctx == nil { return nil }

		{
			sync.guard(&custom_ca_mu)
			if custom_ca_cache == nil {
				custom_ca_cache = make(map[string]^SSL_CTX, 8, runtime.heap_allocator())
			}
			if cached, ok := custom_ca_cache[ca_file]; ok {
				SSL_CTX_up_ref(cached)
				SSL_CTX_free(ctx)
				return cached
			}
			key := strings.clone(ca_file, runtime.heap_allocator())
			custom_ca_cache[key] = ctx
			SSL_CTX_up_ref(ctx) // The cache's own reference; the caller keeps the original one.
			return ctx
		}
	}

	// The system trust store is loaded once and shared.
	sync.once_do(&default_client_ctx_once, proc() { default_client_ctx = make_client_ctx("", "", "", nil) })
	if default_client_ctx == nil { return nil }
	SSL_CTX_up_ref(default_client_ctx)
	return default_client_ctx
}

// Extended client context: optional custom CA bundle, optional client certificate/key (mTLS) and
// optional ALPN protocols (in client preference order). Contexts with a client certificate or ALPN
// are fresh; otherwise the cached `client_ctx` is used.
client_ctx_ex :: proc(cfg: http.TLS_Client_Config) -> (ctx: ^SSL_CTX, why: string) {
	if (cfg.client_cert_file == "") != (cfg.client_key_file == "") {
		return nil, "client certificate and key must be given together"
	}
	for p in cfg.alpn {
		if len(p) == 0 || len(p) > 255 {
			return nil, "invalid ALPN protocol list (each protocol must be 1..255 bytes)"
		}
	}
	ERR_clear_error()
	if cfg.client_cert_file == "" && len(cfg.alpn) == 0 {
		ctx = client_ctx(cfg.ca_file)
		if ctx == nil { return nil, error_string() }
		return ctx, ""
	}
	ctx = make_client_ctx(cfg.ca_file, cfg.client_cert_file, cfg.client_key_file, cfg.alpn)
	if ctx == nil { return nil, error_string() }
	return ctx, ""
}

@(private="file")
make_client_ctx :: proc(ca_file, client_cert_file, client_key_file: string, alpn: []string) -> ^SSL_CTX {
	ctx := SSL_CTX_new(TLS_client_method())
	if ctx == nil { return nil }

	ok: c.int
	if ca_file == "" {
		ok = SSL_CTX_set_default_verify_paths(ctx)
	} else {
		ok = SSL_CTX_load_verify_locations(ctx, strings.clone_to_cstring(ca_file, context.temp_allocator), nil)
	}
	if ok != 1 || SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION) != 1 {
		SSL_CTX_free(ctx)
		return nil
	}
	SSL_CTX_set_options(ctx, SSL_OP_NO_RENEGOTIATION | SSL_OP_NO_COMPRESSION)
	SSL_CTX_ctrl(ctx, SSL_CTRL_MODE, SSL_MODE_RELEASE_BUFFERS, nil)
	SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, nil)

	if client_cert_file != "" || client_key_file != "" {
		if client_cert_file == "" || client_key_file == "" ||
		   SSL_CTX_use_certificate_chain_file(ctx, strings.clone_to_cstring(client_cert_file, context.temp_allocator)) != 1 ||
		   SSL_CTX_use_PrivateKey_file(ctx, strings.clone_to_cstring(client_key_file, context.temp_allocator), SSL_FILETYPE_PEM) != 1 ||
		   SSL_CTX_check_private_key(ctx) != 1 {
			SSL_CTX_free(ctx)
			return nil
		}
	}

	if len(alpn) > 0 {
		wire, enc_ok := alpn_encode(alpn, context.temp_allocator)
		if !enc_ok {
			SSL_CTX_free(ctx)
			return nil
		}
		if SSL_CTX_set_alpn_protos(ctx, raw_data(wire), c.uint(len(wire))) != 0 {
			SSL_CTX_free(ctx)
			return nil
		}
	}
	return ctx
}

@(fini, private="file")
custom_ca_cache_fini :: proc "contextless" () {
	if len(custom_ca_cache) == 0 { return }
	context = runtime.default_context()
	allocator := runtime.heap_allocator()
	for key, ctx in custom_ca_cache {
		if ctx != nil { SSL_CTX_free(ctx) }
		delete(key, allocator)
	}
	delete(custom_ca_cache)
	custom_ca_cache = nil
}

/*
A client connection to `host` (a name, or an IP address without brackets) over memory BIOs:
ciphertext from the server goes into `rbio`, ciphertext for the server comes out of `wbio`. Both
are owned by `ssl` (freed by `SSL_free`).

Names are sent as SNI and must match the certificate; addresses get no SNI (RFC 6066 3) and must
be in the certificate's IP SANs.
*/
client_ssl :: proc(ctx: ^SSL_CTX, host: string, is_ip: bool) -> (ssl: ^SSL, rbio, wbio: ^BIO, ok: bool) {
	ssl = SSL_new(ctx)
	if ssl == nil { return }
	rbio = BIO_new(BIO_s_mem())
	wbio = BIO_new(BIO_s_mem())
	if rbio == nil || wbio == nil {
		if rbio != nil { BIO_free(rbio) }
		if wbio != nil { BIO_free(wbio) }
		SSL_free(ssl)
		return nil, nil, nil, false
	}
	SSL_set_bio(ssl, rbio, wbio)
	SSL_set_connect_state(ssl)

	chost := strings.clone_to_cstring(host, context.temp_allocator)
	if is_ip {
		ok = X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(ssl), chost) == 1
	} else {
		ok = SSL_set_tlsext_host_name(ssl, chost) == 1 && SSL_set1_host(ssl, chost) == 1
	}
	if !ok {
		SSL_free(ssl)
		return nil, nil, nil, false
	}
	return
}

// The ALPN protocol negotiated on `ssl`, "" when none was. Borrowed from the SSL, valid until freed.
alpn_selected :: proc(ssl: ^SSL) -> string {
	data: [^]u8
	length: c.uint
	SSL_get0_alpn_selected(ssl, &data, &length)
	if data == nil || length == 0 { return "" }
	return string(data[:int(length)])
}

// Why the certificate was rejected, "" when verification didn't fail.
verify_error :: proc(ssl: ^SSL) -> string {
	v := SSL_get_verify_result(ssl)
	if v == X509_V_OK { return "" }
	return string(X509_verify_cert_error_string(v))
}

// OpenSSL's queued errors as text (clears the queue).
error_string :: proc(allocator := context.temp_allocator) -> string {
	sb := strings.builder_make(allocator)
	for {
		e := ERR_get_error()
		if e == 0 { break }
		buf: [256]byte
		ERR_error_string_n(e, raw_data(buf[:]), len(buf))
		if strings.builder_len(sb) > 0 { strings.write_string(&sb, "; ") }
		strings.write_string(&sb, string(cstring(raw_data(buf[:]))))
	}
	if strings.builder_len(sb) == 0 { return "unknown error" }
	return strings.to_string(sb)
}

// Moves the ciphertext waiting in `wbio` to the end of `out`, returns how much.
drain_bio :: proc(wbio: ^BIO, out: ^[dynamic]byte) -> int {
	total := 0
	for {
		pending := int(BIO_ctrl_pending(wbio))
		if pending <= 0 { return total }
		at := len(out)
		non_zero_resize(out, at + pending)
		n := int(BIO_read(wbio, raw_data(out[at:]), i32(pending)))
		non_zero_resize(out, at + max(n, 0))
		if n <= 0 { return total }
		total += n
	}
}
