package openssl

import "base:runtime"

import "core:c"
import "core:mem"
import "core:strings"
import "core:sync"

import http ".."

// Server-side TLS for the HTTP server, used non-blocking over memory BIOs like the clients.

/*
A server context with the certificate chain (PEM, leaf first) and private key (PEM) from the given
files: TLS 1.2 at least, for TLS 1.2 only ECDHE key exchange with AEAD ciphers (Mozilla's
"intermediate" profile, no CBC) in the server's order of preference, no renegotiation, no
compression, ALPN "http/1.1", and buffers released while a connection is idle.

Returns nil and the reason when the files can't be used.
*/
server_ctx :: proc(cert_file, key_file: string) -> (ctx: ^SSL_CTX, why: string) {
	return server_ctx_ex(http.TLS_Server_Config{cert_file = cert_file, key_file = key_file})
}

// Extended server context: primary certificate, optional SNI certificates (distinct host names
// each with their own certificate/key), optional client certificate verification (mTLS) and
// custom ALPN protocols (default `{"http/1.1"}`).
server_ctx_ex :: proc(cfg: http.TLS_Server_Config) -> (ctx: ^SSL_CTX, why: string) {
	ERR_clear_error()
	allocator := runtime.heap_allocator()

	ctx, why = build_server_ctx(
		cfg.cert_file,
		cfg.key_file,
		cfg.client_ca_file,
		cfg.require_client_cert,
		cfg.alpn,
	)
	if ctx == nil { return nil, why }

	idx := server_extras_idx()
	extras := (^Server_Extras)(SSL_CTX_get_ex_data(ctx, idx))
	if extras == nil {
		SSL_CTX_free(ctx)
		return nil, "server context data missing"
	}

	for sc in cfg.sni_certs {
		if sc.host == "" || sc.cert_file == "" || sc.key_file == "" {
			SSL_CTX_free(ctx)
			return nil, "SNI certificate needs host, cert_file and key_file"
		}
		sni_ctx, sni_why := build_server_ctx(
			sc.cert_file,
			sc.key_file,
			cfg.client_ca_file,
			cfg.require_client_cert,
			cfg.alpn,
		)
		if sni_ctx == nil {
			SSL_CTX_free(ctx)
			return nil, sni_why
		}
		append(&extras.sni, Server_SNI_Entry{host = strings.clone(sc.host, allocator), ctx = sni_ctx})
	}
	if len(extras.sni) > 0 {
		SSL_CTX_set_tlsext_servername_callback(ctx, rawptr(select_sni))
		SSL_CTX_set_tlsext_servername_arg(ctx, rawptr(extras))
	}
	return ctx, ""
}

// A server connection over memory BIOs (owned by `ssl`), see `client_ssl`.
server_ssl :: proc(ctx: ^SSL_CTX) -> (ssl: ^SSL, rbio, wbio: ^BIO, ok: bool) {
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
	SSL_set_accept_state(ssl)
	return ssl, rbio, wbio, true
}

// --- Extended context internals ---

// Extra data owned by a server SSL_CTX: the per-context ALPN wire list and the SNI table. Kept in
// OpenSSL ex_data so it is freed exactly when the context (and every SSL using it) is done.
@(private="file")
Server_SNI_Entry :: struct {
	host: string,
	ctx:  ^SSL_CTX,
}

@(private="file")
Server_Extras :: struct {
	alloc:     mem.Allocator,
	alpn_wire: []byte,
	sni:       [dynamic]Server_SNI_Entry,
}

@(private="file")
server_extras_free :: proc "c" (parent: rawptr, ptr: rawptr, ad: rawptr, idx: c.int, argl: c.long, argp: rawptr) {
	ex := (^Server_Extras)(ptr)
	if ex == nil { return }
	context = runtime.default_context()
	for e in ex.sni {
		if e.ctx != nil { SSL_CTX_free(e.ctx) }
		if len(e.host) > 0 { delete(e.host, ex.alloc) }
	}
	if ex.sni != nil { delete(ex.sni) }
	if ex.alpn_wire != nil { delete(ex.alpn_wire, ex.alloc) }
	free(ex, ex.alloc)
}

@(private="file")
server_extras_index: c.int = -1
@(private="file")
server_extras_once: sync.Once

@(private="file")
server_extras_idx :: proc() -> c.int {
	sync.once_do(&server_extras_once, proc() {
		server_extras_index = CRYPTO_get_ex_new_index(
			CRYPTO_EX_INDEX_SSL_CTX,
			0,
			nil,
			nil,
			nil,
			server_extras_free,
		)
	})
	return server_extras_index
}

// Encodes a protocol list in ALPN wire format: 1-byte length followed by the protocol bytes.
@(private)
alpn_encode :: proc(protocols: []string, allocator: mem.Allocator) -> (wire: []byte, ok: bool) {
	total := 0
	for p in protocols {
		if len(p) == 0 || len(p) > 255 { return nil, false }
		total += 1 + len(p)
	}
	if total == 0 { return nil, true }
	wire = make([]byte, total, allocator)
	at := 0
	for p in protocols {
		wire[at] = byte(len(p))
		at += 1
		copy(wire[at:], transmute([]byte)p)
		at += len(p)
	}
	return wire, true
}

@(private="file")
SERVER_ALPN_DEFAULT :: "http/1.1"

@(private="file")
server_alpn_wire :: proc(protocols: []string, allocator: mem.Allocator) -> (wire: []byte, ok: bool) {
	if len(protocols) == 0 {
		default := [1]string{SERVER_ALPN_DEFAULT}
		return alpn_encode(default[:], allocator)
	}
	return alpn_encode(protocols, allocator)
}

@(private="file")
apply_server_defaults :: proc(ctx: ^SSL_CTX) -> bool {
	if SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION) != 1 { return false }
	if SSL_CTX_set_cipher_list(ctx, TLS12_CIPHERS) != 1 { return false }
	SSL_CTX_set_options(ctx, SSL_OP_NO_RENEGOTIATION | SSL_OP_NO_COMPRESSION | SSL_OP_SERVER_PREFERENCE)
	SSL_CTX_ctrl(ctx, SSL_CTRL_MODE, SSL_MODE_RELEASE_BUFFERS, nil)
	return true
}

@(private="file")
load_server_cert_key :: proc(ctx: ^SSL_CTX, cert_file, key_file: string) -> (why: string) {
	if SSL_CTX_use_certificate_chain_file(ctx, strings.clone_to_cstring(cert_file, context.temp_allocator)) != 1 {
		return strings.concatenate({"certificate ", cert_file, ": ", error_string()}, context.temp_allocator)
	}
	if SSL_CTX_use_PrivateKey_file(ctx, strings.clone_to_cstring(key_file, context.temp_allocator), SSL_FILETYPE_PEM) != 1 {
		return strings.concatenate({"private key ", key_file, ": ", error_string()}, context.temp_allocator)
	}
	if SSL_CTX_check_private_key(ctx) != 1 {
		return strings.concatenate({"private key doesn't match the certificate: ", error_string()}, context.temp_allocator)
	}
	return ""
}

@(private="file")
apply_server_client_verify :: proc(ctx: ^SSL_CTX, ca_file: string, require_client_cert: bool) -> (why: string) {
	if !require_client_cert && ca_file == "" { return "" }
	if ca_file != "" {
		if SSL_CTX_load_verify_locations(ctx, strings.clone_to_cstring(ca_file, context.temp_allocator), nil) != 1 {
			return strings.concatenate({"client CA ", ca_file, ": ", error_string()}, context.temp_allocator)
		}
	} else {
		if SSL_CTX_set_default_verify_paths(ctx) != 1 {
			return strings.concatenate({"client CA system store: ", error_string()}, context.temp_allocator)
		}
	}
	mode := c.int(SSL_VERIFY_PEER | (SSL_VERIFY_FAIL_IF_NO_PEER_CERT if require_client_cert else 0))
	SSL_CTX_set_verify(ctx, mode, nil)
	return ""
}

@(private="file")
build_server_ctx :: proc(
	cert_file, key_file, client_ca_file: string,
	require_client_cert: bool,
	alpn: []string,
) -> (ctx: ^SSL_CTX, why: string) {
	allocator := runtime.heap_allocator()

	// Each context owns its own ALPN wire list through ex_data; SNI secondary contexts have their
	// own reference so a session switched to one keeps what it needs independently.
	extras := new(Server_Extras, allocator)
	extras^ = {alloc = allocator}
	extras.sni.allocator = allocator

	wire, enc_ok := server_alpn_wire(alpn, allocator)
	if !enc_ok {
		free(extras, allocator)
		return nil, "invalid ALPN protocol list (each protocol must be 1..255 bytes)"
	}
	extras.alpn_wire = wire

	ctx = SSL_CTX_new(TLS_server_method())
	if ctx == nil {
		why = error_string()
		delete(extras.alpn_wire, allocator)
		free(extras, allocator)
		return nil, why
	}

	idx := server_extras_idx()
	if idx < 0 || SSL_CTX_set_ex_data(ctx, idx, rawptr(extras)) != 1 {
		delete(extras.alpn_wire, allocator)
		free(extras, allocator)
		SSL_CTX_free(ctx)
		return nil, "could not attach server context data"
	}
	// From here `SSL_CTX_free` frees `extras` through the ex_data callback.

	if !apply_server_defaults(ctx) {
		why = error_string()
		SSL_CTX_free(ctx)
		return nil, why
	}
	SSL_CTX_set_alpn_select_cb(ctx, select_alpn, rawptr(&extras.alpn_wire))
	if why = apply_server_client_verify(ctx, client_ca_file, require_client_cert); why != "" {
		SSL_CTX_free(ctx)
		return nil, why
	}
	if why = load_server_cert_key(ctx, cert_file, key_file); why != "" {
		SSL_CTX_free(ctx)
		return nil, why
	}
	return ctx, ""
}

@(private="file")
select_alpn :: proc "c" (ssl: ^SSL, out: ^[^]u8, outlen: ^u8, input: [^]u8, inlen: c.uint, arg: rawptr) -> c.int {
	wire := (^[]byte)(arg)
	if wire == nil || len(wire^) == 0 { return SSL_TLSEXT_ERR_NOACK }
	if SSL_select_next_proto(out, outlen, raw_data(wire^), c.uint(len(wire^)), input, inlen) == OPENSSL_NPN_NEGOTIATED {
		return SSL_TLSEXT_ERR_OK
	}
	return SSL_TLSEXT_ERR_NOACK
}

@(private="file")
select_sni :: proc "c" (ssl: ^SSL, ad: ^c.int, arg: rawptr) -> c.int {
	ex := (^Server_Extras)(arg)
	if ex == nil { return SSL_TLSEXT_ERR_OK }
	name := SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name)
	if name == nil { return SSL_TLSEXT_ERR_OK }
	host := string(cstring(name))
	for e in ex.sni {
		if http.ascii_equal_fold(e.host, host) {
			SSL_set_SSL_CTX(ssl, e.ctx)
			return SSL_TLSEXT_ERR_OK
		}
	}
	return SSL_TLSEXT_ERR_OK
}

// TLS 1.2 cipher suites (TLS 1.3 has its own, all AEAD): forward secrecy and AEAD only.
@(private)
TLS12_CIPHERS :: "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305"
