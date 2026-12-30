package http

// A certificate selected by SNI (server name from the ClientHello), from its PEM files.
TLS_SNI_Cert :: struct {
	host:      string,
	cert_file: string,
	key_file:  string,
}

// Extended server context configuration: the primary certificate, optional SNI certificates,
// optional client certificate verification (mTLS), and the ALPN protocols to accept (in server
// preference order; empty defaults to {"http/1.1"}).
TLS_Server_Config :: struct {
	cert_file:           string,
	key_file:            string,
	sni_certs:           []TLS_SNI_Cert,
	client_ca_file:      string,
	require_client_cert: bool,
	alpn:                []string,
}

// Extended client context configuration: the CA bundle (system trust store when empty), an
// optional client certificate and key (mTLS), and the ALPN protocols to offer (client preference
// order; empty offers none).
TLS_Client_Config :: struct {
	ca_file:           string,
	client_cert_file:  string,
	client_key_file:   string,
	alpn:              []string,
}

/*
The TLS implementation behind HTTPS (`Server_Opts.tls`), the client's https:// and the WebSocket
client's wss://. This package doesn't link one: plain HTTP needs no TLS library. Importing one installs
it, for the system's OpenSSL:

	import _ "odin-http/openssl"

Without one, setting up TLS fails (`TLS_Error.Unavailable`, the client's and WebSocket client's
`TLS_Unavailable`) and logs which import is missing; nothing falls back to plain text.

An engine works on memory, never on the socket: ciphertext from the peer goes in with `feed`,
ciphertext for the peer comes out with `drain`, and nbio moves it. Every operation reports its own
failure: `error_string` right after a `.Failed` result tells why.
*/
TLS_Engine :: struct {
	name:           string,

	// A server context with the certificate chain (PEM, leaf first) and key (PEM) from files. Nil and
	// the reason (temp allocated) when they can't be used.
	server_context: proc(cert_file, key_file: string) -> (ctx: TLS_Context, why: string),
	// A client context that verifies servers: against the system's trust store, or the CA
	// certificates in `ca_file` (PEM) when given. Nil and the reason when it can't be set up.
	client_context: proc(ca_file: string) -> (ctx: TLS_Context, why: string),
	// Releases a context. Sessions made from it keep what they need.
	context_free:   proc(ctx: TLS_Context),

	// A server session, nil when it can't be made.
	server_session: proc(ctx: TLS_Context) -> TLS_Session,
	// A client session to `host` (a name, or an IP address without brackets): names are sent as SNI
	// and must match the certificate, addresses must be in its IP SANs. Nil when it can't be made.
	client_session: proc(ctx: TLS_Context, host: string, is_ip: bool) -> TLS_Session,
	session_free:   proc(s: TLS_Session),

	// Ciphertext received from the peer.
	feed:           proc(s: TLS_Session, ciphertext: []byte),
	// Appends the ciphertext waiting for the peer to `out`, returns how much.
	drain:          proc(s: TLS_Session, out: ^[dynamic]byte) -> int,

	// Advances the handshake (clients; servers handshake within `read`). `.Ok` once it's done.
	handshake:      proc(s: TLS_Session) -> TLS_Result,
	// Decrypts into `buf`: `.Ok` with n > 0, `.Want_Read` when more ciphertext is needed, `.Closed`
	// after the peer's close_notify.
	read:           proc(s: TLS_Session, buf: []byte) -> (n: int, res: TLS_Result),
	// Like `read`, leaving the data to be read.
	peek:           proc(s: TLS_Session, buf: []byte) -> (n: int, res: TLS_Result),
	// Encrypts all of `buf` (`.Ok`) or fails.
	write:          proc(s: TLS_Session, buf: []byte) -> TLS_Result,
	// Queues a close_notify.
	shutdown:       proc(s: TLS_Session),
	// Plaintext or ciphertext is held inside, not read yet.
	buffered:       proc(s: TLS_Session) -> bool,

	// Why the last operation on this thread failed (temp allocated).
	error_string:   proc() -> string,
	// Why the peer's certificate was rejected, "" when it wasn't.
	verify_error:   proc(s: TLS_Session) -> string,

	// Optional: engines that don't implement these leave them nil. See `TLS_Server_Config` and
	// `TLS_Client_Config`. The contexts are released with `context_free` as usual.
	server_context_ex: proc(cfg: TLS_Server_Config) -> (ctx: TLS_Context, why: string),
	client_context_ex: proc(cfg: TLS_Client_Config) -> (ctx: TLS_Context, why: string),
	// The ALPN protocol negotiated on `s`, "" when none was. The string is owned by the session and
	// stays valid until it is freed.
	alpn_protocol:     proc(s: TLS_Session) -> string,
}

TLS_Context :: distinct rawptr
TLS_Session :: distinct rawptr

TLS_Result :: enum u8 {
	Ok,
	Want_Read,
	Closed,
	Failed,
}

// A TLS session taken over from the HTTP server, e.g. by `response_hijack` (WebSockets): the new
// owner reads/writes through `session` with the installed `tls_engine` and eventually frees it.
Hijacked_TLS :: struct {
	session: TLS_Session,
}

// The installed engine, set by importing one (see `TLS_Engine`).
tls_engine: ^TLS_Engine

// The import that provides the engine, for error messages.
TLS_ENGINE_HINT :: `no TLS engine: import _ "odin-http/openssl" (or another TLS engine)`
