/*
An HTTP/1.1 client for http:// and https:// (TLS through the system's OpenSSL, the server's
certificate and host name are always verified).

	res, err := client.get("https://example.com/")
	if err != nil { ... }
	defer client.response_destroy(&res)
	fmt.println(res.status, res.body)

`request`/`get` block the calling thread (the request runs on the client's own thread). Inside an HTTP
handler, or anywhere else an nbio event loop runs, use `request_async`, which runs on the calling
thread's event loop.

A request body can be sent as it's produced instead of from memory (a large upload): see
`Body_Source` and `body_from_file`.

Responses are read completely, within `Opts` limits. To process a body as it arrives (a large
download, Server-Sent Events from a streaming API), use `request_stream` / `request_stream_async`
with a `Stream`; `SSE` (sse.odin) parses an event stream. Connections are reused (keep-alive)
unless `Opts.disable_keep_alive` is set.
*/
package client

import "core:bytes"
import "core:encoding/json"
import "core:io"
import "core:mem"
import "core:mem/virtual"
import "core:os"
import "core:strings"
import "core:time"

import http ".."

/*
Called before following a redirect. `status` is the 3xx response's status, `from_url` the URL
requested and `to_url` the resolved target, `hop` the redirect number (1 for the first redirect).
Returning false stops following and delivers the 3xx response to the caller.
*/
Redirect_Callback :: #type proc(status: http.Status, from_url, to_url: string, hop: int, user_data: rawptr) -> bool

Opts :: struct {
	// Establishing the TCP connection, defaults to 10s.
	connect_timeout: time.Duration,
	// The whole request: connecting, TLS, sending the request and receiving the complete
	// response. Defaults to 60s. When streaming, only until the response head has arrived: a
	// body that keeps coming can take as long as it takes (see `stall_timeout`).
	timeout:         time.Duration,
	// The longest wait for any single read, so a server that goes quiet fails even while the
	// total `timeout` has time left. Off by default; 60s when streaming.
	stall_timeout:   time.Duration,
	// Limits on the response: status line and header section (and, separately, trailers) in
	// bytes, defaults to 64 KiB; header count, defaults to 100; body, defaults to 16 MiB (when
	// streaming: any one chunk of a chunked body, the body itself isn't kept).
	max_header_size: int,
	max_headers:     int,
	max_body_size:   int,
	// https://: a PEM file with the CA certificates to trust instead of the system's (e.g. a
	// private CA). Verification can't be turned off.
	tls_ca_file:     string,

	// Connections are kept open after a request and reused for the next one to the same origin
	// (see pool.odin), unless this is set.
	disable_keep_alive: bool,
	// How long an idle connection is kept, defaults to 30s (servers often close theirs after a
	// minute or more). How many are kept per origin, defaults to 4.
	idle_timeout:        time.Duration,
	max_idle_per_host:   int,
	// Maximum HTTP redirects (301/302/303/307/308) to follow automatically. 0 uses the default
	// (10); a negative value disables redirect following and returns the 3xx response directly.
	max_redirects:       int,
	// By default the client adds `Accept-Encoding: gzip, deflate` (unless the caller already set
	// `Accept-Encoding` or `Range`, or the method is HEAD) and transparently decompresses matching
	// responses. Set true to disable this.
	disable_compression: bool,

	// Cancellation token: cancelling it aborts this request with `.Cancelled`.
	cancel: ^Cancel_Token,
	// Stores response cookies and sends matching cookies on requests (including redirect hops).
	jar:    ^Cookie_Jar,
	// An http:// proxy URL, e.g. "http://127.0.0.1:8888" or "http://user:pass@proxy:8888".
	// http:// targets use absolute-form requests through the proxy, https:// targets use CONNECT.
	proxy:    string,
	// Comma-separated hosts, domains, IPs, CIDRs or `*` that bypass `proxy`.
	no_proxy: string,

	// Retries for idempotent requests on transient network errors and 429/502/503/504 responses.
	// Defaults to 0 (no retries; a stale pooled connection is still retried once as before).
	max_retries:   int,
	// Base delay for exponential backoff between retries, defaults to 100ms. `Retry-After` on 429
	// (numeric seconds) overrides it when present, capped by the remaining request `timeout`.
	retry_backoff: time.Duration,

	// Called before following a redirect. When nil, https:// -> http:// downgrades are refused
	// with `.Insecure_Redirect`.
	on_redirect:           Redirect_Callback,
	on_redirect_user_data: rawptr,
}

Default_Opts :: Opts{
	connect_timeout = 10 * time.Second,
	timeout         = 60 * time.Second,
	max_header_size = 64 * mem.Kilobyte,
	max_headers     = 100,
	max_body_size   = 16 * mem.Megabyte,
	idle_timeout    = 30 * time.Second,
	max_idle_per_host = 4,
	max_redirects   = 10,
	retry_backoff   = 100 * time.Millisecond,
}

Error :: enum u8 {
	None,
	// Not an http:// or https:// URL with a host, or it contains user info.
	Invalid_URL,
	Unsupported_Scheme,
	// A request header or cookie that isn't valid (or a header the client sets itself:
	// Content-Length, Transfer-Encoding, Connection, TE, Trailer, Upgrade).
	Invalid_Request,
	// The host name could not be resolved (resolution is blocking).
	Resolve_Failed,
	Connect_Failed,
	// `connect_timeout` or `timeout` passed.
	Timeout,
	// TLS could not be set up, e.g. `tls_ca_file` couldn't be loaded.
	TLS_Setup_Failed,
	// https:// without a TLS engine: import one, e.g. `import _ "odin-http/openssl"`.
	TLS_Unavailable,
	// The server's certificate isn't trusted or isn't for the host (the reason is logged at info level).
	TLS_Verification_Failed,
	TLS_Failed,
	Network_Error,
	// The connection ended before a complete response head arrived.
	Connection_Closed,
	// The connection ended in the middle of the body.
	Truncated,
	Invalid_Response,
	// Over one of the `Opts` limits.
	Response_Too_Large,
	// A Transfer-Encoding other than chunked (the client never asks for one).
	Unsupported_Encoding,
	// A `Stream` callback returned false.
	Cancelled,
	// `request_async`/`request_stream_async` on a thread without an nbio event loop.
	No_Event_Loop,
	// The request's `Body_Source` failed, or produced more or less than its `length`.
	Body_Source_Failed,
	// Followed more than `Opts.max_redirects` redirects.
	Too_Many_Redirects,
	// A redirect would downgrade https:// to http:// (and no `Opts.on_redirect` allowed it).
	Insecure_Redirect,
}

Request :: struct {
	method:  http.Method,
	headers: http.Headers,
	cookies: [dynamic]http.Cookie,
	body:    bytes.Buffer,
	// Sends the body from this, as it's produced, instead of from `body` (which must be empty).
	source:  Body_Source,

	_file:   ^File_Source,
}

/*
A request body produced while it's sent, so it never has to be in memory as a whole (a large file
upload): the client asks for the next part once the previous one is written to the connection, the
server's pace (TCP flow control) sets the pace.

The callbacks run on the thread doing the request (the event loop's for `request_async`, the
client's own thread for `request`), and `user_data` must stay valid until the request ended.

While the body is being sent, each write may take up to `Opts.stall_timeout` (60s unless set)
instead of the request having `timeout` as a whole; `timeout` then counts again from when the body
is sent. If the server responds before the whole body is sent (rejecting it, e.g. 413), the client
stops sending and returns that response.
*/
Body_Source :: struct {
	// Fills (the start of) `buf` with the next part of the body: `n` bytes, more than 0 unless
	// `done`, which is set with the last part. Returning `ok = false` fails the request
	// (`.Body_Source_Failed`).
	read:      proc(buf: []byte, user_data: rawptr) -> (n: int, done: bool, ok: bool),
	user_data: rawptr,
	// The body's size in bytes, sent as Content-Length. -1 when it isn't known up front: then the
	// body is sent with chunked transfer coding (which some servers don't accept for requests).
	length:    int,
	// Starts the body over from the beginning, called before it's sent. Optional: with it a
	// request can go out on a reused (keep-alive) connection and be retried on a new one if that
	// turns out to be closed (see `should_retry`); without it, it always gets a new connection.
	rewind:    proc(user_data: rawptr) -> bool,
}

/*
Sends the file at `path` as the request body (see `Body_Source`), read as it's sent; its size is the
Content-Length. The file stays open until `request_destroy`, the request can be sent more than once.
*/
body_from_file :: proc(req: ^Request, path: string, allocator := context.allocator) -> os.Error {
	f := os.open(path) or_return
	size, err := os.file_size(f)
	if err != nil {
		os.close(f)
		return err
	}
	if req._file != nil { file_source_destroy(req._file) }
	fs := new(File_Source, allocator)
	fs^ = {file = f, size = int(size), allocator = allocator}
	req._file = fs

	req.source = {
		user_data = fs,
		length    = fs.size,
		read = proc(buf: []byte, user_data: rawptr) -> (n: int, done: bool, ok: bool) {
			fs := (^File_Source)(user_data)
			left := fs.size - fs.offset
			if left == 0 { return 0, true, true }
			n, _ = os.read_at(fs.file, buf[:min(len(buf), left)], i64(fs.offset))
			// The file shrank since: the promised length can't be sent.
			if n <= 0 { return 0, false, false }
			fs.offset += n
			return n, fs.offset == fs.size, true
		},
		rewind = proc(user_data: rawptr) -> bool {
			(^File_Source)(user_data).offset = 0
			return true
		},
	}
	return nil
}

@(private)
File_Source :: struct {
	file:      ^os.File,
	size:      int,
	offset:    int,
	allocator: mem.Allocator,
}

@(private)
file_source_destroy :: proc(fs: ^File_Source) {
	os.close(fs.file)
	free(fs, fs.allocator)
}

// Initializes the request with sane defaults using the given allocator.
request_init :: proc(r: ^Request, method := http.Method.Get, allocator := context.allocator) {
	r^ = {}
	r.method = method
	http.headers_init(&r.headers, allocator)
	r.cookies = make([dynamic]http.Cookie, allocator)
	bytes.buffer_init_allocator(&r.body, 0, 0, allocator)
}

// Destroys the request (idempotent: safe to call twice, or to follow with `request_init`).
// Header keys and values that the user added will have to be deleted by the user.
// Same with any strings inside the cookies.
request_destroy :: proc(r: ^Request) {
	if r == nil { return }
	delete(r.headers._kv)
	delete(r.cookies)
	bytes.buffer_destroy(&r.body)
	if r._file != nil { file_source_destroy(r._file) }
	r^ = {}
}

// Sets the body to `v` as JSON (and the method to POST if it was GET).
with_json :: proc(r: ^Request, v: any, opt: json.Marshal_Options = {}) -> json.Marshal_Error {
	allocator := r.body.buf.allocator
	if allocator.procedure == nil { allocator = context.allocator }
	tmp: bytes.Buffer
	bytes.buffer_init_allocator(&tmp, 0, 0, allocator)
	stream := bytes.buffer_to_stream(&tmp)
	if err := json.marshal_to_writer(io.to_writer(stream), v, opt); err != nil {
		bytes.buffer_destroy(&tmp)
		return err
	}
	bytes.buffer_destroy(&r.body)
	r.body = tmp
	if r.method == .Get { r.method = .Post }
	http.headers_set_content_type(&r.headers, http.mime_to_content_type(.Json))
	return nil
}

Response :: struct {
	status:    http.Status,
	// Lower-case names, repeated headers joined with ", ". Read-only.
	headers:   http.Headers,
	// Trailer fields of a chunked body. Read-only.
	trailers:  http.Headers,
	// From the Set-Cookie headers (unparseable ones are skipped).
	cookies:   []http.Cookie,
	body:      string,
	// The final URL after any redirects.
	final_url: string,

	_arena:     ^virtual.Arena,
	_body:      [dynamic]byte,
	_allocator: mem.Allocator,
}

// Frees everything the response holds (its headers, cookies and body included).
response_destroy :: proc(res: ^Response) {
	if res._arena != nil {
		virtual.arena_destroy(res._arena)
		free(res._arena, res._allocator)
	}
	delete(res._body)
	res^ = {}
}

/*
Called with the response, which then belongs to the callee (`response_destroy`), or with an error
(and nothing to free).
*/
Callback :: #type proc(res: Response, err: Error, user_data: rawptr)

/*
Sends `req` to `url` on the calling thread's nbio event loop. Returns right away; `cb` is called on
this thread once the response is complete or the request failed.

An error is returned (and `cb` isn't called) when the thread has no event loop, the URL or request
is invalid, the host can't be resolved (resolution is blocking) or TLS can't be set up. `req` is
serialized before this returns, it can be destroyed right away, unless it has a `source` (which is
read until the request ended).

`allocator` must be usable from the event loop's thread, it holds the response.
*/
request_async :: proc(req: ^Request, url: string, opts: Opts, user_data: rawptr, cb: Callback, allocator := context.allocator) -> Error {
	return start(req, url, with_defaults(opts), user_data, cb, allocator)
}

/*
Sends `req` to `url` and waits for the complete response. Free it with `response_destroy`.

The request runs on the client's own thread and event loop (started on first use, shared by all
blocking requests, with their connection pool), so this can be called from any thread, but it blocks
the caller: in an HTTP handler use `request_async` instead.
*/
request :: proc(req: ^Request, url: string, opts := Default_Opts, allocator := context.allocator) -> (res: Response, err: Error) {
	job := Job{req = req, url = url, opts = with_defaults(opts), allocator = allocator}
	return run_blocking(&job)
}

/*
Callbacks for a streamed response. Both run on the thread doing the request (the event loop's for
`request_stream_async`, the client's own thread for `request_stream`) and get the request's
`user_data`. Returning false cancels the request: it ends with `.Cancelled` and the connection is
closed. Callbacks never run after the request's `Callback`, or after `request_stream` returned.
*/
Stream :: struct {
	// The final response's status and headers (read-only, valid until the request ends), before
	// any of its body. Optional.
	on_head: proc(status: http.Status, headers: http.Headers, user_data: rawptr) -> bool,
	// The body as it arrives, its framing removed, in order. `data` is only valid during the call.
	on_body: proc(data: []byte, user_data: rawptr) -> bool,
}

/*
`request_async`, with the body handed to `stream` as it arrives instead of collected: the response
given to `cb` has the status, headers and trailers, and an empty body. `timeout` covers the request
until its response head; after that `stall_timeout` (60s unless set) bounds each wait for more.
*/
request_stream_async :: proc(req: ^Request, url: string, opts: Opts, stream: Stream, user_data: rawptr, cb: Callback, allocator := context.allocator) -> Error {
	assert(stream.on_body != nil, "client: a Stream needs on_body")
	return start(req, url, stream_defaults(opts), user_data, cb, allocator, stream, user_data)
}

/*
`request`, with the body handed to `stream` as it arrives (see `request_stream_async`). Blocks
until the response is complete, cancelled or failed; the callbacks run on the client's own thread
meanwhile (see `request`), so data they share with other threads needs synchronizing, and they
must not make blocking requests themselves. The returned response has an empty body.
*/
request_stream :: proc(req: ^Request, url: string, stream: Stream, user_data: rawptr, opts := Default_Opts, allocator := context.allocator) -> (res: Response, err: Error) {
	assert(stream.on_body != nil, "client: a Stream needs on_body")
	job := Job{req = req, url = url, opts = stream_defaults(opts), stream = stream, streaming = true, user_data = user_data, allocator = allocator}
	return run_blocking(&job)
}

@(private)
stream_defaults :: proc(opts: Opts) -> Opts {
	o := with_defaults(opts)
	if o.stall_timeout <= 0 { o.stall_timeout = 60 * time.Second }
	return o
}

// A GET request, see `request`.
get :: proc(url: string, opts := Default_Opts, allocator := context.allocator) -> (Response, Error) {
	r: Request
	request_init(&r, .Get, allocator)
	defer request_destroy(&r)
	return request(&r, url, opts, allocator)
}

@(private)
with_defaults :: proc(opts: Opts) -> Opts {
	o := opts
	if o.connect_timeout <= 0 { o.connect_timeout = Default_Opts.connect_timeout }
	if o.timeout <= 0         { o.timeout         = Default_Opts.timeout }
	if o.max_header_size <= 0 { o.max_header_size = Default_Opts.max_header_size }
	if o.max_headers <= 0     { o.max_headers     = Default_Opts.max_headers }
	if o.max_body_size <= 0   { o.max_body_size   = Default_Opts.max_body_size }
	if o.idle_timeout <= 0    { o.idle_timeout    = Default_Opts.idle_timeout }
	if o.max_idle_per_host <= 0 { o.max_idle_per_host = Default_Opts.max_idle_per_host }
	if o.max_redirects == 0   { o.max_redirects   = Default_Opts.max_redirects }
	if o.max_retries < 0      { o.max_retries      = 0 }
	if o.retry_backoff <= 0   { o.retry_backoff    = Default_Opts.retry_backoff }
	return o
}

// Whether the client should automatically request and decode gzip/deflate for `req`.
@(private)
should_auto_decompress :: proc(req: ^Request, opts: Opts) -> bool {
	if opts.disable_compression || req.method == .Head { return false }
	for name in req.headers._kv {
		if http.ascii_equal_fold(name, "accept-encoding") || http.ascii_equal_fold(name, "range") {
			return false
		}
	}
	return true
}

// Headers the client sets itself (framing, connection management); a request can't set them.
@(private)
RESERVED_HEADERS :: [?]string{"content-length", "transfer-encoding", "connection", "te", "trailer", "upgrade"}

/*
The request as sent: request line, headers (Host, User-Agent and Accept unless set, Connection:
close unless `keep_alive`, Content-Length when there is a body or the method expects one), cookies,
body (unless it comes from `source`). Header names must be tokens and values field-content, cookies must be valid: nothing is
escaped, an invalid request is refused.
*/
format_request :: proc(req: ^Request, t: Target, keep_alive := false, allocator := context.allocator, accept_encoding := false) -> (out: []byte, err: Error) {
	return format_request_with(req, t, nil, keep_alive, allocator, accept_encoding)
}

@(private)
format_request_with :: proc(
	req: ^Request,
	t: Target,
	jar_cookies: []http.Cookie,
	keep_alive := false,
	allocator := context.allocator,
	accept_encoding := false,
	absolute_target := false,
	proxy_auth := "",
) -> (out: []byte, err: Error) {
	sb := strings.builder_make(0, bytes.buffer_length(&req.body) + 256, allocator)
	defer if err != nil { strings.builder_destroy(&sb) }

	strings.write_string(&sb, http.method_string(req.method))
	strings.write_byte(&sb, ' ')
	if absolute_target {
		strings.write_string(&sb, "https://" if t.tls else "http://")
		strings.write_string(&sb, t.host_header)
		strings.write_string(&sb, t.target)
	} else {
		strings.write_string(&sb, t.target)
	}
	strings.write_string(&sb, " HTTP/1.1\r\n")

	for name, value in req.headers._kv {
		if !http.is_token(name) || !http.is_field_value(value) { return nil, .Invalid_Request }
		for reserved in RESERVED_HEADERS {
			if http.ascii_equal_fold(name, reserved) { return nil, .Invalid_Request }
		}
	}

	if !http.headers_has_lower(req.headers, "host") {
		strings.write_string(&sb, "host: ")
		strings.write_string(&sb, t.host_header)
		strings.write_string(&sb, "\r\n")
	}
	if !http.headers_has_lower(req.headers, "user-agent") {
		strings.write_string(&sb, "user-agent: odin-http\r\n")
	}
	if !http.headers_has_lower(req.headers, "accept") {
		strings.write_string(&sb, "accept: */*\r\n")
	}
	if accept_encoding {
		strings.write_string(&sb, "accept-encoding: gzip, deflate\r\n")
	}
	if proxy_auth != "" {
		if !http.is_field_value(proxy_auth) { return nil, .Invalid_Request }
		strings.write_string(&sb, "proxy-authorization: ")
		strings.write_string(&sb, proxy_auth)
		strings.write_string(&sb, "\r\n")
	}
	if !keep_alive { strings.write_string(&sb, "connection: close\r\n") }

	body_len := bytes.buffer_length(&req.body)
	if req.source.read != nil {
		if body_len > 0 || req.source.length < -1 { return nil, .Invalid_Request }
		if req.source.length == -1 {
			strings.write_string(&sb, "transfer-encoding: chunked\r\n")
		} else {
			strings.write_string(&sb, "content-length: ")
			strings.write_int(&sb, req.source.length)
			strings.write_string(&sb, "\r\n")
		}
	} else if body_len > 0 || req.method == .Post || req.method == .Put || req.method == .Patch {
		strings.write_string(&sb, "content-length: ")
		strings.write_int(&sb, body_len)
		strings.write_string(&sb, "\r\n")
	}

	for name, value in req.headers._kv {
		strings.write_string(&sb, name)
		strings.write_string(&sb, ": ")
		strings.write_string(&sb, value)
		strings.write_string(&sb, "\r\n")
	}

	has_cookie := false
	for cookie in req.cookies {
		if !http.cookie_valid(cookie) { return nil, .Invalid_Request }
		if !has_cookie {
			strings.write_string(&sb, "cookie: ")
			has_cookie = true
		} else {
			strings.write_string(&sb, "; ")
		}
		strings.write_string(&sb, cookie.name)
		strings.write_byte(&sb, '=')
		strings.write_string(&sb, cookie.value)
	}
	for cookie in jar_cookies {
		dup := false
		for explicit in req.cookies {
			if explicit.name == cookie.name { dup = true; break }
		}
		if dup { continue }
		if !http.cookie_valid(cookie) { return nil, .Invalid_Request }
		if !has_cookie {
			strings.write_string(&sb, "cookie: ")
			has_cookie = true
		} else {
			strings.write_string(&sb, "; ")
		}
		strings.write_string(&sb, cookie.name)
		strings.write_byte(&sb, '=')
		strings.write_string(&sb, cookie.value)
	}
	if has_cookie { strings.write_string(&sb, "\r\n") }

	strings.write_string(&sb, "\r\n")
	strings.write_bytes(&sb, bytes.buffer_to_bytes(&req.body))
	return sb.buf[:], .None
}
