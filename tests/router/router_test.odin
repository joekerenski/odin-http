package tests_router

import "core:strings"
import "core:testing"

import http "../.."
import router "../../router"
import server "../../server"

@(private="file")
noop_handler :: proc() -> server.Handler {
	return server.handler(proc(_: ^server.Request, _: ^server.Response) {})
}

@(private="file")
check_match :: proc(
	t: ^testing.T,
	r: ^router.Router,
	method: http.Method,
	path: string,
	want_pattern: string,
	want_params: []string,
) {
	rt, params, ok := router.router_match(r, method, path, context.temp_allocator)
	if want_pattern == "" {
		if ok {
			testing.expectf(t, false, "%v %q unexpectedly matched %q", method, path, rt.pattern)
		}
		return
	}
	if !testing.expectf(t, ok && rt.pattern == want_pattern, "%v %q: want %q, got %q (ok=%v)", method, path, want_pattern, rt.pattern if ok else "<none>", ok) {
		return
	}
	if !testing.expectf(t, len(params) == len(want_params), "%q: got params %v, want %v", path, params, want_params) {
		return
	}
	for p, i in want_params {
		testing.expectf(t, params[i] == p, "%q: param %d = %q, want %q", path, i, params[i], p)
	}
}

@(test)
precedence_and_matching :: proc(t: ^testing.T) {
	r: router.Router
	router.router_init(&r)
	defer router.router_destroy(&r)

	// Register less-specific routes first to prove precedence is structural, not insertion order.
	testing.expect(t, router.route_get(&r, "/users/:id", noop_handler()) == .None)
	testing.expect(t, router.route_get(&r, "/users/me", noop_handler()) == .None)
	testing.expect(t, router.route_get(&r, "/files/*path", noop_handler()) == .None)
	testing.expect(t, router.route_get(&r, "/files/:id", noop_handler()) == .None)
	testing.expect(t, router.route_get(&r, "/files/special", noop_handler()) == .None)
	testing.expect(t, router.route_get(&r, "/", noop_handler()) == .None)
	testing.expect(t, router.route_get(&r, "/dir/", noop_handler()) == .None)
	testing.expect(t, router.route_all(&r, "/any/:x", noop_handler()) == .None)

	check_match(t, &r, .Get, "/", "/", nil)
	check_match(t, &r, .Get, "/users/me", "/users/me", nil)
	check_match(t, &r, .Get, "/users/42", "/users/:id", []string{"42"})
	check_match(t, &r, .Get, "/users/a%2Fb", "/users/:id", []string{"a%2Fb"})
	check_match(t, &r, .Get, "/users/", "", nil)

	check_match(t, &r, .Get, "/files/special", "/files/special", nil)
	check_match(t, &r, .Get, "/files/other", "/files/:id", []string{"other"})
	check_match(t, &r, .Get, "/files/a/b", "/files/*path", []string{"a/b"})
	check_match(t, &r, .Get, "/files/special/x", "/files/*path", []string{"special/x"})
	check_match(t, &r, .Get, "/files", "/files/*path", []string{""})
	check_match(t, &r, .Get, "/files/", "/files/*path", []string{""})

	check_match(t, &r, .Get, "/dir/", "/dir/", nil)
	check_match(t, &r, .Get, "/dir", "", nil)
	check_match(t, &r, .Get, "/users/42/", "", nil)
	check_match(t, &r, .Get, "//", "", nil)
	check_match(t, &r, .Get, "", "", nil)
	check_match(t, &r, .Get, "users/42", "", nil)

	// route_all matches any method, but explicit method routes win.
	check_match(t, &r, .Get, "/any/value", "/any/:x", []string{"value"})
	check_match(t, &r, .Post, "/any/value", "/any/:x", []string{"value"})
	check_match(t, &r, .Delete, "/any/value", "/any/:x", []string{"value"})

	// HEAD falls back to a GET route.
	check_match(t, &r, .Head, "/users/42", "/users/:id", []string{"42"})

	// Method mismatch.
	check_match(t, &r, .Post, "/users/42", "", nil)

	// A method-specific route beats route_all on the same path.
	testing.expect(t, router.route_get(&r, "/any/value", noop_handler()) == .None)
	check_match(t, &r, .Get, "/any/value", "/any/value", nil)
	check_match(t, &r, .Post, "/any/value", "/any/:x", []string{"value"})
}

@(test)
route_errors_and_double_destroy :: proc(t: ^testing.T) {
	r: router.Router
	router.router_init(&r)

	testing.expect(t, router.route_get(&r, "/users/:id", noop_handler()) == .None)
	testing.expect(t, router.route_get(&r, "/users/:id", noop_handler()) == .Duplicate)
	testing.expect(t, router.route_get(&r, "/users/:uid/posts", noop_handler()) == .Param_Conflict)
	testing.expect(t, router.route_get(&r, "/users/:id/posts", noop_handler()) == .None)

	testing.expect(t, router.route_get(&r, "/files/*path", noop_handler()) == .None)
	testing.expect(t, router.route_get(&r, "/files/*rest", noop_handler()) == .Param_Conflict)
	testing.expect(t, router.route_get(&r, "/files/*path", noop_handler()) == .Duplicate)

	testing.expect(t, router.route_get(&r, "users", noop_handler()) == .Invalid_Pattern)
	testing.expect(t, router.route_get(&r, "/users/:", noop_handler()) == .Invalid_Pattern)
	testing.expect(t, router.route_get(&r, "/users/*", noop_handler()) == .Invalid_Pattern)
	testing.expect(t, router.route_get(&r, "/users/*path/more", noop_handler()) == .Invalid_Pattern)
	testing.expect(t, router.route_add(&r, cast(http.Method)99, "/bad-method", noop_handler()) == .Invalid_Method)

	// 17 captures exceed MAX_PARAMS.
	b := strings.builder_make(0, 128, context.temp_allocator)
	for i in 0 ..< router.MAX_PARAMS + 1 {
		strings.write_string(&b, "/:")
		strings.write_byte(&b, 'a' + byte(i % 26))
	}
	too_many := strings.to_string(b)
	testing.expectf(t, router.route_get(&r, too_many, noop_handler()) == .Too_Many_Params, "pattern %q", too_many)

	// Failed registrations must not have partially inserted anything.
	check_match(t, &r, .Get, "/users/42/posts", "/users/:id/posts", []string{"42"})
	check_match(t, &r, .Get, "/users/42/nope", "", nil)

	router.router_destroy(&r)
	router.router_destroy(&r)
}

@(test)
groups_and_prefixes :: proc(t: ^testing.T) {
	r: router.Router
	router.router_init(&r)
	defer router.router_destroy(&r)

	api := router.group(&r, "/api")
	v1 := router.group_sub(api, "v1")
	testing.expect(t, router.group_get(v1, "/items/:id", noop_handler()) == .None)
	testing.expect(t, router.group_post(v1, "/items", noop_handler()) == .None)
	testing.expect(t, router.group_get(api, "/ping", noop_handler()) == .None)

	check_match(t, &r, .Get, "/api/v1/items/7", "/api/v1/items/:id", []string{"7"})
	check_match(t, &r, .Post, "/api/v1/items", "/api/v1/items", nil)
	check_match(t, &r, .Get, "/api/ping", "/api/ping", nil)

	// Trailing slashes in the group prefix don't produce double slashes.
	trailing := router.group(&r, "/v2/")
	testing.expect(t, router.group_get(trailing, "/health", noop_handler()) == .None)
	check_match(t, &r, .Get, "/v2/health", "/v2/health", nil)

	root := router.group(&r)
	testing.expect(t, router.group_get(root, "/root", noop_handler()) == .None)
	check_match(t, &r, .Get, "/root", "/root", nil)
}

@(test)
param_helpers :: proc(t: ^testing.T) {
	req: server.Request
	req.url_params = []string{"a%20b", "x%ZZ", "plus+sign"}
	req.param_names = []string{"id", "bad", "plus"}

	raw, ok := router.param(&req, "id")
	testing.expect(t, ok && raw == "a%20b")

	_, ok = router.param(&req, "missing")
	testing.expect(t, !ok)

	decoded, dec_ok := router.param_decoded(&req, "id", context.temp_allocator)
	testing.expect(t, dec_ok && decoded == "a b")

	_, bad_ok := router.param_decoded(&req, "bad", context.temp_allocator)
	testing.expect(t, !bad_ok)

	plus, plus_ok := router.param_decoded(&req, "plus", context.temp_allocator)
	testing.expect(t, plus_ok && plus == "plus+sign")

	// Mismatched name/value slices are rejected.
	req.param_names = req.param_names[:1]
	_, mismatch_ok := router.param(&req, "id")
	testing.expect(t, !mismatch_ok)
}

@(private="file")
MW_State :: struct {
	buf: [64]byte,
	len: int,
}

@(private="file")
MW_Append :: proc(st: ^MW_State, s: string) {
	copy(st.buf[st.len:], s)
	st.len += len(s)
}

@(private="file")
MW_Entry :: struct {
	tag:   string,
	state: ^MW_State,
}

@(private="file")
make_middleware :: proc(entry: ^MW_Entry) -> server.Handler {
	return server.Handler{
		user_data = entry,
		handle = proc(h: ^server.Handler, req: ^server.Request, res: ^server.Response) {
			e := (^MW_Entry)(h.user_data)
			MW_Append(e.state, e.tag)
			if next, has := h.next.?; has {
				next.handle(next, req, res)
			}
		},
	}
}

@(test)
live_server_end_to_end :: proc(t: ^testing.T) {
	r: router.Router
	router.router_init(&r)
	defer router.router_destroy(&r)

	testing.expect(t, router.route_get(&r, "/users/:id", server.Handler{
		handle = proc(_: ^server.Handler, req: ^server.Request, res: ^server.Response) {
			id, _ := router.param(req, "id")
			dec, dec_ok := router.param_decoded(req, "id", context.temp_allocator)
			server.respond_plain(res, strings.concatenate({
				"get raw=", id,
				" decoded=", dec,
				" ok=", "1" if dec_ok else "0",
			}, context.temp_allocator))
		},
	}) == .None)

	testing.expect(t, router.route_get(&r, "/users/me", server.handler(proc(_: ^server.Request, res: ^server.Response) {
		server.respond_plain(res, "static me")
	})) == .None)

	testing.expect(t, router.route_post(&r, "/users/:id", server.Handler{
		handle = proc(_: ^server.Handler, req: ^server.Request, res: ^server.Response) {
			id, _ := router.param(req, "id")
			server.respond_plain(res, strings.concatenate({"post ", id}, context.temp_allocator))
		},
	}) == .None)

	testing.expect(t, router.route_get(&r, "/files/*path", server.Handler{
		handle = proc(_: ^server.Handler, req: ^server.Request, res: ^server.Response) {
			path, _ := router.param(req, "path")
			server.respond_plain(res, strings.concatenate({"file=", path}, context.temp_allocator))
		},
	}) == .None)

	testing.expect(t, router.route_all(&r, "/any", server.handler(proc(_: ^server.Request, res: ^server.Response) {
		server.respond_plain(res, "any")
	})) == .None)

	st: MW_State
	entry_a := MW_Entry{tag = "A", state = &st}
	entry_b := MW_Entry{tag = "B", state = &st}
	api := router.group(&r, "/api")
	router.group_use(api, make_middleware(&entry_a))
	v1 := router.group_sub(api, "/v1")
	router.group_use(v1, make_middleware(&entry_b))
	testing.expect(t, router.group_get(v1, "/items/:id", server.Handler{
		user_data = &st,
		handle = proc(h: ^server.Handler, req: ^server.Request, res: ^server.Response) {
			state := (^MW_State)(h.user_data)
			id, _ := router.param(req, "id")
			server.respond_plain(res, strings.concatenate({
				"order=", string(state.buf[:state.len]),
				" id=", id,
			}, context.temp_allocator))
		},
	}) == .None)

	opts := server.Default_Server_Opts
	opts.redirect_head_to_get = false
	ts := server_start(t, router.router_handler(&r), opts)
	defer server_stop(ts)

	resp := roundtrip(ts, "GET /users/a%20b HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
	testing.expectf(t, status_of(resp) == 200 && body_of(resp) == "get raw=a%20b decoded=a b ok=1", "got %q", resp)

	resp = roundtrip(ts, "GET /users/me HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
	testing.expectf(t, status_of(resp) == 200 && body_of(resp) == "static me", "got %q", resp)

	resp = roundtrip(ts, "POST /users/xyz HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
	testing.expectf(t, status_of(resp) == 200 && body_of(resp) == "post xyz", "got %q", resp)

	resp = roundtrip(ts, "GET /files/a/b/c HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
	testing.expectf(t, status_of(resp) == 200 && body_of(resp) == "file=a/b/c", "got %q", resp)

	resp = roundtrip(ts, "DELETE /any HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
	testing.expectf(t, status_of(resp) == 200 && body_of(resp) == "any", "got %q", resp)

	st.len = 0
	resp = roundtrip(ts, "GET /api/v1/items/7 HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
	testing.expectf(t, status_of(resp) == 200 && body_of(resp) == "order=AB id=7", "got %q", resp)

	// Default 405 is deterministic enum order and includes implicit HEAD for GET.
	resp = roundtrip(ts, "DELETE /users/abc HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
	testing.expectf(t, status_of(resp) == 405, "got %q", resp)
	testing.expectf(t, strings.contains(resp, "allow: GET, POST, HEAD\r\n"), "got %q", resp)

	resp = roundtrip(ts, "OPTIONS /users/abc HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
	testing.expectf(t, status_of(resp) == 405, "got %q", resp)
	testing.expectf(t, strings.contains(resp, "allow: GET, POST, HEAD\r\n"), "got %q", resp)

	// Unknown path is 404 for every method.
	resp = roundtrip(ts, "GET /nope HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
	testing.expectf(t, status_of(resp) == 404, "got %q", resp)
	resp = roundtrip(ts, "DELETE /nope HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
	testing.expectf(t, status_of(resp) == 404, "got %q", resp)

	// HEAD with redirect_head_to_get disabled still falls back to the GET route, without a body.
	resp = roundtrip(ts, "HEAD /users/abc HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
	testing.expectf(t, status_of(resp) == 200 && strings.contains(resp, "content-length: ") && body_of(resp) == "", "got %q", resp)
}

@(test)
custom_not_found_and_method_not_allowed :: proc(t: ^testing.T) {
	r: router.Router
	router.router_init(&r)
	defer router.router_destroy(&r)

	r.not_found = server.handler(proc(_: ^server.Request, res: ^server.Response) {
		server.respond_plain(res, "custom not found", .Not_Found)
	})
	r.method_not_allowed = server.handler(proc(_: ^server.Request, res: ^server.Response) {
		allow, _ := http.headers_get(res.headers, "allow")
		server.respond_plain(res, strings.concatenate({"blocked:", allow}, context.temp_allocator), .Method_Not_Allowed)
	})

	testing.expect(t, router.route_get(&r, "/only", server.handler(proc(_: ^server.Request, res: ^server.Response) {
		server.respond_plain(res, "ok")
	})) == .None)

	ts := server_start(t, router.router_handler(&r))
	defer server_stop(ts)

	resp := roundtrip(ts, "GET /only HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
	testing.expectf(t, status_of(resp) == 200 && body_of(resp) == "ok", "got %q", resp)

	resp = roundtrip(ts, "GET /missing HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
	testing.expectf(t, status_of(resp) == 404 && body_of(resp) == "custom not found", "got %q", resp)

	resp = roundtrip(ts, "POST /only HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
	testing.expectf(t, status_of(resp) == 405 && body_of(resp) == "blocked:GET, HEAD", "got %q", resp)
	testing.expectf(t, strings.contains(resp, "allow: GET, HEAD\r\n"), "got %q", resp)
}
