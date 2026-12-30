package tests_unit

import "core:testing"

import http "../.."
import router "../../router"
import server "../../server"

@(private="file")
noop :: proc() -> server.Handler {
	return server.handler(proc(_: ^server.Request, _: ^server.Response) {})
}

@(test)
segment_routes :: proc(t: ^testing.T) {
	r: router.Router
	router.router_init(&r)
	defer router.router_destroy(&r)

	testing.expect(t, router.route_get(&r, "/", noop()) == .None)
	testing.expect(t, router.route_get(&r, "/users/:id", noop()) == .None)
	testing.expect(t, router.route_get(&r, "/users/:id/comments/:cid", noop()) == .None)
	testing.expect(t, router.route_get(&r, "/dir/", noop()) == .None)
	testing.expect(t, router.route_get(&r, "/static/*path", noop()) == .None)
	testing.expect(t, router.route_post(&r, "/users", noop()) == .None)

	Case :: struct { method: http.Method, path, pattern: string, params: []string }
	cases := []Case{
		{.Get, "/", "/", {}},
		{.Get, "/users/42", "/users/:id", {"42"}},
		{.Get, "/users/a%2Fb", "/users/:id", {"a%2Fb"}},
		{.Get, "/users/42/comments/7", "/users/:id/comments/:cid", {"42", "7"}},
		{.Get, "/dir/", "/dir/", {}},
		{.Get, "/static", "/static/*path", {""}},
		{.Get, "/static/", "/static/*path", {""}},
		{.Get, "/static/a/b.css", "/static/*path", {"a/b.css"}},
		{.Post, "/users", "/users", {}},
		{.Get, "/users", "", nil},
		{.Get, "/users/", "", nil},
		{.Get, "/users//comments/7", "", nil},
		{.Get, "/users/42/", "", nil},
		{.Get, "/users/42/comments", "", nil},
		{.Get, "/dir", "", nil},
		{.Get, "//", "", nil},
		{.Get, "", "", nil},
		{.Get, "users/42", "", nil},
		{.Put, "/users", "", nil},
	}
	for c in cases {
		route, params, ok := router.router_match(&r, c.method, c.path, context.temp_allocator)
		if c.pattern == "" {
			testing.expectf(t, !ok, "%v %q matched %q", c.method, c.path, route.pattern if ok else "")
			continue
		}
		testing.expectf(t, ok && route.pattern == c.pattern, "%v %q: want %q, got %v", c.method, c.path, c.pattern, route.pattern if ok else "<none>")
		if ok {
			testing.expectf(t, len(params) == len(c.params), "%q params %v", c.path, params)
			for p, i in c.params {
				if i < len(params) { testing.expectf(t, params[i] == p, "%q params %v", c.path, params) }
			}
		}
	}
}
