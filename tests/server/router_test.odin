package tests_server

import "base:runtime"

import "core:fmt"
import "core:strings"
import "core:testing"

import server "../../server"
import router "../../router"

@(private="file")
test_router: router.Router

@(private="file", init)
router_setup :: proc "contextless" () {
	context = runtime.default_context()
	context.allocator = runtime.heap_allocator()
	router.router_init(&test_router)
	router.route_get(&test_router, "/users/:id", server.handler(proc(req: ^server.Request, res: ^server.Response) {
		id, _ := router.param_decoded(req, "id", context.temp_allocator)
		server.respond_plain(res, fmt.tprintf("user %s raw %s", id, req.url_params[0]))
	}))
	router.route_post(&test_router, "/users/:id", server.handler(proc(req: ^server.Request, res: ^server.Response) {
		server.respond_plain(res, "posted")
	}))
}

@(test)
router_end_to_end :: proc(t: ^testing.T) {
	ts := server_start(t, router.router_handler(&test_router))
	defer server_stop(ts)

	resp := roundtrip(ts, "GET /users/a%20b HTTP/1.1\r\nHost: x\r\n\r\n")
	testing.expectf(t, strings.has_suffix(resp, "user a b raw a%20b"), "got %q", resp)

	resp = roundtrip(ts, "DELETE /users/1 HTTP/1.1\r\nHost: x\r\n\r\n")
	testing.expectf(t, status_of(resp) == 405 && (strings.contains(resp, "allow: GET, POST, HEAD")), "got %q", resp)

	resp = roundtrip(ts, "GET /nope HTTP/1.1\r\nHost: x\r\n\r\n")
	testing.expectf(t, status_of(resp) == 404, "got %q", resp)

}
