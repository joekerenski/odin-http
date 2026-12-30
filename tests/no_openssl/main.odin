/*
A program with the plain HTTP server, client, WebSocket, router, middleware, static and multipart
packages, and no TLS engine: scripts/test.sh builds it without OpenSSL's linker path and checks the
binary doesn't link OpenSSL. Only importing `odin-http/openssl` may do that.
*/
package no_openssl

import "core:fmt"
import "core:os"
import "core:time"

import http "../.."
import "../../client"
import "../../middleware"
import "../../multipart"
import "../../router"
import "../../server"
import "../../static"
import "../../websocket"

main :: proc() {
	// Never true: the calls are here so everything they use is compiled in.
	if len(os.args) > 1000 {
		r: router.Router
		router.router_init(&r)
		defer router.router_destroy(&r)

		router.route_get(&r, "/", server.handler(proc(req: ^server.Request, res: ^server.Response) {
			_ = http.headers_has(req.headers, "accept")
			websocket.upgrade(req, res, {}, {})
		}))

		limited_inner := server.handler(proc(_: ^server.Request, res: ^server.Response) {
			server.respond_plain(res, "ok")
		})
		limit_opts := middleware.Rate_Limit_Opts{window = time.Second, max = 10}
		limit_data: middleware.Rate_Limit_Data
		_ = middleware.rate_limit(&limit_data, &limited_inner, &limit_opts)
		defer middleware.rate_limit_destroy(&limit_data)

		chain: middleware.Chain
		middleware.chain_init(&chain, router.router_handler(&r))
		defer middleware.chain_destroy(&chain)
		middleware.chain_push(&chain, middleware.compress(middleware.chain_inner(&chain)))

		static_handler := static.dir_handler("/static", ".")
		defer static.dir_handler_destroy(&static_handler)

		s: server.Server
		fmt.println(server.listen_and_serve(&s, middleware.chain_handler(&chain)))

		res, err := client.get("https://example.com/")
		fmt.println(res.status, err)
		client.response_destroy(&res)

		_, derr := websocket.dial("wss://example.com/", {}, {})
		fmt.println(derr)

		w: multipart.Writer
		multipart.writer_init(&w)
		defer multipart.writer_destroy(&w)
		_ = multipart.write_field(&w, "field", "value")
		_ = multipart.writer_close(&w)

		status, ok := http.status_from_string("200")
		buf := make([]byte, 64, context.temp_allocator)
		version := http.version_string({1, 1}, context.temp_allocator)
		fmt.println(status, ok, len(buf), version)
	}
}
