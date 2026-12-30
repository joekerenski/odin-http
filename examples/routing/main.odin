package routing_example

import "core:encoding/json"
import "core:fmt"
import "core:log"
import "core:strings"

import http "../.."
import router "../../router"
import server "../../server"

Hello_Req_Payload :: struct {
	name: string,
}

Hello_Res_Payload :: struct {
	message: string,
}

main :: proc() {
	context.logger = log.create_console_logger()

	s: server.Server

	r: router.Router
	router.router_init(&r)

	router.route_get(&r, "/", server.handler(proc(req: ^server.Request, res: ^server.Response) {
			server.respond_html(
				res,
				`
        <html>
            <body>
                <h1>Welcome to the front page!</h1>
            </body>
        </html>`,
			)
		}))

	// Route matching is implemented using an implementation of Lua patterns, see the docs on them here:
	// https://www.lua.org/pil/20.2.html
	// They are very similar to regex patterns but a bit more limited, which makes them much easier to implement since Odin does not have a regex implementation.

	router.route_get(&r, "/hello/:name", server.handler(proc(req: ^server.Request, res: ^server.Response) {
		server.respond_plain(res, strings.concatenate({ "Hello, ", req.url_params[0] }))
		server.respond(res)
	}))

	// JSON/body example.
	router.route_post(&r, "/ping", server.handler(proc(req: ^server.Request, res: ^server.Response) {
		server.body(
			req,
			user_data = res,
			cb = proc(res: rawptr, body: server.Body, err: server.Body_Error) {
				res := cast(^server.Response)res

				if err != nil {
					server.respond(res, server.body_error_status(err))
					return
				}

				p: Hello_Req_Payload
				if err := json.unmarshal_string(body, &p); err != nil {
					log.infof("invalid ping payload %q: %s", body, err)
					server.respond(res, http.Status.Unprocessable_Content)
					return
				}

				server.respond_json(res, Hello_Res_Payload{message = fmt.tprintf("Hello %s!", p.name)})
			},
		)
	}))

	// Custom 404 page.
	router.route_all(&r, "/*path", server.handler(proc(req: ^server.Request, res: ^server.Response) {
			server.respond_plain(res, fmt.tprintf("Welcome, could not find the path %q", req.url_params[0]), .Not_Found)
		}))

	handler := router.router_handler(&r)
	fmt.printf("Server stopped: %s", server.listen_and_serve(&s, handler))
}
