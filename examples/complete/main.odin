package complete_example

import "core:fmt"
import "core:log"
import "core:mem"
import "core:net"
import "core:time"

import http "../.."
import middleware "../../middleware"
import router "../../router"
import server "../../server"
import static_files "../../static"

LoggerOpts :: log.Options{.Level, .Time, .Short_File_Path, .Line, .Terminal_Color, .Thread_Id}

TRACK_LEAKS :: true

main :: proc() {
	context.logger = log.create_console_logger(log.Level.Debug, LoggerOpts)

	when TRACK_LEAKS {
		track: mem.Tracking_Allocator
		mem.tracking_allocator_init(&track, context.allocator)
		context.allocator = mem.tracking_allocator(&track)
	}

	serve()

	when TRACK_LEAKS {
		for _, leak in track.allocation_map {
			fmt.printf("%v leaked %v bytes\n", leak.location, leak.size)
		}
		for bad_free in track.bad_free_array {
			fmt.printf("%v allocation %p was freed badly\n", bad_free.location, bad_free.memory)
		}
	}
}

serve :: proc() {
	s: server.Server
	// Register a graceful shutdown when the program receives a SIGINT signal.
	server.server_shutdown_on_interrupt(&s)

	// Set up routing
	r: router.Router
	router.router_init(&r)
	defer router.router_destroy(&r)

	// Routes are tried in order.
	// Route matching is implemented using an implementation of Lua patterns, see the docs on them here:
	// https://www.lua.org/pil/20.2.html
	// They are very similar to regex patterns but a bit more limited, which makes them much easier to implement since Odin does not have a regex implementation.

	// Matches /users followed by any word (alphanumeric) followed by /comments and then / with any number.
	// The word is available as params[0], and the number as params[1].
	router.route_get(&r, "/users/:user/comments/:comment", server.handler(proc(req: ^server.Request, res: ^server.Response) {
		server.respond_plain(res, fmt.tprintf("user %s, comment: %s", req.url_params[0], req.url_params[1]))
	}))

	cookies := server.handler(cookies)

	// You can apply a rate limit just like any other middleware,
	// this one only applies to the /cookies route, but moving it higher up would match others too:
	rate_limit_data: middleware.Rate_Limit_Data
	defer middleware.rate_limit_destroy(&rate_limit_data)
	limit_msg := "Only one cookie is allowed per second, slow down!"
	limited_cookies := middleware.rate_limit(
		&rate_limit_data,
		&cookies,
		&middleware.Rate_Limit_Opts{window = time.Second, max = 1, on_limit = middleware.rate_limit_message(&limit_msg)},
	)

	router.route_get(&r, "/cookies", limited_cookies)

	router.route_get(&r, "/api", server.handler(api))
	router.route_get(&r, "/ping", server.handler(ping))

	router.route_post(&r, "/echo", server.handler(echo))

	// Can also have specific middleware for each route:
	index_handler := server.handler(index)
	index_with_middleware := server.middleware_proc(
		&index_handler,
		proc(handler: ^server.Handler, req: ^server.Request, res: ^server.Response) {
			// Before calling the actual handler, can check the request and decide to pass to handler or not, or set a header for example.
			log.info("about to call the index handler")

			// Pass the request to the next handler.
			next := handler.next.(^server.Handler)
			next.handle(next, req, res)

			// NOTE: You can't assume that the handler is done/the response is sent here.
		},
	)
	router.route_get(&r, "/", index_with_middleware)

	// Matches every get request that did not match another route.
	router.route_get(&r, "/*path", server.handler(static))

	route_handler := router.router_handler(&r)

	// Start the server on 127.0.0.1:6969.
	err := server.listen_and_serve(&s, route_handler, net.Endpoint{address = net.IP4_Loopback, port = 6969})
	fmt.assertf(err == nil, "server stopped with error: %v", err)
}

/*
Adds a cookie to the response.
*/
cookies :: proc(req: ^server.Request, res: ^server.Response) {
	append(
		&res.cookies,
		http.Cookie{
			name         = "Session",
			value        = "123",
			expires_gmt  = time.now(),
			max_age_secs = 10,
			http_only    = true,
			same_site    = .Lax,
		},
	)
	server.respond_plain(res, "Yo!")
}

/*
Responds with the request's first line encoded into JSON.
*/
api :: proc(req: ^server.Request, res: ^server.Response) {
	if err := server.respond_json(res, req.line); err != nil {
		log.errorf("could not respond with JSON: %s", err)
	}
}

ping :: proc(req: ^server.Request, res: ^server.Response) {
	server.respond_plain(res, "pong")
}

/*
Responds with the contents of the index.html, baked into the compiled binary.
*/
index :: proc(req: ^server.Request, res: ^server.Response) {
	http.headers_set_content_type(&res.headers, "text/html")
	server.body_set(res, #load("static/index.html"))
	server.respond(res)
}

/*
Based on the request path, serves the static folder.
This prevents path traversal attacks and detects the file type based on its extension.
*/
static :: proc(req: ^server.Request, res: ^server.Response) {
	static_files.serve_dir(res, "/", "examples/complete/static", req.url.raw)
}

/*
Parses the request's URL encoded body, then prints it back as the response.
*/
echo :: proc(req: ^server.Request, res: ^server.Response) {
	server.body(req, -1, res, proc(res: rawptr, body: server.Body, err: server.Body_Error) {
		res := cast(^server.Response)res

		if err != nil {
			server.respond(res, server.body_error_status(err))
			log.error(err)
			return
		}

		ma, ok := server.body_url_encoded(body)
		if !ok {
			server.respond(res, http.Status.Bad_Request)
			return
		}

		server.respond_plain(res, fmt.tprint(ma))
	})
}
