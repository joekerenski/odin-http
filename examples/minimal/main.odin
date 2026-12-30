package minimal_example

import "core:fmt"
import "core:log"

import server "../../server"

// Minimal server that listens on 127.0.0.1:8080 and responds to every request with 200 Ok.
main :: proc() {
	context.logger = log.create_console_logger(.Debug)

	s: server.Server

	handler := server.handler(proc(_: ^server.Request, res: ^server.Response) {
		res.status = .OK
		server.respond(res)
	})

	server.server_shutdown_on_interrupt(&s)

	fmt.printf("Server stopped: %s", server.listen_and_serve(&s, handler))
}
