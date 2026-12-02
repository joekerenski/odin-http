/*
A program with the server, the client and the WebSocket package, and no TLS engine: scripts/test.sh
builds it without OpenSSL's linker path and checks the binary doesn't link OpenSSL. Only importing
`odin-http/openssl` may do that.
*/
package no_openssl

import "core:fmt"
import "core:os"

import http "../.."
import "../../client"
import ws "../../websocket"

main :: proc() {
	// Never true: the calls are here so everything they use is compiled in.
	if len(os.args) > 1000 {
		s: http.Server
		h := http.handler(proc(req: ^http.Request, res: ^http.Response) {
			ws.upgrade(req, res, {}, {})
		})
		fmt.println(http.listen_and_serve(&s, h))
		res, err := client.get("https://example.com/")
		fmt.println(res.status, err)
		_, derr := ws.dial("wss://example.com/", {}, {})
		fmt.println(derr)
	}
}
