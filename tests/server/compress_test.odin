package tests_server

import "core:fmt"
import "core:strings"
import "core:testing"
import "core:time"

import http "../.."
import "../../client"
import server "../../server"
import middleware "../../middleware"

@(test)
server_gzip_compression :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	q: Quarantine
	context.allocator = quarantine_allocator(&q)

	big_text := strings.repeat("compress me please! ", 200, context.temp_allocator)
	Payload :: struct {
		msg:   string,
		items: [32]string,
	}

	inner := server.handler(proc(req: ^server.Request, res: ^server.Response) {
		switch req.url.path {
		case "/text":
			server.respond_plain(res, strings.repeat("compress me please! ", 200, context.temp_allocator))
		case "/json":
			p: Payload
			p.msg = "hello compressed json"
			for &it in p.items { it = "repeated json element value for compression" }
			server.respond_json(res, p)
		case "/small":
			server.respond_plain(res, "tiny")
		case "/png":
			res.status = .OK
			http.headers_set_content_type(&res.headers, "image/png")
			server.body_set(res, strings.repeat("not really png bytes ", 200, context.temp_allocator))
			server.respond(res)
		case:
			server.respond(res, http.Status.Not_Found)
		}
	})
	compressed := middleware.compress(&inner)

	ts := server_start(t, compressed)
	defer server_stop(ts)

	// 1. Raw wire check: Accept-Encoding: gzip compresses /text and /json, sets Content-Encoding + Vary.
	raw := roundtrip(ts, "GET /text HTTP/1.1\r\nHost: x\r\nAccept-Encoding: gzip, deflate\r\n\r\n")
	testing.expectf(t, status_of(raw) == 200 && strings.contains(raw, "content-encoding: gzip") && strings.contains(raw, "vary: Accept-Encoding"), "raw text: %q", raw[:min(300, len(raw))])
	head_end := strings.index(raw, "\r\n\r\n")
	testing.expect(t, head_end > 0 && len(raw) - (head_end + 4) < len(big_text) / 4)

	raw_json := roundtrip(ts, "GET /json HTTP/1.1\r\nHost: x\r\nAccept-Encoding: gzip\r\n\r\n")
	testing.expectf(t, status_of(raw_json) == 200 && strings.contains(raw_json, "content-encoding: gzip") && strings.contains(raw_json, "vary: Accept-Encoding") && !strings.contains(raw_json, "transfer-encoding"),
		"raw json: %q", raw_json[:min(300, len(raw_json))])

	// 2. End-to-end with our client (auto-requests gzip & transparently decompresses).
	res_t, err_t := client.get(fmt.tprintf("http://127.0.0.1:%i/text", ts.port))
	defer client.response_destroy(&res_t)
	testing.expectf(t, err_t == nil && res_t.body == big_text, "client text: err=%v len=%d", err_t, len(res_t.body))

	res_j, err_j := client.get(fmt.tprintf("http://127.0.0.1:%i/json", ts.port))
	defer client.response_destroy(&res_j)
	testing.expectf(t, err_j == nil && strings.contains(res_j.body, "hello compressed json"), "client json: err=%v body=%q", err_j, res_j.body[:min(80, len(res_j.body))])

	// 3. Small bodies (< min_size) are sent uncompressed, with Vary still present.
	raw_small := roundtrip(ts, "GET /small HTTP/1.1\r\nHost: x\r\nAccept-Encoding: gzip\r\n\r\n")
	testing.expectf(t, status_of(raw_small) == 200 && !strings.contains(raw_small, "content-encoding") && strings.contains(raw_small, "vary: Accept-Encoding") && strings.has_suffix(raw_small, "\r\n\r\ntiny"),
		"small: %q", raw_small)

	// 4. Accept-Encoding: gzip;q=0 is respected (no gzip, Vary still set).
	raw_q0 := roundtrip(ts, "GET /text HTTP/1.1\r\nHost: x\r\nAccept-Encoding: gzip;q=0, br\r\n\r\n")
	testing.expectf(t, status_of(raw_q0) == 200 && !strings.contains(raw_q0, "content-encoding") && strings.contains(raw_q0, "vary: Accept-Encoding") && strings.has_suffix(raw_q0, big_text),
		"q=0: %q", raw_q0[:min(300, len(raw_q0))])

	// 5. Non-compressible MIME type (image/png) is skipped untouched.
	raw_png := roundtrip(ts, "GET /png HTTP/1.1\r\nHost: x\r\nAccept-Encoding: gzip\r\n\r\n")
	testing.expectf(t, status_of(raw_png) == 200 && !strings.contains(raw_png, "content-encoding"), "png: %q", raw_png[:min(300, len(raw_png))])
}
