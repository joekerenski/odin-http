// Red-team IQA suite 4A: HTTP request smuggling, framing desync, header/CTL parsing and router edges.
//
// Every case is self-contained against an ephemeral loopback server. Security properties asserted:
//   - conflicting framing (CL+TE, conflicting duplicate CL, invalid chunking) is rejected or closed,
//   - an accepted request never lets trailing bytes smuggle a second request on the same connection,
//   - pipelined bodyless/HEAD/chunked/streamed/Expect requests stay in exact response order,
//   - forbidden trailer fields never override routed headers or close the connection,
//   - header names/values/targets reject NUL, CR, CTL, obs-fold and whitespace-before-colon,
//   - spoofed forwarding headers are ignored with trusted_proxies = 0,
//   - router path edges do not crash, hang, or silently normalize.
package tests_iqa

import "core:strings"
import "core:testing"

import http "../../"
import router "../../router"
import server "../../server"

@(private="file")
SD_PIP_CLOSE :: "GET /health HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"

@(private="file")
sd_response_count :: proc(resp: string) -> int {
	n := 0
	rest := resp
	for {
		pos := strings.index(rest, "HTTP/1.1 ")
		if pos < 0 { break }
		n += 1
		rest = rest[pos + 1:]
	}
	return n
}

@(private="file")
sd_status_at :: proc(resp: string, nth: int) -> int {
	rest := resp
	for i in 0 ..= nth {
		pos := strings.index(rest, "HTTP/1.1 ")
		if pos < 0 { return 0 }
		if i == nth {
			if len(rest) - pos < 12 { return 0 }
			s := rest[pos + 9:pos + 12]
			if s[0] < '0' || s[0] > '9' || s[1] < '0' || s[1] > '9' || s[2] < '0' || s[2] > '9' {
				return 0
			}
			return int(s[0] - '0') * 100 + int(s[1] - '0') * 10 + int(s[2] - '0')
		}
		rest = rest[pos + 1:]
	}
	return 0
}

@(private="file")
sd_expect_status :: proc(t: ^testing.T, port: int, raw: string, want: int, label: string) -> string {
	resp := iqa_roundtrip(port, raw)
	got := iqa_status(resp)
	testing.expectf(t, got == want, "%s: want status %d, got %d: %q", label, want, got, resp)
	return resp
}

// A rejected request must produce exactly one response, carry Connection: close and not dispatch
// any bytes appended after it as a second request.
@(private="file")
sd_expect_reject :: proc(t: ^testing.T, port: int, raw: string, want: int, label: string) {
	resp := sd_expect_status(t, port, raw, want, label)
	testing.expectf(t, sd_response_count(resp) == 1, "%s: expected one response, got %d: %q", label, sd_response_count(resp), resp)
	testing.expectf(t, strings.contains(resp, "connection: close"), "%s: missing Connection: close: %q", label, resp)
}

@(private="file")
sd_expect_pipeline :: proc(t: ^testing.T, port: int, raw: string, want: []int, label: string) -> string {
	resp := iqa_roundtrip(port, raw)
	testing.expectf(t, sd_response_count(resp) == len(want), "%s: want %d responses, got %d: %q",
		label, len(want), sd_response_count(resp), resp)
	for w, i in want {
		got := sd_status_at(resp, i)
		testing.expectf(t, got == w, "%s: response %d want %d, got %d: %q", label, i, w, got, resp)
	}
	return resp
}

// Test application: routes needed to exercise framing, trailers, streaming bodies and echo headers.
@(private="file")
sd_app_handler :: proc() -> server.Handler {
	return server.handler(proc(req: ^server.Request, res: ^server.Response) {
		if req.method == .Connect {
			server.respond_plain(res, "connect-not-allowed", .Method_Not_Allowed)
			return
		}
		switch req.url.path {
		case "/health":
			server.respond_plain(res, "ok")
		case "/echo":
			server.body(req, -1, res, proc(ud: rawptr, b: server.Body, err: server.Body_Error) {
				res := (^server.Response)(ud)
				if err != nil {
					server.respond_plain(res, "body_err", server.body_error_status(err))
					return
				}
				req := server.response_request(res)
				host, _ := http.headers_get(req.headers, "host")
				cookie, _ := http.headers_get(req.headers, "cookie")
				sb := strings.builder_make(server.response_arena(res))
				strings.write_string(&sb, "body=")
				strings.write_string(&sb, b)
				strings.write_string(&sb, " path=")
				strings.write_string(&sb, req.url.path)
				strings.write_string(&sb, " host=")
				strings.write_string(&sb, host)
				strings.write_string(&sb, " scheme=")
				strings.write_string(&sb, server.request_scheme(req))
				strings.write_string(&sb, " cookie=")
				strings.write_string(&sb, cookie)
				if cv, has_cv := http.request_cookie_get(req, "a"); has_cv {
					strings.write_string(&sb, " cookie_a=")
					strings.write_string(&sb, cv)
				}
				for k, v in http.headers_entries(req.trailers) {
					strings.write_string(&sb, " trailer:")
					strings.write_string(&sb, k)
					strings.write_byte(&sb, '=')
					strings.write_string(&sb, v)
				}
				server.respond_plain(res, strings.to_string(sb))
			})
		case "/stream-echo":
			server.body_stream(req, 4 * 1024 * 1024, res, proc(ud: rawptr, data: []byte, done: bool, err: server.Body_Error) {
				res := (^server.Response)(ud)
				_ = data
				if err != nil {
					server.respond_plain(res, "stream_err", server.body_error_status(err))
					return
				}
				if done {
					server.respond_plain(res, "stream_done")
					return
				}
				server.body_stream_next(server.response_request(res))
			})
		case "/204":
			res.status = .No_Content
			server.body_set(res, "MUST_BE_STRIPPED")
			server.respond(res)
		case "/304":
			res.status = .Not_Modified
			server.body_set(res, "MUST_BE_STRIPPED")
			server.respond(res)
		case "/trailers":
			http.headers_set(&res.headers, "trailer", "x-check")
			s := server.response_stream(res, .OK)
			_ = server.response_stream_write_string(s, "chunked")
			_ = server.response_stream_set_trailer(s, "x-check", "abc")
			server.response_stream_end(s)
		case:
			server.respond_plain(res, "not-found", .Not_Found)
		}
	})
}

// 1. CL/TE conflict, duplicate CL, Transfer-Encoding matrix and HTTP/1.0 framing.
@(test)
sd_cl_te_framing_matrix :: proc(t: ^testing.T) {
	st := iqa_start(sd_app_handler())
	defer iqa_stop(st)
	port := st.port

	// Both field orders: Transfer-Encoding wins, response is 200 and the connection MUST close so
	// the pipelined GET /health is never interpreted as a second request.
	r1 := sd_expect_status(t, port, "POST /echo HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\nGET /health HTTP/1.1\r\nHost: x\r\n\r\n", 200, "CL then TE")
	testing.expectf(t, sd_response_count(r1) == 1, "CL+TE smuggled a second response: %q", r1)
	testing.expect(t, strings.contains(r1, "connection: close"))
	testing.expect(t, strings.contains(r1, "body=hello"))

	r2 := sd_expect_status(t, port, "POST /echo HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n5\r\nhello\r\n0\r\n\r\nGET /health HTTP/1.1\r\nHost: x\r\n\r\n", 200, "TE then CL")
	testing.expectf(t, sd_response_count(r2) == 1, "TE+CL smuggled a second response: %q", r2)
	testing.expect(t, strings.contains(r2, "connection: close"))
	testing.expect(t, strings.contains(r2, "body=hello"))

	// Duplicate and list Content-Length rules.
	r3 := sd_expect_pipeline(t, port,
		"POST /echo HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\nhello" + SD_PIP_CLOSE,
		[]int{200, 200}, "identical duplicate CL")
	testing.expect(t, strings.contains(r3, "body=hello"))

	r4 := sd_expect_pipeline(t, port,
		"POST /echo HTTP/1.1\r\nHost: x\r\nContent-Length: 5, 5\r\n\r\nhello" + SD_PIP_CLOSE,
		[]int{200, 200}, "identical CL list")
	testing.expect(t, strings.contains(r4, "body=hello"))

	r5 := sd_expect_pipeline(t, port,
		"POST /echo HTTP/1.1\r\nHost: x\r\nContent-Length: 5 \r\n\r\nhello" + SD_PIP_CLOSE,
		[]int{200, 200}, "CL trailing OWS")
	testing.expect(t, strings.contains(r5, "body=hello"))

	sd_expect_reject(t, port, "POST /echo HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\nhello" + SD_PIP_CLOSE, 400, "conflicting duplicate CL")
	sd_expect_reject(t, port, "POST /echo HTTP/1.1\r\nHost: x\r\nContent-Length: 5, 6\r\n\r\nhello" + SD_PIP_CLOSE, 400, "conflicting CL list")
	for cl in ([]string{"+5", "-5", "0x5", "5x", "", "  ", "99999999999999999999999999", "5 5"}) {
		raw := strings.concatenate({
			"POST /echo HTTP/1.1\r\nHost: x\r\nContent-Length: ", cl,
			"\r\n\r\nhello", SD_PIP_CLOSE,
		}, context.temp_allocator)
		sd_expect_reject(t, port, raw, 400, strings.concatenate({"invalid CL ", cl}, context.temp_allocator))
	}

	// Transfer-Encoding syntax / coding matrix.
	sd_expect_reject(t, port, "POST /echo HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked, chunked\r\n\r\n0\r\n\r\n" + SD_PIP_CLOSE, 400, "TE chunked, chunked")
	sd_expect_reject(t, port, "POST /echo HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: identity\r\n\r\n" + SD_PIP_CLOSE, 400, "TE identity")
	sd_expect_reject(t, port, "POST /echo HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked, identity\r\n\r\n0\r\n\r\n" + SD_PIP_CLOSE, 400, "TE chunked, identity")
	sd_expect_reject(t, port, "POST /echo HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked, gzip\r\n\r\n0\r\n\r\n" + SD_PIP_CLOSE, 400, "TE chunked, gzip")
	sd_expect_reject(t, port, "POST /echo HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n" + SD_PIP_CLOSE, 400, "duplicate TE headers")
	sd_expect_reject(t, port, "POST /echo HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked;foo=bar\r\n\r\n0\r\n\r\n" + SD_PIP_CLOSE, 400, "TE chunked parameter")
	sd_expect_reject(t, port, "POST /echo HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: ,\r\n\r\n0\r\n\r\n" + SD_PIP_CLOSE, 400, "TE only comma")
	sd_expect_reject(t, port, "POST /echo HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: gzip\r\n\r\n0\r\n\r\n" + SD_PIP_CLOSE, 400, "TE gzip alone")
	sd_expect_reject(t, port, "POST /echo HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n" + SD_PIP_CLOSE, 501, "TE gzip, chunked")

	// Acceptable TE forms (OWS, case, empty list elements ignored per RFC 9110 5.6.1.2).
	r6 := sd_expect_pipeline(t, port,
		"POST /echo HTTP/1.1\r\nHost: x\r\nTransfer-Encoding:\tchunked\t\r\n\r\n5\r\nhello\r\n0\r\n\r\n" + SD_PIP_CLOSE,
		[]int{200, 200}, "TE OWS")
	testing.expect(t, strings.contains(r6, "body=hello"))
	r7 := sd_expect_pipeline(t, port,
		"POST /echo HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: CHUNKED\r\n\r\n5\r\nhello\r\n0\r\n\r\n" + SD_PIP_CLOSE,
		[]int{200, 200}, "TE uppercase")
	testing.expect(t, strings.contains(r7, "body=hello"))
	_ = sd_expect_pipeline(t, port,
		"POST /echo HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked,\r\n\r\n0\r\n\r\n" + SD_PIP_CLOSE,
		[]int{200, 200}, "TE trailing empty list element")
	_ = sd_expect_pipeline(t, port,
		"POST /echo HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: , chunked\r\n\r\n0\r\n\r\n" + SD_PIP_CLOSE,
		[]int{200, 200}, "TE leading empty list element")

	// HTTP/1.0: Transfer-Encoding is always a framing error; keep-alive doesn't weaken it.
	sd_expect_reject(t, port, "POST /echo HTTP/1.0\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n" + SD_PIP_CLOSE, 400, "HTTP/1.0 TE")
	sd_expect_reject(t, port, "POST /echo HTTP/1.0\r\nHost: x\r\nConnection: keep-alive\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n5\r\nhello\r\n0\r\n\r\n" + SD_PIP_CLOSE, 400, "HTTP/1.0 keep-alive TE+CL")
	sd_expect_reject(t, port, "POST /echo HTTP/1.0\r\nHost: x\r\nConnection: keep-alive\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\nhello" + SD_PIP_CLOSE, 400, "HTTP/1.0 keep-alive conflicting CL")
	r8 := sd_expect_pipeline(t, port,
		"GET /health HTTP/1.0\r\nHost: x\r\nConnection: keep-alive\r\n\r\n" + SD_PIP_CLOSE,
		[]int{200, 200}, "HTTP/1.0 keep-alive")
	testing.expect(t, strings.contains(r8, "connection: keep-alive"))
}

// 2. Chunk-size syntax, extensions, CRLF enforcement and trailer poisoning.
@(test)
sd_chunk_and_trailer_attacks :: proc(t: ^testing.T) {
	st := iqa_start(sd_app_handler())
	defer iqa_stop(st)
	port := st.port

	bad_chunks := []string{
		"+5\r\nhello\r\n0\r\n\r\n",
		"-5\r\nhello\r\n0\r\n\r\n",
		"0x5\r\nhello\r\n0\r\n\r\n",
		"5_0\r\nhello\r\n0\r\n\r\n",
		"ffffffffffffffff\r\nhello\r\n0\r\n\r\n",
		"8000000000000000\r\nhello\r\n0\r\n\r\n",
		"5;foo=a\rb\r\nhello\r\n0\r\n\r\n",
		"5;foo=a\x01b\r\nhello\r\n0\r\n\r\n",
		"5\rhello\r\n0\r\n\r\n",
		"5\r\nhelloXX0\r\n\r\n",
	}
	for chunk in bad_chunks {
		raw := strings.concatenate({
			"POST /echo HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n",
			chunk, SD_PIP_CLOSE,
		}, context.temp_allocator)
		sd_expect_reject(t, port, raw, 400, "malformed chunk")
	}

	huge_ext := strings.concatenate({
		"POST /echo HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n5;",
		strings.repeat("a", 5000, context.temp_allocator), "\r\nhello\r\n0\r\n\r\n", SD_PIP_CLOSE,
	}, context.temp_allocator)
	sd_expect_reject(t, port, huge_ext, 400, "huge chunk extension")

	// Valid chunk forms that must not desync or accept a second smuggled request.
	r1 := sd_expect_pipeline(t, port,
		"POST /echo HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n000000000000000000000005\r\nhello\r\n0\r\n\r\n" + SD_PIP_CLOSE,
		[]int{200, 200}, "chunk leading zeros")
	testing.expect(t, strings.contains(r1, "body=hello"))
	r2 := sd_expect_pipeline(t, port,
		"POST /echo HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n5;foo=bar\r\nhello\r\n0\r\n\r\n" + SD_PIP_CLOSE,
		[]int{200, 200}, "chunk extension")
	testing.expect(t, strings.contains(r2, "body=hello"))
	r3 := sd_expect_pipeline(t, port,
		"POST /echo HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\nA\r\n0123456789\r\n0\r\n\r\n" + SD_PIP_CLOSE,
		[]int{200, 200}, "chunk uppercase hex")
	testing.expect(t, strings.contains(r3, "body=0123456789"))
	// Parser leniency: OWS after chunk-size and bare-LF line endings are accepted consistently.
	r4 := sd_expect_pipeline(t, port,
		"POST /echo HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n5 \r\nhello\r\n0\r\n\r\n" + SD_PIP_CLOSE,
		[]int{200, 200}, "chunk trailing space")
	testing.expect(t, strings.contains(r4, "body=hello"))
	_ = sd_expect_pipeline(t, port,
		"POST /echo HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n5\t\r\nhello\r\n0\r\n\r\n" + SD_PIP_CLOSE,
		[]int{200, 200}, "chunk trailing tab")
	_ = sd_expect_pipeline(t, port,
		"POST /echo HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\n0\n\n" + SD_PIP_CLOSE,
		[]int{200, 200}, "chunk bare LF")

	// Trailer poisoning: forbidden fields are separated from req.headers, dropped, and cannot
	// override Host/Cookie/Auth or close the connection with Connection: close.
	poison := "POST /echo HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n"
	poison = strings.concatenate({poison,
		"5\r\nhello\r\n0\r\n",
		"Host: evil\r\nContent-Length: 999\r\nTransfer-Encoding: chunked\r\n",
		"Connection: close\r\nUpgrade: websocket\r\nTE: trailers\r\n",
		"Authorization: Bearer x\r\nCookie: a=1\r\nX-Good: yes\r\n\r\n",
		SD_PIP_CLOSE,
	}, context.temp_allocator)
	r5 := sd_expect_pipeline(t, port, poison, []int{200, 200}, "trailer poisoning")
	testing.expect(t, strings.contains(r5, "host=x scheme=http"))
	testing.expect(t, strings.contains(r5, "cookie= trailer:"))
	testing.expect(t, strings.contains(r5, "trailer:x-good=yes"))
	testing.expect(t, !strings.contains(r5, "trailer:host"))
	testing.expect(t, !strings.contains(r5, "trailer:content-length"))
	testing.expect(t, !strings.contains(r5, "trailer:authorization"))
	testing.expect(t, !strings.contains(r5, "trailer:cookie"))

	// Malformed trailer field line is a body error (400) and closes.
	sd_expect_reject(t, port,
		"POST /echo HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nBad Trailer: 1\r\n\r\n" + SD_PIP_CLOSE,
		400, "malformed trailer line")
}

// 3. Header parsing: obs-fold, whitespace before colon, NUL/CR/CTL, line endings, HTTP versions.
@(test)
sd_header_parsing_and_versions :: proc(t: ^testing.T) {
	st := iqa_start(sd_app_handler())
	defer iqa_stop(st)
	port := st.port

	sd_expect_reject(t, port, "GET /health HTTP/1.1\r\nHost: x\r\nX-A: a\r\n b\r\n\r\n" + SD_PIP_CLOSE, 400, "obs-fold")
	sd_expect_reject(t, port, "GET /health HTTP/1.1\r\nHost: x\r\n evil\r\n\r\n", 400, "obs-fold after host")
	sd_expect_reject(t, port, "GET /health HTTP/1.1\r\nHost : x\r\n\r\n", 400, "space before colon")
	sd_expect_reject(t, port, "GET /health HTTP/1.1\r\nHost\t: x\r\n\r\n", 400, "tab before colon")
	sd_expect_reject(t, port, "GET /health HTTP/1.1\r\nHost: x\r\nX-A: a\x00b\r\n\r\n", 400, "NUL in value")
	sd_expect_reject(t, port, "GET /health HTTP/1.1\r\nHost: x\r\nX\x00A: a\r\n\r\n", 400, "NUL in name")
	sd_expect_reject(t, port, "GET /he\x00alth HTTP/1.1\r\nHost: x\r\n\r\n", 400, "NUL in target")
	sd_expect_reject(t, port, "GE\x00T /health HTTP/1.1\r\nHost: x\r\n\r\n", 400, "NUL in method")
	sd_expect_reject(t, port, "GET /health HTTP/1.1\r\nHost: x\r\nX-A: a\rb\r\n\r\n", 400, "CR in value")
	sd_expect_reject(t, port, "GET /health HTTP/1.1\r\nHost: x\r\nX-A: a\x7fb\r\n\r\n", 400, "DEL in value")
	sd_expect_reject(t, port, "GET /health HTTP/1.1\r\nHost: x\r\nX-A: a\x01b\r\n\r\n", 400, "CTL in value")
	sd_expect_reject(t, port, "GET /he\ralth HTTP/1.1\r\nHost: x\r\n\r\n", 400, "CR in target")
	sd_expect_reject(t, port, "\r\n\r\nGET /health HTTP/1.1\r\nHost: x\r\n\r\n", 400, "double leading CRLF")

	_ = sd_expect_status(t, port, "\r\nGET /health HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n", 200, "single leading CRLF allowed")
	_ = sd_expect_status(t, port, "GET /health HTTP/1.1\nHost: x\nConnection: close\n\n", 200, "bare LF accepted safely")

	sd_expect_reject(t, port, "GET /health\r\n\r\n", 400, "HTTP/0.9")
	sd_expect_reject(t, port, "GET /health HTTP/2.0\r\nHost: x\r\n\r\n", 505, "HTTP/2.0")
	sd_expect_reject(t, port, "GET /health HTTP/9.9\r\nHost: x\r\n\r\n", 505, "HTTP/9.9")
	sd_expect_reject(t, port, "GET /health HTTP/1.10\r\nHost: x\r\n\r\n", 400, "HTTP/1.10")
	_ = sd_expect_status(t, port, "GET /health HTTP/1.9\r\nHost: x\r\nConnection: close\r\n\r\n", 200, "HTTP/1.9 treated as 1.1")
}

// 4. Pipelining across 204/304/HEAD/bodyless status/chunked request bodies.
@(test)
sd_pipeline_bodyless_head_and_chunked :: proc(t: ^testing.T) {
	st := iqa_start(sd_app_handler())
	defer iqa_stop(st)
	port := st.port

	combined := strings.concatenate({
		"GET /204 HTTP/1.1\r\nHost: x\r\n\r\n",
		"GET /304 HTTP/1.1\r\nHost: x\r\n\r\n",
		"HEAD /echo HTTP/1.1\r\nHost: x\r\n\r\n",
		"POST /echo HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\n\r\nabc",
		"POST /echo HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nxyz\r\n0\r\n\r\n",
		SD_PIP_CLOSE,
	}, context.temp_allocator)
	resp := sd_expect_pipeline(t, port, combined, []int{204, 304, 200, 200, 200, 200}, "mixed pipeline")
	testing.expect(t, !strings.contains(resp, "MUST_BE_STRIPPED"))
	testing.expect(t, strings.contains(resp, "body=abc"))
	testing.expect(t, strings.contains(resp, "body=xyz"))
	p204 := strings.index(resp, "HTTP/1.1 204")
	p304 := strings.index(resp, "HTTP/1.1 304")
	testing.expectf(t, p204 >= 0 && p304 > p204, "204/304 order wrong: %q", resp)

	r1 := sd_expect_pipeline(t, port,
		"GET /204 HTTP/1.1\r\nHost: x\r\n\r\nGET /health HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
		[]int{204, 200}, "204 then health")
	testing.expect(t, !strings.contains(r1, "MUST_BE_STRIPPED"))

	r2 := sd_expect_pipeline(t, port,
		"GET /304 HTTP/1.1\r\nHost: x\r\n\r\nGET /health HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
		[]int{304, 200}, "304 then health")
	testing.expect(t, !strings.contains(r2, "MUST_BE_STRIPPED"))

	r3 := sd_expect_pipeline(t, port,
		"HEAD /echo HTTP/1.1\r\nHost: x\r\n\r\nGET /health HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
		[]int{200, 200}, "HEAD then health")
	testing.expect(t, !strings.contains(r3, "body="))

	r4 := sd_expect_pipeline(t, port,
		"POST /echo HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n" + SD_PIP_CLOSE,
		[]int{200, 200}, "chunked echo then health")
	testing.expect(t, strings.contains(r4, "body=hello"))

	// Streaming response with chunked terminator + trailer must frame the next response exactly.
	r5 := sd_expect_pipeline(t, port,
		"GET /trailers HTTP/1.1\r\nHost: x\r\n\r\n" + SD_PIP_CLOSE,
		[]int{200, 200}, "stream trailers then health")
	testing.expect(t, strings.contains(r5, "0\r\nx-check: abc\r\n\r\nHTTP/1.1 200"))
}

// 5. Unread request bodies, 100-continue, 413, streaming request bodies and trailers.
@(test)
sd_unread_body_expect_stream :: proc(t: ^testing.T) {
	st := iqa_start(sd_app_handler())
	defer iqa_stop(st)
	port := st.port

	// Small unread body is drained before the next pipelined request.
	r1 := sd_expect_pipeline(t, port,
		"GET /health HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n\r\nhello" + SD_PIP_CLOSE,
		[]int{200, 200}, "drain small unread CL body")
	testing.expect(t, strings.count(r1, "ok") >= 2)

	r2 := sd_expect_pipeline(t, port,
		"GET /health HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n" + SD_PIP_CLOSE,
		[]int{200, 200}, "drain small unread chunked body")
	testing.expect(t, strings.count(r2, "ok") >= 2)

	// Unread body above the server's discard cap closes instead of smuggling the next request.
	r3 := sd_expect_status(t, port,
		"GET /health HTTP/1.1\r\nHost: x\r\nContent-Length: 400000\r\n\r\n" + SD_PIP_CLOSE,
		200, "unread body over discard cap")
	testing.expectf(t, sd_response_count(r3) == 1, "large unread body smuggled a response: %q", r3)
	testing.expect(t, strings.contains(r3, "connection: close"))

	// Boundless 413 on a projected body before any body bytes are sent.
	r4 := sd_expect_status(t, port,
		"POST /echo HTTP/1.1\r\nHost: x\r\nContent-Length: 8388609\r\n\r\n" + SD_PIP_CLOSE,
		413, "413 projected body")
	testing.expectf(t, sd_response_count(r4) == 1, "413 smuggled a response: %q", r4)
	testing.expect(t, strings.contains(r4, "connection: close"))

	// Expect: 100-continue with a handler that reads the body, then a pipelined request.
	r5 := sd_expect_pipeline(t, port,
		"POST /echo HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\nExpect: 100-continue\r\n\r\nhello" + SD_PIP_CLOSE,
		[]int{100, 200, 200}, "Expect 100 read body pipeline")
	testing.expect(t, strings.contains(r5, "body=hello"))

	// Handler doesn't read the body: no 100 Continue, final response closes and next request dies.
	r6 := sd_expect_status(t, port,
		"GET /health HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\nExpect: 100-continue\r\n\r\nhello" + SD_PIP_CLOSE,
		200, "Expect unread body")
	testing.expectf(t, sd_response_count(r6) == 1, "Expect unread smuggled a response: %q", r6)
	testing.expect(t, !strings.contains(r6, "100 Continue"))
	testing.expect(t, strings.contains(r6, "connection: close"))

	// Expect over the body limit: 413, no interim 100, close.
	r7 := sd_expect_status(t, port,
		"POST /echo HTTP/1.1\r\nHost: x\r\nContent-Length: 8388609\r\nExpect: 100-continue\r\n\r\n" + SD_PIP_CLOSE,
		413, "Expect 413")
	testing.expectf(t, sd_response_count(r7) == 1, "Expect 413 smuggled a response: %q", r7)
	testing.expect(t, !strings.contains(r7, "100 Continue"))
	testing.expect(t, strings.contains(r7, "connection: close"))

	sd_expect_reject(t, port,
		"GET /health HTTP/1.1\r\nHost: x\r\nExpect: 200-ok\r\n\r\n" + SD_PIP_CLOSE,
		417, "unsupported Expect")
	sd_expect_reject(t, port,
		"GET /health HTTP/1.1\r\nHost: x\r\nExpect: 100-continue\r\nExpect: 100-continue\r\n\r\n" + SD_PIP_CLOSE,
		417, "duplicate Expect")

	// Bodyless status with unread small body is drained; with Expect it closes without 100.
	r8 := sd_expect_pipeline(t, port,
		"GET /204 HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n\r\nhello" + SD_PIP_CLOSE,
		[]int{204, 200}, "204 unread body pipeline")
	testing.expect(t, !strings.contains(r8, "100 Continue"))
	r9 := sd_expect_status(t, port,
		"GET /204 HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\nExpect: 100-continue\r\n\r\nhello" + SD_PIP_CLOSE,
		204, "204 Expect closes")
	testing.expectf(t, sd_response_count(r9) == 1, "204 Expect smuggled a response: %q", r9)
	testing.expect(t, !strings.contains(r9, "100 Continue"))
	testing.expect(t, strings.contains(r9, "connection: close"))

	// Streaming request body parser (body_stream): CL, chunked, Expect, malformed and trailers.
	r10 := sd_expect_pipeline(t, port,
		"POST /stream-echo HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n" + SD_PIP_CLOSE,
		[]int{200, 200}, "stream chunked pipeline")
	testing.expect(t, strings.contains(r10, "stream_done"))
	r11 := sd_expect_pipeline(t, port,
		"POST /stream-echo HTTP/1.1\r\nHost: x\r\nContent-Length: 11\r\n\r\nhello world" + SD_PIP_CLOSE,
		[]int{200, 200}, "stream CL pipeline")
	testing.expect(t, strings.contains(r11, "stream_done"))
	r12 := sd_expect_pipeline(t, port,
		"POST /stream-echo HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\nExpect: 100-continue\r\n\r\nhello" + SD_PIP_CLOSE,
		[]int{100, 200, 200}, "stream Expect pipeline")
	testing.expect(t, strings.contains(r12, "stream_done"))
	sd_expect_reject(t, port,
		"POST /stream-echo HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n+5\r\nhello\r\n0\r\n\r\n" + SD_PIP_CLOSE,
		400, "stream malformed chunk")
	sd_expect_reject(t, port,
		"POST /stream-echo HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhelloXX0\r\n\r\n" + SD_PIP_CLOSE,
		400, "stream missing chunk CRLF")
	r13 := sd_expect_pipeline(t, port,
		"POST /stream-echo HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\nHost: evil\r\nX-Good: yes\r\n\r\n" + SD_PIP_CLOSE,
		[]int{200, 200}, "stream trailer poison")
	testing.expect(t, strings.contains(r13, "stream_done"))
}

// 6. Host forms, absolute-form mismatch, CONNECT targets and trusted-proxy spoofing.
@(test)
sd_host_target_and_proxy_edges :: proc(t: ^testing.T) {
	st := iqa_start(sd_app_handler())
	defer iqa_stop(st)
	port := st.port

	sd_expect_reject(t, port, "GET /echo HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n" + SD_PIP_CLOSE, 400, "duplicate Host")

	// RFC 9110 7.2 requires 400 for an empty or syntactically invalid Host.
	host_cases := []string{"", "evil@good", "good/path", "good:99999", "a, b"}
	for h in host_cases {
		raw := strings.concatenate({
			"GET /echo HTTP/1.1\r\nHost: ", h, "\r\nConnection: close\r\n\r\n",
		}, context.temp_allocator)
		resp := iqa_roundtrip(port, raw)
		status := iqa_status(resp)
		testing.expectf(t, status == 400, "Host %q: expected 400, got %d: %q", h, status, resp)
		testing.expectf(t, sd_response_count(resp) == 1, "Host %q desynced: %q", h, resp)
	}

	// Absolute-form target authority mismatching Host or carrying userinfo must be rejected with 400.
	sd_expect_reject(t, port, "GET http://evil/echo HTTP/1.1\r\nHost: good\r\nConnection: close\r\n\r\n", 400, "absolute-form mismatch")
	_ = sd_expect_status(t, port, "GET http://good/echo HTTP/1.1\r\nHost: good\r\nConnection: close\r\n\r\n", 200, "absolute-form matching authority")
	sd_expect_reject(t, port, "GET http://evil@good/echo HTTP/1.1\r\nHost: good\r\nConnection: close\r\n\r\n", 400, "absolute-form userinfo")
	sd_expect_reject(t, port, "GET ftp://x/echo HTTP/1.1\r\nHost: x\r\n\r\n", 400, "unsupported absolute scheme")
	sd_expect_reject(t, port, "GET /echo#frag HTTP/1.1\r\nHost: x\r\n\r\n", 400, "fragment target")
	sd_expect_reject(t, port, "GET foo/admin HTTP/1.1\r\nHost: x\r\n\r\n", 400, "non-origin non-absolute target")

	// CONNECT requires authority-form (`host:port`); non-authority form must be rejected with 400.
	sd_expect_reject(t, port, "CONNECT /health HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n", 400, "CONNECT /health")
	conn2 := iqa_roundtrip(port, "CONNECT good:443 HTTP/1.1\r\nHost: good:443\r\nConnection: close\r\n\r\n")
	testing.expectf(t, iqa_status(conn2) == 400 || iqa_status(conn2) == 404 || iqa_status(conn2) == 405,
		"CONNECT authority unexpected %d: %q", iqa_status(conn2), conn2)

	// OPTIONS * is answered by the server without touching a handler and preserves keep-alive.
	r := sd_expect_pipeline(t, port,
		"OPTIONS * HTTP/1.1\r\nHost: x\r\n\r\n" + SD_PIP_CLOSE,
		[]int{200, 200}, "OPTIONS * pipeline")
	testing.expect(t, strings.contains(r, "content-length: 0"))
	sd_expect_reject(t, port, "GET * HTTP/1.1\r\nHost: x\r\n\r\n", 400, "GET asterisk-form")
	sd_expect_reject(t, port, "OPTIONS * HTTP/1.0\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", 400, "OPTIONS * HTTP/1.0 TE")

	// With trusted_proxies = 0, forwarding headers must be ignored by host/scheme helpers.
	spoof := sd_expect_status(t, port,
		"GET /echo HTTP/1.1\r\nHost: good\r\nX-Forwarded-For: 1.2.3.4\r\nX-Forwarded-Proto: https\r\nX-Forwarded-Host: evil\r\nConnection: close\r\n\r\n",
		200, "proxy spoof")
	testing.expect(t, strings.contains(spoof, "host=good"))
	testing.expect(t, strings.contains(spoof, "scheme=http"))
	testing.expect(t, !strings.contains(spoof, "host=evil"))
	testing.expect(t, !strings.contains(spoof, "scheme=https"))

	// Duplicate Cookie headers are folded with "; " (RFC 6265) rather than ", ".
	ck := sd_expect_status(t, port,
		"GET /echo HTTP/1.1\r\nHost: x\r\nCookie: a=1\r\nCookie: b=2\r\nConnection: close\r\n\r\n",
		200, "duplicate Cookie")
	testing.expect(t, strings.contains(ck, "cookie=a=1; b=2"))
	testing.expect(t, strings.contains(ck, "cookie_a=1"))
	ck2 := sd_expect_status(t, port,
		"GET /echo HTTP/1.1\r\nHost: x\r\nCookie: a=1\r\nCookie: a=2\r\nConnection: close\r\n\r\n",
		200, "cookie tossing duplicate")
	testing.expect(t, strings.contains(ck2, "cookie=a=1; a=2"))
	testing.expect(t, strings.contains(ck2, "cookie_a=1"))
	ck3 := sd_expect_status(t, port,
		"GET /echo HTTP/1.1\r\nHost: x\r\nCookie: a=\"quoted\"\r\nCookie: b=2\r\nConnection: close\r\n\r\n",
		200, "quoted cookie")
	testing.expect(t, strings.contains(ck3, "cookie_a=quoted"))
}

// 7. Router edge cases: percent-encoded static collision, empty/dot segments, deep slash paths.
@(test)
sd_router_percent_and_deep_paths :: proc(t: ^testing.T) {
	r: router.Router
	router.router_init(&r)
	defer router.router_destroy(&r)

	testing.expect(t, router.route_get(&r, "/users/me", server.handler(proc(_: ^server.Request, res: ^server.Response) {
		server.respond_plain(res, "static:me")
	})) == .None)
	testing.expect(t, router.route_get(&r, "/users/:id", server.handler(proc(req: ^server.Request, res: ^server.Response) {
		id, _ := router.param_decoded(req, "id", server.response_arena(res))
		sb := strings.builder_make(server.response_arena(res))
		strings.write_string(&sb, "param:")
		strings.write_string(&sb, id)
		server.respond_plain(res, strings.to_string(sb))
	})) == .None)

	st := iqa_start(router.router_handler(&r))
	defer iqa_stop(st)
	port := st.port

	check :: proc(t: ^testing.T, port: int, path: string, want_status: int, body: string, label: string) -> string {
		raw := strings.concatenate({"GET ", path, " HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"}, context.temp_allocator)
		resp := iqa_roundtrip(port, raw)
		testing.expectf(t, iqa_status(resp) == want_status, "%s: want %d got %d: %q", label, want_status, iqa_status(resp), resp)
		if body != "" {
			testing.expectf(t, strings.has_suffix(resp, body), "%s: want suffix %q: %q", label, body, resp)
		}
		return resp
	}

	_ = check(t, port, "/users/me", 200, "static:me", "/users/me")
	// Raw path matching means %6de selects :id (not the static route), then param_decoded yields me.
	_ = check(t, port, "/users/%6de", 200, "param:me", "/users/%6de")
	_ = check(t, port, "/users/%2fme", 200, "param:/me", "/users/%2fme")
	_ = check(t, port, "/users%2fme", 404, "", "/users%2fme")
	_ = check(t, port, "/users//me", 404, "", "/users//me")
	_ = check(t, port, "/users/a/../me", 404, "", "/users/a/../me")
	_ = check(t, port, "/users/me/", 404, "", "/users/me/")
	_ = check(t, port, "/users/me/..", 404, "", "/users/me/..")
	_ = check(t, port, "/users/%2e%2e/me", 404, "", "/users/%2e%2e/me")

	// Malformed percent escape must not panic; param_decoded reports failure (caller ignored it).
	bad_pct := check(t, port, "/users/%ZZ", 200, "param:", "/users/%ZZ")
	testing.expect(t, sd_response_count(bad_pct) == 1)

	// ~8 KiB deeply nested path: must not overflow the stack or hang, and must be rejected as 404/414.
	b := strings.builder_make(0, 8000, context.temp_allocator)
	strings.write_string(&b, "GET ")
	for _ in 0 ..< 7900 { strings.write_byte(&b, '/') }
	strings.write_string(&b, " HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
	deep := iqa_roundtrip(port, strings.to_string(b))
	ds := iqa_status(deep)
	testing.expectf(t, ds == 404 || ds == 414, "deep slash path: got %d: %q", ds, deep)
}
