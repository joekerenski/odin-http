package tests_multipart

import "base:runtime"

import "core:fmt"
import "core:hash"
import "core:mem"
import "core:nbio"
import "core:net"
import "core:strings"
import "core:testing"
import "core:time"

import http "../.."
import multipart "../../multipart"
import server "../../server"

@(private="file")
BOUNDARY :: "----OdinFormBoundary7MA4YWxkTrZu0gW"

@(private="file")
Form_Part :: struct {
	headers:      string,
	name:         string,
	filename:     string,
	content_type: string,
	data:         string,
}

@(private="file")
form_part :: proc(headers, data: string) -> string {
	b := strings.builder_make(context.temp_allocator)
	strings.write_string(&b, "--" + BOUNDARY + "\r\n")
	strings.write_string(&b, headers)
	strings.write_string(&b, "\r\n")
	strings.write_string(&b, data)
	strings.write_string(&b, "\r\n")
	return strings.to_string(b)
}

@(private="file")
form_body :: proc(parts: []Form_Part, preamble := "", epilogue := "", padding := "") -> string {
	b := strings.builder_make(context.temp_allocator)
	strings.write_string(&b, preamble)
	for p in parts {
		fmt.sbprintf(&b, "--%s%s\r\n", BOUNDARY, padding)
		strings.write_string(&b, p.headers)
		strings.write_string(&b, "\r\n")
		strings.write_string(&b, p.data)
		strings.write_string(&b, "\r\n")
	}
	fmt.sbprintf(&b, "--%s--%s", BOUNDARY, epilogue)
	return strings.to_string(b)
}

@(private="file")
form_want :: proc(parts: []Form_Part) -> string {
	b := strings.builder_make(context.temp_allocator)
	for p in parts {
		fmt.sbprintf(&b, "%s|%s|%s|%i|%x\n", p.name, p.filename, p.content_type, len(p.data), hash.fnv64a(transmute([]byte)p.data))
	}
	return strings.to_string(b)
}

@(private="file")
multi_request :: proc(path, body: string, content_type := "multipart/form-data; boundary=" + BOUNDARY) -> string {
	return fmt.tprintf("POST %s HTTP/1.1\r\nHost: x\r\nContent-Type: %s\r\nContent-Length: %i\r\nConnection: close\r\n\r\n%s", path, content_type, len(body), body)
}

// Content made to look like delimiters (none of which may occur in valid content): partial ones,
// the boundary without CRLF before it, with a lone CR, and at the end the start of one right before
// the real delimiter. Exercises the boundary-prefix rollback.
@(private="file")
TRICKY :: "a\r\n--" + "----OdinFormBound" + "\r\n-\r\n--x\r\r\n-" + BOUNDARY + "\r\nx--" + BOUNDARY + "\r\n\r--" + BOUNDARY + "\r\n\r\n--" + "----OdinFormBoundary7"

@(private="file")
test_parts :: proc() -> []Form_Part {
	parts := make([]Form_Part, 4, context.temp_allocator)
	parts[0] = {headers = "Content-Disposition: form-data; name=\"title\"\r\n", name = "title", content_type = "text/plain", data = "hello"}
	parts[1] = {headers = "Content-Disposition: form-data; name=\"empty\"\r\n", name = "empty", content_type = "text/plain"}
	parts[2] = {headers = "Content-Disposition: form-data; name=\"doc\"; filename=\"a b;c.bin\"\r\nContent-Type: application/octet-stream\r\n", name = "doc", filename = "a b;c.bin", content_type = "application/octet-stream", data = TRICKY}
	parts[3] = {headers = "Content-Disposition: form-data; name=\"unquoted\"; filename=back\\slash.txt\r\nX-Custom: yes\r\n", name = "unquoted", filename = "back\\slash.txt", content_type = "text/plain", data = "x"}
	return parts
}

@(private="file")
mp_request :: proc(content_type: string) -> (req: server.Request) {
	server.request_init(&req, context.temp_allocator)
	http.headers_set(&req.headers, "content-type", content_type)
	return
}

@(test)
multipart_parse_buffered :: proc(t: ^testing.T) {
	req := mp_request("multipart/form-data; boundary=" + BOUNDARY)
	parts := test_parts()
	body := form_body(parts, preamble = "This is the preamble.\r\n--not it\r\n", epilogue = "\r\nand an epilogue --" + BOUNDARY + "--\r\n", padding = " \t ")
	fields, err := multipart.multipart_parse(&req, body)
	testing.expectf(t, err == nil && len(fields) == len(parts), "err=%v len=%v", err, len(fields))
	if err != nil || len(fields) != len(parts) { return }
	for f, i in fields {
		testing.expect_value(t, f.name, parts[i].name)
		testing.expect_value(t, f.filename, parts[i].filename)
		testing.expect_value(t, f.content_type, parts[i].content_type)
		testing.expect_value(t, f.data, parts[i].data)
	}
	// Part header fields are available and lower-cased.
	if v, ok := http.headers_get_lower(fields[3].headers, "x-custom"); testing.expect(t, ok) {
		testing.expect_value(t, v, "yes")
	}

	// Quoted boundary and the first delimiter at the start (no CRLF before it).
	body2 := form_body(parts[:2])
	req2 := mp_request("Multipart/Form-Data; charset=utf-8; boundary=\"" + BOUNDARY + "\"")
	fields2, err2 := multipart.multipart_parse(&req2, body2)
	testing.expectf(t, err2 == nil && len(fields2) == 2, "quoted boundary: err=%v len=%v", err2, len(fields2))
	if err2 == nil && len(fields2) == 2 {
		testing.expect_value(t, fields2[0].data, "hello")
		testing.expect_value(t, fields2[1].data, "")
	}

	// No parts at all is a valid (empty) form.
	req3 := mp_request("multipart/form-data; boundary=" + BOUNDARY)
	fields3, err3 := multipart.multipart_parse(&req3, "--" + BOUNDARY + "--\r\n")
	testing.expectf(t, err3 == nil && len(fields3) == 0, "empty form: err=%v len=%v", err3, len(fields3))
}

@(test)
multipart_parse_quoting_and_ext_filename :: proc(t: ^testing.T) {
	req := mp_request("multipart/form-data; boundary=" + BOUNDARY)
	body := strings.concatenate({
		form_part("Content-Disposition: form-data; name=\"a\\\"b\"; filename=\"c\\\\d.txt\"\r\n", "one"),
		form_part("Content-Disposition: form-data; name=\"f\"; filename=\"fallback.txt\"; filename*=UTF-8''%E2%82%AC%20rates.txt\r\n", "two"),
		form_part("Content-Disposition: form-data; name=\"g\"; filename*=UTF-8''before%20name.txt; filename=\"ignored.txt\"\r\n", "three"),
		form_part("Content-Disposition: form-data; name=\"h\"; filename=\"\"\r\nContent-Type: image/png\r\n", "four"),
		"--" + BOUNDARY + "--\r\n",
	}, context.temp_allocator)
	fields, err := multipart.multipart_parse(&req, body)
	testing.expectf(t, err == nil && len(fields) == 4, "err=%v len=%v", err, len(fields))
	if err != nil || len(fields) != 4 { return }
	testing.expect_value(t, fields[0].name, "a\"b")
	testing.expect_value(t, fields[0].filename, "c\\d.txt")
	testing.expect_value(t, fields[0].data, "one")
	testing.expect_value(t, fields[1].filename, "\u20AC rates.txt")
	testing.expect_value(t, fields[1].data, "two")
	testing.expect_value(t, fields[2].filename, "before name.txt")
	testing.expect_value(t, fields[3].filename, "")
	testing.expect_value(t, fields[3].content_type, "image/png")
}

@(test)
multipart_parse_error_cleanup :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, runtime.heap_allocator())
	defer mem.tracking_allocator_destroy(&track)
	alloc := mem.tracking_allocator(&track)

	ok_part := form_part("Content-Disposition: form-data; name=\"ok\"\r\n", "value")

	// Error after a complete first part frees everything allocated with the custom allocator.
	bad_body := strings.concatenate({
		ok_part,
		form_part("Content-Disposition: attachment; name=\"bad\"\r\n", "x"),
		"--" + BOUNDARY + "--\r\n",
	}, context.temp_allocator)
	req := mp_request("multipart/form-data; boundary=" + BOUNDARY)
	_, berr := multipart.multipart_parse(&req, bad_body, allocator = alloc)
	testing.expect(t, berr != nil)
	testing.expectf(t, len(track.allocation_map) == 0, "leaked %v allocations on error", len(track.allocation_map))

	// Error while parsing a quoted value (invalid separator after it).
	bad_quote := form_part("Content-Disposition: form-data; name=\"ok\"\r\n", "value")
	bad_quote = strings.concatenate({
		bad_quote,
		"--" + BOUNDARY + "\r\nContent-Disposition: form-data; name=\"a\"junk\r\n\r\nx\r\n",
		"--" + BOUNDARY + "--\r\n",
	}, context.temp_allocator)
	_, qerr := multipart.multipart_parse(&req, bad_quote, allocator = alloc)
	testing.expect(t, qerr != nil)
	testing.expectf(t, len(track.allocation_map) == 0, "leaked %v allocations on quoted error", len(track.allocation_map))

	// Successful parse with a custom allocator is freed by multipart_fields_destroy.
	good_body := form_body(test_parts(), padding = " ")
	fields, gerr := multipart.multipart_parse(&req, good_body, allocator = alloc)
	testing.expect(t, gerr == nil && len(fields) == 4)
	if gerr == nil {
		testing.expect_value(t, fields[0].name, "title")
		multipart.multipart_fields_destroy(fields, alloc)
	}
	testing.expectf(t, len(track.allocation_map) == 0, "leaked %v allocations on success", len(track.allocation_map))
}

@(private="file")
Mp :: struct {
	req:    ^server.Request,
	res:    ^server.Response,
	async:  bool,
	out:    strings.Builder,
	n:      int,
	sum:    u64,
	ended:  bool,
}

@(private="file")
multipart_handler :: proc() -> server.Handler {
	return server.handler(proc(req: ^server.Request, res: ^server.Response) {
		mp := new(Mp, context.temp_allocator)
		mp^ = {req = req, res = res, async = req.url.path == "/mp-async"}
		mp.out = strings.builder_make(context.temp_allocator)

		if req.url.path == "/mp-parse" {
			server.body(req, -1, mp, proc(mp: rawptr, body: server.Body, err: server.Body_Error) {
				mp := (^Mp)(mp)
				if err != nil { server.respond(mp.res, server.body_error_status(err)); return }
				fields, perr := multipart.multipart_parse(mp.req, body)
				if perr != nil { server.respond(mp.res, multipart.multipart_error_status(perr)); return }
				for f in fields {
					fmt.sbprintf(&mp.out, "%s|%s|%s|%i|%x\n", f.name, f.filename, f.content_type, len(f.data), hash.fnv64a(transmute([]byte)f.data))
				}
				server.respond_plain(mp.res, strings.to_string(mp.out))
			})
			return
		}

		multipart.multipart_stream(req, -1, mp, proc(mp: rawptr, event: multipart.Multipart_Event, part: ^multipart.Multipart_Part, data: []byte, err: multipart.Multipart_Error) {
			mp := (^Mp)(mp)
			switch event {
			case .Part:
				mp.n, mp.sum, mp.ended = 0, 0xcbf29ce484222325, false
			case .Data:
				assert(len(data) > 0 && !mp.ended)
				mp.n += len(data)
				mp.sum = hash.fnv64a(data, mp.sum)
			case .Part_End:
				mp.ended = true
				fmt.sbprintf(&mp.out, "%s|%s|%s|%i|%x\n", part.name, part.filename, part.content_type, mp.n, mp.sum)
			case .Done:
				if err != nil {
					server.respond(mp.res, multipart.multipart_error_status(err))
				} else {
					server.respond_plain(mp.res, strings.to_string(mp.out))
				}
				return
			}
			if mp.async {
				nbio.timeout_poly(time.Millisecond, mp, proc(_: ^nbio.Operation, mp: ^Mp) {
					multipart.multipart_stream_next(mp.req)
				})
				return
			}
			multipart.multipart_stream_next(mp.req)
		})
	})
}

@(private="file")
send_in_pieces :: proc(ts: ^Test_Server, req: string, piece: int) -> string {
	sock, err := net.dial_tcp(net.Endpoint{address = net.IP4_Loopback, port = ts.port})
	if err != nil { return "<dial failed>" }
	defer net.close(sock)
	net.set_option(sock, .TCP_Nodelay, true)
	net.set_option(sock, .Receive_Timeout, 2 * time.Second)

	for i := 0; i < len(req); i += piece {
		chunk := req[i:min(i + piece, len(req))]
		sent := 0
		for sent < len(chunk) {
			n, serr := net.send_tcp(sock, transmute([]byte)chunk[sent:])
			if serr != nil { return "<send failed>" }
			sent += n
		}
		if (i / piece) % 5 == 0 { time.sleep(100 * time.Microsecond) }
	}

	out := strings.builder_make(context.temp_allocator)
	buf: [4096]byte
	for {
		n, rerr := net.recv_tcp(sock, buf[:])
		if rerr != nil || n == 0 { break }
		strings.write_bytes(&out, buf[:n])
	}
	return strings.to_string(out)
}

@(test)
multipart_stream_live :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	ts := server_start(t, multipart_handler())
	defer server_stop(ts)

	parts := test_parts()
	want := form_want(parts)
	body := form_body(parts, preamble = "pre\r\n", padding = " ")
	for path in ([]string{"/mp", "/mp-async", "/mp-parse"}) {
		resp := roundtrip(ts, multi_request(path, body), wait = 2 * time.Second)
		testing.expectf(t, status_of(resp) == 200 && strings.has_suffix(resp, want), "%s: %q\nwant %q", path, resp[max(0, len(resp) - 400):], want)
	}

	// Delimiters and header lines split across many small TCP pieces.
	for size in ([]int{1, 2, 3, 7, 41}) {
		resp := send_in_pieces(ts, multi_request("/mp", form_body(parts[:3], padding = " ")), size)
		testing.expectf(t, status_of(resp) == 200 && strings.has_suffix(resp, form_want(parts[:3])), "pieces of %i: %q", size, resp)
	}

	// Error statuses from the stream.
	small := Form_Part{headers = "Content-Disposition: form-data; name=\"a\"\r\n", data = "x"}
	bad := form_body({{headers = "Content-Type: text/plain\r\n"}})
	resp := roundtrip(ts, multi_request("/mp", bad))
	testing.expect_value(t, status_of(resp), 400)
	resp = roundtrip(ts, multi_request("/mp", "hi", "text/plain"))
	testing.expect_value(t, status_of(resp), 415)
	many := make([]Form_Part, 1001, context.temp_allocator)
	for &p in many { p = small }
	resp = roundtrip(ts, multi_request("/mp", form_body(many)))
	testing.expect_value(t, status_of(resp), 413)
}

@(test)
multipart_writer_roundtrip :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, runtime.heap_allocator())
	defer mem.tracking_allocator_destroy(&track)
	alloc := mem.tracking_allocator(&track)

	w: multipart.Writer
	multipart.writer_init(&w, "", alloc)
	testing.expect(t, strings.has_prefix(multipart.writer_content_type(&w), "multipart/form-data; boundary="))
	testing.expect(t, multipart.write_field(&w, "title", "hello"))
	testing.expect(t, multipart.write_field(&w, "quote\"name", "line1\r\nline2"))
	testing.expect(t, multipart.write_file(&w, "doc", "a b;c.txt", "text/plain", "file data"))
	testing.expect(t, multipart.write_file(&w, "bin", "bin.dat", "", []byte{0, 1, 2, 255}))
	testing.expect(t, !multipart.write_field(&w, "bad\r\nX: y", "nope"))
	testing.expect(t, !multipart.write_file(&w, "bad", "bad\r\nname", "", "nope"))
	testing.expect(t, !multipart.write_file(&w, "bad", "name", "bad\r\ntype", "nope"))
	bin := []byte{0, 1, 2, 255}
	body := multipart.writer_close(&w)
	ct := multipart.writer_content_type(&w)
	testing.expect(t, !multipart.write_field(&w, "after", "close"))
	testing.expect(t, len(body) > 0)

	req := mp_request(ct)
	fields, err := multipart.multipart_parse(&req, string(body), allocator = alloc)
	testing.expectf(t, err == nil && len(fields) == 4, "writer parse: err=%v len=%v", err, len(fields))
	if err == nil && len(fields) == 4 {
		testing.expect_value(t, fields[0].name, "title")
		testing.expect_value(t, fields[0].data, "hello")
		testing.expect_value(t, fields[1].name, "quote\"name")
		testing.expect_value(t, fields[1].data, "line1\r\nline2")
		testing.expect_value(t, fields[2].name, "doc")
		testing.expect_value(t, fields[2].filename, "a b;c.txt")
		testing.expect_value(t, fields[2].content_type, "text/plain")
		testing.expect_value(t, fields[2].data, "file data")
		testing.expect_value(t, fields[3].name, "bin")
		testing.expect_value(t, fields[3].filename, "bin.dat")
		testing.expect_value(t, fields[3].content_type, "text/plain")
		testing.expect_value(t, fields[3].data, string(bin))
		multipart.multipart_fields_destroy(fields, alloc)
	}
	multipart.writer_destroy(&w)
	testing.expectf(t, len(track.allocation_map) == 0, "writer/parse leaked %v allocations", len(track.allocation_map))

	// Explicit boundary.
	w2: multipart.Writer
	multipart.writer_init(&w2, "MyBoundary", context.temp_allocator)
	defer multipart.writer_destroy(&w2)
	testing.expect(t, multipart.write_field(&w2, "a", "b"))
	body2 := multipart.writer_close(&w2)
	testing.expect_value(t, multipart.writer_content_type(&w2), "multipart/form-data; boundary=MyBoundary")
	testing.expect(t, strings.has_prefix(string(body2), "--MyBoundary\r\n"))
	testing.expect(t, strings.has_suffix(string(body2), "--MyBoundary--\r\n"))
}

@(test)
multipart_writer_live_stream :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	ts := server_start(t, multipart_handler())
	defer server_stop(ts)

	w: multipart.Writer
	multipart.writer_init(&w, "", context.temp_allocator)
	defer multipart.writer_destroy(&w)
	testing.expect(t, multipart.write_field(&w, "title", "hello"))
	testing.expect(t, multipart.write_file(&w, "doc", "note.txt", "text/plain", TRICKY))
	big := make([]byte, 1 << 20, context.temp_allocator)
	for &b, i in big { b = byte(i * 13 + i >> 9) }
	testing.expect(t, multipart.write_file(&w, "big", "big.bin", "application/octet-stream", big))
	body := multipart.writer_close(&w)
	ct := multipart.writer_content_type(&w)

	// Parse the same body in memory to get the expected summary.
	req := mp_request(ct)
	fields, err := multipart.multipart_parse(&req, string(body))
	testing.expect(t, err == nil && len(fields) == 3)
	if err != nil { return }
	want := strings.builder_make(context.temp_allocator)
	for f in fields {
		fmt.sbprintf(&want, "%s|%s|%s|%i|%x\n", f.name, f.filename, f.content_type, len(f.data), hash.fnv64a(transmute([]byte)f.data))
	}
	want_str := strings.to_string(want)

	for path in ([]string{"/mp", "/mp-parse"}) {
		resp := roundtrip(ts, fmt.tprintf("POST %s HTTP/1.1\r\nHost: x\r\nContent-Type: %s\r\nContent-Length: %i\r\nConnection: close\r\n\r\n%s", path, ct, len(body), string(body)), wait = 5 * time.Second)
		testing.expectf(t, status_of(resp) == 200 && strings.has_suffix(resp, want_str), "%s: %q", path, resp[max(0, len(resp) - 300):])
	}
}

@(test)
multipart_stream_async_large :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	ts := server_start(t, multipart_handler())
	defer server_stop(ts)

	w: multipart.Writer
	multipart.writer_init(&w, "", context.temp_allocator)
	defer multipart.writer_destroy(&w)
	big := make([]byte, 4 << 20, context.temp_allocator)
	for &b, i in big { b = byte(i * 7 + i >> 11) }
	testing.expect(t, multipart.write_file(&w, "big", "big.bin", "application/octet-stream", big))
	testing.expect(t, multipart.write_field(&w, "after", "done"))
	body := multipart.writer_close(&w)
	ct := multipart.writer_content_type(&w)

	req := mp_request(ct)
	fields, err := multipart.multipart_parse(&req, string(body))
	testing.expect(t, err == nil && len(fields) == 2)
	if err != nil { return }
	want := strings.builder_make(context.temp_allocator)
	for f in fields {
		fmt.sbprintf(&want, "%s|%s|%s|%i|%x\n", f.name, f.filename, f.content_type, len(f.data), hash.fnv64a(transmute([]byte)f.data))
	}
	want_str := strings.to_string(want)

	resp := roundtrip(ts, fmt.tprintf("POST /mp-async HTTP/1.1\r\nHost: x\r\nContent-Type: %s\r\nContent-Length: %i\r\nConnection: close\r\n\r\n%s", ct, len(body), string(body)), wait = 10 * time.Second)
	testing.expectf(t, status_of(resp) == 200 && strings.has_suffix(resp, want_str), "async large: %q", resp[max(0, len(resp) - 300):])
}
