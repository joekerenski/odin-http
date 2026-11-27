package tests_client

import "core:c"
import "core:fmt"
import "core:mem/virtual"
import "core:strings"
import "core:testing"

import zlib "vendor:zlib"

import http "../.."
import "../../client"

@(private="file")
compress_bytes :: proc(data: []byte, wbits: c.int, allocator := context.temp_allocator) -> []byte {
	strm: zlib.z_stream
	r := zlib.deflateInit2(&strm, zlib.DEFAULT_COMPRESSION, zlib.DEFLATED, wbits, 8, zlib.DEFAULT_STRATEGY)
	assert(r == zlib.OK)
	defer zlib.deflateEnd(&strm)

	out := make([dynamic]byte, 0, len(data) + 64, allocator)
	strm.next_in = raw_data(data)
	strm.avail_in = zlib.uInt(len(data))
	buf: [4096]byte
	for {
		strm.next_out = raw_data(buf[:])
		strm.avail_out = zlib.uInt(len(buf))
		res := zlib.deflate(&strm, zlib.FINISH)
		n := len(buf) - int(strm.avail_out)
		if n > 0 { append(&out, ..buf[:n]) }
		if res == zlib.STREAM_END { break }
		assert(res == zlib.OK)
	}
	return out[:]
}

@(test)
url_resolution :: proc(t: ^testing.T) {
	base, err := client.parse_url("https://example.com:8443/a/b/c?old=1")
	testing.expect(t, err == nil)

	Case :: struct { loc, want: string, err: client.Error }
	for tc in ([]Case{
		{"https://other.test/x", "https://other.test/x", nil},
		{"http://other.test:80/x", "http://other.test/x", nil},
		{"//cdn.test/img.png?v=2", "https://cdn.test/img.png?v=2", nil},
		{"/root/path?k=v", "https://example.com:8443/root/path?k=v", nil},
		{"sibling.html", "https://example.com:8443/a/b/sibling.html", nil},
		{"../up/file.txt?q=1#frag", "https://example.com:8443/a/up/file.txt?q=1", nil},
		{"../../top", "https://example.com:8443/top", nil},
		{"?only=query", "https://example.com:8443/a/b/c?only=query", nil},
		{"#onlyfrag", "https://example.com:8443/a/b/c?old=1", nil},
		{"/a/./b/../c/", "https://example.com:8443/a/c/", nil},
		{"ftp://bad.test/file", "", .Unsupported_Scheme},
		{"javascript:alert(1)", "", .Invalid_URL},
		{"", "", .Invalid_URL},
	}) {
		got, rerr := client.resolve_url(base, tc.loc)
		testing.expectf(t, rerr == tc.err, "%q: got err %v, want %v", tc.loc, rerr, tc.err)
		if rerr == nil {
			testing.expectf(t, client.target_url(got) == tc.want, "%q: got %q, want %q", tc.loc, client.target_url(got), tc.want)
		}
	}
}

@(test)
parser_gzip_and_deflate :: proc(t: ^testing.T) {
	plain := strings.repeat("hello compressed world! ", 200, context.temp_allocator)
	gz := compress_bytes(transmute([]byte)plain, 15 + 16)
	zl := compress_bytes(transmute([]byte)plain, 15)
	raw_df := compress_bytes(transmute([]byte)plain, -15)

	Enc_Case :: struct { name: string, enc: string, wire: []byte }
	for ec in ([]Enc_Case{
		{"gzip", "gzip", gz},
		{"x-gzip", "X-GZIP", gz},
		{"deflate-zlib", "deflate", zl},
		{"deflate-raw", "deflate", raw_df},
	}) {
		raw_resp := fmt.tprintf("HTTP/1.1 200 OK\r\nContent-Encoding: %s\r\nContent-Length: %i\r\n\r\n%s", ec.enc, len(ec.wire), string(ec.wire))
		for split in ([]u64{0, 1, 7}) {
			arena: virtual.Arena
			_ = virtual.arena_init_growing(&arena)
			p: client.Parser
			client.parser_init(&p, client.Default_Opts, false, virtual.arena_allocator(&arena), context.allocator, auto_decompress = true)

			rest := transmute([]byte)raw_resp
			buf: [dynamic]byte
			err: client.Error
			for len(rest) > 0 {
				step := len(rest) if split == 0 else min(int(split), len(rest))
				append(&buf, ..rest[:step])
				rest = rest[step:]
				consumed, ferr := client.parser_feed(&p, buf[:])
				remove_range(&buf, 0, consumed)
				if ferr != nil { err = ferr; break }
				if p.state == .Done { break }
			}
			if err == nil && p.state != .Done { err = client.parser_eof(&p) }

			testing.expectf(t, err == nil, "%s split=%v: err=%v", ec.name, split, err)
			testing.expectf(t, string(p.body[:]) == plain, "%s split=%v: len=%d want=%d", ec.name, split, len(p.body), len(plain))
			testing.expectf(t, !http.headers_has_unsafe(p.headers, "content-encoding"), "%s: content-encoding should be stripped", ec.name)
			testing.expectf(t, !http.headers_has_unsafe(p.headers, "content-length"), "%s: content-length should be stripped", ec.name)

			delete(buf)
			client.parser_destroy(&p)
			delete(p.body)
			virtual.arena_destroy(&arena)
		}
	}

	// Gzip bomb protection: small compressed payload expanding past max_body_size is rejected.
	{
		big := strings.repeat("A", 64 * 1024, context.temp_allocator)
		bomb := compress_bytes(transmute([]byte)big, 15 + 16)
		raw_resp := fmt.tprintf("HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: %i\r\n\r\n%s", len(bomb), string(bomb))
		opts := client.Default_Opts
		opts.max_body_size = 4096

		arena: virtual.Arena
		_ = virtual.arena_init_growing(&arena)
		p: client.Parser
		client.parser_init(&p, opts, false, virtual.arena_allocator(&arena), context.allocator, auto_decompress = true)
		_, err := client.parser_feed(&p, transmute([]byte)raw_resp)
		testing.expect_value(t, err, client.Error.Response_Too_Large)
		client.parser_destroy(&p)
		delete(p.body)
		virtual.arena_destroy(&arena)
	}

	// Truncated gzip stream is rejected.
	{
		trunc := gz[:len(gz) - 6]
		raw_resp := fmt.tprintf("HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: %i\r\n\r\n%s", len(trunc), string(trunc))
		arena: virtual.Arena
		_ = virtual.arena_init_growing(&arena)
		p: client.Parser
		client.parser_init(&p, client.Default_Opts, false, virtual.arena_allocator(&arena), context.allocator, auto_decompress = true)
		_, err := client.parser_feed(&p, transmute([]byte)raw_resp)
		testing.expect_value(t, err, client.Error.Truncated)
		client.parser_destroy(&p)
		delete(p.body)
		virtual.arena_destroy(&arena)
	}
}
