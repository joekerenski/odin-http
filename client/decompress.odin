#+private
package client

import "core:c"

import zlib "vendor:zlib"

import http ".."

Content_Encoding :: enum u8 {
	None,
	Gzip,
	Deflate,
}

parse_content_encoding :: proc(v: string) -> Content_Encoding {
	t := http.trim_ows(v)
	switch {
	case http.ascii_equal_fold(t, "gzip"), http.ascii_equal_fold(t, "x-gzip"):
		return .Gzip
	case http.ascii_equal_fold(t, "deflate"):
		return .Deflate
	}
	return .None
}

Decompressor :: struct {
	strm:      zlib.z_stream,
	kind:      Content_Encoding,
	active:    bool,
	ready:     bool,
	finished:  bool,
	has_input: bool,
	// First 2 bytes of a `deflate` body, buffered to distinguish RFC 1950 zlib from raw deflate
	// even when data arrives one byte at a time.
	probe:     [2]byte,
	probe_len: u8,
}

decompress_init :: proc(d: ^Decompressor, kind: Content_Encoding) -> bool {
	if kind == .None { return true }
	d^ = {kind = kind, active = true}
	if kind == .Gzip {
		d.ready = zlib.inflateInit2(&d.strm, 15 + 16) == zlib.OK
		if !d.ready { d.active = false }
		return d.ready
	}
	// `.Deflate` initializes lazily once 2 header bytes arrive (zlib vs raw deflate).
	return true
}

decompress_destroy :: proc(d: ^Decompressor) {
	if d.ready { zlib.inflateEnd(&d.strm) }
	d^ = {}
}

@(private="file")
is_zlib_header :: proc(b0, b1: byte) -> bool {
	return (b0 & 0x0F) == 8 && (b0 >> 4) <= 7 && ((u16(b0) << 8) | u16(b1)) % 31 == 0
}

@(private="file")
deflate_start :: proc(d: ^Decompressor, wbits: c.int) -> bool {
	d.ready = zlib.inflateInit2(&d.strm, wbits) == zlib.OK
	return d.ready
}

@(private="file")
inflate_chunk :: proc(d: ^Decompressor, data: []byte, emit: proc(ctx: rawptr, out: []byte) -> Error, ctx: rawptr) -> Error {
	if len(data) == 0 { return .None }

	d.strm.next_in  = raw_data(data)
	d.strm.avail_in = zlib.uInt(len(data))
	defer d.strm.next_in, d.strm.next_out = nil, nil

	buf: [16 * 1024]byte
	for {
		if d.finished {
			// Concatenated gzip members (RFC 1952) are valid; reset for the next member.
			if d.kind == .Gzip && d.strm.avail_in > 0 {
				if zlib.inflateReset(&d.strm) != zlib.OK { return .Invalid_Response }
				d.finished = false
			} else {
				return .None
			}
		}

		d.strm.next_out  = raw_data(buf[:])
		d.strm.avail_out = zlib.uInt(len(buf))
		r := zlib.inflate(&d.strm, zlib.NO_FLUSH)

		produced := len(buf) - int(d.strm.avail_out)
		if produced > 0 {
			emit(ctx, buf[:produced]) or_return
		}

		switch r {
		case zlib.OK:
			if d.strm.avail_in == 0 && d.strm.avail_out != 0 { return .None }
		case zlib.STREAM_END:
			d.finished = true
			if d.strm.avail_in == 0 { return .None }
			if d.kind != .Gzip { return .Invalid_Response }
		case zlib.BUF_ERROR:
			return .None
		case:
			return .Invalid_Response
		}
	}
}

decompress_feed :: proc(d: ^Decompressor, data: []byte, emit: proc(ctx: rawptr, out: []byte) -> Error, ctx: rawptr) -> Error {
	if !d.active || len(data) == 0 { return .None }
	d.has_input = true

	rest := data
	if !d.ready {
		// `.Deflate`: wait for 2 bytes to detect RFC 1950 zlib header vs raw deflate.
		need := 2 - int(d.probe_len)
		take := min(need, len(rest))
		copy(d.probe[d.probe_len:], rest[:take])
		d.probe_len += u8(take)
		rest = rest[take:]
		if d.probe_len < 2 { return .None }

		wbits: c.int = 15 if is_zlib_header(d.probe[0], d.probe[1]) else -15
		if !deflate_start(d, wbits) { return .Invalid_Response }
		inflate_chunk(d, d.probe[:2], emit, ctx) or_return
		d.probe_len = 0
	}

	return inflate_chunk(d, rest, emit, ctx)
}

decompress_finish :: proc(d: ^Decompressor) -> Error {
	if !d.active { return .None }
	if !d.has_input { return .None }
	if !d.ready || !d.finished { return .Truncated }
	return .None
}
