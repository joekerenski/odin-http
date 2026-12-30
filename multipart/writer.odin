/*
A multipart/form-data builder (RFC 7578), for HTTP clients. Parts are appended to an in-memory
buffer; `writer_close` writes the closing delimiter and returns the body, and `writer_content_type`
the matching Content-Type header.

	w: multipart.Writer
	multipart.writer_init(&w)
	defer multipart.writer_destroy(&w)
	multipart.write_field(&w, "title", "hello")
	multipart.write_file(&w, "upload", "photo.png", "image/png", png_bytes)
	body := multipart.writer_close(&w)
	content_type := multipart.writer_content_type(&w)
*/
package multipart

import "core:bytes"
import "core:crypto"
import "core:mem"
import "core:strings"

Writer :: struct {
	boundary:     string,
	content_type: string,
	buf:          bytes.Buffer,
	allocator:    mem.Allocator,
	parts:        int,
	closed:       bool,
}

/*
Initializes a writer. `boundary` is cloned; when empty a random one is generated. All allocations
use `allocator` and are freed by `writer_destroy`.
*/
writer_init :: proc(w: ^Writer, boundary := "", allocator := context.allocator) {
	w^ = {}
	w.allocator = allocator
	bytes.buffer_init_allocator(&w.buf, 0, 256, allocator)
	if boundary == "" || !writer_boundary_valid(boundary) {
		w.boundary = writer_generate_boundary(allocator)
	} else {
		w.boundary = strings.clone(boundary, allocator)
	}
	w.content_type = strings.concatenate({"multipart/form-data; boundary=", w.boundary}, allocator)
}

// Frees the writer's buffer and strings.
writer_destroy :: proc(w: ^Writer) {
	if w == nil { return }
	allocator := w.allocator
	if w.boundary != "" { delete(w.boundary, allocator) }
	if w.content_type != "" { delete(w.content_type, allocator) }
	bytes.buffer_destroy(&w.buf)
	w^ = {}
}

// The Content-Type header value for this writer's body, valid until `writer_destroy`.
writer_content_type :: proc(w: ^Writer) -> string {
	return w.content_type
}

// The body accumulated so far, valid until the next write or `writer_destroy`.
writer_bytes :: proc(w: ^Writer) -> []byte {
	return bytes.buffer_to_bytes(&w.buf)
}

// Writes the closing delimiter (once) and returns the complete body.
writer_close :: proc(w: ^Writer) -> []byte {
	if w == nil { return nil }
	if !w.closed {
		w.closed = true
		writer_write(w, "--")
		writer_write(w, w.boundary)
		writer_write(w, "--\r\n")
	}
	return writer_bytes(w)
}

// Adds a non-file form field.
write_field :: proc(w: ^Writer, name, value: string) -> bool {
	if w == nil || w.closed { return false }
	if !writer_param_valid(name) { return false }
	if !writer_begin_part(w) { return false }
	if !writer_write(w, "Content-Disposition: form-data; name=") { return false }
	if !writer_write_quoted(w, name) { return false }
	if !writer_write(w, "\r\n\r\n") { return false }
	if !writer_write(w, value) { return false }
	if !writer_write(w, "\r\n") { return false }
	w.parts += 1
	return true
}

// Adds a file part. `content_type` is omitted from the part when empty.
write_file_bytes :: proc(w: ^Writer, name, filename, content_type: string, data: []byte) -> bool {
	if w == nil || w.closed { return false }
	if !writer_param_valid(name) || !writer_param_valid(filename) { return false }
	if content_type != "" && !writer_header_value_valid(content_type) { return false }
	if !writer_begin_part(w) { return false }
	if !writer_write(w, "Content-Disposition: form-data; name=") { return false }
	if !writer_write_quoted(w, name) { return false }
	if !writer_write(w, "; filename=") { return false }
	if !writer_write_quoted(w, filename) { return false }
	if !writer_write(w, "\r\n") { return false }
	if content_type != "" {
		if !writer_write(w, "Content-Type: ") { return false }
		if !writer_write(w, content_type) { return false }
		if !writer_write(w, "\r\n") { return false }
	}
	if !writer_write(w, "\r\n") { return false }
	if !writer_write_bytes(w, data) { return false }
	if !writer_write(w, "\r\n") { return false }
	w.parts += 1
	return true
}

write_file_string :: proc(w: ^Writer, name, filename, content_type: string, data: string) -> bool {
	return write_file_bytes(w, name, filename, content_type, transmute([]byte)data)
}

write_file :: proc {
	write_file_bytes,
	write_file_string,
}

@(private="file")
writer_begin_part :: proc(w: ^Writer) -> bool {
	return writer_write(w, "--") && writer_write(w, w.boundary) && writer_write(w, "\r\n")
}

@(private="file")
writer_write_quoted :: proc(w: ^Writer, s: string) -> bool {
	if !writer_write(w, "\"") { return false }
	for i in 0 ..< len(s) {
		c := s[i]
		if c == '"' || c == '\\' {
			if !writer_write(w, "\\") { return false }
		}
		if err := bytes.buffer_write_byte(&w.buf, c); err != nil { return false }
	}
	return writer_write(w, "\"")
}

@(private="file")
writer_boundary_valid :: proc(s: string) -> bool {
	if len(s) == 0 || len(s) > 70 { return false }
	for i in 0 ..< len(s) {
		c := s[i]
		if c <= 0x20 || c >= 0x7f || c == '"' || c == '\\' || c == ';' { return false }
	}
	return true
}

@(private="file")
writer_param_valid :: proc(s: string) -> bool {
	for i in 0 ..< len(s) {
		c := s[i]
		if c < 0x20 || c == 0x7f { return false }
	}
	return true
}

@(private="file")
writer_header_value_valid :: proc(s: string) -> bool {
	return writer_param_valid(s)
}

@(private="file")
writer_write :: proc(w: ^Writer, s: string) -> bool {
	_, err := bytes.buffer_write_string(&w.buf, s)
	return err == nil
}

@(private="file")
writer_write_bytes :: proc(w: ^Writer, p: []byte) -> bool {
	_, err := bytes.buffer_write(&w.buf, p)
	return err == nil
}

@(private="file")
writer_generate_boundary :: proc(allocator: mem.Allocator) -> string {
	BOUNDARY_PREFIX :: "----odin-http-boundary-"
	random: [12]byte
	crypto.rand_bytes(random[:])
	b, err := strings.builder_make_len_cap(0, len(BOUNDARY_PREFIX) + len(random) * 2, allocator)
	if err != nil {
		return strings.clone(BOUNDARY_PREFIX, allocator)
	}
	strings.write_string(&b, BOUNDARY_PREFIX)
	hex := "0123456789abcdef"
	for x in random {
		strings.write_byte(&b, hex[x >> 4])
		strings.write_byte(&b, hex[x & 15])
	}
	return strings.to_string(b)
}
