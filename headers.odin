package http

import "core:io"
import "core:strings"

// A case-insensitive ASCII map for storing headers. Keys are stored lowercased.
Headers :: struct {
	_kv:      map[string]string,
	readonly: bool,
}

headers_init :: proc(h: ^Headers, allocator := context.temp_allocator) {
	h._kv.allocator = allocator
	h.readonly = false
}

headers_count :: #force_inline proc(h: Headers) -> int {
	return len(h._kv)
}

// Iterates/reads the underlying map. The returned map shares storage with `h`.
headers_entries_value :: #force_inline proc(h: Headers) -> map[string]string {
	return h._kv
}

headers_entries_ptr :: #force_inline proc(h: ^Headers) -> map[string]string {
	return h._kv
}

headers_entries :: proc {
	headers_entries_value,
	headers_entries_ptr,
}

// Sets a header. The key is sanitized (ASCII lowercased, newlines escaped) and the final stored key
// is returned. The value is stored as given; its memory must outlive the headers.
headers_set :: proc(h: ^Headers, k: string, v: string, loc := #caller_location) -> string {
	assert(!h.readonly, "these headers are readonly, did you accidentally try to set a header on the request?", loc)

	buf: [128]byte
	if fast_key, ok := lower_key_stack(k, buf[:]); ok {
		key_ptr, value_ptr, just_inserted, _ := map_entry(&h._kv, fast_key)
		if just_inserted {
			key_ptr^ = sanitize_key(h^, k)
		}
		value_ptr^ = v
		return key_ptr^
	}

	key := sanitize_key(h^, k)
	key_ptr, value_ptr, just_inserted, _ := map_entry(&h._kv, key)
	if !just_inserted {
		key_allocator := h._kv.allocator if h._kv.allocator.procedure != nil else context.temp_allocator
		delete(key, key_allocator)
	}
	value_ptr^ = v
	return key_ptr^
}

// Fast set for keys that are already lowercase ASCII without newlines and have static lifetime
// (usually string literals).
headers_set_lower :: #force_inline proc(h: ^Headers, k: string, v: string, loc := #caller_location) {
	assert(!h.readonly, "these headers are readonly, did you accidentally try to set a header on the request?", loc)
	key_ptr, value_ptr, _, _ := map_entry(&h._kv, k)
	_ = key_ptr
	value_ptr^ = v
}

headers_get :: proc(h: Headers, k: string) -> (string, bool) #optional_ok {
	buf: [128]byte
	if key, ok := lower_key_stack(k, buf[:]); ok {
		return h._kv[key]
	}
	key := sanitize_key(h, k)
	allocator := h._kv.allocator if h._kv.allocator.procedure != nil else context.temp_allocator
	defer delete(key, allocator)
	return h._kv[key]
}

// Fast get for keys that are already lowercase ASCII without newlines.
headers_get_lower :: #force_inline proc(h: Headers, k: string) -> (string, bool) #optional_ok {
	return h._kv[k]
}

headers_has :: proc(h: Headers, k: string) -> bool {
	buf: [128]byte
	if key, ok := lower_key_stack(k, buf[:]); ok {
		return key in h._kv
	}
	key := sanitize_key(h, k)
	allocator := h._kv.allocator if h._kv.allocator.procedure != nil else context.temp_allocator
	defer delete(key, allocator)
	return key in h._kv
}

// Fast membership check for keys that are already lowercase ASCII without newlines.
headers_has_lower :: #force_inline proc(h: Headers, k: string) -> bool {
	return k in h._kv
}

headers_delete :: proc(h: ^Headers, k: string) -> (deleted_key: string, deleted_value: string) {
	buf: [128]byte
	if key, ok := lower_key_stack(k, buf[:]); ok {
		if key not_in h._kv { return }
		return delete_key(&h._kv, key)
	}
	key := sanitize_key(h^, k)
	allocator := h._kv.allocator if h._kv.allocator.procedure != nil else context.temp_allocator
	defer delete(key, allocator)
	if key not_in h._kv { return }
	return delete_key(&h._kv, key)
}

// Fast delete for keys that are already lowercase ASCII without newlines.
headers_delete_lower :: #force_inline proc(h: ^Headers, k: string) -> (deleted_key: string, deleted_value: string) {
	if k not_in h._kv { return }
	return delete_key(&h._kv, k)
}

/* Common Helpers */

headers_set_content_type :: proc {
	headers_set_content_type_mime,
	headers_set_content_type_string,
}

headers_set_content_type_string :: #force_inline proc(h: ^Headers, ct: string) {
	headers_set_lower(h, "content-type", ct)
}

headers_set_content_type_mime :: #force_inline proc(h: ^Headers, ct: Mime_Type) {
	headers_set_lower(h, "content-type", mime_to_content_type(ct))
}

headers_set_close :: #force_inline proc(h: ^Headers) {
	headers_set_lower(h, "connection", "close")
}

// Writes all valid header fields as `name: value\r\n` lines. Invalid names or values (which could
// inject headers) are skipped.
headers_write :: proc(w: io.Writer, h: Headers) -> io.Error {
	for k, v in h._kv {
		if !is_token(k) || !is_field_value(v) { continue }
		io.write_string(w, k) or_return
		io.write_string(w, ": ") or_return
		io.write_string(w, v) or_return
		io.write_string(w, "\r\n") or_return
	}
	return nil
}

// Lowercases an ASCII header name into a caller-provided stack buffer when it fits and contains no '\n'.
@(private="file")
lower_key_stack :: proc(k: string, buf: []byte) -> (string, bool) {
	if len(k) > len(buf) { return "", false }
	for i in 0 ..< len(k) {
		ch := k[i]
		if ch == '\n' { return "", false }
		if ch >= 'A' && ch <= 'Z' { ch += 32 }
		buf[i] = ch
	}
	return string(buf[:len(k)]), true
}

// Escapes newlines and converts ASCII uppercase to lowercase. Allocates from the map allocator.
@(private="package")
sanitize_key :: proc(h: Headers, k: string) -> string {
	allocator := h._kv.allocator if h._kv.allocator.procedure != nil else context.temp_allocator

	// +4 in the rare case of newlines, so we might not need to reallocate.
	b := strings.builder_make(0, len(k) + 4, allocator)
	for c in k {
		switch c {
		case 'A' ..= 'Z': strings.write_rune(&b, c + 32)
		case '\n':        strings.write_string(&b, "\\n")
		case:             strings.write_rune(&b, c)
		}
	}
	return strings.to_string(b)
}
