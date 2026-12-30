package client

import "core:net"
import "core:strings"

import http ".."

// A parsed http:// or https:// URL, as the client uses it.
Target :: struct {
	tls:         bool,
	// The host name, or the IP address without brackets.
	host:        string,
	is_ip:       bool,
	port:        int,
	// Host header value: the host (IPv6 in brackets) and the port unless it's the default.
	host_header: string,
	// The request-target: path and query, percent-encoded where needed, without the fragment.
	target:      string,
}

/*
Parses `url` (http:// or https://, scheme case-insensitive). User info (`user@host`) is refused
rather than silently sent somewhere, the fragment is dropped, and bytes that can't appear in a
request-target (spaces, controls, non-ASCII, `"<>\^`{|}`) are percent-encoded. Existing `%`
escapes are kept.
*/
parse_url :: proc(url: string, allocator := context.temp_allocator) -> (t: Target, err: Error) {
	sep := strings.index(url, "://")
	if sep < 0 { return {}, .Invalid_URL }
	switch {
	case http.ascii_equal_fold(url[:sep], "http"):
	case http.ascii_equal_fold(url[:sep], "https"):
		t.tls = true
	case:
		return {}, .Unsupported_Scheme
	}
	rest := url[sep + 3:]

	end := len(rest)
	for i in 0 ..< len(rest) {
		if rest[i] == '/' || rest[i] == '?' || rest[i] == '#' { end = i; break }
	}
	authority := rest[:end]
	path := rest[end:]
	if hash := strings.index_byte(path, '#'); hash >= 0 { path = path[:hash] }

	if authority == "" || strings.contains_rune(authority, '@') { return {}, .Invalid_URL }

	// host [":" port], the host possibly an IPv6 literal in brackets.
	host, port_str := authority, ""
	has_port := false
	if authority[0] == '[' {
		close := strings.index_byte(authority, ']')
		if close < 0 { return {}, .Invalid_URL }
		host = authority[1:close]
		after := authority[close + 1:]
		if len(after) > 0 {
			if after[0] != ':' { return {}, .Invalid_URL }
			port_str, has_port = after[1:], true
		}
		if _, ok := net.parse_ip6_address(host); !ok { return {}, .Invalid_URL }
		t.is_ip = true
	} else {
		if colon := strings.last_index_byte(authority, ':'); colon >= 0 {
			host, port_str, has_port = authority[:colon], authority[colon + 1:], true
		}
		if !is_reg_name(host) { return {}, .Invalid_URL }
		if _, ok := net.parse_ip4_address(host); ok { t.is_ip = true }
	}
	default_port := 443 if t.tls else 80
	t.port = default_port
	if has_port {
		p, ok := http.parse_decimal(port_str)
		if !ok || p < 1 || p > 65535 { return {}, .Invalid_URL }
		t.port = p
	}
	t.host = strings.clone(host, allocator)

	hb := strings.builder_make(allocator)
	if t.is_ip && strings.contains_rune(host, ':') {
		strings.write_byte(&hb, '[')
		strings.write_string(&hb, host)
		strings.write_byte(&hb, ']')
	} else {
		strings.write_string(&hb, host)
	}
	if t.port != default_port {
		strings.write_byte(&hb, ':')
		strings.write_int(&hb, t.port)
	}
	t.host_header = strings.to_string(hb)

	t.target = encode_target(path, allocator)
	return t, .None
}

// reg-name (RFC 3986), limited to what DNS names use: letters, digits, '-', '.', '_', '~'.
@(private)
is_reg_name :: proc(s: string) -> bool {
	if len(s) == 0 || len(s) > 253 { return false }
	for i in 0 ..< len(s) {
		switch s[i] {
		case 'a' ..= 'z', 'A' ..= 'Z', '0' ..= '9', '-', '.', '_', '~':
		case:
			return false
		}
	}
	return true
}

// Percent-encodes the bytes that can't appear in a request-target; "" becomes "/".
@(private)
encode_target :: proc(path: string, allocator := context.temp_allocator) -> string {
	path := path
	if path == "" || path[0] == '?' {
		path = strings.concatenate({"/", path}, allocator)
	}
	needs := false
	for i in 0 ..< len(path) {
		if must_encode(path[i]) { needs = true; break }
	}
	if !needs { return strings.clone(path, allocator) }

	HEX := "0123456789ABCDEF"
	sb := strings.builder_make(0, len(path) + 16, allocator)
	for i in 0 ..< len(path) {
		ch := path[i]
		if must_encode(ch) {
			strings.write_byte(&sb, '%')
			strings.write_byte(&sb, HEX[ch >> 4])
			strings.write_byte(&sb, HEX[ch & 0xF])
		} else {
			strings.write_byte(&sb, ch)
		}
	}
	return strings.to_string(sb)
}

@(private)
must_encode :: proc(ch: byte) -> bool {
	switch ch {
	case 0 ..= 0x20, 0x7F ..= 0xFF, '"', '<', '>', '\\', '^', '`', '{', '|', '}':
		return true
	}
	return false
}

// Reconstructs the normalized URL string ("http(s)://host[:port]/path?query").
target_url :: proc(t: Target, allocator := context.temp_allocator) -> string {
	scheme := "https://" if t.tls else "http://"
	return strings.concatenate({scheme, t.host_header, t.target}, allocator)
}

// Whether two targets share the same origin (scheme, host case-insensitively, and port).
same_origin :: proc(a, b: Target) -> bool {
	return a.tls == b.tls && a.port == b.port && http.ascii_equal_fold(a.host, b.host)
}

/*
Resolves a redirect `Location` reference against `base` (RFC 3986 5.2).
Supports absolute URLs, scheme-relative (`//host/...`), root-relative (`/path`),
query-only (`?q`), fragment-only (`#f`), and relative paths (`a/b`, `../c`).
*/
resolve_url :: proc(base: Target, location: string, allocator := context.temp_allocator) -> (t: Target, err: Error) {
	loc := http.trim_ows(location)
	if loc == "" { return {}, .Invalid_URL }

	// Explicit scheme (e.g. "https://...", "http://...", "ftp://...", "javascript:...").
	if has_scheme(loc) {
		return parse_url(loc, allocator)
	}

	scheme := "https" if base.tls else "http"

	// Scheme-relative: "//host/path".
	if strings.has_prefix(loc, "//") {
		full := strings.concatenate({scheme, ":", loc}, allocator)
		defer delete(full, allocator)
		return parse_url(full, allocator)
	}

	// Drop fragment from reference.
	if hash := strings.index_byte(loc, '#'); hash >= 0 {
		loc = loc[:hash]
	}

	base_path := base.target
	if q := strings.index_byte(base_path, '?'); q >= 0 {
		base_path = base_path[:q]
	}
	if base_path == "" { base_path = "/" }

	// Fragment-only reference keeps base target intact.
	if loc == "" {
		full := target_url(base, allocator)
		defer delete(full, allocator)
		return parse_url(full, allocator)
	}

	ref_path, ref_query := loc, ""
	if q := strings.index_byte(loc, '?'); q >= 0 {
		ref_path, ref_query = loc[:q], loc[q:]
	}

	resolved_path: string
	resolved_owned := false
	if ref_path == "" {
		resolved_path = base_path
	} else if ref_path[0] == '/' {
		resolved_path = remove_dot_segments(ref_path, allocator)
		resolved_owned = true
	} else {
		dir := "/"
		if slash := strings.last_index_byte(base_path, '/'); slash >= 0 {
			dir = base_path[:slash + 1]
		}
		merged := strings.concatenate({dir, ref_path}, allocator)
		resolved_path = remove_dot_segments(merged, allocator)
		delete(merged, allocator)
		resolved_owned = true
	}
	defer if resolved_owned { delete(resolved_path, allocator) }

	full := strings.concatenate({scheme, "://", base.host_header, resolved_path, ref_query}, allocator)
	defer delete(full, allocator)
	return parse_url(full, allocator)
}

@(private="file")
has_scheme :: proc(s: string) -> bool {
	if len(s) == 0 { return false }
	c0 := s[0]
	if !((c0 >= 'a' && c0 <= 'z') || (c0 >= 'A' && c0 <= 'Z')) { return false }
	for i in 1 ..< len(s) {
		ch := s[i]
		if ch == ':' { return true }
		if !((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '+' || ch == '-' || ch == '.') {
			return false
		}
	}
	return false
}

// RFC 3986 5.2.4 dot-segment normalization, preserving empty path segments (e.g. "/a//b").
@(private="file")
remove_dot_segments :: proc(path: string, allocator := context.temp_allocator) -> string {
	segs := make([dynamic]string, 0, 8, allocator)
	defer delete(segs)
	rest := path
	for len(rest) > 0 {
		switch {
		case strings.has_prefix(rest, "../"):
			rest = rest[3:]
		case strings.has_prefix(rest, "./"):
			rest = rest[2:]
		case strings.has_prefix(rest, "/./"):
			rest = rest[2:]
		case rest == "/.":
			rest = "/"
		case strings.has_prefix(rest, "/../"):
			rest = rest[3:]
			if len(segs) > 0 { pop(&segs) }
		case rest == "/..":
			rest = "/"
			if len(segs) > 0 { pop(&segs) }
		case rest == "." || rest == "..":
			rest = ""
		case:
			start := 1 if rest[0] == '/' else 0
			end := len(rest)
			if slash := strings.index_byte(rest[start:], '/'); slash >= 0 {
				end = start + slash
			}
			append(&segs, rest[:end])
			rest = rest[end:]
		}
	}
	if len(segs) == 0 { return strings.clone("/", allocator) }
	sb := strings.builder_make(0, len(path) + 2, allocator)
	for seg in segs {
		strings.write_string(&sb, seg)
	}
	return strings.to_string(sb)
}
