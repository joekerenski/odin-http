package http

import "core:mem"
import "core:strconv"
import "core:strings"

// A parsed URL or request-target. All string fields are views into `raw` except where noted.
URL :: struct {
	raw:      string,
	scheme:   string,
	host:     string,
	path:     string,
	query:    string,
	fragment: string,
}

// Splits a URL or request-target into its parts (no decoding or validation is done).
//
// A target starting with '/' (origin-form) is all path (and query); only other targets are checked
// for a "scheme://host" prefix. The fragment is stored separately and dropped from path/query.
url_parse :: proc(raw: string) -> (url: URL) {
	url.raw = raw
	s := raw

	if i := strings.index_byte(s, '#'); i >= 0 {
		url.fragment = s[i + 1:]
		s = s[:i]
	}

	// Per RFC 3986 3.4 the query component can contain both ':' and '/' characters unescaped.
	// Since the scheme may be absent in a HTTP request line, the query should be separated first.
	if i := strings.index_byte(s, '?'); i >= 0 {
		url.query = s[i + 1:]
		s = s[:i]
	}

	if len(s) > 0 && s[0] == '/' {
		url.path = s
		return
	}

	if i := strings.index(s, "://"); i >= 0 {
		url.scheme = s[:i]
		s = s[i + 3:]
	}

	if i := strings.index_byte(s, '/'); i == -1 {
		url.host = s
	} else {
		url.host = s[:i]
		url.path = s[i:]
	}

	return
}

@(private="file")
_hex_value :: proc(c: byte) -> (int, bool) {
	switch c {
	case '0' ..= '9': return int(c - '0'), true
	case 'a' ..= 'f': return int(c - 'a' + 10), true
	case 'A' ..= 'F': return int(c - 'A' + 10), true
	}
	return 0, false
}

// Decodes `%XX` escapes (and `%%` as `%`, matching core:net). `+` is literal. Returns false on a
// malformed escape or allocation failure. On success the returned string is allocated with
// `allocator` and may be freed with `delete(result, allocator)`.
percent_decode :: proc(encoded: string, allocator := context.temp_allocator) -> (decoded: string, ok: bool) {
	return _percent_decode(encoded, false, allocator)
}

// Decodes an `application/x-www-form-urlencoded` component: `+` becomes a space, then `%XX`
// escapes are decoded. Returns false on a malformed escape or allocation failure.
percent_decode_form :: proc(encoded: string, allocator := context.temp_allocator) -> (decoded: string, ok: bool) {
	return _percent_decode(encoded, true, allocator)
}

@(private="file")
_percent_decode :: proc(encoded: string, plus_as_space: bool, allocator: mem.Allocator) -> (decoded: string, ok: bool) {
	b, err := strings.builder_make_len_cap(0, len(encoded), allocator)
	if err != nil { return "", false }
	defer if !ok { strings.builder_destroy(&b) }

	s := encoded
	for len(s) > 0 {
		ch := s[0]
		if plus_as_space && ch == '+' {
			strings.write_byte(&b, ' ')
			s = s[1:]
			continue
		}
		if ch != '%' {
			strings.write_byte(&b, ch)
			s = s[1:]
			continue
		}
		if len(s) <= 1 { return "", false }
		if s[1] == '%' {
			strings.write_byte(&b, '%')
			s = s[2:]
			continue
		}
		if len(s) < 3 { return "", false }
		hi, hi_ok := _hex_value(s[1])
		if !hi_ok { return "", false }
		lo, lo_ok := _hex_value(s[2])
		if !lo_ok { return "", false }
		strings.write_byte(&b, byte(hi << 4 | lo))
		s = s[3:]
	}

	result := strings.clone(strings.to_string(b), allocator)
	strings.builder_destroy(&b)
	decoded = result
	ok = true
	return
}

Query_Entry :: struct {
	key, value: string,
}

query_iter :: proc(query: ^string) -> (entry: Query_Entry, ok: bool) {
	if len(query) == 0 { return }

	ok = true

	param: string
	i := strings.index_byte(query^, '&')
	if i < 0 {
		param = query^
		query^ = ""
	} else {
		param = query[:i]
		query^ = query[i + 1:]
	}

	i = strings.index_byte(param, '=')
	if i < 0 {
		entry.key = param
		entry.value = ""
		return
	}

	entry.key = param[:i]
	entry.value = param[i + 1:]

	return
}

query_get :: proc(url: URL, key: string) -> (val: string, ok: bool) #optional_ok {
	q := url.query
	for entry in #force_inline query_iter(&q) {
		if entry.key == key {
			return entry.value, true
		}
	}
	return
}

// Returns every raw value for `key`, in order of appearance.
query_get_all :: proc(url: URL, key: string, allocator := context.temp_allocator) -> (values: []string) {
	out: [dynamic]string
	out.allocator = allocator
	q := url.query
	for entry in #force_inline query_iter(&q) {
		if entry.key == key { append(&out, entry.value) }
	}
	return out[:]
}

// Percent-decodes the value of `key` using form-urlencoded rules (`+` -> space).
query_get_decoded :: proc(url: URL, key: string, allocator := context.temp_allocator) -> (val: string, ok: bool) {
	str := query_get(url, key) or_return
	return percent_decode_form(str, allocator)
}

query_get_percent_decoded :: proc(url: URL, key: string, allocator := context.temp_allocator) -> (val: string, ok: bool) {
	return query_get_decoded(url, key, allocator)
}

query_get_bool :: proc(url: URL, key: string) -> (result, set: bool) #optional_ok {
	str := query_get(url, key) or_return
	set = true
	switch str {
	case "", "false", "0", "no":
	case:
		result = true
	}
	return
}

query_get_int :: proc(url: URL, key: string, base := 0) -> (result: int, ok: bool, set: bool) {
	str := query_get(url, key) or_return
	set = true
	result, ok = strconv.parse_int(str, base)
	return
}

query_get_uint :: proc(url: URL, key: string, base := 0) -> (result: uint, ok: bool, set: bool) {
	str := query_get(url, key) or_return
	set = true
	result, ok = strconv.parse_uint(str, base)
	return
}

// RFC 3986 5.2.4 dot-segment normalization, preserving empty path segments (e.g. "/a//b").
remove_dot_segments :: proc(path: string, allocator := context.temp_allocator) -> string {
	if path == "" { return strings.clone("", allocator) }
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

// Resolves a URI reference against a base URI per RFC 3986 5.2. The result is a new string allocated
// with `allocator`; fragments are kept. Returns false for an allocation failure or an unparsable
// base/reference.
resolve_url :: proc(base: string, reference: string, allocator := context.temp_allocator) -> (resolved: string, ok: bool) {
	b := _uri_ref_parse(base)
	r := _uri_ref_parse(reference)

	t := r
	path_owned := false
	if !r.has_scheme {
		t.scheme = b.scheme
		t.has_scheme = b.has_scheme
		if r.has_authority {
			t.authority = r.authority
			t.has_authority = true
			t.path = remove_dot_segments(r.path, allocator)
			path_owned = true
		} else {
			t.authority = b.authority
			t.has_authority = b.has_authority
			if r.path == "" {
				t.path = b.path
				if r.has_query {
					t.query = r.query
					t.has_query = true
				} else {
					t.query = b.query
					t.has_query = b.has_query
				}
			} else {
				if r.path[0] == '/' {
					t.path = remove_dot_segments(r.path, allocator)
				} else {
					merged := _uri_merge(b, r.path, allocator)
					t.path = remove_dot_segments(merged, allocator)
					delete(merged, allocator)
				}
				path_owned = true
				t.query = r.query
				t.has_query = r.has_query
			}
		}
	} else {
		t.path = remove_dot_segments(r.path, allocator)
		path_owned = true
	}
	defer if path_owned { delete(t.path, allocator) }

	sb := strings.builder_make(0, len(base) + len(reference) + 16, allocator)
	if t.has_scheme {
		strings.write_string(&sb, t.scheme)
		strings.write_byte(&sb, ':')
	}
	if t.has_authority {
		strings.write_string(&sb, "//")
		strings.write_string(&sb, t.authority)
	}
	strings.write_string(&sb, t.path)
	if t.has_query {
		strings.write_byte(&sb, '?')
		strings.write_string(&sb, t.query)
	}
	if t.has_fragment {
		strings.write_byte(&sb, '#')
		strings.write_string(&sb, t.fragment)
	}
	// Right-size the result because builder capacity may exceed the string length.
	resolved = strings.clone(strings.to_string(sb), allocator)
	strings.builder_destroy(&sb)
	ok = true
	return
}

@(private="file")
URI_Ref :: struct {
	scheme:        string,
	authority:     string,
	path:          string,
	query:         string,
	fragment:      string,
	has_scheme:    bool,
	has_authority: bool,
	has_query:     bool,
	has_fragment:  bool,
}

@(private="file")
_uri_ref_parse :: proc(s: string) -> (ref: URI_Ref) {
	rest := s
	if hash := strings.index_byte(rest, '#'); hash >= 0 {
		ref.fragment = rest[hash + 1:]
		ref.has_fragment = true
		rest = rest[:hash]
	}
	if q := strings.index_byte(rest, '?'); q >= 0 {
		ref.query = rest[q + 1:]
		ref.has_query = true
		rest = rest[:q]
	}
	// scheme = ALPHA *( ALPHA / DIGIT / "+" / "-" / "." ) ":"
	for i in 0 ..< len(rest) {
		ch := rest[i]
		if ch == ':' {
			if i > 0 {
				ref.scheme = rest[:i]
				ref.has_scheme = true
				rest = rest[i + 1:]
			}
			break
		}
		if !((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '+' || ch == '-' || ch == '.') {
			break
		}
		if i == 0 && !((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z')) {
			break
		}
	}
	if strings.has_prefix(rest, "//") {
		rest = rest[2:]
		end := len(rest)
		for i in 0 ..< len(rest) {
			if rest[i] == '/' { end = i; break }
		}
		ref.authority = rest[:end]
		ref.has_authority = true
		rest = rest[end:]
	}
	ref.path = rest
	return
}

@(private="file")
_uri_merge :: proc(base: URI_Ref, ref_path: string, allocator: mem.Allocator) -> string {
	if base.has_authority && base.path == "" {
		return strings.concatenate({"/", ref_path}, allocator)
	}
	last := strings.last_index_byte(base.path, '/')
	if last < 0 { return strings.clone(ref_path, allocator) }
	return strings.concatenate({base.path[:last + 1], ref_path}, allocator)
}
