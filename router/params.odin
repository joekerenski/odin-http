package router

import http ".."
import server "../server"

// Returns the raw (not percent-decoded) value of a named route parameter.
param :: proc(req: ^server.Request, name: string) -> (value: string, ok: bool) {
	if len(req.param_names) != len(req.url_params) { return "", false }
	for n, i in req.param_names {
		if n == name { return req.url_params[i], true }
	}
	return "", false
}

// Returns the percent-decoded value of a named route parameter.
// The returned string is allocated with `allocator`.
param_decoded :: proc(
	req: ^server.Request,
	name: string,
	allocator := context.temp_allocator,
) -> (value: string, ok: bool) {
	raw, raw_ok := param(req, name)
	if !raw_ok { return "", false }
	return http.percent_decode(raw, allocator)
}
