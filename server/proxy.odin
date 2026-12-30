package server

import "core:net"

import http ".."

// Reverse-proxy aware request helpers. Forwarding headers are only honored when the server is
// configured with `Server_Opts.trusted_proxies > 0`, otherwise a client could spoof them.

@(private)
request_trusted_proxies :: proc(req: ^Request) -> int {
	if req._scanner == nil || req._scanner.connection == nil || req._scanner.connection.server == nil {
		return 0
	}
	return max(req._scanner.connection.server.opts.trusted_proxies, 0)
}

// Returns the `n`-th comma-separated entry from the right, without allocating.
@(private)
forwarded_entry_from_right :: proc(value: string, n: int) -> (entry: string, found: bool) {
	if n <= 0 { return "", false }
	end := len(value)
	commas := 0
	for i := len(value) - 1; i >= 0; i -= 1 {
		if value[i] != ',' { continue }
		if commas + 1 == n {
			return value[i + 1:end], true
		}
		commas += 1
		end = i
	}
	if commas + 1 == n {
		return value[:end], true
	}
	return "", false
}

// The client address of the request: the TCP peer, or with `Server_Opts.trusted_proxies > 0` the
// matching right-to-left `X-Forwarded-For` entry (falling back to the peer when the header is
// missing, too short or malformed).
request_client_ip :: proc(req: ^Request) -> net.Address {
	peer := req.client.address
	if trusted := request_trusted_proxies(req); trusted > 0 {
		if xff, has := http.headers_get(req.headers, "x-forwarded-for"); has {
			if entry, found := forwarded_entry_from_right(xff, trusted); found {
				entry = http.trim_ows(entry)
				if len(entry) > 0 {
					if parsed := net.parse_address(entry); parsed != nil {
						return parsed
					}
				}
			}
		}
	}
	return peer
}

// The scheme the client used: `"https"` when the request arrived over TLS, or with
// `Server_Opts.trusted_proxies > 0` the matching `X-Forwarded-Proto` entry; otherwise `"http"`.
request_scheme :: proc(req: ^Request) -> string {
	if req.tls { return "https" }
	if trusted := request_trusted_proxies(req); trusted > 0 {
		if proto, has := http.headers_get(req.headers, "x-forwarded-proto"); has {
			if entry, found := forwarded_entry_from_right(proto, trusted); found {
				entry = http.trim_ows(entry)
				if http.ascii_equal_fold(entry, "https") { return "https" }
				if http.ascii_equal_fold(entry, "http")  { return "http" }
			}
		}
	}
	return "http"
}

// The host the client addressed: with `Server_Opts.trusted_proxies > 0` the matching
// `X-Forwarded-Host` entry, otherwise the `Host` header (empty when neither is present).
request_host :: proc(req: ^Request) -> string {
	if trusted := request_trusted_proxies(req); trusted > 0 {
		if xfh, has := http.headers_get(req.headers, "x-forwarded-host"); has {
			if entry, found := forwarded_entry_from_right(xfh, trusted); found {
				entry = http.trim_ows(entry)
				if len(entry) > 0 { return entry }
			}
		}
	}
	if host, has := http.headers_get(req.headers, "host"); has {
		return host
	}
	return ""
}
