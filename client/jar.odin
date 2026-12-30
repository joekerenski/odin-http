package client

import "core:mem"
import "core:slice"
import "core:strings"
import "core:sync"
import "core:time"

import http ".."

/*
A thread-safe cookie jar (RFC 6265) for the client. Pass it in `Opts.jar` and the client stores
every response's `Set-Cookie` headers (including redirect responses) and sends matching cookies on
each request (including redirect hops).

Cookies are matched by host/domain, path prefix and `Secure` (only sent over https://), and expire
with `Max-Age`/`Expires` (`Max-Age <= 0` deletes a stored cookie).
*/
Cookie_Jar :: struct {
	mu:        sync.Mutex,
	cookies:   [dynamic]Jar_Cookie,
	seq:       u64,
	allocator: mem.Allocator,
}

@(private)
Jar_Cookie :: struct {
	name:       string,
	value:      string,
	domain:     string,
	path:       string,
	has_expiry: bool,
	expires:    time.Time,
	secure:     bool,
	http_only:  bool,
	host_only:  bool,
	created:    u64,
}

// Initializes an empty cookie jar.
jar_init :: proc(jar: ^Cookie_Jar, allocator := context.allocator) {
	jar^ = {}
	jar.allocator = allocator
	jar.cookies = make([dynamic]Jar_Cookie, 0, 16, allocator)
}

// Frees the jar and all cookies stored in it.
jar_destroy :: proc(jar: ^Cookie_Jar) {
	if jar == nil { return }
	allocator := jar_allocator(jar)
	for c in jar.cookies {
		delete(c.name, allocator)
		delete(c.value, allocator)
		delete(c.domain, allocator)
		delete(c.path, allocator)
	}
	delete(jar.cookies)
	jar^ = {}
}

/*
Stores `cookie` (as parsed from a `Set-Cookie` header) in `jar` for the request URL `url`,
following RFC 6265 5.3: the domain must domain-match the URL's host, a missing `Path` gets the
default path of the URL's path, and `Max-Age` takes precedence over `Expires`. A cookie that is
already expired (or `Max-Age <= 0`) deletes any stored cookie with the same name, domain and path.

Returns false if the cookie was rejected (invalid URL, empty name or a domain that doesn't match).
*/
jar_store :: proc(jar: ^Cookie_Jar, cookie: http.Cookie, url: string) -> bool {
	if jar == nil { return false }
	if len(cookie.name) == 0 || !http.cookie_valid(cookie) { return false }
	t, err := parse_url(url, context.temp_allocator)
	if err != nil { return false }
	// RFC 6265bis 5.6: ignore Secure cookies received over a non-secure (plain HTTP) origin.
	if cookie.secure && !t.tls { return false }
	host := strings.to_lower(t.host, context.temp_allocator)

	domain: string
	host_only: bool
	if d, has := cookie.domain.(string); has && d != "" {
		dd := d
		if dd[0] == '.' { dd = dd[1:] }
		if len(dd) == 0 { return false }
		dl := strings.to_lower(dd, context.temp_allocator)
		if !t.is_ip && jar_is_public_suffix(dl) { return false }
		if !jar_domain_match(host, dl, t.is_ip) { return false }
		domain = dl
		host_only = false
	} else {
		domain = host
		host_only = true
	}

	req_path := t.target
	if q := strings.index_byte(req_path, '?'); q >= 0 { req_path = req_path[:q] }
	if len(req_path) == 0 || req_path[0] != '/' { req_path = "/" }

	path: string
	if p, has := cookie.path.(string); has && len(p) > 0 && p[0] == '/' {
		path = p
	} else {
		path = jar_default_path(req_path)
	}

	now := time.now()
	expired := false
	has_expiry := false
	expires: time.Time
	if ma, has := cookie.max_age_secs.(int); has {
		if ma <= 0 {
			expired = true
		} else {
			expires = time.time_add(now, time.Duration(ma) * time.Second)
			has_expiry = true
		}
	} else if e, has_exp := cookie.expires_gmt.(time.Time); has_exp {
		expires = e
		has_expiry = true
		if time.time_to_unix_nano(e) <= time.time_to_unix_nano(now) { expired = true }
	}

	allocator := jar_allocator(jar)
	sync.mutex_lock(&jar.mu)
	defer sync.mutex_unlock(&jar.mu)
	if jar.allocator.procedure == nil { jar.allocator = allocator }
	if jar.cookies.allocator.procedure == nil { jar.cookies.allocator = allocator }

	for i := 0; i < len(jar.cookies); {
		jc := &jar.cookies[i]
		if jc.name == cookie.name && jc.domain == domain && jc.path == path {
			// RFC 6265bis 5.6: an insecure (http://) response must not overwrite or delete an
			// existing Secure cookie.
			if jc.secure && !t.tls { return false }
			if expired {
				jar_cookie_free(jc^, allocator)
				ordered_remove(&jar.cookies, i)
				continue
			}
			// Replace the value/attributes, keeping the original creation order.
			delete(jc.value, allocator)
			jc.value = strings.clone(cookie.value, allocator)
			jc.has_expiry = has_expiry
			jc.expires = expires
			jc.secure = cookie.secure
			jc.http_only = cookie.http_only
			jc.host_only = host_only
			return true
		}
		i += 1
	}
	if expired { return true }

	jar.seq += 1
	append(&jar.cookies, Jar_Cookie{
		name       = strings.clone(cookie.name, allocator),
		value      = strings.clone(cookie.value, allocator),
		domain     = strings.clone(domain, allocator),
		path       = strings.clone(path, allocator),
		has_expiry = has_expiry,
		expires    = expires,
		secure     = cookie.secure,
		http_only  = cookie.http_only,
		host_only  = host_only,
		created    = jar.seq,
	})
	return true
}

/*
Returns the cookies that should be sent to `url`, ordered with more specific paths first and then
by creation time (RFC 6265 5.4). Expired cookies are removed. The result and all its strings are
allocated with `allocator`; free them with `jar_cookies_destroy`.
*/
jar_cookies_for :: proc(jar: ^Cookie_Jar, url: string, allocator := context.allocator) -> []http.Cookie {
	if jar == nil { return nil }
	t, err := parse_url(url, context.temp_allocator)
	if err != nil { return nil }
	host := strings.to_lower(t.host, context.temp_allocator)
	req_path := t.target
	if q := strings.index_byte(req_path, '?'); q >= 0 { req_path = req_path[:q] }
	if len(req_path) == 0 || req_path[0] != '/' { req_path = "/" }

	Match :: struct {
		index:    int,
		path_len: int,
		created:  u64,
	}
	matches := make([dynamic]Match, 0, 8, context.temp_allocator)
	defer delete(matches)

	now := time.now()
	now_ns := time.time_to_unix_nano(now)

	sync.mutex_lock(&jar.mu)
	defer sync.mutex_unlock(&jar.mu)
	alloc := jar_allocator(jar)

	for i := 0; i < len(jar.cookies); {
		jc := jar.cookies[i]
		if jc.has_expiry && time.time_to_unix_nano(jc.expires) <= now_ns {
			jar_cookie_free(jc, alloc)
			ordered_remove(&jar.cookies, i)
			continue
		}
		if jar_cookie_matches(jc, host, t.is_ip, req_path, t.tls) {
			append(&matches, Match{index = i, path_len = len(jc.path), created = jc.created})
		}
		i += 1
	}
	slice.sort_by(matches[:], proc(a, b: Match) -> bool {
		if a.path_len != b.path_len { return a.path_len > b.path_len }
		return a.created < b.created
	})

	res := make([]http.Cookie, len(matches), allocator)
	for m, i in matches {
		jc := jar.cookies[m.index]
		res[i] = http.Cookie{
			name      = strings.clone(jc.name, allocator),
			value     = strings.clone(jc.value, allocator),
			domain    = strings.clone(jc.domain, allocator),
			path      = strings.clone(jc.path, allocator),
			secure    = jc.secure,
			http_only = jc.http_only,
		}
		if jc.has_expiry { res[i].expires_gmt = jc.expires }
	}
	return res
}

// Frees the cookies returned by `jar_cookies_for`.
jar_cookies_destroy :: proc(cookies: []http.Cookie, allocator := context.allocator) {
	for c in cookies {
		delete(c.name, allocator)
		delete(c.value, allocator)
		if d, ok := c.domain.(string); ok { delete(d, allocator) }
		if p, ok := c.path.(string); ok { delete(p, allocator) }
	}
	delete(cookies, allocator)
}

@(private="file")
jar_allocator :: proc(jar: ^Cookie_Jar) -> mem.Allocator {
	if jar.allocator.procedure == nil { return context.allocator }
	return jar.allocator
}

@(private="file")
jar_cookie_free :: proc(jc: Jar_Cookie, allocator: mem.Allocator) {
	delete(jc.name, allocator)
	delete(jc.value, allocator)
	delete(jc.domain, allocator)
	delete(jc.path, allocator)
}

// Rejects single-label TLDs (e.g. "com", "org") and common multi-label public suffixes so a
// `Domain=` cookie cannot bleed across unrelated registrable domains.
@(private="file")
jar_is_public_suffix :: proc(domain: string) -> bool {
	if strings.index_byte(domain, '.') < 0 { return true }
	switch domain {
	case "co.uk", "org.uk", "gov.uk", "ac.uk", "me.uk", "net.uk",
	     "com.au", "net.au", "org.au", "edu.au", "gov.au",
	     "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp",
	     "co.nz", "net.nz", "org.nz", "govt.nz",
	     "com.br", "net.br", "org.br", "gov.br",
	     "com.cn", "net.cn", "org.cn", "gov.cn",
	     "co.kr", "or.kr", "go.kr", "ne.kr",
	     "com.mx", "org.mx", "gob.mx",
	     "co.in", "net.in", "org.in", "gov.in",
	     "com.tr", "net.tr", "org.tr", "gov.tr",
	     "com.tw", "org.tw", "gov.tw",
	     "com.sg", "org.sg", "gov.sg",
	     "com.hk", "org.hk", "gov.hk",
	     "co.za", "org.za", "gov.za",
	     "co.il", "org.il", "gov.il",
	     "com.ar", "com.pl", "com.ua", "com.es", "com.fr", "com.de":
		return true
	}
	return false
}

@(private="file")
jar_domain_match :: proc(host, domain: string, host_is_ip: bool) -> bool {
	if host == domain { return true }
	if host_is_ip { return false }
	if len(host) <= len(domain) { return false }
	if !strings.has_suffix(host, domain) { return false }
	return host[len(host) - len(domain) - 1] == '.'
}

@(private="file")
jar_default_path :: proc(req_path: string) -> string {
	if len(req_path) == 0 || req_path[0] != '/' { return "/" }
	last := -1
	for i := len(req_path) - 1; i >= 0; i -= 1 {
		if req_path[i] == '/' { last = i; break }
	}
	if last <= 0 { return "/" }
	return req_path[:last]
}

@(private="file")
jar_path_match :: proc(cookie_path, req_path: string) -> bool {
	if cookie_path == req_path { return true }
	if !strings.has_prefix(req_path, cookie_path) { return false }
	if len(cookie_path) > 0 && cookie_path[len(cookie_path) - 1] == '/' { return true }
	return len(req_path) > len(cookie_path) && req_path[len(cookie_path)] == '/'
}

@(private="file")
jar_cookie_matches :: proc(jc: Jar_Cookie, host: string, host_is_ip: bool, req_path: string, secure: bool) -> bool {
	if jc.secure && !secure { return false }
	if jc.host_only {
		if host != jc.domain { return false }
	} else if !jar_domain_match(host, jc.domain, host_is_ip) {
		return false
	}
	return jar_path_match(jc.path, req_path)
}
