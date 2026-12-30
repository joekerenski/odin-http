package tests_client

import "core:strings"
import "core:testing"
import "core:time"

import http "../.."
import "../../client"

@(private="file")
stage3_cookie_names :: proc(cookies: []http.Cookie) -> string {
	sb := strings.builder_make(0, 64, context.temp_allocator)
	for c, i in cookies {
		if i > 0 { strings.write_byte(&sb, ',') }
		strings.write_string(&sb, c.name)
		strings.write_byte(&sb, '=')
		strings.write_string(&sb, c.value)
	}
	return strings.to_string(sb)
}

@(private="file")
stage3_store_set_cookie :: proc(t: ^testing.T, jar: ^client.Cookie_Jar, header, url: string, want: bool) {
	c, ok := http.cookie_parse(header)
	if !testing.expectf(t, ok, "parse %q", header) { return }
	got := client.jar_store(jar, c, url)
	testing.expectf(t, got == want, "store %q for %s: got %v, want %v", header, url, got, want)
}

@(test)
stage3_cancel_token_basics :: proc(t: ^testing.T) {
	tok: client.Cancel_Token
	client.cancel_token_init(&tok)
	testing.expect(t, !client.cancel_token_is_cancelled(&tok))
	testing.expect(t, !client.cancel_token_is_cancelled(nil))
	client.cancel_token_cancel(&tok)
	testing.expect(t, client.cancel_token_is_cancelled(&tok))
	client.cancel_token_cancel(&tok) // idempotent
	testing.expect(t, client.cancel_token_is_cancelled(&tok))

	// A request started with an already-cancelled token fails immediately without connecting.
	start := time.tick_now()
	res, err := client.get("http://127.0.0.1:9/", {cancel = &tok})
	elapsed := time.tick_since(start)
	client.response_destroy(&res)
	testing.expectf(t, err == .Cancelled, "cancelled token: got %v", err)
	testing.expectf(t, elapsed < time.Second, "cancelled token took %v", elapsed)
}

@(test)
stage3_cookie_jar_rfc6265 :: proc(t: ^testing.T) {
	jar: client.Cookie_Jar
	client.jar_init(&jar, context.allocator)
	defer client.jar_destroy(&jar)

	// Host-only cookie and default path.
	stage3_store_set_cookie(t, &jar, "sid=abc; HttpOnly", "http://example.com/a/b/c", true)
	cookies := client.jar_cookies_for(&jar, "http://example.com/a/b/d", context.allocator)
	testing.expect_value(t, stage3_cookie_names(cookies), "sid=abc")
	client.jar_cookies_destroy(cookies, context.allocator)

	// Default path is /a/b, so /a/other does not match.
	cookies = client.jar_cookies_for(&jar, "http://example.com/a/other", context.allocator)
	testing.expect_value(t, len(cookies), 0)
	client.jar_cookies_destroy(cookies, context.allocator)

	// Host-only cookies do not leak to subdomains or other hosts.
	cookies = client.jar_cookies_for(&jar, "http://sub.example.com/a/b/d", context.allocator)
	testing.expect_value(t, len(cookies), 0)
	client.jar_cookies_destroy(cookies, context.allocator)

	// Domain cookie matches the domain and its subdomains, but not lookalikes.
	stage3_store_set_cookie(t, &jar, "dom=1; Domain=.example.com; Path=/", "http://www.example.com/", true)
	for url in ([]string{"http://example.com/", "http://api.example.com/x", "http://deep.api.example.com/"}) {
		cookies = client.jar_cookies_for(&jar, url, context.allocator)
		testing.expectf(t, strings.contains(stage3_cookie_names(cookies), "dom=1"), "%s: %q", url, stage3_cookie_names(cookies))
		client.jar_cookies_destroy(cookies, context.allocator)
	}
	for url in ([]string{"http://notexample.com/", "http://example.com.evil.test/"}) {
		cookies = client.jar_cookies_for(&jar, url, context.allocator)
		testing.expectf(t, !strings.contains(stage3_cookie_names(cookies), "dom=1"), "%s: %q", url, stage3_cookie_names(cookies))
		client.jar_cookies_destroy(cookies, context.allocator)
	}
	// A domain that doesn't match the request host is rejected.
	stage3_store_set_cookie(t, &jar, "bad=1; Domain=other.com; Path=/", "http://example.com/", false)
	stage3_store_set_cookie(t, &jar, "bad=1; Domain=127.0.0.1; Path=/", "http://127.0.0.1/", true)
	// Domain cookies must not suffix-match IP addresses.
	stage3_store_set_cookie(t, &jar, "bad=1; Domain=0.0.1; Path=/", "http://127.0.0.1/", false)

	// Path prefix matching and ordering (more specific path first).
	stage3_store_set_cookie(t, &jar, "root=r; Path=/", "http://example.com/", true)
	stage3_store_set_cookie(t, &jar, "a=a; Path=/a", "http://example.com/", true)
	stage3_store_set_cookie(t, &jar, "deep=d; Path=/a/b", "http://example.com/", true)
	cookies = client.jar_cookies_for(&jar, "http://example.com/a/b/c", context.allocator)
	names := stage3_cookie_names(cookies)
	testing.expectf(t,
		strings.index(names, "deep=d") >= 0 && strings.index(names, "a=a") > strings.index(names, "deep=d") &&
		strings.index(names, "root=r") > strings.index(names, "a=a"),
		"ordering: %q", names)
	client.jar_cookies_destroy(cookies, context.allocator)
	cookies = client.jar_cookies_for(&jar, "http://example.com/ab", context.allocator)
	names = stage3_cookie_names(cookies)
	testing.expectf(t, !strings.contains(names, "a=a") && strings.contains(names, "root=r"), "/ab: %q", names)
	client.jar_cookies_destroy(cookies, context.allocator)
	cookies = client.jar_cookies_for(&jar, "http://example.com/a", context.allocator)
	testing.expectf(t, strings.contains(stage3_cookie_names(cookies), "a=a"), "/a: %q", stage3_cookie_names(cookies))
	client.jar_cookies_destroy(cookies, context.allocator)

	// Secure cookies are only sent over https://.
	stage3_store_set_cookie(t, &jar, "sec=s; Path=/; Secure", "https://example.com/", true)
	cookies = client.jar_cookies_for(&jar, "http://example.com/", context.allocator)
	testing.expectf(t, !strings.contains(stage3_cookie_names(cookies), "sec=s"), "secure sent over http: %q", stage3_cookie_names(cookies))
	client.jar_cookies_destroy(cookies, context.allocator)
	cookies = client.jar_cookies_for(&jar, "https://example.com/", context.allocator)
	testing.expectf(t, strings.contains(stage3_cookie_names(cookies), "sec=s"), "secure missing over https: %q", stage3_cookie_names(cookies))
	client.jar_cookies_destroy(cookies, context.allocator)

	// Max-Age <= 0 deletes the stored cookie; Expires in the past deletes/expires too.
	stage3_store_set_cookie(t, &jar, "del=1; Path=/", "http://example.com/", true)
	stage3_store_set_cookie(t, &jar, "del=; Path=/; Max-Age=0", "http://example.com/", true)
	cookies = client.jar_cookies_for(&jar, "http://example.com/", context.allocator)
	testing.expectf(t, !strings.contains(stage3_cookie_names(cookies), "del="), "max-age delete: %q", stage3_cookie_names(cookies))
	client.jar_cookies_destroy(cookies, context.allocator)

	stage3_store_set_cookie(t, &jar, "exp=1; Path=/", "http://example.com/", true)
	stage3_store_set_cookie(t, &jar, "exp=; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT", "http://example.com/", true)
	cookies = client.jar_cookies_for(&jar, "http://example.com/", context.allocator)
	testing.expectf(t, !strings.contains(stage3_cookie_names(cookies), "exp="), "expires past: %q", stage3_cookie_names(cookies))
	client.jar_cookies_destroy(cookies, context.allocator)

	// Positive Max-Age and future Expires are kept; replacement updates the value.
	stage3_store_set_cookie(t, &jar, "ma=1; Path=/; Max-Age=60", "http://example.com/", true)
	stage3_store_set_cookie(t, &jar, "ma=2; Path=/; Max-Age=60", "http://example.com/", true)
	future := time.time_add(time.now(), time.Hour)
	exp_str := http.date_string(future, context.temp_allocator)
	stage3_store_set_cookie(t, &jar, strings.concatenate({"fut=1; Path=/; Expires=", exp_str}, context.temp_allocator), "http://example.com/", true)
	cookies = client.jar_cookies_for(&jar, "http://example.com/", context.allocator)
	names = stage3_cookie_names(cookies)
	testing.expectf(t, strings.contains(names, "ma=2") && !strings.contains(names, "ma=1"), "replace: %q", names)
	testing.expectf(t, strings.contains(names, "fut=1"), "future expires: %q", names)
	client.jar_cookies_destroy(cookies, context.allocator)

	// Invalid URLs and empty names are rejected.
	_, ok := http.cookie_parse("=x")
	testing.expect(t, !ok)
	testing.expect(t, !client.jar_store(&jar, http.Cookie{name = "x", value = "1"}, "not a url"))
}

@(test)
stage3_proxy_invalid_config :: proc(t: ^testing.T) {
	res, err := client.get("http://127.0.0.1:9/", {proxy = "ftp://127.0.0.1:9"})
	client.response_destroy(&res)
	testing.expectf(t, err == .Unsupported_Scheme, "ftp proxy: got %v", err)

	res2, err2 := client.get("http://127.0.0.1:9/", {proxy = "http://127.0.0.1:99999"})
	client.response_destroy(&res2)
	testing.expectf(t, err2 == .Invalid_URL, "bad proxy port: got %v", err2)

	res3, err3 := client.get("http://127.0.0.1:9/", {proxy = "http://bad host:8080"})
	client.response_destroy(&res3)
	testing.expectf(t, err3 == .Invalid_URL, "bad proxy host: got %v", err3)
}
