package client

import "core:encoding/base64"
import "core:fmt"
import "core:mem"
import "core:net"
import "core:strings"

import http ".."

@(private)
Proxy_Config :: struct {
	host:  string,
	port:  int,
	is_ip: bool,
	auth:  string,
	key:   string,
}

@(private)
Proxy_Route :: struct {
	use_proxy:  bool,
	tunnel:     bool,
	proxy_host: string,
	proxy_port: int,
	proxy_is_ip: bool,
	proxy_auth: string,
	proxy_key:  string,
}

// Parses an http:// proxy URL (optionally with `user:pass@`), with all strings allocated from
// `allocator`.
@(private)
parse_proxy_url :: proc(spec: string, allocator: mem.Allocator) -> (cfg: Proxy_Config, err: Error) {
	s := spec
	if sep := strings.index(s, "://"); sep >= 0 {
		if !http.ascii_equal_fold(s[:sep], "http") { return {}, .Unsupported_Scheme }
		s = s[sep + 3:]
	}
	if slash := strings.index_byte(s, '/'); slash >= 0 { s = s[:slash] }
	if s == "" { return {}, .Invalid_URL }

	authority := s
	userinfo := ""
	if at := strings.last_index_byte(s, '@'); at >= 0 {
		userinfo = s[:at]
		authority = s[at + 1:]
	}
	if authority == "" { return {}, .Invalid_URL }

	host := authority
	port := 80
	if authority[0] == '[' {
		close := strings.index_byte(authority, ']')
		if close < 0 { return {}, .Invalid_URL }
		host = authority[1:close]
		after := authority[close + 1:]
		if len(after) > 0 {
			if after[0] != ':' { return {}, .Invalid_URL }
			p, ok := http.parse_decimal(after[1:])
			if !ok || p < 1 || p > 65535 { return {}, .Invalid_URL }
			port = p
		}
		if _, ok := net.parse_ip6_address(host); !ok { return {}, .Invalid_URL }
		cfg.is_ip = true
	} else {
		if colon := strings.last_index_byte(authority, ':'); colon >= 0 {
			host = authority[:colon]
			p, ok := http.parse_decimal(authority[colon + 1:])
			if !ok || p < 1 || p > 65535 { return {}, .Invalid_URL }
			port = p
		}
		if host == "" { return {}, .Invalid_URL }
		if _, ok := net.parse_ip4_address(host); ok {
			cfg.is_ip = true
		} else if !is_reg_name(host) {
			return {}, .Invalid_URL
		}
	}

	if !http.is_field_value(userinfo) { return {}, .Invalid_URL }
	cfg.host = strings.to_lower(host, allocator)
	cfg.port = port
	if userinfo != "" {
		user, _, pass := strings.partition(userinfo, ":")
		cred := strings.concatenate({user, ":", pass}, context.temp_allocator)
		enc := base64.encode(transmute([]byte)cred, allocator = context.temp_allocator)
		cfg.auth = strings.concatenate({"Basic ", enc}, allocator)
	}
	if cfg.auth != "" {
		cfg.key = fmt.aprintf("%s:%i|%s", cfg.host, port, cfg.auth, allocator = allocator)
	} else {
		cfg.key = fmt.aprintf("%s:%i", cfg.host, port, allocator = allocator)
	}
	return cfg, .None
}

// Whether `no_proxy` (comma-separated hosts, domains, IPs, CIDRs, optional `:port`, or `*`) says
// to connect to `host` directly.
@(private)
proxy_bypass :: proc(no_proxy: string, host: string, port: int, is_ip: bool) -> bool {
	if no_proxy == "" { return false }
	host_l := strings.to_lower(host, context.temp_allocator)
	host_ip4, host_is_ip4 := net.parse_ip4_address(host_l)

	rest := no_proxy
	for part in strings.split_iterator(&rest, ",") {
		entry := http.trim_ows(part)
		if entry == "" { continue }
		if entry == "*" { return true }
		if sep := strings.index(entry, "://"); sep >= 0 { entry = entry[sep + 3:] }
		if entry == "" { continue }

		// CIDR (IPv4).
		if slash := strings.index_byte(entry, '/'); slash >= 0 {
			ip_str := entry[:slash]
			prefix_str := entry[slash + 1:]
			ip, ok := net.parse_ip4_address(ip_str)
			prefix, pok := http.parse_decimal(prefix_str)
			if ok && pok && prefix >= 0 && prefix <= 32 && host_is_ip4 {
				if prefix == 0 { return true }
				full := prefix / 8
				rem := prefix % 8
				same := true
				for i in 0 ..< full {
					if host_ip4[i] != ip[i] { same = false; break }
				}
				if same && rem > 0 {
					mask := u8(0xFF) << u8(8 - rem)
					if (host_ip4[full] & mask) != (ip[full] & mask) { same = false }
				}
				if same { return true }
			}
			continue
		}

		// Optional `:port` suffix (not for IPv6 literals).
		e := entry
		entry_port := -1
		if e[0] == '[' {
			close := strings.index_byte(e, ']')
			if close > 0 && close + 1 < len(e) && e[close + 1] == ':' {
				if p, ok := http.parse_decimal(e[close + 2:]); ok {
					entry_port = p
					e = e[1:close]
				}
			}
		} else {
			first := strings.index_byte(e, ':')
			last := strings.last_index_byte(e, ':')
			if first >= 0 && first == last {
				if p, ok := http.parse_decimal(e[first + 1:]); ok {
					entry_port = p
					e = e[:first]
				}
			}
		}
		if entry_port >= 0 && entry_port != port { continue }

		if len(e) >= 2 && e[0] == '[' && e[len(e) - 1] == ']' { e = e[1:len(e) - 1] }
		if e[0] == '.' { e = e[1:] }
		if e == "" { continue }
		el := strings.to_lower(e, context.temp_allocator)
		if host_l == el { return true }
		if !is_ip {
			if len(host_l) > len(el) && strings.has_suffix(host_l, el) && host_l[len(host_l) - len(el) - 1] == '.' {
				return true
			}
		}
		if host_is_ip4 {
			if ip, ok := net.parse_ip4_address(el); ok && ip == host_ip4 { return true }
		}
	}
	return false
}

@(private)
resolve_proxy_route :: proc(proxy_spec, no_proxy: string, t: Target, allocator: mem.Allocator) -> (r: Proxy_Route, err: Error) {
	if proxy_spec == "" { return {}, .None }
	if proxy_bypass(no_proxy, t.host, t.port, t.is_ip) { return {}, .None }
	cfg, perr := parse_proxy_url(proxy_spec, allocator)
	if perr != nil { return {}, perr }
	return Proxy_Route{
		use_proxy  = true,
		tunnel     = t.tls,
		proxy_host = cfg.host,
		proxy_port = cfg.port,
		proxy_is_ip = cfg.is_ip,
		proxy_auth = cfg.auth,
		proxy_key  = cfg.key,
	}, .None
}
