package router

import "core:mem"
import "core:strings"

import http ".."
import server "../server"

// Maximum number of captured route parameters (including a wildcard capture) on a single route.
MAX_PARAMS :: 16

// Result of registering a route. `None` means success.
Route_Error :: enum {
	None,
	Invalid_Pattern,
	Invalid_Method,
	// The exact same route is already registered for this method.
	Duplicate,
	// A parameter or wildcard at the same trie position uses a different name.
	Param_Conflict,
	// More than `MAX_PARAMS` captures in one route.
	Too_Many_Params,
}

Route :: struct {
	pattern: string,
	// nil for routes registered with `route_all`.
	method:  Maybe(http.Method),
	handler: server.Handler,
}

Static_Edge :: struct {
	segment: string,
	child:   ^Node,
}

@(private="package")
Node :: struct {
	edges:         [dynamic]Static_Edge,
	param:         ^Node,
	param_name:    string,
	route:         ^Route,
	wildcard:      ^Route,
	wildcard_name: string,
}

// A segment-trie router. One trie per HTTP method plus one catch-all trie for `route_all`.
// Match precedence at every segment is static literal > `:param` > trailing `*wildcard`,
// independent of registration order.
Router :: struct {
	allocator:           mem.Allocator,
	methods:             [http.Method]^Node,
	any_method:          ^Node,
	not_found:           Maybe(server.Handler),
	method_not_allowed:  Maybe(server.Handler),
	_groups:             [dynamic]^Group_State,
	_chains:             [dynamic][]server.Handler,
}

// Initializes a router using the current allocator. The allocator is copied into the router;
// `context.allocator` is never mutated.
router_init :: proc(r: ^Router) {
	r^ = Router{allocator = context.allocator}
	r._groups.allocator = r.allocator
	r._chains.allocator = r.allocator
}

// Frees every trie node, route, group, and middleware chain owned by the router.
// Safe to call twice.
router_destroy :: proc(r: ^Router) {
	if r == nil { return }
	alloc := r.allocator
	if alloc.procedure == nil {
		r^ = {}
		return
	}
	for m in http.Method {
		_destroy_node(r.methods[m], alloc)
	}
	_destroy_node(r.any_method, alloc)

	for chain in r._chains {
		delete(chain, alloc)
	}
	delete(r._chains)

	for gs in r._groups {
		delete(gs.prefix, alloc)
		delete(gs.middlewares)
		free(gs, alloc)
	}
	delete(r._groups)

	r^ = {}
}

@(private="package")
_new_node :: proc(r: ^Router) -> ^Node {
	n := new(Node, r.allocator)
	n^ = Node{}
	n.edges.allocator = r.allocator
	return n
}

@(private="package")
_destroy_route :: proc(rt: ^Route, alloc: mem.Allocator) {
	if rt == nil { return }
	delete(rt.pattern, alloc)
	free(rt, alloc)
}

@(private="package")
_destroy_node :: proc(n: ^Node, alloc: mem.Allocator) {
	if n == nil { return }
	for e in n.edges {
		_destroy_node(e.child, alloc)
		delete(e.segment, alloc)
	}
	delete(n.edges)
	_destroy_node(n.param, alloc)
	if n.param_name != "" { delete(n.param_name, alloc) }
	_destroy_route(n.route, alloc)
	_destroy_route(n.wildcard, alloc)
	if n.wildcard_name != "" { delete(n.wildcard_name, alloc) }
	free(n, alloc)
}

// Consumes one '/'-separated segment from `rest`. A trailing slash produces a final empty
// segment (`has` stays true with an empty `rest`), keeping `/dir` and `/dir/` distinct.
@(private="package")
_consume_segment :: proc(rest: ^string, has: ^bool) -> (seg: string) {
	r := rest^
	idx := strings.index_byte(r, '/')
	if idx < 0 {
		seg = r
		rest^ = ""
		has^ = false
	} else {
		seg = r[:idx]
		rest^ = r[idx + 1:]
		has^ = true
	}
	return
}

@(private="package")
_validate_pattern :: proc(pattern: string) -> (captures: int, err: Route_Error) {
	if len(pattern) == 0 || pattern[0] != '/' { return 0, .Invalid_Pattern }
	rest := pattern[1:]
	has := len(rest) > 0
	for has {
		seg := _consume_segment(&rest, &has)
		if len(seg) > 0 && seg[0] == '*' {
			if len(seg) == 1 { return 0, .Invalid_Pattern }
			if has { return 0, .Invalid_Pattern } // wildcard must be the last segment
			captures += 1
			if captures > MAX_PARAMS { return 0, .Too_Many_Params }
		} else if len(seg) > 0 && seg[0] == ':' {
			if len(seg) == 1 { return 0, .Invalid_Pattern }
			captures += 1
			if captures > MAX_PARAMS { return 0, .Too_Many_Params }
		}
	}
	return captures, .None
}

@(private="package")
_find_edge :: proc(n: ^Node, seg: string) -> (child: ^Node) {
	for e in n.edges {
		if e.segment == seg { return e.child }
	}
	return nil
}

// Checks conflicts against an existing trie without mutating it.
@(private="package")
_validate_against_node :: proc(root: ^Node, pattern: string) -> Route_Error {
	if root == nil { return .None }
	rest := pattern[1:]
	has := len(rest) > 0
	node := root
	for has {
		seg := _consume_segment(&rest, &has)
		if len(seg) > 0 && seg[0] == '*' {
			name := seg[1:]
			if node.wildcard_name != "" && node.wildcard_name != name { return .Param_Conflict }
			if node.wildcard != nil { return .Duplicate }
			return .None
		} else if len(seg) > 0 && seg[0] == ':' {
			name := seg[1:]
			if node.param == nil { return .None }
			if node.param_name != name { return .Param_Conflict }
			node = node.param
		} else {
			child := _find_edge(node, seg)
			if child == nil { return .None }
			node = child
		}
	}
	if node.route != nil { return .Duplicate }
	return .None
}

@(private="package")
_new_route :: proc(
	r: ^Router,
	method: Maybe(http.Method),
	pattern: string,
	h: server.Handler,
	group: Maybe(^Group_State),
) -> ^Route {
	rt := new(Route, r.allocator)
	rt.pattern = strings.clone(pattern, r.allocator)
	rt.method = method
	rt.handler = h
	if gs, has_group := group.?; has_group {
		rt.handler = _wrap_group_handler(r, gs, h)
	}
	return rt
}

@(private="package")
_add_route_impl :: proc(
	r: ^Router,
	method: Maybe(http.Method),
	pattern: string,
	h: server.Handler,
	group: Maybe(^Group_State),
) -> Route_Error {
	_, pattern_err := _validate_pattern(pattern)
	if pattern_err != .None { return pattern_err }

	m, has_method := method.?
	root: ^Node
	if has_method {
		if m < .Get || m > .Trace { return .Invalid_Method }
		root = r.methods[m]
	} else {
		root = r.any_method
	}

	if verr := _validate_against_node(root, pattern); verr != .None { return verr }

	if root == nil {
		root = _new_node(r)
		if has_method {
			r.methods[m] = root
		} else {
			r.any_method = root
		}
	}

	rest := pattern[1:]
	has := len(rest) > 0
	node := root
	for has {
		seg := _consume_segment(&rest, &has)
		if len(seg) > 0 && seg[0] == '*' {
			name := seg[1:]
			if node.wildcard_name == "" {
				node.wildcard_name = strings.clone(name, r.allocator)
			}
			node.wildcard = _new_route(r, method, pattern, h, group)
			return .None
		} else if len(seg) > 0 && seg[0] == ':' {
			name := seg[1:]
			if node.param == nil {
				node.param = _new_node(r)
				node.param_name = strings.clone(name, r.allocator)
			}
			node = node.param
		} else {
			child := _find_edge(node, seg)
			if child == nil {
				child = _new_node(r)
				seg_clone := strings.clone(seg, r.allocator)
				append(&node.edges, Static_Edge{segment = seg_clone, child = child})
			}
			node = child
		}
	}
	node.route = _new_route(r, method, pattern, h, group)
	return .None
}

// Registers a route for one method.
route_add :: proc(r: ^Router, method: http.Method, pattern: string, h: server.Handler) -> Route_Error {
	return _add_route_impl(r, method, pattern, h, nil)
}

// Registers a route for every HTTP method. The method-specific tries are checked first.
route_all :: proc(r: ^Router, pattern: string, h: server.Handler) -> Route_Error {
	return _add_route_impl(r, nil, pattern, h, nil)
}

route_get :: proc(r: ^Router, pattern: string, h: server.Handler) -> Route_Error {
	return route_add(r, .Get, pattern, h)
}

route_post :: proc(r: ^Router, pattern: string, h: server.Handler) -> Route_Error {
	return route_add(r, .Post, pattern, h)
}

route_put :: proc(r: ^Router, pattern: string, h: server.Handler) -> Route_Error {
	return route_add(r, .Put, pattern, h)
}

route_patch :: proc(r: ^Router, pattern: string, h: server.Handler) -> Route_Error {
	return route_add(r, .Patch, pattern, h)
}

route_delete :: proc(r: ^Router, pattern: string, h: server.Handler) -> Route_Error {
	return route_add(r, .Delete, pattern, h)
}

route_head :: proc(r: ^Router, pattern: string, h: server.Handler) -> Route_Error {
	return route_add(r, .Head, pattern, h)
}

route_options :: proc(r: ^Router, pattern: string, h: server.Handler) -> Route_Error {
	return route_add(r, .Options, pattern, h)
}

@(private="package")
_Match :: struct {
	route:  ^Route,
	count:  int,
	values: [MAX_PARAMS]string,
	names:  [MAX_PARAMS]string,
}

@(private="package")
_match_node :: proc(node: ^Node, rest: string, has: bool, m: ^_Match) -> bool {
	if node == nil { return false }

	if !has {
		if node.route != nil {
			m.route = node.route
			return true
		}
		if node.wildcard != nil {
			if m.count >= MAX_PARAMS { return false }
			m.values[m.count] = ""
			m.names[m.count] = node.wildcard_name
			m.count += 1
			m.route = node.wildcard
			return true
		}
		return false
	}

	seg: string
	next_rest: string
	next_has: bool
	if idx := strings.index_byte(rest, '/'); idx < 0 {
		seg = rest
		next_rest = ""
		next_has = false
	} else {
		seg = rest[:idx]
		next_rest = rest[idx + 1:]
		next_has = true
	}

	saved := m.count

	// 1. Static literal segment.
	if child := _find_edge(node, seg); child != nil {
		if _match_node(child, next_rest, next_has, m) { return true }
		m.count = saved
	}

	// 2. Named parameter (non-empty segment).
	if node.param != nil && len(seg) > 0 {
		if m.count < MAX_PARAMS {
			m.values[m.count] = seg
			m.names[m.count] = node.param_name
			m.count += 1
			if _match_node(node.param, next_rest, next_has, m) { return true }
			m.count = saved
		}
	}

	// 3. Trailing wildcard consumes the remainder of the path (including empty).
	if node.wildcard != nil {
		if m.count < MAX_PARAMS {
			m.values[m.count] = rest
			m.names[m.count] = node.wildcard_name
			m.count += 1
			m.route = node.wildcard
			return true
		}
	}

	m.count = saved
	return false
}

@(private="package")
_resolve :: proc(r: ^Router, method: http.Method, path: string, m: ^_Match) -> bool {
	if len(path) == 0 || path[0] != '/' { return false }
	rest := path[1:]
	has := len(rest) > 0
	m.route = nil
	m.count = 0

	if root := r.methods[method]; root != nil {
		if _match_node(root, rest, has, m) { return true }
	}
	// HEAD falls back to GET when no explicit HEAD route exists.
	if method == .Head {
		if root := r.methods[.Get]; root != nil {
			if _match_node(root, rest, has, m) { return true }
		}
	}
	if root := r.any_method; root != nil {
		if _match_node(root, rest, has, m) { return true }
	}
	return false
}

@(private="package")
_path_matches :: proc(root: ^Node, rest: string, has: bool) -> bool {
	if root == nil { return false }
	m: _Match
	return _match_node(root, rest, has, &m)
}

// Matches a method and path without touching a request. `params` is allocated with `allocator`
// when the route captures parameters.
router_match :: proc(
	r: ^Router,
	method: http.Method,
	path: string,
	allocator := context.temp_allocator,
) -> (route: ^Route, params: []string, ok: bool) {
	m: _Match
	if !_resolve(r, method, path, &m) { return nil, nil, false }
	route = m.route
	ok = true
	if m.count > 0 {
		params = make([]string, m.count, allocator)
		for i in 0 ..< m.count {
			params[i] = m.values[i]
		}
	}
	return
}

@(private="package")
_dispatch :: proc(r: ^Router, req: ^server.Request, res: ^server.Response) {
	m: _Match
	if _resolve(r, req.method, req.url.path, &m) {
		if m.count > 0 {
			arena := server.request_arena(req)
			buf := make([]string, m.count * 2, arena)
			params := buf[:m.count]
			names := buf[m.count:]
			for i in 0 ..< m.count {
				params[i] = m.values[i]
				names[i] = m.names[i]
			}
			req.url_params = params
			req.param_names = names
		} else {
			req.url_params = nil
			req.param_names = nil
		}
		rt := m.route
		rt.handler.handle(&rt.handler, req, res)
		return
	}

	allowed: [http.Method]bool
	has_allowed := false
	if len(req.url.path) > 0 && req.url.path[0] == '/' {
		rest := req.url.path[1:]
		has := len(rest) > 0
		for method in http.Method {
			if root := r.methods[method]; root != nil {
				if _path_matches(root, rest, has) {
					allowed[method] = true
				}
			}
		}
		if allowed[.Get] {
			allowed[.Head] = true
		}
		for method in http.Method {
			if allowed[method] {
				has_allowed = true
				break
			}
		}
	}

	if has_allowed {
		arena := server.request_arena(req)
		b := strings.builder_make(0, 64, arena)
		first := true
		for method in http.Method {
			if !allowed[method] { continue }
			if !first { strings.write_string(&b, ", ") }
			strings.write_string(&b, http.method_string(method))
			first = false
		}
		http.headers_set_lower(&res.headers, "allow", strings.to_string(b))

		if h, has_handler := r.method_not_allowed.?; has_handler {
			h.handle(&h, req, res)
		} else {
			server.respond_status(res, .Method_Not_Allowed)
		}
		return
	}

	if h, has_handler := r.not_found.?; has_handler {
		h.handle(&h, req, res)
	} else {
		server.respond_status(res, .Not_Found)
	}
}

// Wraps the router as a server handler.
router_handler :: proc(r: ^Router) -> server.Handler {
	return server.Handler{
		user_data = r,
		handle = proc(h: ^server.Handler, req: ^server.Request, res: ^server.Response) {
			router := (^Router)(h.user_data)
			_dispatch(router, req, res)
		},
	}
}
