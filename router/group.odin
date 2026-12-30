package router

import "core:mem"
import "core:strings"

import http ".."
import server "../server"

// A route group with a common path prefix and optional middleware chain.
// Groups are owned by their router and freed by `router_destroy`.
Group :: struct {
	router:  ^Router,
	_state:  ^Group_State,
}

@(private="package")
Group_State :: struct {
	router:      ^Router,
	parent:      ^Group_State,
	prefix:      string,
	middlewares: [dynamic]server.Handler,
}

// Joins a group prefix and a route/subgroup pattern, normalizing the slash between them.
@(private="package")
_join_paths :: proc(prefix, suffix: string, alloc: mem.Allocator) -> string {
	if prefix == "" {
		if suffix == "" { return strings.clone("", alloc) }
		if suffix[0] == '/' { return strings.clone(suffix, alloc) }
		return strings.concatenate({"/", suffix}, alloc)
	}

	end := len(prefix)
	for end > 0 && prefix[end - 1] == '/' { end -= 1 }
	p := prefix[:end]

	if suffix == "" {
		if p == "" { return strings.clone("/", alloc) }
		return strings.clone(p, alloc)
	}
	if p == "" {
		if suffix[0] == '/' { return strings.clone(suffix, alloc) }
		return strings.concatenate({"/", suffix}, alloc)
	}
	if suffix[0] == '/' {
		return strings.concatenate({p, suffix}, alloc)
	}
	return strings.concatenate({p, "/", suffix}, alloc)
}

// Creates a route group with `prefix`.
group :: proc(r: ^Router, prefix: string = "") -> Group {
	prefix_owned := _join_paths("", prefix, r.allocator)
	gs := new(Group_State, r.allocator)
	gs^ = Group_State{router = r, prefix = prefix_owned}
	gs.middlewares.allocator = r.allocator
	append(&r._groups, gs)
	return Group{router = r, _state = gs}
}

// Creates a nested group whose prefix extends `g`'s prefix and inherits its middleware.
group_sub :: proc(g: Group, prefix: string) -> Group {
	r := g._state.router
	parent := g._state
	prefix_owned := _join_paths(parent.prefix, prefix, r.allocator)
	gs := new(Group_State, r.allocator)
	gs^ = Group_State{router = r, parent = parent, prefix = prefix_owned}
	gs.middlewares.allocator = r.allocator
	append(&r._groups, gs)
	return Group{router = r, _state = gs}
}

// Appends middleware to the group. Middleware runs in registration order, outer groups first,
// and must call the handler in `next` to continue the chain.
group_use :: proc(g: Group, mw: server.Handler) {
	append(&g._state.middlewares, mw)
}

@(private="package")
_middleware_count :: proc(gs: ^Group_State) -> int {
	count := 0
	for s := gs; s != nil; s = s.parent {
		count += len(s.middlewares)
	}
	return count
}

@(private="package")
_fill_middlewares :: proc(gs: ^Group_State, chain: []server.Handler, offset: ^int) {
	if gs == nil { return }
	_fill_middlewares(gs.parent, chain, offset)
	for mw in gs.middlewares {
		chain[offset^] = mw
		offset^ += 1
	}
}

@(private="package")
_wrap_group_handler :: proc(r: ^Router, gs: ^Group_State, endpoint: server.Handler) -> server.Handler {
	total := _middleware_count(gs)
	if total == 0 { return endpoint }

	chain := make([]server.Handler, total + 1, r.allocator)
	chain[total] = endpoint
	offset := 0
	_fill_middlewares(gs, chain, &offset)
	for i in 0 ..< total {
		chain[i].next = &chain[i + 1]
	}
	append(&r._chains, chain)
	return chain[0]
}

@(private="package")
_group_add :: proc(
	g: Group,
	method: Maybe(http.Method),
	pattern: string,
	h: server.Handler,
) -> Route_Error {
	r := g._state.router
	full := _join_paths(g._state.prefix, pattern, r.allocator)
	defer delete(full, r.allocator)
	return _add_route_impl(r, method, full, h, g._state)
}

group_add :: proc(g: Group, method: http.Method, pattern: string, h: server.Handler) -> Route_Error {
	return _group_add(g, method, pattern, h)
}

group_all :: proc(g: Group, pattern: string, h: server.Handler) -> Route_Error {
	return _group_add(g, nil, pattern, h)
}

group_get :: proc(g: Group, pattern: string, h: server.Handler) -> Route_Error {
	return _group_add(g, .Get, pattern, h)
}

group_post :: proc(g: Group, pattern: string, h: server.Handler) -> Route_Error {
	return _group_add(g, .Post, pattern, h)
}

group_put :: proc(g: Group, pattern: string, h: server.Handler) -> Route_Error {
	return _group_add(g, .Put, pattern, h)
}

group_patch :: proc(g: Group, pattern: string, h: server.Handler) -> Route_Error {
	return _group_add(g, .Patch, pattern, h)
}

group_delete :: proc(g: Group, pattern: string, h: server.Handler) -> Route_Error {
	return _group_add(g, .Delete, pattern, h)
}

group_head :: proc(g: Group, pattern: string, h: server.Handler) -> Route_Error {
	return _group_add(g, .Head, pattern, h)
}

group_options :: proc(g: Group, pattern: string, h: server.Handler) -> Route_Error {
	return _group_add(g, .Options, pattern, h)
}
