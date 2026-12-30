package middleware

import "core:mem"

import server "../server"

/*
Owns the handler nodes created while composing middleware, so the `next` pointers captured by
wrappers stay valid for the lifetime of the chain instead of pointing at stack locals.

Usage:

	chain: middleware.Chain
	middleware.chain_init(&chain, base)
	defer middleware.chain_destroy(&chain)
	middleware.chain_push(&chain, middleware.compress(middleware.chain_inner(&chain), &compress_opts))
	middleware.chain_push(&chain, middleware.cors(middleware.chain_inner(&chain), &cors_opts))
	handler := middleware.chain_handler(&chain)
*/
Chain :: struct {
	allocator: mem.Allocator,
	nodes:     [dynamic]^server.Handler,
	inner:     ^server.Handler,
}

chain_init :: proc(c: ^Chain, base: server.Handler, allocator := context.allocator) {
	if c.nodes != nil { chain_destroy(c) }
	c.allocator = allocator
	c.nodes.allocator = allocator
	c.inner = nil

	node := new(server.Handler, allocator)
	node^ = base
	append(&c.nodes, node)
	c.inner = node
}

// The innermost handler so far. Pass this to a middleware constructor before `chain_push`.
chain_inner :: proc(c: ^Chain) -> ^server.Handler {
	assert(c.inner != nil, "chain_init must be called first")
	return c.inner
}

// Wraps the current inner handler with `handler` (built from `chain_inner(&c)`), storing it in
// stable memory owned by the chain.
chain_push :: proc(c: ^Chain, handler: server.Handler) {
	assert(c.inner != nil, "chain_init must be called first")
	node := new(server.Handler, c.allocator)
	node^ = handler
	append(&c.nodes, node)
	c.inner = node
}

// The outermost handler, ready to pass to `server.serve` / `listen_and_serve`.
chain_handler :: proc(c: ^Chain) -> server.Handler {
	assert(c.inner != nil, "chain_init must be called first")
	return c.inner^
}

// Frees all handler nodes placed in the chain. Idempotent.
chain_destroy :: proc(c: ^Chain) {
	if c.nodes != nil {
		for node in c.nodes { free(node, c.allocator) }
		delete(c.nodes)
		c.nodes = nil
	}
	c.inner = nil
}
