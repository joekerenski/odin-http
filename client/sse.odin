package client

import http ".."

/*
An incremental parser for Server-Sent Events (`text/event-stream`, WHATWG HTML 9.2). The parser
lives in the root package (`http.SSE`); these aliases keep the client-facing names.

	on_event :: proc(ev: client.SSE_Event, user_data: rawptr) -> bool {
		fmt.println(ev.type, ev.data)
		return true // false stops: sse_feed returns false, and so can on_body
	}

	sse: client.SSE
	client.sse_init(&sse, on_event, &my_state)
	defer client.sse_destroy(&sse)
	stream := client.Stream{on_body = proc(data: []byte, user_data: rawptr) -> bool {
		return client.sse_feed((^client.SSE)(user_data), data)
	}}
	res, err := client.request_stream(&req, url, stream, &sse)
*/
SSE :: http.SSE
SSE_Event :: http.SSE_Event
sse_init :: http.sse_init
sse_destroy :: http.sse_destroy
sse_feed :: http.sse_feed
sse_finish :: http.sse_finish
