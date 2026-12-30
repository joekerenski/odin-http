package tests_websocket

// Stage 1 WebSocket hardening regressions that are pure codec/parsing checks.

import "core:testing"

import ws "../../websocket"

@(test)
stage1_frame_length_bounds :: proc(t: ^testing.T) {
	// 64-bit lengths with the most significant bit set are invalid (and would not fit an int).
	bad := [][10]byte{
		{0x82, 0x7F, 0x80, 0, 0, 0, 0, 0, 0, 0},
		{0x82, 0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF},
	}
	for b in bad {
		bb := b
		_, _, res := ws.parse_header(bb[:], require_mask = false)
		testing.expectf(t, res == .Protocol_Error, "% x: got %v, want protocol error", b, res)
	}

	// The largest valid signed 64-bit length parses without truncation/overflow (they are bounded
	// later by max_frame_size/max_message_size).
	when size_of(int) == 8 {
		max_len := [10]byte{0x82, 0x7F, 0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}
		h, hl, res := ws.parse_header(max_len[:], require_mask = false)
		testing.expectf(t, res == .Ok && hl == len(max_len) && h.payload_len == max(int),
			"max length: res=%v hl=%i payload_len=%i", res, hl, h.payload_len)
	}
}
