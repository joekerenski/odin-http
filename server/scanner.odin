package server

import "base:intrinsics"

import "core:bufio"
import "core:mem/virtual"
import "core:nbio"
import "core:time"

Scan_Callback :: #type proc(user_data: rawptr, token: string, err: bufio.Scanner_Error)
Split_Proc    :: #type proc(split_data: rawptr, data: []byte, at_eof: bool) -> (advance: int, token: []byte, err: bufio.Scanner_Error, final_token: bool)

scan_lines :: proc(split_data: rawptr, data: []byte, at_eof: bool) -> (advance: int, token: []byte, err: bufio.Scanner_Error, final_token: bool) {
	return bufio.scan_lines(data, at_eof)
}

scan_num_bytes :: proc(split_data: rawptr, data: []byte, at_eof: bool) -> (advance: int, token: []byte, err: bufio.Scanner_Error, final_token: bool) {
	assert(split_data != nil)
	n := int(uintptr(split_data))
	assert(n >= 0)

	if at_eof && len(data) < n {
		return
	}

	if len(data) < n {
		return
	}

	return n, data[:n], nil, false
}

// A callback based scanner over the connection based on nbio.
Scanner :: struct {
	connection:                   ^Connection,
	split:                        Split_Proc,
	split_data:                   rawptr,
	buf:                          [dynamic]byte,
	max_token_size:               int,
	start:                        int,
	end:                          int,
	token:                        []byte,
	_err:                         bufio.Scanner_Error,
	consecutive_empty_reads:      int,
	max_consecutive_empty_reads:  int,
	successive_empty_token_count: int,
	done:                         bool,
	could_be_too_short:           bool,
	user_data:                    rawptr,
	callback:                     Scan_Callback,

	// Maximum time a single read may wait for data, <= 0 for none.
	read_timeout:                 time.Duration,
	// Absolute deadline for the reads, zero for none.
	deadline:                     time.Time,
	// Minimum average transfer rate in bytes per second, <= 0 for none: `rate_deadline` moves
	// ahead by the time each received byte buys, at most `read_timeout` past now.
	min_rate:                     int,
	rate_deadline:                time.Time,
	// Set when a read failed because of `read_timeout`, `deadline` or `rate_deadline`; the callback
	// gets `.Unknown`. They are enforced by the thread's sweeper (`server_sweep`), up to
	// `sweep_interval` late.
	timed_out:                    bool,
}

INIT_BUF_SIZE :: 4096
DEFAULT_MAX_CONSECUTIVE_EMPTY_READS :: 128

scanner_init :: proc(s: ^Scanner, c: ^Connection, buf_allocator := context.allocator) {
	s.connection     = c
	s.split          = scan_lines
	s.max_token_size = bufio.DEFAULT_MAX_SCAN_TOKEN_SIZE
	s.buf.allocator  = buf_allocator
}

scanner_destroy :: proc(s: ^Scanner) {
	delete(s.buf)
}

SCANNER_SHRINK_THRESHOLD :: 64 * 1024

scanner_reset :: proc(s: ^Scanner) {
	remove_range(&s.buf, 0, s.start)
	s.end   -= s.start
	s.start  = 0

	// Don't keep a large buffer allocated by one big request pinned on an idle keep-alive
	// connection. Keep the bytes already buffered for the next request.
	if cap(s.buf) > SCANNER_SHRINK_THRESHOLD {
		target := INIT_BUF_SIZE
		for target < s.end + INIT_BUF_SIZE && target < cap(s.buf) {
			target *= 2
		}
		if target < cap(s.buf) {
			new_buf := make([dynamic]byte, target, target, s.buf.allocator)
			copy(new_buf[:s.end], s.buf[:s.end])
			delete(s.buf)
			s.buf = new_buf
		}
	}

	s.split                        = scan_lines
	s.split_data                   = nil
	s.max_token_size               = bufio.DEFAULT_MAX_SCAN_TOKEN_SIZE
	s.token                        = nil
	s._err                         = nil
	s.consecutive_empty_reads      = 0
	s.max_consecutive_empty_reads  = DEFAULT_MAX_CONSECUTIVE_EMPTY_READS
	s.successive_empty_token_count = 0
	s.done                         = false
	s.could_be_too_short           = false
	s.user_data                    = nil
	s.callback                     = nil
	s.read_timeout                 = 0
	s.deadline                     = {}
	s.min_rate                     = 0
	s.rate_deadline                = {}
	s.timed_out                    = false
}

// Resets a scanner for a pooled connection: drops any buffered bytes and keeps a small ready
// buffer (4-8 KiB) so the next connection's first read doesn't allocate, shrinking anything bigger.
scanner_reset_for_pool :: proc(s: ^Scanner) {
	scanner_reset(s)
	target := INIT_BUF_SIZE
	if cap(s.buf) > 2 * target {
		new_buf := make([dynamic]byte, target, target, s.buf.allocator)
		delete(s.buf)
		s.buf = new_buf
	} else {
		resize(&s.buf, target)
	}
	s.start = 0
	s.end   = 0
}

// Starts enforcing `min_rate` from now on, with a grace of `read_timeout`.
scanner_start_rate :: proc(s: ^Scanner, min_rate: int) {
	if min_rate <= 0 || s.read_timeout <= 0 { return }
	s.min_rate      = min_rate
	s.rate_deadline = time.time_add(nbio.now(), s.read_timeout)
}

// Time the scanner wasn't reading (e.g. a handler processing a piece of a streamed body) doesn't
// count against the minimum rate.
scanner_pause_rate :: proc(s: ^Scanner, paused: time.Duration) {
	if s.min_rate <= 0 || paused <= 0 { return }
	s.rate_deadline = time.time_add(s.rate_deadline, paused)
}

scanner_scan :: proc(
	s: ^Scanner,
	user_data: rawptr,
	callback: proc(user_data: rawptr, token: string, err: bufio.Scanner_Error),
) {
	set_err :: proc(s: ^Scanner, err: bufio.Scanner_Error) {
		switch s._err {
		case nil, .EOF:
			s._err = err
		}
	}

	if s.done {
		callback(user_data, "", .EOF)
		return
	}

	// Check if a token is possible with what is available
	// Allow the split procedure to recover if it fails
	if s.start < s.end || s._err != nil {
		advance, token, err, final_token := s.split(s.split_data, s.buf[s.start:s.end], s._err != nil)
		if final_token {
			s.token = token
			s.done = true
			callback(user_data, "", .EOF)
			return
		}
		if err != nil {
			set_err(s, err)
			callback(user_data, "", s._err)
			return
		}

		// Do advance
		if advance < 0 {
			set_err(s, .Negative_Advance)
			callback(user_data, "", s._err)
			return
		}
		if advance > s.end - s.start {
			set_err(s, .Advanced_Too_Far)
			callback(user_data, "", s._err)
			return
		}
		s.start += advance

		// max_token_size is a hard limit on the token, not just on how far the buffer grows.
		if len(token) > s.max_token_size && s.max_token_size > 0 {
			set_err(s, .Too_Long)
			callback(user_data, "", s._err)
			return
		}

		s.token = token
		if s.token != nil {
			if s._err == nil || advance > 0 {
				s.successive_empty_token_count = 0
			} else {
				s.successive_empty_token_count += 1

				if s.successive_empty_token_count > s.max_consecutive_empty_reads {
					set_err(s, .No_Progress)
					callback(user_data, "", s._err)
					return
				}
			}

			s.consecutive_empty_reads = 0
			s.callback = nil
			s.user_data = nil
			callback(user_data, string(token), s._err)
			return
		}
	}

	// If an error is hit, no token can be created
	if s._err != nil {
		s.start = 0
		s.end = 0
		callback(user_data, "", s._err)
		return
	}

	// No token in what we have, and what we have is already at the limit: reading more can't help.
	if s.max_token_size > 0 && s.end - s.start >= s.max_token_size {
		set_err(s, .Too_Long)
		callback(user_data, "", s._err)
		return
	}

	could_be_too_short := false

	if s.start > 0 && s.start == s.end {
		s.start, s.end = 0, 0
	}

	// Reuse the space of what was consumed before growing the buffer. Tokens handed out earlier
	// are only valid until the next scan, so nothing points into it anymore.
	if s.end == len(s.buf) && s.start > 0 {
		copy(s.buf[:], s.buf[s.start:s.end])
		s.end  -= s.start
		s.start = 0
	}

	// Resize the buffer if full
	if s.end == len(s.buf) {
		if s.max_token_size <= 0 {
			s.max_token_size = bufio.DEFAULT_MAX_SCAN_TOKEN_SIZE
		}

		if s.end - s.start >= s.max_token_size {
			set_err(s, .Too_Long)
			callback(user_data, "", s._err)
			return
		}

		// overflow check
		new_size := INIT_BUF_SIZE
		if len(s.buf) > 0 {
			overflowed: bool
			if new_size, overflowed = intrinsics.overflow_mul(len(s.buf), 2); overflowed {
				set_err(s, .Too_Long)
				callback(user_data, "", s._err)
				return
			}
		}

		old_size := len(s.buf)
		resize(&s.buf, new_size)

		could_be_too_short = old_size >= len(s.buf)
	}

	// Read data into the buffer
	s.consecutive_empty_reads += 1
	s.user_data = user_data
	s.callback = callback
	s.could_be_too_short = could_be_too_short

	// The read's deadline, enforced by the thread's sweeper (see `server_sweep`), which is much
	// cheaper than a timeout on every read.
	now := nbio.now()
	deadline := s.deadline
	if s.read_timeout > 0 {
		per_read := time.time_add(now, s.read_timeout)
		if deadline == {} || time.diff(per_read, deadline) > 0 {
			deadline = per_read
		}
	}
	if s.min_rate > 0 && (deadline == {} || time.diff(s.rate_deadline, deadline) > 0) {
		deadline = s.rate_deadline
	}
	if deadline != {} && time.diff(now, deadline) <= 0 {
		s.timed_out = true
		set_err(s, .Unknown)
		s.callback, s.user_data = nil, nil
		callback(user_data, "", s._err)
		return
	}
	s.connection.read_deadline = deadline

	assert_has_td()
	connection_recv(s.connection, s.buf[s.end:len(s.buf)], proc(c: ^Connection, received: int, status: Recv_Status) {
		scanner_on_read(&c.scanner, received, status)
	})
}

scanner_on_read :: proc(s: ^Scanner, received: int, status: Recv_Status) {
	context.temp_allocator = virtual.arena_allocator(&s.connection.temp_allocator)

	defer scanner_scan(s, s.user_data, s.callback)

	s.connection.read_deadline = {}
	if s.connection.read_expired {
		// The sweeper shut the socket down because the deadline passed; whatever the read returned.
		s.timed_out = true
		s._err = .Unknown
		return
	}

	switch status {
	case .Closed:
		s._err = .EOF
		return
	case .Failed:
		s._err = .Unknown
		return
	case .Ok:
	}

	// When n == 0, connection is closed or buffer is of length 0.
	if received == 0 {
		s._err = .EOF
		return
	}

	if received < 0 || len(s.buf) - s.end < received {
		s._err = .Bad_Read_Count
		return
	}

	s.end += received
	s.successive_empty_token_count = 0

	if s.min_rate > 0 {
		now    := nbio.now()
		earned := time.time_add(s.rate_deadline, time.Duration(i64(received) * i64(time.Second) / i64(s.min_rate)))
		limit  := time.time_add(now, s.read_timeout)
		s.rate_deadline = earned if time.diff(earned, limit) > 0 else limit
	}
}
