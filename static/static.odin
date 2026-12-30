/*
Static file serving for the HTTP server: a single file (`serve_file`) or a directory tree under a
URL prefix (`serve_dir` / `dir_handler`).

Files are streamed through the server's bounded file streaming primitive, with conditional requests
(ETag / Last-Modified / 304 / 412 preconditions), single byte ranges (206 / 416), and optional
precompressed `.br` / `.gz` siblings negotiated with `Accept-Encoding`.
*/
package static

import "core:fmt"
import "core:log"
import "core:mem"
import "core:nbio"
import "core:os"
import "core:path/filepath"
import "core:strings"
import "core:sys/posix"
import "core:time"

import http ".."
import server "../server"

Opts :: struct {
	// Serve `<file>.br` / `<file>.gz` siblings when the client accepts them, using the original
	// file's Content-Type, a `Content-Encoding`, `Vary: Accept-Encoding` and an encoding-suffixed
	// ETag. Range requests always use the uncompressed file.
	precompressed:            bool,
	// Sent as `Cache-Control` on successful file responses when non-empty.
	cache_control:            string,
	// The file served for directories, defaults to `"index.html"`.
	index_file:               string,
	// Redirect `/dir` to `/dir/` (301) when the directory has an index file. When false, the
	// index is served directly.
	redirect_dirs:            bool,
	// Follow symlinks whose target is outside the served directory. Off by default: paths are
	// checked against the target's real path so a link can't escape it.
	follow_external_symlinks: bool,
}

Default_Opts :: Opts {
	index_file    = "index.html",
	redirect_dirs = true,
}

@(private="file")
normalize_opts :: proc(opts: Opts) -> Opts {
	o := opts
	if o.index_file == "" { o.index_file = Default_Opts.index_file }
	return o
}

/*
Owns the base path, target and options of a directory handler. Use `dir_state_init` /
`dir_state_destroy` for a caller-owned state, or `dir_handler` / `dir_handler_destroy` for the
heap-allocated one used by a handler.
*/
Dir_State :: struct {
	base:      string,
	target:    string,
	opts:      Opts,
	allocator: mem.Allocator,
	owned:     bool,
}

dir_state_init :: proc(st: ^Dir_State, base, target: string, opts := Default_Opts, allocator := context.allocator) {
	o := normalize_opts(opts)
	st.base      = strings.clone(base, allocator)
	st.target    = strings.clone(target, allocator)
	st.opts      = o
	st.opts.index_file = strings.clone(o.index_file, allocator)
	if o.cache_control != "" {
		st.opts.cache_control = strings.clone(o.cache_control, allocator)
	}
	st.allocator = allocator
	st.owned     = false
}

dir_state_destroy :: proc(st: ^Dir_State) {
	if st == nil { return }
	if st.base != "" { delete(st.base, st.allocator) }
	if st.target != "" { delete(st.target, st.allocator) }
	if st.opts.index_file != "" { delete(st.opts.index_file, st.allocator) }
	if st.opts.cache_control != "" { delete(st.opts.cache_control, st.allocator) }
	st^ = {}
}

// A handler that serves files from `st` for requests matching `st.base`. Does not take ownership
// of `st`.
dir_handler_from_state :: proc(st: ^Dir_State) -> server.Handler {
	return server.Handler{
		user_data = st,
		handle = proc(h: ^server.Handler, req: ^server.Request, res: ^server.Response) {
			s := (^Dir_State)(h.user_data)
			serve_dir(res, s.base, s.target, req.url.raw, s.opts)
		},
	}
}

/*
Creates a handler serving `target` under the URL prefix `base` (e.g. `base = "/static"`,
`target = "./public"`). Strings are copied with `allocator`; release the handler's state with
`dir_handler_destroy` once the server has stopped.
*/
dir_handler :: proc(base, target: string, opts := Default_Opts, allocator := context.allocator) -> server.Handler {
	st := new(Dir_State, allocator)
	dir_state_init(st, base, target, opts, allocator)
	st.owned = true
	return dir_handler_from_state(st)
}

// Frees a handler created by `dir_handler`.
dir_handler_destroy :: proc(h: ^server.Handler) {
	if h == nil { return }
	st := (^Dir_State)(h.user_data)
	if st == nil { return }
	allocator := st.allocator
	owned     := st.owned
	dir_state_destroy(st)
	if owned { free(st, allocator) }
	h.user_data = nil
}

/*
Sends the content of the file at `path` as the response.

The file is streamed in bounded chunks. Single byte ranges are supported (206/416), as are
conditional requests: `If-Match` / `If-Unmodified-Since` (412) and `If-None-Match` /
`If-Modified-Since` (304 for GET/HEAD), evaluated in RFC 9110 13.2.2 order. The content type is
taken from `path`
unless `content_type` is passed or a `Content-Type` header is already set on the response. On 404
the derived Content-Type is removed.

If the file doesn't exist, or isn't a regular file, a 404 is sent.
*/
serve_file :: proc(res: ^server.Response, path: string, content_type: Maybe(http.Mime_Type) = nil, opts := Default_Opts) {
	serve_file_at(res, path, content_type, opts, "")
}

@(private="file")
serve_file_at :: proc(res: ^server.Response, path: string, content_type: Maybe(http.Mime_Type), opts: Opts, confine_root: string) {
	assert(!res.sent, "response has already been sent")
	arena := server.response_arena(res)
	o := normalize_opts(opts)

	// A NUL would truncate the path when it's handed to the OS.
	if strings.index_byte(path, 0) >= 0 {
		http.headers_delete(&res.headers, "content-type")
		server.respond_status(res, .Not_Found)
		return
	}

	if content_type != nil || !http.headers_has(res.headers, "content-type") {
		mime := content_type.? or_else http.mime_from_extension(path)
		http.headers_set_content_type(&res.headers, http.mime_to_content_type(mime))
	}
	if o.cache_control != "" {
		o.cache_control = strings.clone(o.cache_control, arena)
	}
	if o.precompressed && !http.headers_has(res.headers, "vary") {
		http.headers_set_lower(&res.headers, "vary", "accept-encoding")
	}

	job := new(File_Job, arena)
	job^ = File_Job{
		res          = res,
		opts         = o,
		base_path    = strings.clone(path, arena),
		confine_root = strings.clone(confine_root, arena) if confine_root != "" else "",
	}
	job.suffixes[0] = ""
	job.suffix_count = 1
	if o.precompressed {
		req := server.response_request(res)
		_, has_range := http.headers_get_lower(req.headers, "range")
		if !has_range {
			if ae, has_ae := http.headers_get_lower(req.headers, "accept-encoding"); has_ae {
				index := 0
				if http.accept_encoding_allows(ae, "br") {
					job.suffixes[index] = ".br"
					index += 1
				}
				if http.accept_encoding_allows(ae, "gzip") {
					job.suffixes[index] = ".gz"
					index += 1
				}
				job.suffixes[index] = ""
				job.suffix_count = index + 1
			}
		}
	}
	file_job_try_next(job)
}

@(private="file")
File_Job :: struct {
	res:            ^server.Response,
	opts:           Opts,
	base_path:      string,
	confine_root:   string,
	suffixes:       [3]string,
	suffix_count:   int,
	suffix_index:   int,
	current_suffix: string,
	current_path:   string,
}

@(private="file")
file_job_try_next :: proc(job: ^File_Job) {
	arena := server.response_arena(job.res)
	context.temp_allocator = arena
	for job.suffix_index < job.suffix_count {
		suffix := job.suffixes[job.suffix_index]
		job.suffix_index += 1
		candidate := job.base_path
		if suffix != "" {
			candidate = strings.concatenate({job.base_path, suffix}, arena)
		}
		if job.confine_root != "" && !path_confined(job.confine_root, candidate, arena) {
			continue
		}
		job.current_suffix = suffix
		job.current_path = candidate
		nbio.open_poly(candidate, job, file_job_on_open)
		return
	}
	file_job_not_found(job)
}

@(private="file")
file_job_not_found :: proc(job: ^File_Job) {
	http.headers_delete(&job.res.headers, "content-type")
	server.respond_status(job.res, .Not_Found)
}

@(private="file")
file_job_on_open :: proc(op: ^nbio.Operation, job: ^File_Job) {
	context.temp_allocator = server.response_arena(job.res)
	if op.open.err != nil {
		log.debugf("serve_file: open %q failed: %v", op.open.path, op.open.err)
		file_job_try_next(job)
		return
	}
	nbio.stat_poly(op.open.handle, job, file_job_on_stat)
}

@(private="file")
file_job_on_stat :: proc(op: ^nbio.Operation, job: ^File_Job) {
	context.temp_allocator = server.response_arena(job.res)
	res := job.res

	if op.stat.err != nil || op.stat.type != .Regular {
		log.debugf("serve_file: stat %q failed: %v (type %v)", job.current_path, op.stat.err, op.stat.type)
		nbio.close(op.stat.handle)
		if job.current_suffix != "" {
			file_job_try_next(job)
		} else {
			file_job_not_found(job)
		}
		return
	}

	size := int(op.stat.size)
	start, length := 0, size
	res.status = .OK

	http.headers_set_lower(&res.headers, "accept-ranges", "bytes")
	http.headers_set_lower(&res.headers, "x-content-type-options", "nosniff")
	if job.opts.cache_control != "" {
		http.headers_set_lower(&res.headers, "cache-control", job.opts.cache_control)
	}
	encoding_suffix := ""
	switch job.current_suffix {
	case ".br":
		http.headers_set_lower(&res.headers, "content-encoding", "br")
		encoding_suffix = "-br"
	case ".gz":
		http.headers_set_lower(&res.headers, "content-encoding", "gzip")
		encoding_suffix = "-gz"
	}

	req := server.response_request(res)
	// nbio.stat only reports the file type and size (on Linux statx is requested with only the
	// TYPE and SIZE masks, and the POSIX implementation only fills those two fields). We need
	// mtime (with nanoseconds) for validators and inode so a same-size/same-mtime replacement
	// cannot collide on the same ETag; fstat on the already-open descriptor is synchronous and
	// cheap.
	st: posix.stat_t
	has_stat := posix.fstat(posix.FD(op.stat.handle), &st) == .OK
	mtime_sec, mtime_nsec, inode := i64(0), i64(0), u64(0)
	if has_stat {
		mtime_sec  = i64(st.st_mtim.tv_sec)
		mtime_nsec = i64(st.st_mtim.tv_nsec)
		inode      = u64(st.st_ino)
	}

	etag: string
	if has_stat {
		if existing, has := http.headers_get_lower(res.headers, "etag"); has {
			etag = existing
		} else {
			etag = fmt.tprintf("\"%x-%x-%x-%x%s\"", size, mtime_sec, mtime_nsec, inode, encoding_suffix)
			http.headers_set_lower(&res.headers, "etag", etag)
		}
		if !http.headers_has_lower(res.headers, "last-modified") {
			http.headers_set_lower(&res.headers, "last-modified", http.date_string(time.unix(mtime_sec, 0), context.temp_allocator))
		}

		// Preconditions in RFC 9110 13.2.2 order: If-Match, If-Unmodified-Since,
		// If-None-Match, If-Modified-Since, then If-Range (with the Range below).
		if_match, has_if_match := http.headers_get_lower(req.headers, "if-match")
		if has_if_match {
			// Strong comparison (RFC 9110 13.1.1): a weak tag never matches.
			if !http.etag_matches(if_match, etag, weak = false) {
				file_job_precondition_failed(res, op.stat.handle)
				return
			}
		} else if ius, has_ius := http.headers_get_lower(req.headers, "if-unmodified-since"); has_ius {
			// Ignored when If-Match is present (RFC 9110 13.1.4).
			if ius_time, ok := http.date_parse(http.trim_ows(ius)); ok && mtime_sec > time.to_unix_seconds(ius_time) {
				file_job_precondition_failed(res, op.stat.handle)
				return
			}
		}

		// Conditional GET/HEAD (RFC 9110 13.1.2, 13.1.3): If-None-Match takes precedence over
		// If-Modified-Since, and only GET/HEAD get a 304.
		if req.is_head || req.method == .Get {
			not_modified := false
			if inm, has_inm := http.headers_get_lower(req.headers, "if-none-match"); has_inm {
				not_modified = http.etag_matches(inm, etag, weak = true)
			} else if ims, has_ims := http.headers_get_lower(req.headers, "if-modified-since"); has_ims {
				if ims_time, ok := http.date_parse(http.trim_ows(ims)); ok && mtime_sec <= time.to_unix_seconds(ims_time) {
					not_modified = true
				}
			}
			if not_modified {
				nbio.close(op.stat.handle)
				http.headers_delete(&res.headers, "content-type")
				http.headers_delete(&res.headers, "accept-ranges")
				server.respond_status(res, .Not_Modified)
				return
			}
		}
	}

	if range_value, has_range := http.headers_get_lower(req.headers, "range"); has_range {
		range_allowed := true
		if ir, has_ir := http.headers_get_lower(req.headers, "if-range"); has_ir {
			range_allowed = false
			if has_stat {
				ir_t := http.trim_ows(ir)
				if strings.has_prefix(ir_t, "\"") || strings.has_prefix(ir_t, "W/") {
					// RFC 9110 13.1.5: If-Range requires strong ETag comparison.
					range_allowed = http.etag_matches(ir_t, etag, weak = false)
				} else if ir_time, ok := http.date_parse(ir_t); ok {
					range_allowed = mtime_sec == time.to_unix_seconds(ir_time)
				}
			}
		}

		if range_allowed {
			switch rstart, rlength, result := http.parse_range(range_value, size); result {
			case .None:
			case .Partial:
				start, length = rstart, rlength
				res.status = .Partial_Content
				http.headers_set_lower(&res.headers, "content-range", fmt.tprintf("bytes %i-%i/%i", start, start + length - 1, size))
			case .Unsatisfiable:
				nbio.close(op.stat.handle)
				http.headers_set_lower(&res.headers, "content-range", fmt.tprintf("bytes */%i", size))
				server.respond_status(res, .Range_Not_Satisfiable)
				return
			}
		}
	}

	server.respond_file_handle(res, op.stat.handle, start, length)
}

@(private="file")
file_job_precondition_failed :: proc(res: ^server.Response, handle: nbio.Handle) {
	nbio.close(handle)
	http.headers_delete(&res.headers, "content-type")
	http.headers_delete(&res.headers, "accept-ranges")
	server.respond_status(res, .Precondition_Failed)
}

/*
Serves the request path `request` (as received, percent-encoded, possibly including the query) from
`target`, under the URL prefix `base`.

The part of the request path after `base` is percent-decoded and split into segments; the request is
refused (404) if `base` doesn't match whole path segments, or if any decoded segment is "..",
contains a NUL/control character, or a backslash. Symbolic links are followed only while their
target stays inside `target`'s real path unless `opts.follow_external_symlinks` is set.

A directory serves its index file. Without a trailing slash, a directory with an index redirects to
the slash form (301) when `opts.redirect_dirs` is true.
*/
serve_dir :: proc(res: ^server.Response, base, target, request: string, opts := Default_Opts) {
	assert(!res.sent, "response has already been sent")
	o := normalize_opts(opts)
	arena := server.response_arena(res)

	resolved, ok := resolve_request(base, target, request, o.index_file, o.follow_external_symlinks, arena)
	if !ok {
		http.headers_delete(&res.headers, "content-type")
		server.respond_status(res, .Not_Found)
		return
	}

	req_path := request
	query := ""
	if i := strings.index_any(request, "?#"); i >= 0 {
		req_path = request[:i]
		query = request[i:]
	}
	has_trailing_slash := len(req_path) > 0 && req_path[len(req_path) - 1] == '/'

	chosen := resolved.file
	if !has_trailing_slash {
		index_path, _ := filepath.join({resolved.dir, o.index_file}, arena)
		if dir_has_index(resolved.dir, index_path, target, o.follow_external_symlinks, arena) {
			if o.redirect_dirs {
				// Collapse leading slashes so `//sub` never becomes a protocol-relative redirect.
				clean_path := req_path
				for len(clean_path) > 1 && clean_path[0] == '/' && clean_path[1] == '/' {
					clean_path = clean_path[1:]
				}
				if len(clean_path) == 0 || clean_path[0] != '/' {
					clean_path = strings.concatenate({"/", clean_path}, arena)
				}
				location := strings.concatenate({clean_path, "/", query}, arena)
				http.headers_set_lower(&res.headers, "location", location)
				server.respond_status(res, .Moved_Permanently)
				return
			}
			chosen = index_path
		}
	}

	confine := "" if o.follow_external_symlinks else target
	serve_file_at(res, chosen, nil, o, confine)
}

@(private="file")
dir_has_index :: proc(dir, index_path, target: string, follow_external_symlinks: bool, allocator: mem.Allocator) -> bool {
	if !os.is_directory(dir) { return false }
	if !follow_external_symlinks && !path_confined(target, index_path, allocator) { return false }
	return os.is_file(index_path)
}

/*
Maps a request path onto a file inside `target`, using the default `"index.html"` for directories.
Exposed for testing and custom handlers. The returned path is allocated with `allocator`.
*/
dir_resolve :: proc(base, target, request: string, follow_external_symlinks := false, allocator := context.temp_allocator) -> (file_path: string, ok: bool) {
	resolved, found := resolve_request(base, target, request, Default_Opts.index_file, follow_external_symlinks, allocator)
	if !found { return "", false }
	delete(resolved.dir, allocator)
	return resolved.file, true
}

@(private="file")
Resolved :: struct {
	file:           string,
	dir:            string,
	trailing_slash: bool,
}

@(private="file")
resolve_request :: proc(base, target, request, index_file: string, follow_external_symlinks: bool, allocator: mem.Allocator) -> (resolved: Resolved, ok: bool) {
	// The query and fragment are not part of the path.
	req := request
	if i := strings.index_any(req, "?#"); i >= 0 {
		req = req[:i]
	}

	base_path := strings.trim_right(base, "/")
	if !strings.has_prefix(req, base_path) { return }
	rest := req[len(base_path):]
	// "/static" must not match "/static../x" or "/staticfoo".
	if len(rest) > 0 && rest[0] != '/' { return }

	segments := make([dynamic]string, 0, 8, allocator)
	decoded_end := 1
	defer {
		for i in 1 ..< decoded_end {
			delete(segments[i], allocator)
		}
		delete(segments)
	}
	append(&segments, target)

	trailing_slash := len(rest) == 0 || rest[len(rest) - 1] == '/'
	for raw_seg in strings.split_iterator(&rest, "/") {
		if raw_seg == "" { continue }

		seg, decode_ok := http.percent_decode(raw_seg, allocator)
		if !decode_ok { return }
		if seg == "." {
			delete(seg, allocator)
			continue
		}
		if seg == ".." {
			delete(seg, allocator)
			return
		}
		invalid := false
		for i in 0 ..< len(seg) {
			c := seg[i]
			// Decoded slashes would re-introduce segments; backslashes are separators on Windows.
			if c < 0x20 || c == 0x7f || c == '/' || c == '\\' {
				invalid = true
				break
			}
		}
		if invalid {
			delete(seg, allocator)
			return
		}
		append(&segments, seg)
		decoded_end += 1
	}

	dir_path, dir_err := filepath.join(segments[:], allocator)
	if dir_err != nil { return }
	if !follow_external_symlinks && !path_confined(target, dir_path, allocator) {
		delete(dir_path, allocator)
		return
	}

	if trailing_slash || len(segments) == 1 {
		append(&segments, index_file)
	}
	file_path, file_err := filepath.join(segments[:], allocator)
	if file_err != nil {
		delete(dir_path, allocator)
		return
	}
	if !follow_external_symlinks && !path_confined(target, file_path, allocator) {
		delete(dir_path, allocator)
		delete(file_path, allocator)
		return
	}
	return Resolved{file = file_path, dir = dir_path, trailing_slash = trailing_slash}, true
}

// Reports whether `path` resolves (following symlinks) inside `target`'s real path. When target or
// path doesn't exist there is nothing that can be served from it: let the file open fail with 404.
@(private="file")
path_confined :: proc(target, path: string, allocator: mem.Allocator) -> bool {
	target_real, target_err := os.get_absolute_path(target, allocator)
	if target_err != nil { return true }
	defer delete(target_real, allocator)

	path_real, path_err := os.get_absolute_path(path, allocator)
	if path_err != nil { return true }
	defer delete(path_real, allocator)

	if path_real == target_real { return true }
	if !strings.has_prefix(path_real, target_real) { return false }
	if len(target_real) == 0 { return true }
	last := target_real[len(target_real) - 1]
	if last == '/' || last == '\\' { return true }
	sep := path_real[len(target_real)]
	return sep == '/' || sep == '\\'
}
