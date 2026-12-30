package http

import "base:runtime"

import "core:io"
import "core:strings"

// HTTP status code. The named values are the registered codes; any other valid 3-digit code
// (100..999) is represented as `Status(code)` and formatted cleanly.
Status :: enum u16 {
	Continue                        = 100,
	Switching_Protocols             = 101,
	Processing                      = 102,
	Early_Hints                     = 103,

	OK                              = 200,
	Created                         = 201,
	Accepted                        = 202,
	Non_Authoritative_Information   = 203,
	No_Content                      = 204,
	Reset_Content                   = 205,
	Partial_Content                 = 206,
	Multi_Status                    = 207,
	Already_Reported                = 208,
	IM_Used                         = 226,

	Multiple_Choices                = 300,
	Moved_Permanently               = 301,
	Found                           = 302,
	See_Other                       = 303,
	Not_Modified                    = 304,
	Use_Proxy                       = 305, // Deprecated.
	Unused                          = 306, // Deprecated.
	Temporary_Redirect              = 307,
	Permanent_Redirect              = 308,

	Bad_Request                     = 400,
	Unauthorized                    = 401,
	Payment_Required                = 402,
	Forbidden                       = 403,
	Not_Found                       = 404,
	Method_Not_Allowed              = 405,
	Not_Acceptable                  = 406,
	Proxy_Authentication_Required   = 407,
	Request_Timeout                 = 408,
	Conflict                        = 409,
	Gone                            = 410,
	Length_Required                 = 411,
	Precondition_Failed             = 412,
	Payload_Too_Large               = 413,
	URI_Too_Long                    = 414,
	Unsupported_Media_Type          = 415,
	Range_Not_Satisfiable           = 416,
	Expectation_Failed              = 417,
	Im_A_Teapot                     = 418,
	Misdirected_Request             = 421,
	Unprocessable_Content           = 422,
	Locked                          = 423,
	Failed_Dependency               = 424,
	Too_Early                       = 425,
	Upgrade_Required                = 426,
	Precondition_Required           = 428,
	Too_Many_Requests               = 429,
	Request_Header_Fields_Too_Large = 431,
	Unavailable_For_Legal_Reasons   = 451,

	Internal_Server_Error           = 500,
	Not_Implemented                 = 501,
	Bad_Gateway                     = 502,
	Service_Unavailable             = 503,
	Gateway_Timeout                 = 504,
	HTTP_Version_Not_Supported      = 505,
	Variant_Also_Negotiates         = 506,
	Insufficient_Storage            = 507,
	Loop_Detected                   = 508,
	Not_Extended                    = 510,
	Network_Authentication_Required = 511,
}

// Formatted status lines (`"200 OK"`), precomputed for every valid 3-digit code. Unknown codes get
// their number followed by a space (an empty reason phrase).
_status_strings: [1000]string

@(init, private)
status_strings_init :: proc "contextless" () {
	context = runtime.default_context()

	for code in 100 ..= 999 {
		code_str := _status_code_string(Status(code))
		_status_strings[code] = strings.concatenate({code_str, " "}, context.allocator)
	}

	for field in Status {
		name, ok := _status_enum_to_string(field)
		if !ok { continue }

		b := strings.builder_make(0, 32, context.allocator)
		strings.write_int(&b, int(field))
		strings.write_byte(&b, ' ')

		#partial switch field {
		case .Non_Authoritative_Information: strings.write_string(&b, "Non-Authoritative Information")
		case .Multi_Status:                  strings.write_string(&b, "Multi-Status")
		case .Im_A_Teapot:                   strings.write_string(&b, "I'm a teapot")
		case:
			for c in name {
				switch c {
				case '_': strings.write_rune(&b, ' ')
				case:     strings.write_rune(&b, c)
				}
			}
		}

		_status_strings[field] = strings.to_string(b)
	}
}

@(private="file")
_status_code_string :: proc(status: Status) -> string {
	code := int(status)
	if code < 100 || code > 999 { return "500" }
	buf: [4]byte
	buf[0] = byte('0' + (code / 100) % 10)
	buf[1] = byte('0' + (code / 10) % 10)
	buf[2] = byte('0' + code % 10)
	return strings.clone(string(buf[:3]), context.allocator)
}

// Maps an enum field to its identifier without pulling in formatting dependencies.
@(private="file")
_status_enum_to_string :: proc(status: Status) -> (string, bool) {
	// odinfmt:disable
	switch status {
	case .Continue:                        return "Continue", true
	case .Switching_Protocols:             return "Switching_Protocols", true
	case .Processing:                      return "Processing", true
	case .Early_Hints:                     return "Early_Hints", true
	case .OK:                              return "OK", true
	case .Created:                         return "Created", true
	case .Accepted:                        return "Accepted", true
	case .Non_Authoritative_Information:   return "Non_Authoritative_Information", true
	case .No_Content:                      return "No_Content", true
	case .Reset_Content:                   return "Reset_Content", true
	case .Partial_Content:                 return "Partial_Content", true
	case .Multi_Status:                    return "Multi_Status", true
	case .Already_Reported:                return "Already_Reported", true
	case .IM_Used:                         return "IM_Used", true
	case .Multiple_Choices:                return "Multiple_Choices", true
	case .Moved_Permanently:               return "Moved_Permanently", true
	case .Found:                           return "Found", true
	case .See_Other:                       return "See_Other", true
	case .Not_Modified:                    return "Not_Modified", true
	case .Use_Proxy:                       return "Use_Proxy", true
	case .Unused:                          return "Unused", true
	case .Temporary_Redirect:              return "Temporary_Redirect", true
	case .Permanent_Redirect:              return "Permanent_Redirect", true
	case .Bad_Request:                     return "Bad_Request", true
	case .Unauthorized:                    return "Unauthorized", true
	case .Payment_Required:                return "Payment_Required", true
	case .Forbidden:                       return "Forbidden", true
	case .Not_Found:                       return "Not_Found", true
	case .Method_Not_Allowed:              return "Method_Not_Allowed", true
	case .Not_Acceptable:                  return "Not_Acceptable", true
	case .Proxy_Authentication_Required:   return "Proxy_Authentication_Required", true
	case .Request_Timeout:                 return "Request_Timeout", true
	case .Conflict:                        return "Conflict", true
	case .Gone:                            return "Gone", true
	case .Length_Required:                 return "Length_Required", true
	case .Precondition_Failed:             return "Precondition_Failed", true
	case .Payload_Too_Large:               return "Payload_Too_Large", true
	case .URI_Too_Long:                    return "URI_Too_Long", true
	case .Unsupported_Media_Type:          return "Unsupported_Media_Type", true
	case .Range_Not_Satisfiable:           return "Range_Not_Satisfiable", true
	case .Expectation_Failed:              return "Expectation_Failed", true
	case .Im_A_Teapot:                     return "Im_A_Teapot", true
	case .Misdirected_Request:             return "Misdirected_Request", true
	case .Unprocessable_Content:           return "Unprocessable_Content", true
	case .Locked:                          return "Locked", true
	case .Failed_Dependency:               return "Failed_Dependency", true
	case .Too_Early:                       return "Too_Early", true
	case .Upgrade_Required:                return "Upgrade_Required", true
	case .Precondition_Required:           return "Precondition_Required", true
	case .Too_Many_Requests:               return "Too_Many_Requests", true
	case .Request_Header_Fields_Too_Large: return "Request_Header_Fields_Too_Large", true
	case .Unavailable_For_Legal_Reasons:   return "Unavailable_For_Legal_Reasons", true
	case .Internal_Server_Error:           return "Internal_Server_Error", true
	case .Not_Implemented:                 return "Not_Implemented", true
	case .Bad_Gateway:                     return "Bad_Gateway", true
	case .Service_Unavailable:             return "Service_Unavailable", true
	case .Gateway_Timeout:                 return "Gateway_Timeout", true
	case .HTTP_Version_Not_Supported:      return "HTTP_Version_Not_Supported", true
	case .Variant_Also_Negotiates:         return "Variant_Also_Negotiates", true
	case .Insufficient_Storage:            return "Insufficient_Storage", true
	case .Loop_Detected:                   return "Loop_Detected", true
	case .Not_Extended:                    return "Not_Extended", true
	case .Network_Authentication_Required: return "Network_Authentication_Required", true
	}
	return "", false
	// odinfmt:enable
}

status_string :: proc(s: Status) -> string {
	code := int(s)
	if code >= 100 && code <= 999 {
		return _status_strings[code]
	}
	return _status_strings[500]
}

status_valid :: proc(s: Status) -> bool {
	code := int(s)
	return code >= 100 && code <= 999
}

// Writes the 3 decimal digits of `status`. Out-of-range values fall back to 500.
status_code_write :: proc(w: io.Writer, s: Status) -> io.Error {
	code := int(s)
	if code < 100 || code > 999 { code = 500 }
	buf: [3]byte
	buf[0] = byte('0' + (code / 100) % 10)
	buf[1] = byte('0' + (code / 10) % 10)
	buf[2] = byte('0' + code % 10)
	io.write_string(w, string(buf[:])) or_return
	return nil
}

// Parses a strict 3-digit status code (100..999).
status_from_string :: proc(s: string) -> (Status, bool) {
	if len(s) != 3 { return {}, false }
	for i in 0 ..< 3 {
		if s[i] < '0' || s[i] > '9' { return {}, false }
	}
	code_int := int(s[0] - '0') * 100 + int(s[1] - '0') * 10 + int(s[2] - '0')
	if code_int < 100 { return {}, false }
	return Status(code_int), true
}

status_is_informational :: proc(s: Status) -> bool {
	return s >= Status(100) && s < Status(200)
}

status_is_success :: proc(s: Status) -> bool {
	return s >= Status(200) && s < Status(300)
}

status_is_redirect :: proc(s: Status) -> bool {
	return s >= Status(300) && s < Status(400)
}

status_is_client_error :: proc(s: Status) -> bool {
	return s >= Status(400) && s < Status(500)
}

status_is_server_error :: proc(s: Status) -> bool {
	return s >= Status(500) && s < Status(600)
}

// Responses that never carry a body (RFC 9110 6.4.1): 1xx, 204 No Content and 304 Not Modified.
status_is_bodyless :: proc(s: Status) -> bool {
	return status_is_informational(s) || s == .No_Content || s == .Not_Modified
}

// Like `status_is_bodyless`, plus 205 Reset Content, which must not generate content either
// (RFC 9110 15.3.6). Used by clients that have to skip the body of any response.
status_has_no_content :: proc(s: Status) -> bool {
	return status_is_bodyless(s) || s == .Reset_Content
}

// Writes the status line's code and reason phrase ("200 OK", or "520 " for unknown codes).
status_reason_write :: proc(w: io.Writer, s: Status) -> io.Error {
	io.write_string(w, status_string(s)) or_return
	return nil
}
