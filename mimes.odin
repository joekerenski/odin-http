package http

Mime_Type :: enum {
	Plain,
	Octet_Stream,

	Avif,
	Bmp,
	Brotli,
	Css,
	Csv,
	Eot,
	Flac,
	Gif,
	Gzip,
	Heic,
	Html,
	Ico,
	Jpeg,
	Js,
	Json,
	Json_Ld,
	M4a,
	Markdown,
	Mov,
	Mp3,
	Mp4,
	Ogg,
	Otf,
	Pdf,
	Png,
	Svg,
	Tiff,
	Ttf,
	Url_Encoded,
	Wasm,
	Wav,
	Webmanifest,
	Webm,
	Webp,
	Woff,
	Woff2,
	Xml,
	Zip,
}

// Determines the type from the file extension (case-insensitive). Unknown extensions are
// `.Octet_Stream`, so browsers download instead of guessing (and possibly rendering) them.
mime_from_extension :: proc(s: string) -> Mime_Type {
	// Find the last path separator and the dot after it, without importing core:path/filepath.
	base_start := 0
	for i in 0 ..< len(s) {
		if s[i] == '/' || s[i] == '\\' { base_start = i + 1 }
	}
	dot := -1
	for i in base_start ..< len(s) {
		if s[i] == '.' { dot = i }
	}
	if dot < 0 { return .Octet_Stream }

	ext_buf: [16]byte
	ext := s[dot:]
	if len(ext) > len(ext_buf) { return .Octet_Stream }
	for i in 0 ..< len(ext) {
		c := ext[i]
		ext_buf[i] = c + 32 if c >= 'A' && c <= 'Z' else c
	}
	ext = string(ext_buf[:len(ext)])

	//odinfmt:disable
	switch ext {
	case ".html", ".htm":              return .Html
	case ".js", ".mjs", ".cjs":        return .Js
	case ".css":                       return .Css
	case ".csv":                       return .Csv
	case ".xml":                       return .Xml
	case ".zip":                       return .Zip
	case ".json", ".map":              return .Json
	case ".jsonld":                    return .Json_Ld
	case ".webmanifest":               return .Webmanifest
	case ".ico":                       return .Ico
	case ".gif":                       return .Gif
	case ".bmp":                       return .Bmp
	case ".jpeg", ".jpg":              return .Jpeg
	case ".tif", ".tiff":              return .Tiff
	case ".heic":                      return .Heic
	case ".png":                       return .Png
	case ".svg":                       return .Svg
	case ".wasm":                      return .Wasm
	case ".txt", ".text":              return .Plain
	case ".md":                        return .Markdown
	case ".avif":                      return .Avif
	case ".webp":                      return .Webp
	case ".pdf":                       return .Pdf
	case ".mp3":                       return .Mp3
	case ".mp4":                       return .Mp4
	case ".m4a":                       return .M4a
	case ".mov":                       return .Mov
	case ".webm":                      return .Webm
	case ".ogg", ".oga":               return .Ogg
	case ".flac":                      return .Flac
	case ".wav":                       return .Wav
	case ".woff":                      return .Woff
	case ".woff2":                     return .Woff2
	case ".ttf":                       return .Ttf
	case ".otf":                       return .Otf
	case ".eot":                       return .Eot
	case ".gz":                        return .Gzip
	case ".br":                        return .Brotli
	case:                               return .Octet_Stream
	}
	//odinfmt:enable
}

@(private="file")
_mime_to_content_type := [Mime_Type]string{
	.Plain        = "text/plain; charset=utf-8",
	.Octet_Stream = "application/octet-stream",

	.Avif         = "image/avif",
	.Bmp          = "image/bmp",
	.Brotli       = "application/x-brotli",
	.Css          = "text/css; charset=utf-8",
	.Csv          = "text/csv; charset=utf-8",
	.Eot          = "application/vnd.ms-fontobject",
	.Flac         = "audio/flac",
	.Gif          = "image/gif",
	.Gzip         = "application/gzip",
	.Heic         = "image/heic",
	.Html         = "text/html; charset=utf-8",
	.Ico          = "image/vnd.microsoft.icon",
	.Jpeg         = "image/jpeg",
	.Js           = "text/javascript; charset=utf-8",
	.Json         = "application/json",
	.Json_Ld      = "application/ld+json",
	.M4a          = "audio/mp4",
	.Markdown     = "text/markdown; charset=utf-8",
	.Mov          = "video/quicktime",
	.Mp3          = "audio/mpeg",
	.Mp4          = "video/mp4",
	.Ogg          = "audio/ogg",
	.Otf          = "font/otf",
	.Pdf          = "application/pdf",
	.Png          = "image/png",
	.Svg          = "image/svg+xml",
	.Tiff         = "image/tiff",
	.Ttf          = "font/ttf",
	.Url_Encoded  = "application/x-www-form-urlencoded",
	.Wasm         = "application/wasm",
	.Wav          = "audio/wav",
	.Webmanifest  = "application/manifest+json",
	.Webm         = "video/webm",
	.Webp         = "image/webp",
	.Woff         = "font/woff",
	.Woff2        = "font/woff2",
	.Xml          = "text/xml; charset=utf-8",
	.Zip          = "application/zip",
}

mime_to_content_type :: proc(m: Mime_Type) -> string {
	if int(m) < 0 || int(m) >= len(_mime_to_content_type) {
		return _mime_to_content_type[.Octet_Stream]
	}
	return _mime_to_content_type[m]
}
