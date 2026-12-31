package files

import (
	"encoding/base64"
	"errors"
	"net/http"
	"path"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"viakelso.com/kelso/gateway/internal/core"
)

// Response headers of GET /v1/files/{handle} (25 Handles). The body is served as an attachment under its safe type
// (FileSniffer), never sniffed by the client, never framed, scripted or cached, and its integrity is the
// Repr-Digest trailer (RFC 9530). A transfer that ends early is cut, never closed as if complete, so a missing
// trailer means a missing end.

// Header names.
const (
	HeaderReprDigest  = "Repr-Digest"
	HeaderTransformed = "Kelso-Transformed"
	// HeaderUntrusted says why a file's content is untrusted beyond the session's taint (25 Content): the
	// injection screen hit its text, or it is binary content kelso didn't screen, or it holds a sign-in code, link or key that the
	// connection lets through. A client that writes the file
	// says so to its user (the CLI on stderr, kelso mcp in the path result), since the bytes on disk carry no
	// delimiters.
	HeaderUntrusted = "Kelso-Untrusted"
)

// Kelso-Untrusted values.
const (
	UntrustedInjection  = "injection"
	UntrustedUnscreened = "unscreened"
	// UntrustedSensitive: kelso recognised a sign-in code, link or key in it, and the connection lets them through.
	UntrustedSensitive = "sensitive"
)

// MaxNameBytes bounds a sanitised file name (25 Local paths: at most 255 bytes).
const MaxNameBytes = 255

// HeaderFileSize carries a file's known size (the API's Kelso-File-Size): the body itself is chunked.
const HeaderFileSize = "Kelso-File-Size"

// SetHeaders writes the 25 Handles headers for a body of safeType named name (sanitised here) and size bytes (-1
// unknown), and announces the Repr-Digest trailer. handle names an unnamed file. It never sets Content-Length: on
// HTTP/1.1 a Content-Length rules out chunked encoding and with it the trailer, so the body goes chunked, a cut
// transfer is visible as a missing last chunk and trailer, and a known size goes in Kelso-File-Size.
func SetHeaders(h http.Header, safeType, name string, size int64, handle core.FileHandleID) {
	if safeType == "" {
		safeType = "application/octet-stream"
	}
	h.Set("Content-Type", safeType)
	h.Set("Content-Disposition", ContentDisposition(SanitizeName(name, handle)))
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Security-Policy", "sandbox; default-src 'none'")
	h.Set("Cache-Control", "no-store")
	h.Set("Trailer", HeaderReprDigest)
	h.Del("Content-Length")
	if size >= 0 {
		h.Set(HeaderFileSize, strconv.FormatInt(size, 10))
	} else {
		h.Del(HeaderFileSize)
	}
}

// ReprDigest is the Repr-Digest field value of a SHA-256 digest (RFC 9530: sha-256=:<base64>:).
func ReprDigest(sum [32]byte) string {
	return "sha-256=:" + base64.StdEncoding.EncodeToString(sum[:]) + ":"
}

// ErrReprDigest: a Repr-Digest value without a well-formed sha-256 member.
var ErrReprDigest = errors.New("files: no sha-256 member in Repr-Digest")

// ParseReprDigest returns the sha-256 member of a Repr-Digest value (a dictionary of byte sequences; other
// algorithms are ignored).
func ParseReprDigest(v string) ([32]byte, error) {
	var out [32]byte
	for _, member := range strings.Split(v, ",") {
		k, val, ok := strings.Cut(strings.TrimSpace(member), "=")
		if !ok || strings.TrimSpace(k) != "sha-256" {
			continue
		}
		val = strings.TrimSpace(val)
		if len(val) < 2 || val[0] != ':' || val[len(val)-1] != ':' {
			return out, ErrReprDigest
		}
		b, err := base64.StdEncoding.Strict().DecodeString(val[1 : len(val)-1])
		if err != nil || len(b) != len(out) {
			return out, ErrReprDigest
		}
		copy(out[:], b)
		return out, nil
	}
	return out, ErrReprDigest
}

// ContentDisposition is "attachment; filename*=UTF-8”<name>" with name percent-encoded as an RFC 8187 value
// (attr-char kept, everything else as %XX of its UTF-8 bytes), so no quoting, header splitting or parameter
// injection is possible whatever the name holds.
func ContentDisposition(name string) string {
	var b strings.Builder
	b.WriteString("attachment; filename*=UTF-8''")
	const hex = "0123456789ABCDEF"
	for i := 0; i < len(name); i++ {
		c := name[i]
		if attrChar(c) {
			b.WriteByte(c)
			continue
		}
		b.WriteByte('%')
		b.WriteByte(hex[c>>4])
		b.WriteByte(hex[c&15])
	}
	return b.String()
}

// attrChar is RFC 8187's attr-char: ALPHA / DIGIT / "!" / "#" / "$" / "&" / "+" / "-" / "." / "^" / "_" / "`" /
// "|" / "~".
func attrChar(c byte) bool {
	switch {
	case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		return true
	}
	return strings.IndexByte("!#$&+-.^_`|~", c) >= 0
}

// windowsReserved are the device names Windows refuses as file names, with or without an extension.
var windowsReserved = map[string]bool{"con": true, "prn": true, "aux": true, "nul": true,
	"com1": true, "com2": true, "com3": true, "com4": true, "com5": true, "com6": true, "com7": true, "com8": true,
	"com9": true, "lpt1": true, "lpt2": true, "lpt3": true, "lpt4": true, "lpt5": true, "lpt6": true, "lpt7": true,
	"lpt8": true, "lpt9": true}

// SanitizeName makes a service's file name safe to offer as a download name (25 Local paths: The name): it keeps
// the last path segment, drops control, format (BiDi) and invalid characters, path separators and leading dots and
// spaces, renames Windows device names, and cuts it to MaxNameBytes on a rune boundary, keeping the extension when
// it can. An empty result is "download-<handle>". The name stays untrusted text; this only keeps it from choosing a
// path or a header.
func SanitizeName(name string, handle core.FileHandleID) string {
	name = strings.ReplaceAll(name, "\\", "/")
	if i := strings.LastIndexByte(name, '/'); i >= 0 {
		name = name[i+1:]
	}
	var b strings.Builder
	for _, r := range name {
		switch {
		case r == utf8.RuneError, r == '/', r == 0:
		case unicode.IsControl(r), unicode.Is(unicode.Cf, r), unicode.Is(unicode.Zl, r), unicode.Is(unicode.Zp, r):
		case r == '"', r == '*', r == ':', r == '<', r == '>', r == '?', r == '|':
			b.WriteRune('_')
		default:
			b.WriteRune(r)
		}
	}
	out := strings.TrimLeft(b.String(), ". ")
	out = strings.TrimRight(out, ". ")
	if stem := strings.ToLower(strings.TrimSuffix(out, path.Ext(out))); windowsReserved[stem] {
		out = "_" + out
	}
	if len(out) > MaxNameBytes {
		ext := path.Ext(out)
		if len(ext) > 16 || !utf8.ValidString(ext) {
			ext = ""
		}
		out = strings.TrimRight(truncate(out[:len(out)-len(ext)], MaxNameBytes-len(ext)), ". ") + ext
		out = strings.TrimRight(out, ". ") // the cut may end on a dot or space again
	}
	if out == "" {
		out = "download-" + string(handle)
		if handle == "" {
			out = "download"
		}
	}
	return out
}

// truncate cuts s to at most n bytes on a rune boundary.
func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}
