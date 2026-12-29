package netguard

import (
	"net/url"
	"strings"
	"unicode/utf8"
)

// ParseSignedURL parses the URL of a presigned file hop (25 Presigned paths: a first hop on a file route with
// query: signed, or a redirect to a declared file host). A presigned path is signed over its exact bytes, and a
// signer may escape characters CheckPath wants literal ("%2B" for "+", "%3D", "%24", "%26", "%3A", "%40"), or use
// lower-case hex; re-spelling it breaks the signature. ParseSignedURL accepts any valid percent-encoding of each
// segment, as long as the decoded segments pass the same rules as CheckPath: no "." or ".." segment, no empty
// segment but a trailing one, no escaped "/", "\", ";", NUL or other control character, no double encoding ("%25"
// before two hex digits), valid UTF-8, no literal byte outside the path characters. It returns the canonical Target
// (Path in CheckPath's spelling: url.PathEscape of each decoded segment, so the Target keeps every invariant and
// is what ParseURL returns for the canonical URL), with SendPath holding the path exactly as given when it is
// spelled differently. The input is limited to MaxURLLen like ParseURL's.
func ParseSignedURL(s string) (Target, error) {
	if len(s) > MaxURLLen {
		return Target{}, invalidURL("longer than %d bytes", MaxURLLen)
	}
	rest, ok := strings.CutPrefix(s, "https://")
	if !ok {
		return Target{}, invalidURL("scheme must be https")
	}
	end := strings.IndexAny(rest, "/?")
	if end < 0 || rest[end] != '/' {
		return Target{}, invalidURL("an absolute path is required")
	}
	path, query, hasQuery := strings.Cut(rest[end:], "?")
	canon, err := canonicalSignedPath(path)
	if err != nil {
		return Target{}, err
	}
	c := "https://" + rest[:end] + canon
	if hasQuery {
		c += "?" + query
	}
	t, err := ParseURL(c)
	if err != nil {
		return Target{}, err
	}
	if path != t.Path {
		t.SendPath = path
	}
	return t, nil
}

// canonicalSignedPath checks an escaped path whose segments may use any valid percent-encoding and returns it in
// CheckPath's spelling.
func canonicalSignedPath(p string) (string, error) {
	if p == "" || p[0] != '/' {
		return "", invalidPath("not absolute")
	}
	if len(p) > MaxPathLen {
		return "", invalidPath("longer than %d bytes", MaxPathLen)
	}
	segs := strings.Split(p[1:], "/")
	out := make([]string, len(segs))
	for i, seg := range segs {
		if seg == "" {
			if i == len(segs)-1 {
				continue
			}
			return "", invalidPath("empty segment")
		}
		dec, err := decodeAnySegment(seg)
		if err != nil {
			return "", err
		}
		out[i] = url.PathEscape(dec)
	}
	return "/" + strings.Join(out, "/"), nil
}

// decodeAnySegment decodes one segment spelled with any valid escapes, under CheckPath's rules for the decoded value.
func decodeAnySegment(seg string) (string, error) {
	var b strings.Builder
	for i := 0; i < len(seg); i++ {
		c := seg[i]
		switch {
		case c == '%':
			if i+2 >= len(seg) || !isHex(seg[i+1]) || !isHex(seg[i+2]) {
				return "", invalidPath("malformed percent escape")
			}
			d := unhex(seg[i+1])<<4 | unhex(seg[i+2])
			switch {
			case d < 0x20 || d == 0x7f:
				return "", invalidPath("escaped control character")
			case d == '/' || d == '\\' || d == ';':
				return "", invalidPath("escaped '/', '\\' or ';'")
			}
			b.WriteByte(d)
			i += 2
		case isPathChar(c):
			b.WriteByte(c)
		default:
			return "", invalidPath("byte %q not allowed in a path", c)
		}
	}
	out := b.String()
	switch {
	case !utf8.ValidString(out):
		return "", invalidPath("escapes decode to invalid UTF-8")
	case out == "." || out == "..":
		return "", invalidPath("dot segment")
	}
	for k := 0; k+2 < len(out); k++ {
		if out[k] == '%' && isHex(out[k+1]) && isHex(out[k+2]) {
			return "", invalidPath("escaped '%%' followed by hex digits (double encoding)")
		}
	}
	return out, nil
}
