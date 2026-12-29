package netguard

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Size limits for URLs and paths. Longer input is refused, never truncated.
const (
	MaxURLLen  = 8192
	MaxPathLen = 4096
	MaxHostLen = 253
)

// DefaultPort is the https port; a Target never stores it explicitly.
const DefaultPort = 443

var (
	// ErrInvalidURL is wrapped by every ParseURL refusal.
	ErrInvalidURL = errors.New("netguard: invalid url")
	// ErrInvalidPath is wrapped by every CheckPath refusal.
	ErrInvalidPath = errors.New("netguard: invalid path")
	// ErrInvalidHost is wrapped by every CheckHost refusal.
	ErrInvalidHost = errors.New("netguard: invalid host")
)

// Target is an absolute https URL in its one normalised form.
type Target struct {
	Host     string // lower case DNS name, IPv4 literal, or IPv6 literal without brackets
	Port     uint16 // 0 means the default port 443
	Path     string // escaped in its one canonical spelling; passes CheckPath
	RawQuery string // escaped, without "?"; empty when there is no query
	// SendPath is set only by ParseSignedURL: the presigned path exactly as given, which decodes to the same
	// segments as Path but spells them its own way. It is used for nothing but the request line (SendURL); every
	// check (fences, file hosts, routes) uses Path. Empty: Path is sent.
	SendPath string
}

// String returns the normalised URL: "https://host[:port]/path[?query]". This is the url input of the request
// hash (06 Request hash). ParseURL(t.String()) returns t with SendPath cleared.
func (t Target) String() string {
	var b strings.Builder
	b.Grow(len(t.Host) + len(t.Path) + len(t.RawQuery) + 16)
	b.WriteString("https://")
	b.WriteString(t.Authority())
	b.WriteString(t.Path)
	if t.RawQuery != "" {
		b.WriteByte('?')
		b.WriteString(t.RawQuery)
	}
	return b.String()
}

// SendURL returns the URL as sent on the wire: String, with SendPath in place of Path when it is set (a presigned
// path, ParseSignedURL).
func (t Target) SendURL() string {
	if t.SendPath == "" {
		return t.String()
	}
	c := t
	c.Path, c.SendPath = t.SendPath, ""
	return c.String()
}

// Authority returns host[:port] as written in the URL (IPv6 in brackets, the default port omitted).
func (t Target) Authority() string {
	h := t.Host
	if strings.IndexByte(h, ':') >= 0 {
		h = "[" + h + "]"
	}
	if t.Port != 0 {
		h += ":" + strconv.Itoa(int(t.Port))
	}
	return h
}

// HostPort returns host:port for dialing, with the default port filled in.
func (t Target) HostPort() string {
	p := t.Port
	if p == 0 {
		p = DefaultPort
	}
	h := t.Host
	if strings.IndexByte(h, ':') >= 0 {
		h = "[" + h + "]"
	}
	return h + ":" + strconv.Itoa(int(p))
}

// ReceiptHost is the hop's entry in a receipt v3's hosts (and in the gateway's file object, which reconcile compares
// with it): the lower-case host, with the port when it isn't 443 (IPv6 as net.JoinHostPort writes it), never a
// path, a query or userinfo.
func (t Target) ReceiptHost() string {
	h := strings.ToLower(t.Host)
	if t.Port != 0 && t.Port != DefaultPort {
		h = net.JoinHostPort(h, strconv.Itoa(int(t.Port)))
	}
	return h
}

// Redacted returns the URL without its query, for logs and errors.
func (t Target) Redacted() string {
	if t.RawQuery == "" {
		return t.String()
	}
	return "https://" + t.Authority() + t.Path + "?‹redacted›"
}

func invalidURL(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalidURL, fmt.Sprintf(format, args...))
}

// ParseURL parses an absolute https URL strictly (see the package doc). The scheme must be written "https" in
// lower case; the host is lower-cased; an explicit port 443 is removed. A URL without a path ("https://h") and a
// bare "?" are refused, so every accepted URL has exactly one spelling.
func ParseURL(s string) (Target, error) {
	if len(s) > MaxURLLen {
		return Target{}, invalidURL("longer than %d bytes", MaxURLLen)
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; c <= 0x20 || c >= 0x7f {
			return Target{}, invalidURL("control, space or non-ASCII byte at offset %d", i)
		}
	}
	rest, ok := strings.CutPrefix(s, "https://")
	if !ok {
		return Target{}, invalidURL("scheme must be https")
	}
	if strings.ContainsAny(rest, "#\\") {
		return Target{}, invalidURL("fragments and backslashes are refused")
	}
	end := strings.IndexAny(rest, "/?")
	if end < 0 || rest[end] != '/' {
		return Target{}, invalidURL("an absolute path is required")
	}
	authority, pathQuery := rest[:end], rest[end:]
	if strings.IndexByte(authority, '@') >= 0 {
		return Target{}, invalidURL("userinfo is refused")
	}
	host, port, err := splitAuthority(authority)
	if err != nil {
		return Target{}, err
	}
	t := Target{Host: host, Port: port}
	path, query, hasQuery := strings.Cut(pathQuery, "?")
	if err := CheckPath(path); err != nil {
		return Target{}, fmt.Errorf("%w: %w", ErrInvalidURL, err)
	}
	t.Path = path
	if hasQuery {
		if err := checkQuery(query); err != nil {
			return Target{}, err
		}
		t.RawQuery = query
	}
	return t, nil
}

func splitAuthority(a string) (string, uint16, error) {
	var host, port string
	hasPort := false
	if strings.HasPrefix(a, "[") {
		i := strings.IndexByte(a, ']')
		if i < 0 {
			return "", 0, invalidURL("unterminated IPv6 literal")
		}
		host = a[1:i]
		switch after := a[i+1:]; {
		case after == "":
		case after[0] == ':':
			port, hasPort = after[1:], true
		default:
			return "", 0, invalidURL("unexpected bytes after IPv6 literal")
		}
		addr, err := netip.ParseAddr(host)
		if err != nil || !addr.Is6() || addr.Zone() != "" {
			return "", 0, invalidURL("malformed IPv6 literal")
		}
		// One spelling: the canonical RFC 5952 text form.
		if addr.String() != strings.ToLower(host) {
			return "", 0, invalidURL("IPv6 literal not in canonical form")
		}
		host = addr.String()
	} else {
		host, port, hasPort = strings.Cut(a, ":")
		h, err := CheckHost(strings.ToLower(host))
		if err != nil {
			return "", 0, fmt.Errorf("%w: %w", ErrInvalidURL, err)
		}
		host = h
	}
	if !hasPort {
		return host, 0, nil
	}
	p, err := parsePort(port)
	if err != nil {
		return "", 0, err
	}
	if p == DefaultPort {
		p = 0
	}
	return host, p, nil
}

func parsePort(s string) (uint16, error) {
	if s == "" || len(s) > 5 || (len(s) > 1 && s[0] == '0') {
		return 0, invalidURL("malformed port")
	}
	n := 0
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, invalidURL("malformed port")
		}
		n = n*10 + int(s[i]-'0')
	}
	if n < 1 || n > 65535 {
		return 0, invalidURL("port out of range")
	}
	return uint16(n), nil
}

// CheckHost validates a host name or IP literal as it appears in a fence entry or Target: a lower-case DNS name
// (LDH labels, no trailing dot) or a canonical IPv4 or IPv6 literal (IPv6 without brackets). A name whose last
// label is numeric is refused, so "0x7f.1" or "127.1" can't be read as an address by another parser. It returns
// the host unchanged when valid.
func CheckHost(h string) (string, error) {
	if h == "" || len(h) > MaxHostLen {
		return "", fmt.Errorf("%w: empty or too long", ErrInvalidHost)
	}
	if strings.IndexByte(h, ':') >= 0 {
		a, err := netip.ParseAddr(h)
		if err != nil || !a.Is6() || a.Zone() != "" || a.String() != h {
			return "", fmt.Errorf("%w: not a canonical IPv6 literal", ErrInvalidHost)
		}
		return h, nil
	}
	if a, err := netip.ParseAddr(h); err == nil {
		if !a.Is4() || a.String() != h {
			return "", fmt.Errorf("%w: not a canonical IPv4 literal", ErrInvalidHost)
		}
		return h, nil
	}
	labels := strings.Split(h, ".")
	for _, l := range labels {
		if len(l) == 0 || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return "", fmt.Errorf("%w: malformed label", ErrInvalidHost)
		}
		for i := 0; i < len(l); i++ {
			c := l[i]
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return "", fmt.Errorf("%w: only lower-case letters, digits and '-' are allowed", ErrInvalidHost)
			}
		}
	}
	last := labels[len(labels)-1]
	if numericLabel(last) {
		return "", fmt.Errorf("%w: numeric last label", ErrInvalidHost)
	}
	return h, nil
}

func numericLabel(l string) bool {
	if strings.HasPrefix(l, "0x") {
		return true
	}
	for i := 0; i < len(l); i++ {
		if l[i] < '0' || l[i] > '9' {
			return false
		}
	}
	return true
}

func invalidPath(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalidPath, fmt.Sprintf(format, args...))
}

// CheckPath validates an escaped URL path as it will be sent. It accepts an absolute path of non-empty segments
// (a trailing "/" is allowed) in which every segment has its one canonical spelling: exactly url.PathEscape of the
// decoded segment. Unreserved characters, "$", "&", "+", "=", ":" and "@" appear literally; everything else is
// escaped with upper-case hex ("!" is "%21", "," is "%2C", " " is "%20"). It refuses:
//
//   - a relative path, empty segments ("//"), and the dot segments "." and ".." (a dot can't be escaped, so "%2E%2E"
//     is refused as non-canonical). Segments that merely start with a dot (".github", ".well-known") are fine;
//   - ";" (path parameters), "\", "?", "#", spaces, controls and non-ASCII bytes;
//   - malformed escapes, and escapes of "/", "\", ";", NUL and other control characters;
//   - any other spelling than the canonical one: escaped unreserved characters ("%70ulls" is "pulls" to the server
//     and unknown to every route here), lower-case hex, literal sub-delimiters that PathEscape escapes;
//   - "%25" followed by two hex digits ("%252e"): an escape that survives one decoding, which only an upstream that
//     decodes twice would read;
//   - escapes that decode to invalid UTF-8.
//
// A segment value v built with url.PathEscape(v) therefore passes whenever v is valid UTF-8 without "/", "\", ";",
// control characters or "%" followed by two hex digits, and is not "." or "..".
func CheckPath(p string) error {
	if p == "" || p[0] != '/' {
		return invalidPath("not absolute")
	}
	if len(p) > MaxPathLen {
		return invalidPath("longer than %d bytes", MaxPathLen)
	}
	segs := strings.Split(p[1:], "/")
	for i, seg := range segs {
		if seg == "" {
			if i == len(segs)-1 {
				continue // trailing slash
			}
			return invalidPath("empty segment")
		}
		dec, err := decodeSegment(seg)
		if err != nil {
			return err
		}
		if dec == "." || dec == ".." {
			return invalidPath("dot segment")
		}
	}
	return nil
}

// decodeSegment checks one escaped path segment and returns it decoded.
func decodeSegment(seg string) (string, error) {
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
	if !utf8.ValidString(out) {
		return "", invalidPath("escapes decode to invalid UTF-8")
	}
	if url.PathEscape(out) != seg {
		return "", invalidPath("not the canonical spelling (url.PathEscape of the decoded segment)")
	}
	for k := 0; k+2 < len(out); k++ {
		if out[k] == '%' && isHex(out[k+1]) && isHex(out[k+2]) {
			return "", invalidPath("escaped '%%' followed by hex digits (double encoding)")
		}
	}
	return out, nil
}

func checkQuery(q string) error {
	if q == "" {
		return invalidURL("empty query")
	}
	for i := 0; i < len(q); i++ {
		c := q[i]
		switch {
		case c == '%':
			if i+2 >= len(q) || !isHex(q[i+1]) || !isHex(q[i+2]) {
				return invalidURL("malformed percent escape in query")
			}
			i += 2
		case isPathChar(c) || c == ';' || c == '/' || c == '?':
		default:
			return invalidURL("byte not allowed in query")
		}
	}
	return nil
}

// isPathChar reports RFC 3986 pchar bytes without "%" and ";".
func isPathChar(c byte) bool {
	if isUnreserved(c) {
		return true
	}
	switch c {
	case '!', '$', '&', '\'', '(', ')', '*', '+', ',', '=', ':', '@':
		return true
	}
	return false
}

func isUnreserved(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
		c == '-' || c == '.' || c == '_' || c == '~'
}

func isHex(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

func unhex(c byte) byte {
	switch {
	case c >= '0' && c <= '9':
		return c - '0'
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10
	default:
		return c - 'A' + 10
	}
}

// PathWithin reports whether path lies inside a fence or prefix entry. An entry ending in "/" is a prefix at that
// boundary ("/repos/" holds "/repos/acme", never "/reposX"); any other entry is exact ("/login/oauth/access_token"
// holds only itself, not ".../access_token/x"). Both arguments must already have passed CheckPath.
func PathWithin(entry, path string) bool {
	if strings.HasSuffix(entry, "/") {
		return strings.HasPrefix(path, entry)
	}
	return path == entry
}
