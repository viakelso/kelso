package grant

import (
	"cmp"
	"crypto/sha256"
	"errors"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"viakelso.com/kelso/pkg/grant/dcbor"
	"viakelso.com/kelso/pkg/grant/jcs"
)

// ErrForbiddenHeader is returned by RequestHash for a header the broker never forwards: credentials (Authorization,
// Cookie, Proxy-*), hop-by-hop headers and Host. Their presence is a refusal, not something to strip (06 Request
// hash).
var ErrForbiddenHeader = errors.New("grant: forbidden request header")

// ErrorCode returns a stable, language-neutral code for a hashing error (used in api/testvectors): "forbidden_header",
// "invalid_request", "invalid_json" or "invalid_input".
func ErrorCode(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, ErrForbiddenHeader):
		return "forbidden_header"
	case errors.Is(err, ErrInvalidRequest):
		return "invalid_request"
	}
	var je *jcs.Error
	if errors.As(err, &je) || errors.Is(err, jcs.ErrTooLarge) {
		return "invalid_json"
	}
	return "invalid_input"
}

// ErrInvalidRequest is returned by RequestHash and NormalizeURL for a request that can't be hashed unambiguously.
var ErrInvalidRequest = errors.New("grant: invalid request for hashing")

var hopByHop = []string{"connection", "keep-alive", "te", "trailer", "transfer-encoding", "upgrade", "host",
	"authorization", "cookie"}

// ForbiddenHeader reports whether a request header name (any case) may not appear in a hashed request.
func ForbiddenHeader(name string) bool {
	n := strings.ToLower(name)
	return slices.Contains(hopByHop, n) || strings.HasPrefix(n, "proxy-")
}

// NormalizeURL returns the URL form the request hash covers and the broker sends:
// scheme://host[:port]/path?query, scheme and host lower case, the default port removed, no fragment, the path
// and query exactly as escaped in raw. Only absolute http and https URLs without userinfo are accepted; hosts must
// be ASCII without a zone id or trailing dot, and the path and query must be printable ASCII (percent-encoded).
// NormalizeURL(NormalizeURL(x)) == NormalizeURL(x).
func NormalizeURL(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Opaque != "" || u.User != nil || u.Host == "" {
		return "", ErrInvalidRequest
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && scheme != "http" {
		return "", ErrInvalidRequest
	}
	host := u.Hostname()
	// No empty host, no zone id (%), no trailing dot (a.com. would be a different fence entry than a.com).
	if host == "" || strings.ContainsAny(host, "%") || strings.HasSuffix(host, ".") {
		return "", ErrInvalidRequest
	}
	for i := range len(host) {
		if host[i] >= 0x80 {
			return "", ErrInvalidRequest // IDNs must arrive as punycode
		}
	}
	host = strings.ToLower(host)
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if p := u.Port(); p != "" {
		n, err := strconv.ParseUint(p, 10, 16)
		if err != nil || n == 0 || strconv.FormatUint(n, 10) != p {
			return "", ErrInvalidRequest
		}
		if isDefault := (scheme == "https" && n == 443) || (scheme == "http" && n == 80); !isDefault {
			host = net.JoinHostPort(strings.Trim(host, "[]"), p)
		}
	}
	u.Fragment, u.RawFragment = "", ""
	target := u.RequestURI()
	// The request target must be sent as is: no raw non-ASCII, spaces or control bytes that an HTTP stack would
	// re-encode on the wire.
	for i := range len(target) {
		if c := target[i]; c <= ' ' || c >= 0x7f {
			return "", ErrInvalidRequest
		}
	}
	return scheme + "://" + host + target, nil
}

func validToken(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if c <= ' ' || c >= 0x7f || strings.IndexByte(`"(),/:;<=>?@[\]{}`, c) >= 0 {
			return false
		}
	}
	return true
}

func validValue(s string) bool {
	for i := range len(s) {
		if c := s[i]; c == '\r' || c == '\n' || c == 0 {
			return false
		}
	}
	return true
}

// RequestHash computes rh (06 Request hash) over the request as sent, before credential injection:
//
//	rh = SHA-256(dCBOR(["kelso-req-v1", method, url, [* [name, value]], SHA-256(body)]))
//
// method must already be upper case; url is normalised by NormalizeURL; header names are lower-cased and pairs
// sorted by name, then value. A forbidden header (ForbiddenHeader) is an error.
func RequestHash(method, rawURL string, header http.Header, body []byte) ([]byte, error) {
	bh := sha256.Sum256(body)
	return requestHash(method, rawURL, header, bh[:])
}

// requestHash is RequestHash over a body digest: SHA-256(body) for every request, the upload digest
// (UploadDigest) for an upload step.
func requestHash(method, rawURL string, header http.Header, bodyDigest []byte) ([]byte, error) {
	if !validToken(method) || strings.ToUpper(method) != method {
		return nil, ErrInvalidRequest
	}
	u, err := NormalizeURL(rawURL)
	if err != nil {
		return nil, err
	}
	pairs := make([][2]string, 0, len(header))
	for name, values := range header {
		if !validToken(name) {
			return nil, ErrInvalidRequest
		}
		if ForbiddenHeader(name) {
			return nil, ErrForbiddenHeader
		}
		n := strings.ToLower(name)
		for _, v := range values {
			if !validValue(v) {
				return nil, ErrInvalidRequest
			}
			pairs = append(pairs, [2]string{n, v})
		}
	}
	slices.SortFunc(pairs, func(a, b [2]string) int {
		return cmp.Or(strings.Compare(a[0], b[0]), strings.Compare(a[1], b[1]))
	})
	enc, err := dcbor.Marshal([]any{RequestHashTag, method, u, pairs, bodyDigest})
	if err != nil {
		return nil, err
	}
	h := sha256.Sum256(enc)
	return h[:], nil
}

// MailRequestHash computes the rh of a mail action (ADR-0060) over the verb, its argument object and its body:
//
//	rh = SHA-256(dCBOR(["kelso-mail-v1", verb, JCS(args), SHA-256(body)]))
//
// args is the verb's argument object as JSON; JCS refuses ambiguous JSON (duplicate keys, lone surrogates). body is
// the APPEND literal or the SMTP DATA bytes, empty for every other verb. pkg/mailwire validates verb and args.
func MailRequestHash(verb string, args, body []byte) ([]byte, error) {
	if verb == "" {
		return nil, ErrInvalidRequest
	}
	canon, err := jcs.Canonicalize(args)
	if err != nil {
		return nil, err
	}
	bh := sha256.Sum256(body)
	enc, err := dcbor.Marshal([]any{MailHashTag, verb, canon, bh[:]})
	if err != nil {
		return nil, err
	}
	h := sha256.Sum256(enc)
	return h[:], nil
}

// DescriptorHash computes dh (06 Descriptor hash), the identity of an op call independent of its HTTP requests:
//
//	dh = SHA-256(dCBOR(["kelso-op-v1", workspace, connection, op_id_at_version, JCS(input)]))
//
// input is the op input as JSON; it is canonicalised with package jcs, which refuses ambiguous JSON.
func DescriptorHash(workspace, connection, opAtVersion string, input []byte) ([]byte, error) {
	if workspace == "" || connection == "" || !strings.Contains(opAtVersion, "@") {
		return nil, errors.New("grant: descriptor hash needs workspace, connection and op@version")
	}
	canon, err := jcs.Canonicalize(input)
	if err != nil {
		return nil, err
	}
	enc, err := dcbor.Marshal([]any{DescriptorHashTag, workspace, connection, opAtVersion, canon})
	if err != nil {
		return nil, err
	}
	h := sha256.Sum256(enc)
	return h[:], nil
}

// ChainHash computes chain.h: SHA-256 over dCBOR of the list of all chain ids, root first.
func ChainHash(ids ...string) ([]byte, error) {
	if len(ids) == 0 || slices.Contains(ids, "") {
		return nil, errors.New("grant: chain needs at least one non-empty id")
	}
	enc, err := dcbor.Marshal(ids)
	if err != nil {
		return nil, err
	}
	h := sha256.Sum256(enc)
	return h[:], nil
}

// TrustBundleHash is the SHA-256 of an encoded trust bundle, carried in the join token.
func TrustBundleHash(encoded []byte) []byte {
	h := sha256.Sum256(encoded)
	return h[:]
}

// JSONHash returns SHA-256(JCS(value)) of a JSON value: the bh values of an approval statement and the mcp ah.
func JSONHash(value []byte) ([]byte, error) {
	canon, err := jcs.Canonicalize(value)
	if err != nil {
		return nil, err
	}
	h := sha256.Sum256(canon)
	return h[:], nil
}
