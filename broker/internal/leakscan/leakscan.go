// Package leakscan is step 12's leak scan (06 Outbound, Leak scan): before a response leaves the broker, every
// secret value of the call's connection (the credential injected into the request, every other slot's values, a
// live socket ticket; outbound.Outbound) is replaced with Redacted wherever it appears in the response headers
// or body, in each encoding a service might echo it in:
//
//   - raw;
//   - base64 and base64url, padded and unpadded, at every byte alignment: a secret embedded in a longer base64 value
//     (a Basic header, a JWT, a signed blob) is encoded differently depending on its offset modulo 3, so the scan
//     also looks for the stable middle of the encoding at offsets 1 and 2;
//   - hex, lower and upper case;
//   - URL-encoded: query escaping, path escaping, and every byte percent-encoded, each with upper- and lower-case
//     hex digits;
//   - JSON string escaping (with and without HTML escaping, and with "/" written as "\/").
//
// The scan is a byte-level search, so it works on any body (JSON, HTML, text) without parsing it, and it can't be
// bypassed by a malformed document. A decoded body is required: compressed bodies are decoded (or refused) before
// the scan (verify.decodeBody).
//
// Secrets shorter than MinSecretLen are not scanned: replacing a few common bytes everywhere would destroy the
// response and protects nothing (such a value is not a credential the broker injects). Every form shorter than
// MinSecretLen is skipped for the same reason.
package leakscan

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strings"
)

// Redacted replaces every found form of a secret.
const Redacted = "‹redacted›"

// MinSecretLen is the shortest secret (and the shortest encoded form) the scan looks for.
const MinSecretLen = 8

// MaxSecrets is the most secret values one scan is expected to look for: every secret value of the call's
// connection (the injected credential, a refreshed one, every other slot's values, a live socket ticket) is a few in
// real use. It is no cut-off: Scan looks for every secret it is given (failing closed), and the outbound logs a
// warning when a connection has more.
const MaxSecrets = 64

// Scanner implements verify.Scanner. The zero value is ready to use and safe for concurrent use.
type Scanner struct{}

// Scan replaces every form of every secret in the header names and values and in the body, and returns the new
// header, the new body and the number of replacements. It does not modify its arguments. A nil header stays nil.
func (Scanner) Scan(secrets [][]byte, h http.Header, body []byte) (http.Header, []byte, int) {
	forms := allForms(secrets)
	n := 0
	var out http.Header
	if h != nil {
		out = make(http.Header, len(h))
		for k, vs := range h {
			nk, c := replace([]byte(k), forms)
			n += c
			for _, v := range vs {
				nv, c := replace([]byte(v), forms)
				n += c
				out[string(nk)] = append(out[string(nk)], string(nv))
			}
		}
	}
	var nb []byte
	if body != nil {
		var c int
		nb, c = replace(body, forms)
		n += c
	}
	return out, nb, n
}

// allForms returns the distinct forms of all secrets, longest first, so a longer form (a padded base64) is replaced
// before a shorter one it contains.
func allForms(secrets [][]byte) [][]byte {
	seen := map[string]bool{}
	var out [][]byte
	for _, s := range secrets {
		for _, f := range Forms(s) {
			if !seen[string(f)] {
				seen[string(f)] = true
				out = append(out, f)
			}
		}
	}
	slices.SortStableFunc(out, func(a, b []byte) int { return len(b) - len(a) })
	return out
}

// replace replaces every form in b, longest first, and counts the replacements. It returns b itself when nothing
// matched.
func replace(b []byte, forms [][]byte) ([]byte, int) {
	n := 0
	for _, f := range forms {
		c := bytes.Count(b, f)
		if c == 0 {
			continue
		}
		n += c
		b = bytes.ReplaceAll(b, f, []byte(Redacted))
	}
	return b, n
}

// Forms returns every encoded form of secret the scan looks for (see the package comment), each at least
// MinSecretLen bytes long, without duplicates. A secret shorter than MinSecretLen has no forms.
func Forms(secret []byte) [][]byte {
	if len(secret) < MinSecretLen {
		return nil
	}
	s := string(secret)
	cands := []string{s}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.URLEncoding} {
		full := enc.EncodeToString(secret)
		cands = append(cands, full, strings.TrimRight(full, "="))
		for k := 1; k <= 2; k++ {
			cands = append(cands, base64Core(enc, secret, k))
		}
		cands = append(cands, base64Core(enc, secret, 0))
	}
	h := hex.EncodeToString(secret)
	cands = append(cands, h, strings.ToUpper(h))
	for _, e := range []string{url.QueryEscape(s), url.PathEscape(s), percentAll(secret)} {
		cands = append(cands, e, lowerEscapes(e))
	}
	if j, err := json.Marshal(s); err == nil {
		js := string(j[1 : len(j)-1])
		cands = append(cands, js, strings.ReplaceAll(js, "/", `\/`))
		var b bytes.Buffer
		enc := json.NewEncoder(&b)
		enc.SetEscapeHTML(false)
		if enc.Encode(s) == nil {
			raw := strings.TrimSuffix(b.String(), "\n")
			cands = append(cands, raw[1:len(raw)-1])
		}
	}
	seen := map[string]bool{}
	var out [][]byte
	for _, c := range cands {
		if len(c) < MinSecretLen || seen[c] {
			continue
		}
		seen[c] = true
		out = append(out, []byte(c))
	}
	return out
}

// base64Core returns the part of the base64 encoding of secret that is the same wherever the secret starts at
// offset k (mod 3) inside a longer encoded value: the characters that depend only on the secret's bits, without
// the leading characters that also cover bytes before it and the trailing ones that cover bytes after it.
func base64Core(enc *base64.Encoding, secret []byte, k int) string {
	buf := make([]byte, k+len(secret))
	copy(buf[k:], secret)
	e := enc.WithPadding(base64.NoPadding).EncodeToString(buf)
	first := (8*k + 5) / 6            // characters touching a prefix byte
	last := 8 * (k + len(secret)) / 6 // characters wholly inside the buffer
	if first >= last || last > len(e) {
		return ""
	}
	return e[first:last]
}

// percentAll percent-encodes every byte with upper-case hex digits.
func percentAll(b []byte) string {
	const digits = "0123456789ABCDEF"
	var sb strings.Builder
	sb.Grow(3 * len(b))
	for _, c := range b {
		sb.WriteByte('%')
		sb.WriteByte(digits[c>>4])
		sb.WriteByte(digits[c&15])
	}
	return sb.String()
}

// lowerEscapes lower-cases the hex digits of every percent escape.
func lowerEscapes(s string) string {
	b := []byte(s)
	for i := 0; i+2 < len(b); i++ {
		if b[i] == '%' {
			b[i+1] = lowerHex(b[i+1])
			b[i+2] = lowerHex(b[i+2])
			i += 2
		}
	}
	return string(b)
}

func lowerHex(c byte) byte {
	if c >= 'A' && c <= 'F' {
		return c + 'a' - 'A'
	}
	return c
}

// TrimPartial returns body less its longest tail that is the start of a form of a secret (a proper prefix: a whole
// form is Scan's). A body cut short at a size cap (a fan-out's listing read in part) can end inside a secret, which
// Scan, matching whole forms, would leave; trimming before the scan leaves no part of one. The tail is the
// unfinished end of a cut answer, so it is no loss. It returns a subslice of body.
func TrimPartial(secrets [][]byte, body []byte) []byte {
	cut := 0
	for _, f := range allForms(secrets) {
		for k := min(len(f)-1, len(body)); k > cut; k-- {
			if bytes.HasSuffix(body, f[:k]) {
				cut = k
				break
			}
		}
	}
	return body[:len(body)-cut]
}
