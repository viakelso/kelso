package pipeline

import (
	"bytes"
	"context"
	"encoding/json"
	"sort"
	"strconv"
	"strings"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
)

// KelsoSecretPrefixes are the prefixes of kelso's own bearer secrets: refresh tokens, personal access tokens and
// broker join tokens.
var KelsoSecretPrefixes = []string{"kelso_rt_", "kelso_pat_", "kelso_join_"}

// SecretCheck is an outbound check (step 4; 24 What is and isn't a boundary): it refuses a call whose input carries one
// of kelso's own secrets, whatever the op and wherever the value came from, so kelso is never the one-command path for
// sending its own tokens to a service. A value carries a secret when a kelso prefix appears in it followed by a token
// character (a letter or digit): a token alone, or pasted inside a longer text such as a comment body. Text that only
// names the format ("kelso_rt_<secret>") passes. Generic formats (whsec_ webhook secrets, PEM private keys) are
// deliberately not refused: ops that set CI or deploy secrets carry them legitimately.
type SecretCheck struct {
	// Next runs after this check when set (the other outbound checks).
	Next OutboundChecker
}

var _ OutboundChecker = SecretCheck{}

// CheckOutbound refuses with invalid_input naming the member that carries the secret, never its value.
func (c SecretCheck) CheckOutbound(ctx context.Context, d core.Descriptor, input json.RawMessage) error {
	if hasPrefixBytes(input) {
		dec := json.NewDecoder(bytes.NewReader(input))
		dec.UseNumber()
		var v any
		if err := dec.Decode(&v); err != nil {
			return kelso.New(problem.InvalidInput, "input")
		}
		if path, ok := findSecret(v, "input"); ok {
			return kelso.New(problem.InvalidInput, path+" carries a kelso token; kelso never sends its own secrets")
		}
	}
	if c.Next != nil {
		return c.Next.CheckOutbound(ctx, d, input)
	}
	return nil
}

// hasPrefixBytes is a quick test on the raw input: a secret's prefix is plain ASCII, but JSON may escape any
// character, so an input with a backslash escape is always walked.
func hasPrefixBytes(input []byte) bool {
	if bytes.Contains(input, []byte(`\u`)) {
		return true
	}
	for _, p := range KelsoSecretPrefixes {
		if bytes.Contains(input, []byte(p)) {
			return true
		}
	}
	return false
}

// findSecret walks a decoded JSON value, keys included, and returns the path of the first string carrying a secret.
func findSecret(v any, path string) (string, bool) {
	switch x := v.(type) {
	case string:
		return path, CarriesSecret(x)
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			c := x[k]
			p := path + "." + k
			if CarriesSecret(k) {
				// The path names the member, never the secret: a key that carries one is not echoed.
				return path + ".<member>", true
			}
			if len(k) > 64 || strings.ContainsAny(k, "\x00\n\r") {
				p = path + ".<member>"
			}
			if q, ok := findSecret(c, p); ok {
				return q, true
			}
		}
	case []any:
		for i, c := range x {
			if q, ok := findSecret(c, path+"["+strconv.Itoa(i)+"]"); ok {
				return q, true
			}
		}
	}
	return "", false
}

// CarriesSecret reports whether s holds a kelso prefix followed by a letter or digit.
func CarriesSecret(s string) bool {
	for _, p := range KelsoSecretPrefixes {
		rest := s
		for {
			i := strings.Index(rest, p)
			if i < 0 {
				break
			}
			rest = rest[i+len(p):]
			if rest != "" && isTokenChar(rest[0]) {
				return true
			}
		}
	}
	return false
}

func isTokenChar(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}
