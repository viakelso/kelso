package pipeline

import (
	"bytes"
	"context"
	"encoding/json"
	"slices"
	"sort"
	"strconv"
	"strings"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/screen/detectors"
)

// KelsoSecretPrefixes are the prefixes of kelso's own bearer secrets: refresh tokens, personal access tokens, broker
// join tokens and the tokens that open an agent's browser. Its access tokens are JWTs and have none (detectors.HasKelsoJWT).
var KelsoSecretPrefixes = []string{"kelso_rt_", "kelso_pat_", "kelso_join_", "kelso_cdp_"}

// SecretCheck is an outbound check (step 4; 24 What is and isn't a boundary): it refuses a call whose input carries one
// of kelso's own secrets, whatever the op and wherever the value came from, so kelso is never the one-command path for
// sending its own tokens to a service. A value carries a secret when a kelso prefix appears in it followed by a token
// character (a letter or digit): a token alone, or pasted inside a longer text such as a comment body. Text that only
// names the format ("kelso_rt_<secret>") passes. An access token is known by its issuer, this gateway; another issuer's
// JWT passes. Generic formats (whsec_ webhook secrets, PEM private keys) are
// deliberately not refused: ops that set CI or deploy secrets carry them legitimately.
type SecretCheck struct {
	// Issuer is the gateway's own; where it isn't set every access token (typ at+jwt) counts as kelso's.
	Issuer string
	// Next runs after this check when set (the other outbound checks).
	Next OutboundChecker
}

var _ OutboundChecker = SecretCheck{}

// CheckOutbound refuses with invalid_input naming the member that carries the secret, never its value.
func (c SecretCheck) CheckOutbound(ctx context.Context, d core.Descriptor, input json.RawMessage) error {
	if mayCarrySecret(input) {
		dec := json.NewDecoder(bytes.NewReader(input))
		dec.UseNumber()
		var v any
		if err := dec.Decode(&v); err != nil {
			return kelso.New(problem.InvalidInput, "input")
		}
		if steps, ok := findSecret(v, c.Issuer); ok {
			slices.Reverse(steps)
			if isRaw(d.Tier) && len(steps) > 0 && steps[0] == ".body" {
				steps = steps[:1] // the member names in a raw body are the caller's content
			}
			return kelso.New(problem.InvalidInput, "input"+strings.Join(steps, "")+" carries a kelso token; kelso never sends its own secrets")
		}
	}
	if c.Next != nil {
		return c.Next.CheckOutbound(ctx, d, input)
	}
	return nil
}

// mayCarrySecret is a quick test on the raw input: a secret's prefix and a JWT's second part are plain ASCII, but JSON may
// escape any character, so an input with a backslash escape is always walked.
func mayCarrySecret(input []byte) bool {
	if bytes.Contains(input, []byte(`\u`)) || bytes.Contains(input, []byte(".eyJ")) {
		return true
	}
	for _, p := range KelsoSecretPrefixes {
		if bytes.Contains(input, []byte(p)) {
			return true
		}
	}
	return false
}

// findSecret walks a decoded JSON value, keys included, and returns the way to the first string carrying a secret, the
// innermost step first. The way is put together only once something was found: a path for each value would cost the depth
// of the input times its length.
func findSecret(v any, issuer string) ([]string, bool) {
	switch x := v.(type) {
	case string:
		return nil, CarriesSecret(x, issuer)
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			// The path names the member, never the secret: a key that carries one is not echoed.
			if CarriesSecret(k, issuer) {
				return []string{".<member>"}, true
			}
			if steps, ok := findSecret(x[k], issuer); ok {
				if len(k) > 64 || strings.ContainsAny(k, "\x00\n\r") {
					k = "<member>"
				}
				return append(steps, "."+k), true
			}
		}
	case []any:
		for i, c := range x {
			if steps, ok := findSecret(c, issuer); ok {
				return append(steps, "["+strconv.Itoa(i)+"]"), true
			}
		}
	}
	return nil, false
}

// CarriesSecret reports whether s holds a kelso prefix followed by a letter or digit, or an access token of the gateway
// with this issuer.
func CarriesSecret(s, issuer string) bool {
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
	return detectors.HasKelsoJWT(s, issuer)
}

func isTokenChar(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}
