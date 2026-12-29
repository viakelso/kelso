package manifest

import "bytes"

// PastedVariant returns the auth variant a pasted token (a token or API key set without OAuth) is injected with: the
// first variant other than oauth2 that can carry it. A stored token doesn't record a variant, so a connector with
// several token variants (Jira: a Cloud "email:token" with basic auth, a Data Center personal access token as a
// bearer token) is told apart by the token itself: a basic variant carries only "user-id:password" (RFC 7617), so a
// token without a colon goes to the next variant. False when no variant can carry it; a connector with only oauth2
// variants injects a pasted token as its access token, which is the caller's choice (the broker's).
//
// Lint (auth_variant_unreachable) refuses a token variant this never picks.
func PastedVariant(m Manifest, token []byte) (AuthVariant, bool) {
	for _, v := range m.Auth.Variants {
		if v.Kind != AuthOAuth2 && carries(v, token) {
			return v, true
		}
	}
	return AuthVariant{}, false
}

// carries reports whether a variant can carry the token by its shape alone.
func carries(v AuthVariant, token []byte) bool {
	if v.Kind == AuthBasic {
		return bytes.IndexByte(token, ':') >= 0
	}
	return true
}

// unreachableTokenVariants returns the indexes of the token variants PastedVariant never picks: after the first
// token variant only the first one that isn't basic can be picked (for a token without a colon), when the first is
// basic.
func unreachableTokenVariants(m Manifest) []int {
	var out []int
	first, nonBasic := -1, -1
	for i, v := range m.Auth.Variants {
		switch {
		case v.Kind == AuthOAuth2:
		case first < 0:
			first = i
			if v.Kind != AuthBasic {
				nonBasic = i
			}
		case nonBasic < 0 && v.Kind != AuthBasic:
			nonBasic = i
		default:
			out = append(out, i)
		}
	}
	return out
}
