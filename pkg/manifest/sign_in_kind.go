package manifest

import (
	"maps"
	"slices"
	"strings"
)

// OnlyReads reports whether the sign-in with the variant id is one only to read. The id says so, and never changes its meaning.
func OnlyReads(variant string) bool { return strings.HasSuffix(variant, "_read") }

// SignInKind returns the id of the OAuth variant whose scopes are exactly these, or "" when none has them or several do.
// It names the kind of a sign-in that nobody recorded. The identity scopes don't count (IdentityScope).
func (m Manifest) SignInKind(scopes []string) string {
	if scopes == nil {
		return ""
	}
	own := func(l []string) map[string]bool {
		set := scopeSet(l)
		maps.DeleteFunc(set, func(s string, _ bool) bool {
			if IdentityScope(s) {
				return true
			}
			for _, long := range identityScopes {
				if s == long {
					return true
				}
			}
			return false
		})
		return set
	}
	want, id := own(scopes), ""
	for _, v := range m.Auth.Variants {
		if v.OAuth == nil || !maps.Equal(own(v.OAuth.Scopes), want) {
			continue
		}
		if id != "" {
			return ""
		}
		id = v.ID
	}
	return id
}

// OAuthKinds returns the ids of the manifest's OAuth variants, in its order.
func (m Manifest) OAuthKinds() []string {
	var ids []string
	for _, v := range m.Auth.Variants {
		if v.OAuth != nil {
			ids = append(ids, v.ID)
		}
	}
	return ids
}

// RequestedScopes is what a sign-in asks for of a list of scope entries: each once, sorted, without those that another
// entry covers. A manifest entry may be a comma-separated scope set for a service that takes its scope parameter
// comma-separated (Linear: "read" and "read,write"); entries are joined with spaces, so asking for both would send
// "read read,write", which such a service reads as the scopes "read read" and "write". An entry covers another when it
// has more comma-separated scopes and every one of the other's is among them.
func RequestedScopes(entries []string) []string {
	entries = slices.Compact(slices.Sorted(slices.Values(entries)))
	covers := func(a, b string) bool {
		pa, pb := strings.Split(a, ","), strings.Split(b, ",")
		return len(pa) > len(pb) && !slices.ContainsFunc(pb, func(x string) bool { return !slices.Contains(pa, x) })
	}
	return slices.DeleteFunc(slices.Clone(entries), func(b string) bool {
		return slices.ContainsFunc(entries, func(a string) bool { return covers(a, b) })
	})
}
