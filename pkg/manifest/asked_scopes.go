package manifest

import (
	"maps"
	"slices"
	"strings"
)

// AskedScopes returns the entries of listed (an OAuth variant's Scopes) that asked means, or false when it means none.
// Asked may name entries as they are listed, or be a list a person typed, separated by commas or spaces. An entry of
// listed can be a comma-separated set itself (Linear's "read,write"), so a typed list that names no entries one by one
// means the entry that is exactly this set. It never means a wider or a narrower one.
func AskedScopes(listed, asked []string) ([]string, bool) {
	unlisted := func(s string) bool { return !slices.Contains(listed, s) }
	if !slices.ContainsFunc(asked, unlisted) {
		return asked, true
	}
	names := scopeSet(asked)
	if len(names) == 0 {
		return nil, false // only separators: not the same as asking for nothing, which means every scope
	}
	if l := slices.Sorted(maps.Keys(names)); !slices.ContainsFunc(l, unlisted) {
		return l, true
	}
	for _, e := range listed {
		if maps.Equal(scopeSet([]string{e}), names) {
			return []string{e}, true
		}
	}
	return nil, false
}

// ScopeChoices says in words what a sign-in with these scopes can be asked for.
func ScopeChoices(listed []string) string {
	if len(listed) == 0 {
		return "no scopes"
	}
	if slices.ContainsFunc(listed, func(s string) bool { return strings.Contains(s, ",") }) {
		return strings.Join(listed, " or ")
	}
	if len(listed) == 1 {
		return "only " + listed[0]
	}
	return "any of " + strings.Join(listed, ", ")
}
