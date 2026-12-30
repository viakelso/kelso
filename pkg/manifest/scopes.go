package manifest

import (
	"fmt"
	"slices"
	"strings"
)

// scopeSet splits a list of scopes into its names. An entry may hold several: a manifest's comma-separated set for a
// service that takes its scope parameter that way (Linear), or a list as a service answered it.
func scopeSet(list []string) map[string]bool {
	out := map[string]bool{}
	for _, e := range list {
		for f := range strings.FieldsFuncSeq(e, func(r rune) bool { return r == ' ' || r == ',' }) {
			out[f] = true
		}
	}
	return out
}

// HeldBy reports whether a sign-in with these granted scopes can run op: it holds every scope of one of op's
// alternatives. An op that declares none, and a credential whose scopes aren't known (nil, as for a pasted token), pass:
// the service decides. An empty list is a sign-in that was granted none.
func (o Op) HeldBy(granted []string) bool {
	if len(o.Scopes) == 0 || granted == nil {
		return true
	}
	have := scopeSet(granted)
	return slices.ContainsFunc(o.Scopes, func(alt string) bool {
		return !slices.ContainsFunc(strings.Fields(alt), func(s string) bool { return !have[s] })
	})
}

// opScopes lints the ops' scopes against the connector's sign-ins: every alternative is a list of names, some sign-in
// can run the op, and where the sign-ins differ in their scopes every write declares its own, so that an agent isn't
// offered a write the chosen sign-in can't run.
func (l *linter) opScopes() {
	var signIns []map[string]bool
	differ := false
	for _, v := range l.m.Auth.Variants {
		if v.OAuth == nil {
			continue
		}
		set := scopeSet(v.OAuth.Scopes)
		for _, s := range signIns {
			for name := range set {
				differ = differ || !s[name]
			}
			differ = differ || len(s) != len(set)
		}
		signIns = append(signIns, set)
	}
	for i, o := range l.m.Ops {
		p := fmt.Sprintf("ops[%d].scopes", i)
		switch {
		case len(o.Scopes) == 0:
			if differ && o.Kind == KindWrite {
				l.add(p, "op_scopes_missing", "the connector's sign-ins differ in their scopes: name the ones this write needs")
			}
		case slices.ContainsFunc(o.Scopes, func(a string) bool { return strings.TrimSpace(a) == "" || strings.Contains(a, ",") }):
			l.add(p, "op_scopes_invalid", "each entry is one alternative: scope names separated by spaces")
		case len(signIns) > 0 && !slices.ContainsFunc(signIns, func(set map[string]bool) bool {
			return slices.ContainsFunc(o.Scopes, func(a string) bool {
				return !slices.ContainsFunc(strings.Fields(a), func(s string) bool { return !set[s] })
			})
		}):
			l.add(p, "op_scopes_unheld", "no sign-in of the connector asks for these scopes")
		}
	}
}
