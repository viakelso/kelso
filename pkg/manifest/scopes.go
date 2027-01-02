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

// identityScopes are OpenID Connect's scopes (offline_access asks for a refresh token) and the names under which a service
// grants one that was asked for by the short name (Google).
var identityScopes = map[string]string{
	"openid": "openid", "email": "https://www.googleapis.com/auth/userinfo.email", "profile": "https://www.googleapis.com/auth/userinfo.profile",
	"offline_access": "offline_access",
}

// IdentityScope reports whether scope is one of OpenID Connect's, which a service may grant under another name: its absence
// from a list of granted scopes says nothing.
func IdentityScope(scope string) bool { _, ok := identityScopes[scope]; return ok }

// AskedOf keeps the granted scopes that were asked for, also where the service grants an identity scope under its own name. An
// entry of asked may be a comma-separated list. Without anything asked for by name, nil, all of granted was the answer.
func AskedOf(asked, granted []string) []string {
	if asked == nil || granted == nil {
		return slices.Clone(granted)
	}
	names := scopeSet(asked)
	notAsked := func(n string) bool {
		if n == identityScopes["email"] && names["email"] || n == identityScopes["profile"] && names["profile"] {
			return false
		}
		return !names[n]
	}
	out := []string{}
	for _, g := range granted {
		if !slices.ContainsFunc(strings.Split(g, ","), notAsked) {
			out = append(out, g)
		}
	}
	return out
}

// AgreedOf is AskedOf with the scopes that the service granted beyond that, as far as mine says that nobody else's sign-in can
// have brought them. If nothing was asked for by name, that goes for each. Granted scopes that aren't known, nil, stay so.
func AgreedOf(asked, granted []string, mine func(scope string) bool) []string {
	if asked == nil {
		asked = []string{}
	}
	out := AskedOf(asked, granted)
	for _, g := range granted {
		if !slices.Contains(out, g) && mine(g) {
			out = append(out, g)
		}
	}
	return out
}

// OtherScopes stands in a list of granted scopes for those that aren't named (ShownScopes).
const OtherScopes = "others"

// KnowsScope reports whether the manifest names a scope, or every one of a comma-separated list: a sign-in asks for it, an
// op needs it or the identity probe looks for it. A service's own name for an identity scope counts as that scope.
func (m Manifest) KnowsScope(scope string) bool {
	known := func(name string) bool {
		for short, long := range identityScopes {
			if name == long {
				name = short
			}
		}
		if slices.ContainsFunc(m.MCP, func(s MCP) bool { return scopeSet(s.Scopes)[name] }) ||
			m.Account != nil && m.Account.Alt != nil && slices.Contains(m.Account.Alt.WhenScopesLack, name) {
			return true
		}
		return slices.ContainsFunc(m.Auth.Variants, func(v AuthVariant) bool { return v.OAuth != nil && scopeSet(v.OAuth.Scopes)[name] }) ||
			slices.ContainsFunc(m.Ops, func(o Op) bool { return scopeSet(o.Scopes)[name] })
	}
	names := strings.Split(scope, ",")
	return !slices.ContainsFunc(names, func(n string) bool { return !known(n) })
}

// ShownScopes is what is stored and shown of the scopes that a service said it granted: those the manifest names, and
// OtherScopes if there were more. A service can write anything there, also the token it was sent. nil, not known, stays nil.
func (m Manifest) ShownScopes(granted []string) []string { return ScopesWithin(granted, m.KnowsScope) }

// ScopesWithin keeps the scopes that show allows, with OtherScopes at the end for the rest.
func ScopesWithin(granted []string, show func(string) bool) []string {
	if granted == nil {
		return nil
	}
	out := slices.DeleteFunc(slices.Clone(granted), func(s string) bool { return s == OtherScopes || !show(s) })
	if len(out) < len(granted) {
		out = append(out, OtherScopes)
	}
	return out
}

// Granted gives the scopes of a token answer the names that Scopes has, where the service answers them under ScopePrefix or
// in other case. Any other scope keeps the name the service gave it: it may be of another API.
func (o OAuth) Granted(answered []string) []string {
	if o.ScopePrefix == "" || answered == nil {
		return answered
	}
	out := make([]string, 0, len(answered))
	for _, a := range answered {
		name := a
		if n := len(o.ScopePrefix); len(a) > n && strings.EqualFold(a[:n], o.ScopePrefix) {
			name = a[n:]
		}
		if i := slices.IndexFunc(o.Scopes, func(s string) bool { return strings.EqualFold(s, name) }); i >= 0 {
			a = o.Scopes[i]
		}
		if !slices.Contains(out, a) {
			out = append(out, a)
		}
	}
	return out
}
