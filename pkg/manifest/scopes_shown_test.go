package manifest

import (
	"slices"
	"testing"
)

func TestShownScopes(t *testing.T) {
	m := Manifest{Auth: Auth{Variants: []AuthVariant{{Kind: AuthOAuth2, OAuth: &OAuth{Scopes: []string{"read,write", "repo"}}}}},
		MCP: MCPServers{{Scopes: []string{"mcp:tools"}}}, Ops: []Op{{Scopes: []string{"admin audit"}}},
		Account: &Account{Alt: &AltProbe{WhenScopesLack: []string{"profile:read"}}}}
	for name, tc := range map[string]struct{ in, want []string }{
		"unknown stays unknown":  {nil, nil},
		"none stays none":        {[]string{}, []string{}},
		"every place of a name":  {[]string{"repo", "write", "mcp:tools", "audit", "profile:read"}, []string{"repo", "write", "mcp:tools", "audit", "profile:read"}},
		"a list in one entry":    {[]string{"read,write"}, []string{"read,write"}},
		"others are named once":  {[]string{"x", "repo", "y"}, []string{"repo", OtherScopes}},
		"only others":            {[]string{"x"}, []string{OtherScopes}},
		"shown twice":            {[]string{"repo", OtherScopes}, []string{"repo", OtherScopes}},
		"a list with an unknown": {[]string{"read,x"}, []string{OtherScopes}},
	} {
		got := m.ShownScopes(tc.in)
		if !slices.Equal(got, tc.want) || (got == nil) != (tc.want == nil) {
			t.Errorf("%s: %#v, want %#v", name, got, tc.want)
		}
	}
}

func TestScopesUnderTheServicesOwnNames(t *testing.T) {
	const email, profile = "https://www.googleapis.com/auth/userinfo.email", "https://www.googleapis.com/auth/userinfo.profile"
	asks := func(scopes ...string) Manifest {
		return Manifest{Auth: Auth{Variants: []AuthVariant{{Kind: AuthOAuth2, OAuth: &OAuth{Scopes: scopes}}}}}
	}
	if got := asks("openid", "email").ShownScopes([]string{email, "openid"}); !slices.Equal(got, []string{email, "openid"}) {
		t.Errorf("exactly what was asked: %q", got)
	}
	if got := asks("openid", "email").ShownScopes([]string{email, profile}); !slices.Equal(got, []string{email, OtherScopes}) {
		t.Errorf("more than was asked: %q", got)
	}
	if got := asks("repo").ShownScopes([]string{email}); !slices.Equal(got, []string{OtherScopes}) {
		t.Errorf("a connector that doesn't ask for it: %q", got)
	}
}
