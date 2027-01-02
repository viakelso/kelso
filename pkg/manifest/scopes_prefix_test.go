package manifest

import (
	"slices"
	"testing"
)

// Microsoft grants Mail.Read as https://graph.microsoft.com/mail.read. Without the prefix taken off, no operation would
// count as allowed by the sign-in. A scope of another API of Microsoft's keeps its name, so it never passes for one of Graph's.
func TestGrantedScopesUnderTheServicesPrefix(t *testing.T) {
	graph := OAuth{Scopes: []string{"Mail.Read", "User.Read", "offline_access"}, ScopePrefix: "https://graph.microsoft.com/"}
	for _, tc := range []struct {
		o             OAuth
		granted, want []string
	}{
		{graph, []string{"https://graph.microsoft.com/mail.read", "https://graph.microsoft.com/User.Read"}, []string{"Mail.Read", "User.Read"}},
		{graph, []string{"HTTPS://Graph.Microsoft.com/Mail.Read", "mail.read", "profile"}, []string{"Mail.Read", "profile"}},
		{graph, []string{"https://graph.microsoft.com/Mail.ReadWrite"}, []string{"https://graph.microsoft.com/Mail.ReadWrite"}},
		{graph, []string{"https://outlook.office.com/Mail.Read"}, []string{"https://outlook.office.com/Mail.Read"}},
		{graph, []string{}, []string{}},
		{graph, nil, nil},
		{OAuth{Scopes: []string{"Read"}}, []string{"read", "https://graph.microsoft.com/Read"}, []string{"read", "https://graph.microsoft.com/Read"}},
	} {
		if got := tc.o.Granted(tc.granted); !slices.Equal(got, tc.want) || (got == nil) != (tc.want == nil) {
			t.Errorf("%q granted: %q, want %q", tc.granted, got, tc.want)
		}
	}
}

// A service need not list offline_access among the granted scopes: whether it was granted shows in the refresh token.
func TestOfflineAccessIsNoMissingScope(t *testing.T) {
	if !IdentityScope("offline_access") || IdentityScope("Mail.Read") {
		t.Error("only what a service may leave out of its answer counts as such")
	}
}

func TestScopePrefixLint(t *testing.T) {
	for prefix, ok := range map[string]bool{"": true, "https://graph.microsoft.com/": true, "https://graph.microsoft.com": false,
		"http://graph.microsoft.com/": false, "graph/": false, "https://graph.microsoft.com/ ": false} {
		l := &linter{}
		l.oauthToken("auth.variants[0].oauth", &OAuth{ScopePrefix: prefix})
		if got := slices.ContainsFunc(l.fs, func(f Finding) bool { return f.Code == "oauth_scope_prefix" }); got == ok {
			t.Errorf("%q: refused %v", prefix, got)
		}
	}
}
