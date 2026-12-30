package manifest

import (
	"slices"
	"testing"
)

func TestOAuthTokenLint(t *testing.T) {
	for _, tc := range []struct {
		param, at string
		ok        bool
	}{
		{"", "", true}, {"scope", "", true}, {"user_scope", "/authed_user", true},
		{"user_scope", "", false}, {"", "/authed_user", false}, {"scope", "/authed_user", false},
		{"bot_scope", "", false}, {"user_scope", "/authed_user/access_token", false}, {"", "/x", false},
	} {
		l := &linter{}
		l.oauthToken("auth.variants[0].oauth", &OAuth{ScopeParam: tc.param, TokenAt: tc.at})
		var got []string
		for _, f := range l.fs {
			got = append(got, f.Code)
		}
		bad := slices.Contains(got, "oauth_scope_param") || slices.Contains(got, "oauth_token_at")
		if bad == tc.ok {
			t.Errorf("scope_param %q token_at %q: %v", tc.param, tc.at, got)
		}
	}
}

// Only a variant that says its service has no scopes may leave them out, so a forgotten list is still a finding.
func TestOAuthNoScopesLint(t *testing.T) {
	for _, tc := range []struct {
		param  string
		scopes []string
		body   string
		params map[string]string
		want   []string
	}{
		{ScopeParamNone, nil, TokenBodyJSON, map[string]string{"owner": "user"}, nil},
		{"", []string{"read"}, TokenBodyForm, nil, nil},
		{"", nil, "", nil, []string{"oauth_scopes"}},
		{ScopeParamNone, []string{"read"}, "", nil, []string{"oauth_scopes"}},
		{ScopeParamNone, nil, "xml", nil, []string{"oauth_token_body"}},
		{ScopeParamNone, nil, "", map[string]string{"owner": "workspace"}, []string{"oauth_authorize_params"}},
	} {
		l := &linter{m: Manifest{Fence: map[string][]string{"oauth": {"https://a.example/token"}}}}
		l.oauth("oauth", &OAuth{AuthorizeURL: "https://a.example/authorize", TokenURL: "https://a.example/token",
			ClientAuth: "basic", PKCE: "S256", Scopes: tc.scopes, ScopeParam: tc.param, TokenBody: tc.body, AuthorizeParams: tc.params})
		var got []string
		for _, f := range l.fs {
			got = append(got, f.Code)
		}
		if !slices.Equal(got, tc.want) {
			t.Errorf("%+v: %v, want %v", tc, got, tc.want)
		}
	}
}

// A sign-in at one host of a connector whose fence takes the host from config: its token URL must be the exact entry
// for a well-known host, or no connection could ever use it.
func TestOAuthTokenURLAtAWellKnownHost(t *testing.T) {
	m := Manifest{Config: []ConfigField{{Name: "host", WellKnown: []string{"*.git.example", "git.example"}}},
		Fence: map[string][]string{"default": {"https://{config.host}/api/"}, "oauth": {"https://{config.host}/oauth/token"}}}
	for u, want := range map[string]bool{
		"https://git.example/oauth/token":      true,
		"https://git.example/oauth/token/more": false,
		"https://git.example/api/token":        false, // the default slot's prefix is no oauth entry
		"https://other.example/oauth/token":    false,
	} {
		if got := TokenURLListed(m, u); got != want {
			t.Errorf("%s: %v, want %v", u, got, want)
		}
	}
	o := &OAuth{TokenURL: "https://git.example/oauth/token"}
	for host, want := range map[string]bool{"git.example": true, "git.internal.example": false} {
		fence, err := ResolveFence(m, map[string]string{"host": host})
		if err != nil {
			t.Fatal(err)
		}
		if got := OAuthInFence(o, fence); got != want {
			t.Errorf("%s: sign-in offered %v, want %v", host, got, want)
		}
	}
}
