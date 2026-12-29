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
