package admin

import "testing"

// missingScopes compares what the broker asked for with what it stored, entries split on spaces and commas, and
// doesn't look for OpenID Connect's scopes, which services rename.
func TestMissingScopes(t *testing.T) {
	for _, tc := range []struct {
		requested, granted []string
		want               bool
	}{
		{[]string{"repo"}, []string{"repo"}, false},
		{[]string{"repo", "read:org"}, []string{"repo"}, true},
		{[]string{"read,write"}, []string{"read", "write"}, false},
		{[]string{"read,write"}, []string{"read"}, true},
		{[]string{"a", "openid", "email"}, []string{"a", "https://www.googleapis.com/auth/userinfo.email"}, false},
		{nil, []string{"a"}, false},
		{[]string{"a"}, nil, false}, // not known
		{[]string{"a"}, []string{}, true},
		{[]string{"openid"}, []string{}, false},
		{[]string{"a b"}, []string{"b,a,c"}, false},
	} {
		if got := missingScopes(tc.requested, tc.granted); got != tc.want {
			t.Errorf("%v of %v: %v", tc.granted, tc.requested, got)
		}
	}
}
