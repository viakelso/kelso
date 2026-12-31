package manifest

import (
	"slices"
	"testing"
)

// A consent has what was asked for and granted: a service may add scopes of an earlier sign-in, and grants the short names
// of OpenID Connect under its own.
func TestAskedOf(t *testing.T) {
	const mail = "https://www.googleapis.com/auth/userinfo.email"
	for _, tc := range []struct{ asked, granted, want []string }{
		{[]string{"repo"}, []string{"repo", "admin", OtherScopes}, []string{"repo"}},
		{[]string{"read,write"}, []string{"read", "write"}, []string{"read", "write"}},
		{[]string{"openid", "email"}, []string{mail, "openid", "https://www.googleapis.com/auth/userinfo.profile"}, []string{mail, "openid"}},
		{[]string{"repo"}, []string{}, []string{}},
		{[]string{"repo"}, nil, nil},
		{nil, []string{"a"}, []string{"a"}},
	} {
		got := AskedOf(tc.asked, tc.granted)
		if !slices.Equal(got, tc.want) || (got == nil) != (tc.want == nil) {
			t.Errorf("asked %q, granted %q: %#v, want %#v", tc.asked, tc.granted, got, tc.want)
		}
	}
}
