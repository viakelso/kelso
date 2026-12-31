package manifest

import (
	"slices"
	"testing"
)

// TestRequestedScopes: an entry another entry covers (a strict comma-separated superset) is dropped; plain scopes and
// equal sets are kept.
func TestRequestedScopes(t *testing.T) {
	for _, tc := range []struct{ in, want []string }{
		{[]string{"read", "read,write"}, []string{"read,write"}},
		{[]string{"read,write", "read", "read,comments:create", "read"}, []string{"read,comments:create", "read,write"}},
		{[]string{"repo", "read:org"}, []string{"read:org", "repo"}},
		{[]string{"a,b", "b,a"}, []string{"a,b", "b,a"}},
		{[]string{"read"}, []string{"read"}},
		{nil, nil},
	} {
		if got := RequestedScopes(tc.in); !slices.Equal(got, tc.want) {
			t.Errorf("%v: %v, want %v", tc.in, got, tc.want)
		}
	}
}

// TestSignInKind: only the exact scopes name a kind; anything else, or scopes two kinds share, stays unknown, so that
// nobody is signed in with another kind on a guess.
func TestSignInKind(t *testing.T) {
	kind := func(id string, scopes ...string) AuthVariant {
		return AuthVariant{ID: id, Kind: AuthOAuth2, OAuth: &OAuth{Scopes: scopes}}
	}
	m := Manifest{Auth: Auth{Variants: []AuthVariant{kind("full", "openid", "email", "read", "read,write"), kind("read", "openid", "email", "read"),
		{ID: "token", Kind: AuthBearer}, kind("a", "x"), kind("b", "x")}}}
	for _, tc := range []struct {
		granted []string
		want    string
	}{
		{[]string{"read", "write"}, "full"},
		{[]string{"read,write"}, "full"},
		{[]string{"openid", "https://www.googleapis.com/auth/userinfo.email", "read"}, "read"},
		{[]string{"read"}, "read"},
		{[]string{"write"}, ""},
		{[]string{"read", "write", OtherScopes}, ""},
		{[]string{"x"}, ""},
		{[]string{}, ""},
		{nil, ""},
	} {
		if got := m.SignInKind(tc.granted); got != tc.want {
			t.Errorf("%q: kind %q, want %q", tc.granted, got, tc.want)
		}
	}
}
