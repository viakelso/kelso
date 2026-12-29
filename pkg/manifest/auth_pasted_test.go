package manifest

import (
	"slices"
	"testing"
)

// TestPastedVariant: a pasted token goes to the first token variant that can carry it, and a basic variant carries
// only "user-id:password" (Jira: a Cloud "email:token" with basic auth, a Data Center personal access token as a
// bearer token, whichever order the manifest lists them in).
func TestPastedVariant(t *testing.T) {
	bearer := func(id string) AuthVariant {
		return AuthVariant{ID: id, Kind: AuthBearer, Header: &HeaderAuth{Name: "Authorization", Scheme: "Bearer"}}
	}
	oauth := AuthVariant{ID: "oauth", Kind: AuthOAuth2}
	basic := AuthVariant{ID: "basic", Kind: AuthBasic}
	m := func(vs ...AuthVariant) Manifest { return Manifest{Auth: Auth{Variants: vs}} }
	for _, tc := range []struct {
		name  string
		m     Manifest
		token string
		want  string // "" none
	}{
		{"basic first, user:password", m(basic, bearer("pat")), "alice@example.com:tok", "basic"},
		{"basic first, a token without a colon", m(basic, bearer("pat")), "NjM2OTk0MDk1ODgx", "pat"},
		{"bearer first, user:password", m(bearer("pat"), basic), "alice@example.com:tok", "pat"},
		{"oauth2 is never picked", m(oauth, bearer("pat")), "ghp_x", "pat"},
		{"only basic, no colon", m(basic), "tok", ""},
		{"only basic, an empty user id", m(basic), ":tok", "basic"},
		{"only oauth2", m(oauth), "tok", ""},
	} {
		v, ok := PastedVariant(tc.m, []byte(tc.token))
		if v.ID != tc.want || ok != (tc.want != "") {
			t.Errorf("%s: %q %v, want %q", tc.name, v.ID, ok, tc.want)
		}
	}

	for _, tc := range []struct {
		name string
		m    Manifest
		want []int
	}{
		{"basic then bearer", m(basic, bearer("pat")), nil},
		{"oauth2 variants don't count", m(oauth, bearer("pat"), oauth), nil},
		{"two bearers", m(oauth, bearer("a"), bearer("b")), []int{2}},
		{"bearer then basic", m(bearer("a"), basic), []int{1}},
		{"two basics", m(basic, AuthVariant{ID: "b2", Kind: AuthBasic}, bearer("c"), bearer("d")), []int{1, 3}},
	} {
		if got := unreachableTokenVariants(tc.m); !slices.Equal(got, tc.want) {
			t.Errorf("%s: unreachable %v, want %v", tc.name, got, tc.want)
		}
	}
}
