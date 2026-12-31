package manifests_test

import (
	"testing"

	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/pkg/manifest"
)

// TestEveryKindIsKnownByItsScopes: no two kinds of sign-in of a connector have the same scopes, so a sign-in whose kind
// wasn't recorded is recognised when it was granted what it asked for.
func TestEveryKindIsKnownByItsScopes(t *testing.T) {
	several := 0
	for _, f := range manifests.All() {
		m, err := manifest.Decode(f.JSON)
		if err != nil {
			t.Fatal(err)
		}
		if len(m.OAuthKinds()) > 1 {
			several++
		}
		for _, v := range m.Auth.Variants {
			if v.OAuth == nil {
				continue
			}
			if got := m.SignInKind(v.OAuth.Scopes); got != v.ID {
				t.Errorf("%s: %s is recognised as %q", m.ID, v.ID, got)
			}
		}
	}
	if several < 4 {
		t.Fatalf("only %d connectors have several kinds", several)
	}
}
