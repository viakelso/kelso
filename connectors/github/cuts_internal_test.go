package github

import (
	"strings"
	"testing"

	"viakelso.com/kelso/connectors/kit"
)

// scopes keeps up to maxScopes of at most maxScopeLen bytes and names a cut in token_scopes with the header's count.
func TestScopesNameTheirCut(t *testing.T) {
	var cut kit.Truncated
	if got := scopes("repo, read:org", &cut); len(got) != 2 || cut != nil {
		t.Errorf("whole: %v %v", got, cut)
	}
	h := "repo, " + strings.Repeat("x", maxScopeLen+1) + strings.Repeat(", s", maxScopes)
	got := scopes(h, &cut)
	if n := cut["token_scopes"]; len(got) != maxScopes || n == nil || *n != maxScopes+2 {
		t.Errorf("cut: %d scopes, %v", len(got), cut)
	}
}
