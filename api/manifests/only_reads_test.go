package manifests_test

import (
	"encoding/json"
	"slices"
	"testing"

	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/pkg/manifest"
)

// The broker lets no change through a sign-in whose name says that it only reads, so the name has to say it of every sign-in whose
// rights allow none of the connector's changes, and of no other.
func TestSignInsOnlyToReadAreNamedSo(t *testing.T) {
	var named []string
	for _, mf := range manifests.All() {
		var m manifest.Manifest
		if err := json.Unmarshal(mf.JSON, &m); err != nil {
			t.Fatal(err)
		}
		for _, v := range m.Auth.Variants {
			if v.OAuth == nil || len(v.OAuth.Scopes) == 0 {
				continue
			}
			writes := slices.ContainsFunc(m.Ops, func(o manifest.Op) bool { return o.Kind == manifest.KindWrite && o.HeldBy(v.OAuth.Scopes) })
			if manifest.OnlyReads(v.ID) == writes {
				t.Errorf("%s %s: allows changes: %v", m.ID, v.ID, writes)
			}
			if manifest.OnlyReads(v.ID) {
				named = append(named, m.ID)
			}
		}
	}
	slices.Sort(named)
	if !slices.Equal(named, []string{"gitlab", "linear", "microsoft", "slack"}) {
		t.Errorf("sign-ins only to read: %v", named)
	}
}
