package manifests_test

import (
	"encoding/json"
	"fmt"
	"slices"
	"testing"

	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/pkg/manifest"
)

// backgroundOps lists every op marked background ("<connector> <op>@<version>"). List an op here in the change that adds
// it, never one that a release already has: a broker that doesn't know the mark runs it without the limits of design 39.
var backgroundOps = []string{"github github.repo.activity.list@1", "slack slack.channel.activity.list@1"}

// No op gets the mark unnoticed.
func TestBackgroundOpsAreListed(t *testing.T) {
	marked := []string{}
	for _, mf := range manifests.All() {
		var m manifest.Manifest
		if err := json.Unmarshal(mf.JSON, &m); err != nil {
			t.Fatal(err)
		}
		for _, op := range m.Ops {
			if op.Background {
				marked = append(marked, fmt.Sprintf("%s %s@%d", m.ID, op.ID, op.Version))
			}
		}
	}
	slices.Sort(marked)
	if !slices.Equal(marked, backgroundOps) {
		t.Fatalf("ops marked background: %q, listed: %q", marked, backgroundOps)
	}
}
