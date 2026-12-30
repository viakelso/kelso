package conformance_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/pkg/manifest"
)

// TestEveryConnectorHasABaseline: a connection keeps its account through a connector update, so a manifest can't change
// whose account that is within a major (compat_account). Every connector needs an earlier version to compare with; what
// else changed since then is for the connector's own TestCompatWithPrevious, and without one nothing may.
func TestEveryConnectorHasABaseline(t *testing.T) {
	for _, f := range manifests.All() {
		next, err := manifest.Decode(f.JSON)
		if err != nil {
			t.Fatal(err)
		}
		dir := filepath.Join("..", next.ID)
		baselines, _ := filepath.Glob(filepath.Join(dir, "testdata", "compat", "*.json"))
		if len(baselines) == 0 {
			t.Errorf("%s has no testdata/compat/v<version>.json to compare with", next.ID)
		}
		_, err = os.Stat(filepath.Join(dir, "compat_test.go"))
		own := err == nil
		for _, b := range baselines {
			raw, err := os.ReadFile(b)
			if err != nil {
				t.Fatal(err)
			}
			var prev manifest.Manifest
			if err := json.Unmarshal(raw, &prev); err != nil {
				t.Fatalf("%s: %v", b, err)
			}
			for _, finding := range manifest.CompatFindings(prev, next) {
				if !own || finding.Code == "compat_account" {
					t.Errorf("%s since %s: %s", next.ID, filepath.Base(b), finding)
				}
			}
		}
	}
}
