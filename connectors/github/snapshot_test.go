package github_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/connectors/conformance"
	"viakelso.com/kelso/connectors/github"
)

// TestCatalogSnapshot keeps the committed snapshot of the connector's op contracts (09 Operation definition: "an
// unannounced breaking change fails the build"): testdata/catalog.golden. Any change shows as a golden diff; a
// breaking one (conformance.CompareSnapshots against the committed file) fails even when the goldens are being
// updated: it needs a new op version next to the old one.
func TestCatalogSnapshot(t *testing.T) {
	next := conformance.Snapshots(github.Connector(), loadManifest(t))
	if b, err := os.ReadFile(filepath.Join("testdata", "catalog.golden")); err == nil {
		var prev []conformance.Snapshot
		if err := json.Unmarshal(b, &prev); err != nil {
			t.Fatal(err)
		}
		for _, why := range conformance.CompareSnapshots(prev, next) {
			t.Error("breaking change: " + why)
		}
	}
	testkit.GoldenJSON(t, "catalog", next)
}
