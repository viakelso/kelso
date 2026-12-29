package atlassian_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/connectors/atlassian"
	"viakelso.com/kelso/connectors/conformance"
)

// TestCatalogSnapshot keeps the committed snapshot of the connector's op contracts (09 Operation definition: "an
// unannounced breaking change fails the build"): testdata/catalog.golden.
func TestCatalogSnapshot(t *testing.T) {
	next := conformance.Snapshots(atlassian.Connector(), loadManifest(t))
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
