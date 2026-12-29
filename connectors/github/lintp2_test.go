package github_test

import (
	"testing"

	"viakelso.com/kelso/pkg/manifest"
)

// TestP2Lint runs pkg/manifest's full lint (the broker's and `kelso connector lint`'s rules) on the manifest.
func TestP2Lint(t *testing.T) {
	for _, f := range manifest.Lint(loadManifest(t)) {
		t.Error(f.String())
	}
}
