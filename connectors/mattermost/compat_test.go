package mattermost_test

import (
	"bytes"
	"encoding/json"
	"os"
	"slices"
	"testing"

	"viakelso.com/kelso/pkg/manifest"
)

// TestCompatWithPrevious: this major's manifest is a compatible successor (manifest.CompatFindings) of the last one
// before file downloads (testdata/compat/v1.1.0.json).
// The finding is the stream, which passes edits, deletions and reactions too since 1.14.0: a change of a stream needs
// a new major once released, and kelso is pre-release. Any further incompatible change is a new finding.
func TestCompatWithPrevious(t *testing.T) {
	b, err := os.ReadFile("testdata/compat/v1.1.0.json")
	if err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var prev manifest.Manifest
	if err := dec.Decode(&prev); err != nil {
		t.Fatal(err)
	}
	var codes []string
	for _, f := range manifest.CompatFindings(prev, loadManifest(t)) {
		codes = append(codes, f.Code)
		t.Log(f)
	}
	if want := []string{"compat_stream"}; !slices.Equal(codes, want) {
		t.Errorf("compat findings %v, want %v", codes, want)
	}
}
