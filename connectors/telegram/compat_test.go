package telegram_test

import (
	"bytes"
	"encoding/json"
	"os"
	"slices"
	"testing"

	"viakelso.com/kelso/pkg/manifest"
)

// TestCompatWithPrevious: this major's manifest is a compatible successor (manifest.CompatFindings) of the last one
// before file downloads (testdata/compat/v1.1.0.json). Two findings are accepted, since pre-release kelso needs no
// compatibility for existing installs: files.path, which needs a new major once released, and compat_stream (1.6.0
// adds my_chat_member to the stream's allowed_updates, for the membership kind). A further change of
// files.path or of the stream is a new finding this test fails on.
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
	if want := []string{"compat_files_path", "compat_stream"}; !slices.Equal(codes, want) {
		t.Errorf("compat findings %v, want %v", codes, want)
	}
}
