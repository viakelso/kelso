package notion_test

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
	// 1.6.0 widens a new fence slot (mcp, its MCP server) within major 1, as the raw tiers did (kelso is pre-release):
	// new connections get it, existing ones through a connector update.
	// 1.12.0 adds the OAuth sign-in the same way: the variant oauth_app and the fence slot oauth, its token endpoint.
	if want := []string{"compat_auth_variant", "compat_fence_slot", "compat_fence_slot"}; !slices.Equal(codes, want) {
		t.Errorf("compat findings %v, want %v", codes, want)
	}
}
