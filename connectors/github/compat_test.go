package github_test

import (
	"bytes"
	"encoding/json"
	"os"
	"slices"
	"testing"

	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/pkg/manifest"
)

// TestCompatWithPrevious: this major's manifest is a compatible successor (manifest.CompatFindings) of the last one
// before the rate groups of calls (testdata/compat/v1.3.0.json, the manifest as of version 1.3.0).
func TestCompatWithPrevious(t *testing.T) {
	decode := func(b []byte) manifest.Manifest {
		t.Helper()
		dec := json.NewDecoder(bytes.NewReader(b))
		dec.DisallowUnknownFields()
		var m manifest.Manifest
		if err := dec.Decode(&m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	b, err := os.ReadFile("testdata/compat/v1.3.0.json")
	if err != nil {
		t.Fatal(err)
	}
	mf, err := manifests.Get("github", 1)
	if err != nil {
		t.Fatal(err)
	}
	var codes []string
	for _, f := range manifest.CompatFindings(decode(b), decode(mf.JSON)) {
		codes = append(codes, f.Code)
		t.Log(f)
	}
	// 1.6.0 widens the fence (its remote MCP server) within major 1, as the raw tiers did (kelso is pre-release): new
	// connections get it, existing ones through a connector update.
	// 1.7.0 (uploads) adds the inject file host uploads.github.com for release assets and lets uploads reach the
	// gateway's file ceiling, within major 1 as Slack's upload scope did (kelso is pre-release).
	// 1.19.0: github.pull.merge no longer covers github.pull.get (compat_op_covers), within major 1 (kelso is
	// pre-release).
	if want := []string{"compat_fence_widened", "compat_files_inject", "compat_files_limit", "compat_op_covers"}; !slices.Equal(codes, want) {
		t.Errorf("compat findings %v, want %v", codes, want)
	}
}
