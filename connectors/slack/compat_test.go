package slack_test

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
// before the user view additions (testdata/compat/v1.4.0.json, the manifest as of version 1.4.0).
// The findings are the files:write scope that oauth_app and oauth_user ask for since 1.17.0: a new scope
// needs a new major once released, and kelso is pre-release, so it stays in major 1 (reinstall to get the scope);
// oauth_app's reactions:read, since 1.26.0, stays for the same reason.
// 1.23.0 (Slack drafts) adds the fence slot mcp (Slack's MCP server and its sign-in's token endpoint) within major 1,
// as Notion 1.6.0 did for its MCP server (kelso is pre-release): new connections get it, existing ones
// through a connector update. 1.30.0 adds a sign-in that asks for less than oauth_user (compat_auth_variant), on the
// same terms. Any further incompatible change is a new finding this test fails on.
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
	b, err := os.ReadFile("testdata/compat/v1.4.0.json")
	if err != nil {
		t.Fatal(err)
	}
	mf, err := manifests.Get("slack", 1)
	if err != nil {
		t.Fatal(err)
	}
	var codes []string
	for _, f := range manifest.CompatFindings(decode(b), decode(mf.JSON)) {
		codes = append(codes, f.Code)
		t.Log(f)
	}
	if want := []string{"compat_auth_scopes", "compat_auth_scopes", "compat_auth_variant", "compat_fence_slot"}; !slices.Equal(codes, want) {
		t.Errorf("compat findings %v, want %v", codes, want)
	}
}
