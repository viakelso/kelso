package manifests_test

import (
	"encoding/json"
	"slices"
	"testing"

	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/pkg/manifest"
)

// TestMessages checks every first-party connector's message catalogs against its manifests (manifest.LintMessages):
// every locale manifest.Locales lists ships for every op, within the limits, and ops share a label only when they act alike.
func TestMessages(t *testing.T) {
	for _, m := range manifests.All() {
		t.Run(m.ID, func(t *testing.T) {
			var got manifest.Manifest
			if err := json.Unmarshal(m.JSON, &got); err != nil {
				t.Fatal(err)
			}
			raw, err := manifests.Messages(m.ID)
			if err != nil {
				t.Fatal(err)
			}
			cats := map[string]manifest.Messages{}
			for loc, b := range raw {
				if cats[loc], err = manifest.DecodeMessages(b); err != nil {
					t.Fatalf("%s: %v", loc, err)
				}
			}
			for _, loc := range manifest.Locales {
				if _, ok := cats[loc]; !ok {
					t.Fatalf("no %s catalog", loc)
				}
				if len(cats[loc]) != len(got.Ops) {
					t.Errorf("%s names %d ops, the manifest has %d: first-party catalogs cover every op", loc, len(cats[loc]), len(got.Ops))
				}
			}
			for loc := range cats {
				if !slices.Contains(manifest.Locales, loc) {
					t.Errorf("catalog %s is not in manifest.Locales", loc)
				}
			}
			if err := manifest.CheckMessages(got, cats); err != nil {
				t.Fatal(err)
			}
		})
	}
	if raw, err := manifests.Messages("no-such-connector"); err != nil || len(raw) != 0 {
		t.Fatalf("unknown connector: %v %v", raw, err)
	}
}
