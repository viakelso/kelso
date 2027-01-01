package manifests_test

import (
	"encoding/json"
	"testing"
	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/pkg/manifest"
)

// A release must give manual guidance for every service, and never advertise authorization-wide revocation as token-only.
func TestReleaseEndAccess(t *testing.T) {
	for _, raw := range manifests.All() {
		var m manifest.Manifest
		if err := json.Unmarshal(raw.JSON, &m); err != nil {
			t.Fatal(err)
		}
		if m.EndAccess == nil || m.EndAccess.Page == "" || m.EndAccess.Instructions == "" {
			t.Errorf("%s has no manual revocation guidance", m.ID)
			continue
		}
		if (m.EndAccess.SingleToken != nil) != (m.ID == "github") {
			t.Errorf("%s: unexpected automatic recipe", m.ID)
		}
		if err := manifest.Check(m); err != nil {
			t.Fatal(err)
		}
	}
}
