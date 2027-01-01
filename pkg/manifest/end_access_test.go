package manifest

import (
	"encoding/json"
	"slices"
	"testing"

	"viakelso.com/kelso/api/manifests"
)

// A release must give manual guidance for every service, and never advertise authorization-wide revocation as token-only.
func TestReleaseEndAccess(t *testing.T) {
	for _, raw := range manifests.All() {
		var m Manifest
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
		if err := Check(m); err != nil {
			t.Fatal(err)
		}
	}
}

func TestEndAccessRefusesUnsafeRecipesAndPages(t *testing.T) {
	for _, tc := range []struct {
		name, code string
		change     func(*Manifest)
	}{
		{"credential in help URL", "end_access_page", func(m *Manifest) { m.EndAccess.Page = "https://user@example.com/" }},
		{"non HTTPS page", "end_access_page", func(m *Manifest) { m.EndAccess.Page = "http://example.com/" }},
		{"no instructions", "end_access_instructions", func(m *Manifest) { m.EndAccess.Instructions = "" }},
		{"another destination", "end_access_recipe", func(m *Manifest) { m.EndAccess.SingleToken.URL = "https://example.com/revoke" }},
		{"whole grant", "end_access_recipe", func(m *Manifest) {
			m.EndAccess.SingleToken.URL = "https://api.github.com/applications/{client_id}/grant"
		}},
		{"different service", "end_access_recipe", func(m *Manifest) { m.ID = "slack" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := load(t, "github")
			m.EndAccess = &EndAccess{Page: "https://github.com/settings/applications", Instructions: "Revoke the app in GitHub settings.", SingleToken: &SingleTokenEnd{Kind: "github_app_token", URL: "https://api.github.com/applications/{client_id}/token"}}
			tc.change(&m)
			if !slices.Contains(codes(Lint(m)), tc.code) {
				t.Fatalf("missing %s", tc.code)
			}
		})
	}
}
