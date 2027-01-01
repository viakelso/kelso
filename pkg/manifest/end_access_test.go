package manifest

import (
	"slices"
	"testing"
)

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
