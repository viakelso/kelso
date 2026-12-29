package manifest

import (
	"os"
	"slices"
	"testing"
)

// loadAtlassian decodes the first-party atlassian manifest, the one manifest with surfaces.
func loadAtlassian(t *testing.T) Manifest {
	t.Helper()
	b, err := os.ReadFile("../../api/manifests/atlassian/v1.json")
	if err != nil {
		t.Fatal(err)
	}
	m, err := Decode(b)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// The atlassian manifest declares its surfaces and lints clean; every op, pattern, watch kind and item type
// names one of them, and SurfaceOf finds it.
func TestSurfacesAtlassian(t *testing.T) {
	m := loadAtlassian(t)
	var ids []string
	for _, s := range m.Surfaces {
		ids = append(ids, s.ID)
	}
	if !slices.Equal(ids, []string{"jira", "confluence", "mcp"}) {
		t.Fatalf("surfaces %v", ids)
	}
	if fs := Lint(m); len(fs) != 0 {
		t.Fatalf("lint: %v", fs)
	}
	for id, want := range map[string]string{
		"atlassian.jira.issue.get": "jira", "atlassian.confluence.page.get": "confluence", "atlassian.mcp.read": "mcp",
		"atlassian.jira.issue.changed": "jira", "atlassian": "", "atlassian.wiki.page.get": "", "github.issue.get": "",
	} {
		s, ok := SurfaceOf(m, id)
		if ok != (want != "") || s.ID != want {
			t.Errorf("SurfaceOf(%q) = %q %v, want %q", id, s.ID, ok, want)
		}
	}
	if _, ok := SurfaceOf(load(t, "github"), "github.issue.get"); ok {
		t.Error("a manifest without surfaces has none")
	}
}

// One mutation per surface lint rule; each must produce its code, and a manifest without surfaces is unaffected.
func TestSurfacesLint(t *testing.T) {
	op := func(m *Manifest, id string) *Op {
		for i := range m.Ops {
			if m.Ops[i].ID == id {
				return &m.Ops[i]
			}
		}
		t.Fatalf("no op %s", id)
		return nil
	}
	surface := func(m *Manifest, id string) *Surface {
		for i := range m.Surfaces {
			if m.Surfaces[i].ID == id {
				return &m.Surfaces[i]
			}
		}
		t.Fatalf("no surface %s", id)
		return nil
	}
	cases := []struct {
		code string
		mut  func(m *Manifest)
	}{
		{"surface_id", func(m *Manifest) { surface(m, "jira").ID = "Jira" }},
		{"surface_id", func(m *Manifest) { surface(m, "confluence").ID = "jira" }},
		{"surface_title", func(m *Manifest) { surface(m, "jira").Title = "" }},
		{"surface_bases", func(m *Manifest) { surface(m, "jira").Bases = nil }},
		{"surface_bases", func(m *Manifest) {
			surface(m, "jira").Bases = append(surface(m, "jira").Bases, "https://{config.host}/elsewhere/")
		}},
		{"surface_bases", func(m *Manifest) {
			c := surface(m, "confluence")
			c.Bases = append(c.Bases, surface(m, "jira").Bases[0])
		}},
		// An op of an unknown surface, or none.
		{"op_surface", func(m *Manifest) { op(m, "atlassian.confluence.page.get").ID = "atlassian.wiki.page.get" }},
		// A Confluence op's route under Jira's base, and a Jira op's route on Confluence's.
		{"op_surface_route", func(m *Manifest) {
			o := op(m, "atlassian.confluence.page.get")
			o.Routes[0].Base = surface(m, "jira").Bases[0]
		}},
		{"op_surface_route", func(m *Manifest) {
			o := op(m, "atlassian.jira.issue.get")
			o.Routes[0].Base = surface(m, "confluence").Bases[0]
		}},
		{"pattern_surface", func(m *Manifest) { m.Patterns[0].ID = "atlassian.wiki.read" }},
		// An HTTP pattern of the confluence surface on a Jira path.
		{"pattern_surface", func(m *Manifest) {
			for i := range m.Patterns {
				if m.Patterns[i].Match.HTTP != nil {
					m.Patterns[i].ID = "atlassian.confluence.read.misplaced"
					return
				}
			}
			t.Fatal("no http pattern")
		}},
		// MCP tool patterns belong to a surface whose base is the MCP server.
		{"pattern_surface", func(m *Manifest) {
			for i := range m.Patterns {
				if m.Patterns[i].Match.MCP != nil {
					m.Patterns[i].ID = "atlassian.jira.mcp_misplaced"
					return
				}
			}
			t.Fatal("no mcp pattern")
		}},
		{"watch_surface", func(m *Manifest) {
			w := m.Watches["atlassian.jira.issue.changed"]
			delete(m.Watches, "atlassian.jira.issue.changed")
			m.Watches["atlassian.wiki.issue.changed"] = w
		}},
		{"op_identity_type", func(m *Manifest) { op(m, "atlassian.jira.issue.get").Identity.Type = "atlassian.issue" }},
	}
	for _, c := range cases {
		m := loadAtlassian(t)
		c.mut(&m)
		if got := codes(Lint(m)); !slices.Contains(got, c.code) {
			t.Errorf("%s: lint codes %v", c.code, got)
		}
	}
}
