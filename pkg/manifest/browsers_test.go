package manifest

import (
	"slices"
	"strings"
	"testing"
)

func browserManifest() Manifest {
	op := func(role, kind, method, path string) Op {
		o := Op{ID: BrowserOp("pretend", role), Version: 1, Kind: kind, Risk: 1, Effects: []string{}, Routes: []Route{{Method: method, Path: path}}}
		if kind == KindWrite {
			o.Risk, o.Wire, o.Idempotency = 2, WireSingle, IdempotencyAtMostOnce
		}
		return o
	}
	return Manifest{ID: "pretend", Version: "1.0.0", Contract: 1, Browsers: true, Ops: []Op{
		op(BrowserAccount, KindRead, "GET", "/profile"), op(BrowserStart, KindWrite, "POST", "/sessions"),
		op(BrowserFind, KindRead, "GET", "/sessions"), op(BrowserStatus, KindRead, "GET", "/sessions/{id}"),
		op(BrowserEnd, KindWrite, "DELETE", "/sessions/{id}"), op(BrowserAddress, KindRead, "GET", "/sessions/{id}/debug"),
	}}
}

// A browser provider has its six operations and no other way to its service.
func TestLintBrowsers(t *testing.T) {
	for _, c := range []struct {
		name, code string
		change     func(m *Manifest)
	}{
		{"valid", "", func(*Manifest) {}},
		{"another connector", "", func(m *Manifest) { m.Browsers, m.Raw = false, &Raw{} }},
		{"raw requests", "browsers_only", func(m *Manifest) { m.Raw = &Raw{} }},
		{"graphql", "browsers_only", func(m *Manifest) { m.GraphQL = &GraphQL{} }},
		{"vendor tools", "browsers_only", func(m *Manifest) { m.MCP = MCPServers{{}} }},
		{"webhooks", "browsers_only", func(m *Manifest) { m.Webhooks = &Webhooks{} }},
		{"streams", "browsers_only", func(m *Manifest) { m.Streams = []Stream{{}} }},
		{"watches", "browsers_only", func(m *Manifest) { m.Watches = map[string]WatchSpec{"pretend.session.changed": {}} }},
		{"an op more", "browsers_op", func(m *Manifest) { m.Ops = append(m.Ops, Op{ID: "pretend.session.end_all"}) }},
		{"no end", "browsers_op", func(m *Manifest) { m.Ops = slices.Delete(m.Ops, 4, 5) }},
		{"two versions", "browsers_op", func(m *Manifest) { o := m.Ops[4]; o.Version = 2; m.Ops = append(m.Ops, o) }},
		{"a status that writes", "browsers_op_form", func(m *Manifest) { m.Ops[3].Kind = KindWrite }},
		{"two requests", "browsers_op_form", func(m *Manifest) { m.Ops[4].Wire = WireMulti }},
		{"two routes", "browsers_op_form", func(m *Manifest) {
			m.Ops[4].Routes = append(m.Ops[4].Routes, Route{Method: "DELETE", Path: "/sessions"})
		}},
		{"declared reads", "browsers_op_form", func(m *Manifest) { m.Ops[4].Reads = []string{"pretend.session.get"} }},
		{"a cached address", "browsers_op_form", func(m *Manifest) { m.Ops[5].CacheTTL = 30 }},
		{"a repeated start", "browsers_start_once", func(m *Manifest) { m.Ops[1].Idempotency = IdempotencyKey }},
	} {
		m := browserManifest()
		c.change(&m)
		var got []string
		for _, code := range codes(Lint(m)) {
			if strings.HasPrefix(code, "browsers_") {
				got = append(got, code)
			}
		}
		if (c.code == "") != (len(got) == 0) || c.code != "" && !slices.Contains(got, c.code) {
			t.Errorf("%s: %v, want %q", c.name, got, c.code)
		}
	}
	// The mark decides who can call the ops, so a version of the same major can't lose it.
	m, next := browserManifest(), browserManifest()
	next.Version, next.Browsers = "1.1.0", false
	if got := codes(CompatFindings(m, next)); !slices.Contains(got, "compat_browsers") {
		t.Errorf("without the mark: %v", got)
	}
}
