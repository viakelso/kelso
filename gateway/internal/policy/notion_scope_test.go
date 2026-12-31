package policy

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/connectors/conformance"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/connectors/notion"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/screen"
	"viakelso.com/kelso/screen/filter"
)

// TestNotionDatabaseScopedDataRule: a data rule scoped to one Notion database (scope.database) covers everything an
// op returns about that database's pages: their properties, their blocks and comments, and what the writes return,
// not only search results. The same ops on a page outside the database pass unmasked.
func TestNotionDatabaseScopedDataRule(t *testing.T) {
	mf, err := manifests.Get("notion", 1)
	if err != nil {
		t.Fatal(err)
	}
	m, err := manifest.Decode(mf.JSON)
	if err != nil {
		t.Fatal(err)
	}
	opOf := func(id string) (manifest.Op, kit.AnyOp) {
		for _, mo := range m.Ops {
			if mo.ID == id {
				for _, o := range notion.Ops() {
					if o.Definition().ID == id {
						return mo, o
					}
				}
			}
		}
		t.Fatalf("no op %s", id)
		return manifest.Op{}, nil
	}
	env := fakes.Start(t)
	run := func(id, in string) (manifest.Op, []byte) {
		t.Helper()
		mo, o := opOf(id)
		ctx := conformance.NewCtx(t.Context(), m, mo, kit.Connection{ID: "con_nt", Connector: notion.ID},
			&conformance.Backend{Client: env.Client(), Credential: fakes.NotionToken}, fakes.ScriptEpoch)
		out, err := o.Invoke(ctx, json.RawMessage(in))
		if err != nil {
			t.Fatalf("%s %s: %v", id, in, err)
		}
		b, err := json.Marshal(out)
		if err != nil {
			t.Fatal(err)
		}
		return mo, b
	}
	rule := screen.DataRule{Name: "tasks", Match: screen.Match{Scope: map[string]string{"database": fakes.NotionDBTasks}},
		Action: screen.ActionWithhold, Unit: screen.UnitField}
	c := screen.Connection{ID: string(conID("nt")), Label: "nt", Connector: "notion", Mode: "enforce", Rules: []screen.DataRule{rule}}
	q := func(s string) string { return `"` + s + `"` }
	task, hb := `{"page":`+q(fakes.NotionTask1), `{"page":`+q(fakes.NotionHandbook)
	for _, tc := range []struct {
		op, in string
		text   string // free text the output carries
		masked bool
	}{
		{"notion.block.append", task + `,"blocks":["Tasks database block"]}`, "Tasks database block", true},
		{"notion.block.list", task + `}`, "Tasks database block", true},
		{"notion.comment.list", task + `}`, "Is this still failing?", true},
		{"notion.comment.create", task + `,"body":"Tasks database comment"}`, "Tasks database comment", true},
		{"notion.page.status.update", task + `,"property":"Status","status":"Done"}`, "In progress", true},
		{"notion.page.get", task + `}`, "Fix login", true},
		{"notion.block.append", hb + `,"blocks":["Handbook block"]}`, "Handbook block", false},
		{"notion.block.list", hb + `}`, "Read this first.", false},
		{"notion.comment.list", hb + `}`, "Add the VPN steps.", false},
		{"notion.comment.create", hb + `,"body":"Handbook comment"}`, "Handbook comment", false},
		{"notion.page.get", hb + `}`, "Team handbook", false},
	} {
		mo, out := run(tc.op, tc.in)
		if !strings.Contains(string(out), tc.text) {
			t.Fatalf("%s %s: output lacks %q: %s", tc.op, tc.in, tc.text, out)
		}
		if mo.Content == nil {
			t.Fatalf("%s: no field map", tc.op)
		}
		r := (&filter.Filter{}).Run(context.Background(), c, screen.Op{ID: tc.op, Version: 1, PrincipalKind: "agent"}, *mo.Content, out)
		if got := !strings.Contains(string(r.Response.JSON), tc.text); got != tc.masked {
			t.Errorf("%s %s: masked = %v, want %v: %s", tc.op, tc.in, got, tc.masked, r.Response.JSON)
		}
	}
}
