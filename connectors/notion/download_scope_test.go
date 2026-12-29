package notion_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/connectors/conformance"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/connectors/notion"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/screen"
	"viakelso.com/kelso/screen/filter"
)

// screenedDownload screens a download result of op on input with rule, as the gateway does: the result's target is
// the call's canonical targets from the op's own Describe (kit.FileResult.Target), and the screen uses
// the manifest's content map. It reports whether the file's text was withheld.
func screenedDownload(t *testing.T, opID, input string, rule screen.DataRule) bool {
	t.Helper()
	m := loadManifest(t)
	var mo manifest.Op
	for _, o := range m.Ops {
		if o.ID == opID {
			mo = o
		}
	}
	var op kit.AnyOp
	for _, o := range notion.Ops() {
		if o.Definition().ID == opID {
			op = o
		}
	}
	if op == nil || mo.Content == nil {
		t.Fatalf("no op %s or no content map", opID)
	}
	ctx := conformance.NewCtx(t.Context(), m, mo, kit.Connection{ID: "con_x", Connector: notion.ID}, nil, time.Unix(1767225600, 0))
	d, err := op.Describe(ctx, json.RawMessage(input))
	if err != nil {
		t.Fatal(err)
	}
	const text = "Quarterly numbers, do not share"
	out, err := json.Marshal(kit.FileResult{File: kit.FileInfo{Name: "q3.txt"},
		Content: kit.FileContent{Deliver: kit.DeliverInline, Class: "text", Text: text}, Target: d.Targets})
	if err != nil {
		t.Fatal(err)
	}
	c := screen.Connection{ID: "con_x", Label: "x", Connector: notion.ID, Mode: "enforce", Rules: []screen.DataRule{rule}}
	r := (&filter.Filter{}).Run(context.Background(), c, screen.Op{ID: opID, Version: 1, PrincipalKind: "agent"}, *mo.Content, out)
	return !strings.Contains(string(r.Response.JSON), text)
}

// TestDownloadDatabaseScope: notion.file.download's content is in its database's partition (scope: {database:
// target.database}; the metadata step refuses a row's file unless the call names the row's database), so a data
// rule scoped to that database withholds the file's text and one scoped to another database doesn't.
func TestDownloadDatabaseScope(t *testing.T) {
	const page, block = "7a5c0000-0000-4000-8000-000000000004", "b1000000-0000-4000-8000-0000000000f6"
	const db, other = "d8000000-0000-4000-8000-000000000002", "d8000000-0000-4000-8000-000000000001"
	rule := func(database string) screen.DataRule {
		return screen.DataRule{Name: "db", Match: screen.Match{Scope: map[string]string{"database": database}},
			Action: screen.ActionWithhold, Unit: screen.UnitField}
	}
	for _, in := range []string{
		`{"page":"` + page + `","database":"` + db + `","block":"` + block + `","deliver":"inline"}`,
		`{"page":"` + page + `","database":"` + db + `","property":"ot%3Aat","deliver":"inline"}`,
	} {
		if !screenedDownload(t, "notion.file.download", in, rule(db)) {
			t.Errorf("%s: a rule scoped to the page's database didn't withhold the file's text", in)
		}
		if screenedDownload(t, "notion.file.download", in, rule(other)) {
			t.Errorf("%s: a rule scoped to another database withheld the file's text", in)
		}
	}
}
