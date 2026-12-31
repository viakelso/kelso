package policy

import (
	"context"
	"encoding/json"
	"testing"

	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/connectors/notion"
	"viakelso.com/kelso/gateway/internal/core"
)

// A deny on a Notion database (targets.database) can't be bypassed by a page op that leaves the database out: the
// call then has no database target, which the targets matcher counts as every database, so the deny holds for it
// too. A page op naming another database is not covered by the rule; the connector's page check then refuses a page
// of the denied database with not_found (TestConformance, *_other_database). An allow list of databases refuses
// page ops that name none.
func TestNotionDatabaseRuleOnPageOps(t *testing.T) {
	canon := NewTargetCanon(notion.Connector())
	call := func(t *testing.T, o kit.AnyOp, kind, in string) core.Descriptor {
		t.Helper()
		described, err := o.Describe(offlineCtx{context.Background()}, json.RawMessage(in))
		if err != nil {
			t.Fatalf("describe %s: %v", in, err)
		}
		def := o.Definition()
		return desc(op(def.ID, kind, def.Version), func(d *core.Descriptor) {
			d.Connection.Connector = "notion"
			d.Targets = described.Targets
			d.Args = described.Args
		})
	}
	decideWith := func(t *testing.T, src string, d core.Descriptor) core.Outcome {
		t.Helper()
		_, p, err := parseNamed([]byte(src), WithTargetCanon(canon))
		if err != nil {
			t.Fatalf("parse: %v", err)
		}
		if p.conns[string(conID("github-org"))] == nil {
			p.conns[string(conID("github-org"))] = &compiledConn{topDirect: map[string]bool{}}
		}
		return decide(p, d).Outcome
	}
	page := `"page":"` + fakes.NotionTask1 + `"`
	withDB := func(db string) string { return `,"database":"` + db + `"` }
	cases := []struct {
		name string
		op   kit.AnyOp
		kind string
		in   string
	}{
		{"page.get", notion.PageGet, "read", `{` + page + `}`},
		{"block.list", notion.BlockList, "read", `{` + page + `}`},
		{"comment.list", notion.CommentList, "read", `{` + page + `}`},
		{"comment.create", notion.CommentCreate, "write", `{` + page + `,"body":"hi"}`},
		{"block.append", notion.BlockAppend, "write", `{` + page + `,"blocks":["hi"]}`},
		{"status.update", notion.PageStatusUpdate, "write", `{` + page + `,"property":"Status","status":"Done"}`},
	}
	const allowAll = "version: 1\nrules:\n  - {id: reads, match: {op: {kind: read}}, outcome: allow}\n" +
		"  - {id: writes, match: {op: {kind: write}}, outcome: allow}\n"
	// The rule spells the database in the 32-digit URL form, upper case: it canonicalises like the input.
	deny := allowAll + "  - {id: hr, match: {targets: {database: [\"" + canonURLForm(fakes.NotionDBTasks) + "\"]}}, outcome: deny}\n"
	allowList := "version: 1\nrules:\n  - {id: tasks, match: {targets: {database: [\"" + fakes.NotionDBTasks + "\"]}}, outcome: allow}\n"
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			bare := call(t, c.op, c.kind, c.in)
			if got := decideWith(t, deny, bare); got != core.OutcomeDeny {
				t.Errorf("deny on the database, call without one: %s", got)
			}
			named := call(t, c.op, c.kind, c.in[:len(c.in)-1]+withDB(fakes.NotionDBTasks)+"}")
			if got := decideWith(t, deny, named); got != core.OutcomeDeny {
				t.Errorf("deny on the database, call naming it: %s", got)
			}
			other := call(t, c.op, c.kind, c.in[:len(c.in)-1]+withDB(fakes.NotionDBOther)+"}")
			if got := decideWith(t, deny, other); got != core.OutcomeAllow {
				t.Errorf("deny on the database, call naming another: %s", got)
			}
			if got := decideWith(t, allowList, bare); got == core.OutcomeAllow {
				t.Errorf("allow list of databases, call without one: %s", got)
			}
			if got := decideWith(t, allowList, named); got != core.OutcomeAllow {
				t.Errorf("allow list of databases, call naming one listed: %s", got)
			}
		})
	}
}

// canonURLForm spells a Notion id as a URL does, 32 hex digits, here upper case.
func canonURLForm(id string) string {
	out := make([]byte, 0, 32)
	for i := range len(id) {
		switch c := id[i]; {
		case c == '-':
		case c >= 'a' && c <= 'f':
			out = append(out, c-'a'+'A')
		default:
			out = append(out, c)
		}
	}
	return string(out)
}
