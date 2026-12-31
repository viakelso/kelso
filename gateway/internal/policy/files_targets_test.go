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
	"viakelso.com/kelso/connectors/telegram"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/screen"
	"viakelso.com/kelso/screen/filter"
)

// describedCall is the descriptor of a call of a first-party op as Describe builds it (its targets and args from the
// op's own Describe, with a Ctx that sends nothing), for policy tests of a connector's targets.
func describedCall(t *testing.T, connector string, ops []kit.AnyOp, id, input string) core.Descriptor {
	t.Helper()
	mf, err := manifests.Get(connector, 1)
	if err != nil {
		t.Fatal(err)
	}
	m, err := manifest.Decode(mf.JSON)
	if err != nil {
		t.Fatal(err)
	}
	var mo manifest.Op
	for _, o := range m.Ops {
		if o.ID == id {
			mo = o
		}
	}
	for _, o := range ops {
		if o.Definition().ID != id {
			continue
		}
		ctx := conformance.NewCtx(t.Context(), m, mo, kit.Connection{ID: "con_x", Connector: connector}, nil, fakes.ScriptEpoch)
		d, err := o.Describe(ctx, json.RawMessage(input))
		if err != nil {
			t.Fatalf("%s %s: %v", id, input, err)
		}
		return desc(op(id, mo.Kind, mo.Risk), func(c *core.Descriptor) {
			c.Args = d.Args
			for k, v := range d.Targets {
				c.Targets[k] = v
			}
		})
	}
	t.Fatalf("no op %s", id)
	return core.Descriptor{}
}

// TestTelegramDownloadConnectionWide: telegram.file.download names no chat (a file_id is the bot's, not a chat's), so
// its descriptor has no target, and 07's missing-target rule makes it connection-wide: an allow scoped to some chats
// doesn't hold for it, a deny scoped to any chat does, and only a rule without a chat condition allows it.
func TestTelegramDownloadConnectionWide(t *testing.T) {
	const chat = "-1001234567890"
	dl := describedCall(t, "telegram", telegram.Ops(), "telegram.file.download", `{"file_id":"BQADdoc"}`)
	if len(dl.Targets) != 0 {
		t.Fatalf("download targets %v, want none", dl.Targets)
	}
	send := describedCall(t, "telegram", telegram.Ops(), "telegram.message.send", `{"chat_id":`+chat+`,"text":"hi"}`)
	if len(send.Targets["chat_id"]) != 1 {
		t.Fatalf("send targets %v", send.Targets)
	}
	allowChat := mustPolicy(t, `
version: 1
rules:
  - { id: chat, match: { op: { id: ["telegram.*"] }, targets: { chat_id: ["`+chat+`"] } }, outcome: allow }
`)
	if got := decide(allowChat, send).Outcome; got != core.OutcomeAllow {
		t.Fatalf("control: the chat-scoped allow doesn't allow a send to the chat: %s", got)
	}
	if got := decide(allowChat, dl).Outcome; got == core.OutcomeAllow {
		t.Errorf("a chat-scoped allow allowed a connection-wide download")
	}
	denyChat := mustPolicy(t, `
version: 1
rules:
  - { id: all, match: { op: { id: ["telegram.*"] } }, outcome: allow }
  - { id: secret, match: { op: { id: ["telegram.*"] }, targets: { chat_id: ["-100999"] } }, outcome: deny }
`)
	if got := decide(denyChat, dl).Outcome; got != core.OutcomeDeny {
		t.Errorf("a deny scoped to one chat doesn't hold for a download that names none: %s", got)
	}
	wide := mustPolicy(t, `
version: 1
rules:
  - { id: files, match: { op: { id: ["telegram.file.*"] } }, outcome: allow }
`)
	if got := decide(wide, dl).Outcome; got != core.OutcomeAllow {
		t.Errorf("a connection-wide allow of the file ops: %s", got)
	}
}

// TestNotionDownloadPageScoped (the connector's part): notion.file.download carries the page, database and block as
// targets, and its metadata read runs notion.block.get with the same targets (kit.ReadOp), so a page-scoped allow
// covers both, without allowing notion.block.get on a block of any page: a block read that names no page is a missing
// target, which the allow doesn't hold for.
func TestNotionDownloadPageScoped(t *testing.T) {
	q := func(s string) string { return `"` + s + `"` }
	page, other, block := fakes.NotionFilesPage, fakes.NotionHandbook, fakes.NotionFileBlockPDF
	p := mustPolicy(t, `
version: 1
rules:
  - { id: pages, match: { op: { id: ["notion.*"] }, targets: { page: ["`+page+`"] } }, outcome: allow }
`)
	for _, c := range []struct {
		op, in string
		want   bool // allowed
	}{
		{"notion.file.download", `{"page":` + q(page) + `,"block":` + q(block) + `}`, true},
		{"notion.block.get", `{"page":` + q(page) + `,"block":` + q(block) + `}`, true}, // the metadata read's input
		{"notion.file.download", `{"page":` + q(other) + `,"block":` + q(block) + `}`, false},
		{"notion.block.get", `{"block":` + q(block) + `}`, false}, // no page: not workspace-wide
		{"notion.file.download", `{"page":` + q(page) + `,"property":"ot%3Aat"}`, true},
	} {
		d := describedCall(t, "notion", notion.Ops(), c.op, c.in)
		if got := decide(p, d).Outcome == core.OutcomeAllow; got != c.want {
			t.Errorf("%s %s: allowed %v, want %v (targets %v)", c.op, c.in, got, c.want, d.Targets)
		}
	}
}

// TestNotionBlockGetDatabaseScope: notion.block.get names the database of the block's page whatever its input names, so
// a data rule scoped to that database withholds a row's block text read by id alone, with the page, and through the
// download's metadata read; a block outside the database passes.
func TestNotionBlockGetDatabaseScope(t *testing.T) {
	mf, err := manifests.Get("notion", 1)
	if err != nil {
		t.Fatal(err)
	}
	m, err := manifest.Decode(mf.JSON)
	if err != nil {
		t.Fatal(err)
	}
	var mo manifest.Op
	for _, o := range m.Ops {
		if o.ID == "notion.block.get" {
			mo = o
		}
	}
	var get kit.AnyOp
	for _, o := range notion.Ops() {
		if o.Definition().ID == "notion.block.get" {
			get = o
		}
	}
	env := fakes.Start(t)
	const row, hb = "b1000000-0000-4000-8000-0000000005a1", "b1000000-0000-4000-8000-0000000005a2"
	env.Notion.PutBlock(fakes.NotionBlock{ID: row, Type: "paragraph", Text: "Row block text",
		Parent: fakes.NotionParent{Type: "page_id", ID: fakes.NotionTask1}, EditedBy: fakes.NotionBob})
	env.Notion.PutBlock(fakes.NotionBlock{ID: hb, Type: "paragraph", Text: "Handbook block text",
		Parent: fakes.NotionParent{Type: "page_id", ID: fakes.NotionHandbook}, EditedBy: fakes.NotionBob})
	rule := screen.DataRule{Name: "tasks", Match: screen.Match{Scope: map[string]string{"database": fakes.NotionDBTasks}},
		Action: screen.ActionWithhold, Unit: screen.UnitField}
	c := screen.Connection{ID: string(conID("nt")), Label: "nt", Connector: "notion", Mode: "enforce", Rules: []screen.DataRule{rule}}
	q := func(s string) string { return `"` + s + `"` }
	for _, tc := range []struct {
		in, text string
		masked   bool
	}{
		{`{"block":` + q(row) + `}`, "Row block text", true},
		{`{"block":` + q(row) + `,"page":` + q(fakes.NotionTask1) + `}`, "Row block text", true},
		{`{"block":` + q(row) + `,"page":` + q(fakes.NotionTask1) + `,"database":` + q(fakes.NotionDBTasks) + `}`, "Row block text", true},
		{`{"block":` + q(hb) + `}`, "Handbook block text", false},
	} {
		ctx := conformance.NewCtx(t.Context(), m, mo, kit.Connection{ID: "con_nt", Connector: notion.ID},
			&conformance.Backend{Client: env.Client(), Credential: fakes.NotionToken}, fakes.ScriptEpoch)
		out, err := get.Invoke(ctx, json.RawMessage(tc.in))
		if err != nil {
			t.Fatalf("%s: %v", tc.in, err)
		}
		b, _ := json.Marshal(out)
		if !strings.Contains(string(b), tc.text) {
			t.Fatalf("%s: output lacks %q: %s", tc.in, tc.text, b)
		}
		r := (&filter.Filter{}).Run(context.Background(), c, screen.Op{ID: mo.ID, Version: 1, PrincipalKind: "agent"}, *mo.Content, b)
		if got := !strings.Contains(string(r.Response.JSON), tc.text); got != tc.masked {
			t.Errorf("%s: masked = %v, want %v: %s", tc.in, got, tc.masked, r.Response.JSON)
		}
	}
}
