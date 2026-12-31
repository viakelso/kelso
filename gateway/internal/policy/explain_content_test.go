package policy

import (
	"encoding/json"
	"strings"
	"testing"

	"viakelso.com/kelso/gateway/internal/core"
)

const explainContentDoc = `
version: 1
connections: { work-mail: {} }
masking:
  rules:
    - name: bank-mail
      match: { connection: work-mail, op: ["google.message.*"], value: { glob: "*@secret-bank.example" }, path: "items[*].from.address" }
      action: drop
      unit: item
    - name: tickets
      match: { detector: { name: ticket, regex: "TCK-[0-9]{6}" } }
      action: withhold
    - name: drafts-only
      match: { connection: work-mail, op: ["google.draft.*"], detector: email }
      action: mask
    - name: for-apps
      match: { principal: { apps: [reporter] }, detector: card }
      action: mask
    - name: other-mail
      match: { connection: home-mail, detector: email }
      action: drop
  locks:
    - { connection: work-mail, scope: { mailbox: "*" }, never_pass: [otp] }
`

// The explanation lists the rules whose connection, op and principal match, then the document's locks (no others),
// by name and action only.
func TestExplainContent(t *testing.T) {
	p := mustPolicy(t, explainContentDoc)
	d := core.Descriptor{Connection: core.ConnectionRef{ID: conID("work-mail"), Label: "work-mail", Connector: "google"},
		Op: &core.OpRef{ID: "google.message.list", Version: 1}, Principal: core.Principal{Kind: "agent"}}
	got := p.ExplainContent(d)
	want := []core.ContentExplanation{
		{Kind: "rule", Name: "bank-mail", Action: "drop", Unit: "item"},
		{Kind: "rule", Name: "tickets", Action: "withhold", Unit: "span"},
		{Kind: "lock", Action: "drop", Classes: []string{"otp"}},
	}
	if a, b := mustJSON(t, got), mustJSON(t, want); a != b {
		t.Fatalf("got  %s\nwant %s", a, b)
	}
	for _, secret := range []string{"secret-bank", "TCK-", "items[*]"} {
		if strings.Contains(mustJSON(t, got), secret) {
			t.Fatalf("the explanation carries a match value %q", secret)
		}
	}
	// The principal's app selects for-apps; a descriptor without an op skips rules limited to ops.
	d.Principal.App = "reporter"
	d.Op = nil
	var names []string
	for _, c := range p.ExplainContent(d) {
		if c.Kind == "rule" {
			names = append(names, c.Name)
		}
	}
	if strings.Join(names, ",") != "tickets,for-apps" {
		t.Fatalf("rules %v", names)
	}
	// A connection without rules or locks gets nothing.
	if x := mustPolicy(t, "version: 1\n").ExplainContent(core.Descriptor{Connection: core.ConnectionRef{ID: conID("repo"), Label: "repo", Connector: "github"}}); x != nil {
		t.Fatalf("%+v", x)
	}
}

func TestEngineExplainFillsContent(t *testing.T) {
	draft, _ := json.Marshal(string(byID([]byte(explainContentDoc + "rules: [{id: a, match: {}, outcome: allow}]\n"))))
	e := NewEngine(nil)
	d := desc()
	d.Connection = core.ConnectionRef{ID: conID("work-mail"), Label: "work-mail", Connector: "google"}
	x, err := e.Explain(t.Context(), d, core.DecisionContext{Draft: draft})
	if err != nil {
		t.Fatal(err)
	}
	if len(x.Content) == 0 || x.Content[0].Name != "tickets" {
		t.Fatalf("content %+v", x.Content)
	}
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
