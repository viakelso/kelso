package policy

import (
	"testing"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
)

// Making a browser profile writes that opening it asks, and leaves alone what the policy says about that already.
func TestANewBrowserProfileAsks(t *testing.T) {
	con := core.ConnectionRef{ID: core.ConnectionID(ids.New(ids.PrefixConnection)), Label: "shop", Connector: core.ConnectorBrowser, Scope: "shared"}
	op := core.OpBrowserOpen()
	ahead := func(service string) *Document {
		return mustDoc(t, "connections: { shop: {} }\npermissions: { shortcut: approve-writes, services: { shop: "+service+" } }\n")
	}
	for name, c := range map[string]struct {
		prev *Document
		want core.Outcome
	}{
		"nothing before":  {nil, core.OutcomeAsk},
		"denied before":   {ahead("{ ops: { kelso.browser.open: deny } }"), core.OutcomeDeny},
		"allowed before":  {ahead("{ ops: { kelso.browser.open: { permission: allow, categories: [high_risk] } } }"), core.OutcomeAllow},
		"another setting": {ahead("{ shortcut: full-access }"), core.OutcomeAsk},
	} {
		doc, _, err := ensureDoc(c.prev, con, "", nil)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := doc.Permissions.Services["shop"].Ops[op.ID].Permission; got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
	// A denial that somebody chose stays one: nothing is written over it.
	for name, permissions := range map[string]string{
		"the workspace is read-only":       "{ shortcut: read-only }",
		"high-risk is denied everywhere":   "{ read: allow, write: allow, outward: allow, high_risk: deny }",
		"high-risk is denied on it":        "{ shortcut: full-access, services: { shop: { high_risk: deny } } }",
		"it is read-only":                  "{ shortcut: full-access, services: { shop: { shortcut: read-only } } }",
		"denied, and allowed on its other": "{ shortcut: read-only, services: { other: { shortcut: full-access } } }",
	} {
		doc, _, err := ensureDoc(mustDoc(t, "connections: { shop: {}, other: {} }\npermissions: "+permissions+"\n"), con, "", nil)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got, ok := doc.Permissions.Services["shop"].Ops[op.ID]; ok {
			t.Errorf("%s: wrote %q", name, got.Permission)
		}
	}
	if doc, _, err := ensureDoc(nil, con, ShortcutReadOnly, nil); err != nil || len(doc.Permissions.Services["shop"].Ops) != 0 {
		t.Errorf("made read-only: %+v, %v", doc.Permissions, err)
	}
	con.Connector = "github"
	if doc, _, err := ensureDoc(nil, con, "", nil); err != nil || servicesEntry(doc, "shop") != nil {
		t.Errorf("another connector's connection: %+v, %v", doc.Permissions, err)
	}
}
