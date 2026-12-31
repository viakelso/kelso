package policy

import (
	"testing"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
)

// Opening a browser doesn't ask where everything is allowed, and nowhere else unless somebody chose that for it. A denial
// stays one.
func TestOpeningABrowser(t *testing.T) {
	allow, ask, deny := core.OutcomeAllow, core.OutcomeAsk, core.OutcomeDeny
	open := desc(func(d *core.Descriptor) {
		op := core.OpBrowserOpen()
		d.Op, d.Connection.Label, d.Connection.Connector = &op, "shop", core.ConnectorBrowser
	})
	for name, c := range map[string]struct {
		permissions string
		want        core.Outcome
	}{
		"full access":                 {"{ shortcut: full-access }", allow},
		"full access for the profile": {"{ shortcut: read-only, services: { shop: { shortcut: full-access } } }", allow},
		"full access for another":     {"{ shortcut: trusted-writes, services: { other: { shortcut: full-access } } }", ask},
		"balanced":                    {"{ shortcut: trusted-writes }", ask},
		"approve writes":              {"{ shortcut: approve-writes }", ask},
		"read-only":                   {"{ shortcut: read-only }", deny},
		"high-risk alone allowed":     {"{ read: allow, write: ask, outward: ask, high_risk: allow }", ask},
		"writes denied":               {"{ read: allow, write: deny, outward: allow, high_risk: allow }", ask},
		"all but high-risk allowed":   {"{ read: allow, write: allow, outward: allow, high_risk: deny }", deny},
		"messages in your name ask":   {"{ shortcut: full-access, send_as_you: ask }", ask},
		"less than full for it":       {"{ shortcut: full-access, services: { shop: { outward: ask } } }", ask},
		"read-only for it":            {"{ shortcut: full-access, services: { shop: { shortcut: read-only } } }", deny},
		"it asks by its own choice":   {"{ shortcut: full-access, services: { shop: { ops: { kelso.browser.open: { permission: ask, categories: [high_risk] } } } } }", ask},
		"it is denied by its own":     {"{ shortcut: full-access, services: { shop: { ops: { kelso.browser.open: deny } } } }", deny},
		"it is allowed by its own":    {"{ shortcut: approve-writes, services: { shop: { ops: { kelso.browser.open: { permission: allow, categories: [high_risk] } } } } }", allow},
	} {
		p := mustPolicy(t, "version: 1\nconnections: { shop: {}, other: {} }\npermissions: "+c.permissions+"\n")
		if got := decide(p, open); got.Outcome != c.want {
			t.Errorf("%s: %s (%v), want %s", name, got.Outcome, got.Reasons, c.want)
		}
	}
	p := mustPolicy(t, "version: 1\nconnections: { shop: {}, other: {} }\npermissions: { shortcut: full-access }\nrules: [{ id: r, match: { op: { id: [kelso.browser.open] } }, outcome: ask }]\n")
	if got := decide(p, open); got.Outcome != ask {
		t.Errorf("a rule that asks, under full access: %+v", got)
	}
}

// A new profile follows the settings: nothing is written for it.
func TestANewBrowserProfileFollowsTheSettings(t *testing.T) {
	con := core.ConnectionRef{ID: core.ConnectionID(ids.New(ids.PrefixConnection)), Label: "shop", Connector: core.ConnectorBrowser, Scope: "shared"}
	doc, _, err := ensureDoc(mustDoc(t, "connections: {}\npermissions: { shortcut: full-access }\n"), con, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := doc.Connections["shop"]; !ok || servicesEntry(doc, "shop") != nil {
		t.Errorf("%+v, %+v", doc.Connections, doc.Permissions)
	}
}

// Having a profile ask under full access takes nothing away from anybody's protection, so it needs no touch. The other way
// round does.
func TestOpeningABrowserLoosened(t *testing.T) {
	const full, asks = "{ shortcut: full-access }", "{ shortcut: full-access, services: { shop: { ops: { kelso.browser.open: { permission: ask, categories: [high_risk] } } } } }"
	doc := func(permissions string) *Document {
		return mustDoc(t, "connections: { shop: {} }\npermissions: "+permissions+"\n")
	}
	if got := WideningReasons(doc(full), doc(asks)); len(got) != 0 {
		t.Errorf("tightened: %v", got)
	}
	for name, c := range map[string][2]string{
		"no longer asks":         {asks, full},
		"asks instead of denied": {"{ read: allow, write: allow, outward: allow, high_risk: deny }", "{ read: allow, write: allow, outward: allow, high_risk: deny, services: { shop: { ops: { kelso.browser.open: { permission: ask, categories: [high_risk] } } } } }"},
	} {
		if len(WideningReasons(doc(c[0]), doc(c[1]))) == 0 {
			t.Errorf("%s: no loosening", name)
		}
	}
}
