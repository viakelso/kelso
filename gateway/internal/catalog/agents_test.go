package catalog_test

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/connectors/google"
	"viakelso.com/kelso/gateway/internal/catalog"
	"viakelso.com/kelso/gateway/internal/consents"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/pkg/appuse"
	"viakelso.com/kelso/pkg/manifest"
)

func googleRegistry(t *testing.T) *catalog.Registry {
	t.Helper()
	mf, err := manifests.Get("google", 1)
	if err != nil {
		t.Fatal(err)
	}
	m, err := manifest.Decode(mf.JSON)
	if err != nil {
		t.Fatal(err)
	}
	r, err := catalog.NewRegistry(catalog.Source{Connector: google.Connector(), Manifest: m, Digest: mf.Digest})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// Before Google's rule stands in the way of a call, kelso says which way agents' calls take, whether the sign-in for it is there, and
// what agents lose. From its date on the operations that only the API has carry the rule for an agent, and for nobody else.
func TestAgentRulesAtGoogle(t *testing.T) {
	start := time.Date(2027, 2, 1, 0, 0, 0, 0, time.UTC)
	full := appuse.Slot{Occupied: true}
	reg := googleRegistry(t)
	for name, c := range map[string]struct {
		at                           time.Time
		slots                        map[string]appuse.Slot
		config                       map[string]string
		byTool, signedIn, known, now bool
		lacks                        string // an operation that the sign-in's permissions don't cover
	}{
		"no sign-in, before": {at: start.Add(-time.Second), slots: map[string]appuse.Slot{"default": full}, known: true},
		"signed in, before":  {at: start.Add(-time.Second), slots: map[string]appuse.Slot{"default": full, "mcp": full}, known: true, signedIn: true, byTool: true},
		"mail alone": {at: start, slots: map[string]appuse.Slot{"default": full, "mcp": {Occupied: true, Scopes: []string{"https://www.googleapis.com/auth/gmail.modify"}}}, known: true, signedIn: true, byTool: true, now: true,
			lacks: "google.calendar.event.list"},
		"one app, before":      {at: start.Add(-time.Second), slots: map[string]appuse.Slot{"default": full}, config: map[string]string{"one_app": "yes"}, known: true, signedIn: true, byTool: true},
		"no sign-in, after":    {at: start, slots: map[string]appuse.Slot{"default": full}, known: true, byTool: true, now: true},
		"nothing is known":     {at: start, byTool: true, now: true},
		"a list can't be read": {at: start, slots: map[string]appuse.Slot{"mcp": {NoList: true}}, byTool: true, now: true},
	} {
		t.Run(name, func(t *testing.T) {
			con := conn("con_g", "g", "shared", "", catalog.StatusActive)
			con.Ref.Connector, con.Config = "google", c.config
			cat := catalog.New(reg, conns{con, conn("con_off", "off", "shared", "", catalog.StatusDisabled)}, nil)
			cat.UseClock(testkit.NewClock(c.at))
			cat.UseConsents(func(context.Context, core.WorkspaceID, ...core.ConnectionID) (consents.Known, error) {
				return consents.Known{"con_g": c.slots}, nil
			})
			all, err := cat.AgentRules(t.Context(), "wsp_x", "con_g", "con_off")
			if err != nil || len(all) != 1 {
				t.Fatalf("%v, %v", all, err)
			}
			r := all["con_g"]
			lost := func(op string) bool {
				return slices.ContainsFunc(r.APIOnly, func(d core.OpDef) bool { return d.Op.ID == op })
			}
			if r.ByTool != c.byTool || r.SignedIn != c.signedIn || r.Known != c.known || r.InForce != c.now || !r.Raw || len(r.Watches) != 2 {
				t.Errorf("%+v", r)
			}
			if !lost("google.mail.attachment.download") || !lost("google.draft.delete") || !lost("google.history.list") || lost("google.message.get") {
				t.Errorf("agents lose %v", r.APIOnly)
			}
			short := func(op string) bool {
				return slices.ContainsFunc(r.Lacks, func(d core.OpDef) bool { return d.Op.ID == op })
			}
			if len(r.Lacks) > 0 != (c.lacks != "") || c.lacks != "" && !short(c.lacks) || short("google.message.get") {
				t.Errorf("the sign-in lacks %v", r.Lacks)
			}
			p := core.Principal{Workspace: "wsp_x", ID: "usr_a", Chain: core.Chain{IDs: []core.PrincipalID{"usr_a"}}}
			for _, without := range []bool{false, true} {
				p.WithoutAgent = without
				ops, err := cat.Ops(t.Context(), p)
				if err != nil {
					t.Fatal(err)
				}
				for _, d := range ops {
					if barred := c.now && !without && lost(d.Op.ID); (d.Barred != "") != barred || barred && !strings.Contains(d.Barred, "Google's rule") {
						t.Errorf("without an agent %t, %s: %q", without, d.Op.ID, d.Barred)
					}
				}
			}
		})
	}
}

// A service without such a rule has nothing to say.
func TestAgentRulesWithoutARule(t *testing.T) {
	cat := catalog.New(registry(t), conns{conn("con_a", "a", "shared", "", catalog.StatusActive)}, nil)
	if all, err := cat.AgentRules(t.Context(), "wsp_x", "con_a"); err != nil || len(all) != 0 {
		t.Errorf("%v, %v", all, err)
	}
}
