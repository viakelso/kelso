package content_test

// A release is screened again in the value's reading context, lifting only the decision to withhold, and is never
// decided in a batch.

import (
	"encoding/json"
	"strings"
	"testing"

	"viakelso.com/kelso/gateway/internal/content"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/screen"
	"viakelso.com/kelso/screen/filter"
)

// screened runs the real filter over doc, read by p through op with the field map fm under the world's rules, stores
// what it withheld for a call of p, and returns the stored ids.
func (w *world) screened(p core.Principal, op screen.Op, fm screen.FieldMap, doc any) []core.WithheldID {
	w.t.Helper()
	out, _ := json.Marshal(doc)
	op.PrincipalKind = string(p.Kind)
	f, sc := filter.New().FilterResponse(w.ctx, screen.Connection{ID: string(w.con.Ref.ID), Label: "github",
		Connector: "github", Mode: "enforce", Rules: w.rules, Sensitive: w.sensitive, Issuer: w.issuer}, op, fm, out)
	if len(f.Withheld) == 0 || len(sc.Unscreened) > 0 {
		w.t.Fatalf("the filter withheld %d values: %s", len(f.Withheld), f.JSON)
	}
	w.tx(func(q *store.Queries) error {
		return w.svc.Put(w.ctx, q, w.wsp, core.WithheldOwner{Session: p.Session, Call: core.CallID(ids.New(ids.PrefixCall)),
			Connection: w.con.Ref.ID}, core.CameBy(w.con.Ref.ID, ""), f.Withheld)
	})
	var out2 []core.WithheldID
	for _, v := range f.Withheld {
		w.made = append(w.made, core.WithheldID(v.ID))
		out2 = append(out2, core.WithheldID(v.ID))
	}
	return out2
}

var issueGet = screen.Op{ID: "github.issue.get", Version: 1}

// A withheld item is released with the path-scoped mask on its customer still applied.
func TestReleasedItemKeepsItsPathScopedMask(t *testing.T) {
	w := newWorld(t)
	w.rules = []screen.DataRule{
		{Name: "customer-names", Match: screen.Match{Path: "items[*].customer"}, Action: screen.ActionMask},
		{Name: "vip-items", Match: screen.Match{Path: "items[*].subject", Value: &screen.ValueMatch{Glob: "VIP*"}},
			Action: screen.ActionWithhold, Unit: screen.UnitItem},
	}
	fm := screen.FieldMap{FreeText: []string{"items[*].subject", "items[*].customer"},
		Item: &manifest.ItemMap{Path: "items[*]", Subject: "subject"}}
	doc := map[string]any{"items": []any{
		map[string]any{"subject": "Plain order", "customer": "Dana Plain"},
		map[string]any{"subject": "VIP order", "customer": "Erin Vip"},
	}}
	got := w.screened(w.agent, issueGet, fm, doc)
	if len(got) != 1 {
		t.Fatalf("withheld %d values", len(got))
	}
	rel := w.released(w.agent, got[0])
	if strings.Contains(string(rel.Value), "Erin Vip") || !strings.Contains(string(rel.Value), "VIP order") ||
		strings.Contains(string(rel.Value), "Dana Plain") {
		t.Fatalf("released %s", rel.Value)
	}
}

// Rules scoped by op and by scope (a partition of the output) still apply to the released value.
func TestReleaseKeepsOpAndScopeRules(t *testing.T) {
	const addr = "frank@example.com"
	email := &screen.DetectorMatch{Kind: screen.KindEmail}
	withholdBody := screen.DataRule{Name: "bodies", Match: screen.Match{Path: "body"}, Action: screen.ActionWithhold}
	for name, mask := range map[string]screen.DataRule{
		"op":    {Name: "issue-emails", Match: screen.Match{Op: []string{"github.issue.*"}, Detector: email}, Action: screen.ActionMask},
		"scope": {Name: "acme-emails", Match: screen.Match{Scope: map[string]string{"repo": "acme/*"}, Detector: email}, Action: screen.ActionMask},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			w.rules = []screen.DataRule{withholdBody, mask}
			fm := screen.FieldMap{FreeText: []string{"body"}, Scope: map[string]string{"repo": "repo"}}
			got := w.screened(w.agent, issueGet, fm, map[string]any{"repo": "acme/web", "body": "write to " + addr})
			txt := plain(t, w.released(w.agent, got[0]))
			if strings.Contains(txt, addr) || !strings.Contains(txt, "write to") {
				t.Fatalf("released %q", txt)
			}
		})
	}
}

// Lifting the agent-scoped withhold of emails does not cancel the broader mask of emails under it.
func TestLiftedWithholdKeepsTheMaskUnderIt(t *testing.T) {
	w := newWorld(t)
	const addr = "grace@example.com"
	email := &screen.DetectorMatch{Kind: screen.KindEmail}
	w.rules = []screen.DataRule{
		{Name: "emails", Match: screen.Match{Detector: email}, Action: screen.ActionMask},
		{Name: "agent-emails", Match: screen.Match{Detector: email, Principal: &screen.PrincipalMatch{Kinds: []string{"agent"}}},
			Action: screen.ActionWithhold},
	}
	got := w.screened(w.agent, issueGet, screen.FieldMap{FreeText: []string{"body"}}, map[string]any{"body": "mail " + addr})
	rel := w.released(w.agent, got[0])
	if strings.Contains(string(rel.Value), addr) || !strings.Contains(string(rel.Value), "[kelso:masked") {
		t.Fatalf("released %s", rel.Value)
	}
}

// Releases are approved one at a time; a statement over two of them is refused.
func TestReleasesAreNeverBatched(t *testing.T) {
	w := newWorld(t)
	var as []core.ApprovalID
	for _, body := range []string{"first body", "second body"} {
		a, err := w.svc.Request(w.ctx, w.agent, w.withhold(w.agent, body))
		if err != nil {
			t.Fatal(err)
		}
		as = append(as, a.ID)
	}
	if _, err := w.apr.Statement(w.ctx, w.owner, as); err == nil {
		t.Fatal("a statement over two releases was issued")
	}
	if _, err := w.apr.Statement(w.ctx, w.owner, as[:1]); err != nil {
		t.Fatalf("a statement over one release: %v", err)
	}
}

// A list of approvals renders no release preview; only opening one does.
func TestListRendersNoReleasePreview(t *testing.T) {
	w := newWorld(t)
	a, err := w.svc.Request(w.ctx, w.agent, w.withhold(w.agent, "the listed body"))
	if err != nil {
		t.Fatal(err)
	}
	list, _, err := w.apr.List(w.ctx, w.owner, core.ApprovalFilter{})
	if err != nil || len(list) == 0 {
		t.Fatalf("list %d (%v)", len(list), err)
	}
	for _, x := range list {
		if strings.Contains(x.Approval.Preview.Text, "the listed body") {
			t.Fatal("the list rendered the value")
		}
	}
	if v, err := w.apr.View(w.ctx, w.owner, a.ID); err != nil || !strings.Contains(v.Approval.Preview.Text, "the listed body") {
		t.Fatalf("view %q (%v)", v.Approval.Preview.Text, err)
	}
}

// The WithheldStore port's Release screens with the connection's current rules, not the defaults.
func TestPortReleaseUsesTheConnectionsRules(t *testing.T) {
	w := newWorld(t)
	const addr = "heidi@example.com"
	w.rules = []screen.DataRule{{Name: "emails", Match: screen.Match{Detector: &screen.DetectorMatch{Kind: screen.KindEmail}},
		Action: screen.ActionMask}}
	id := w.withhold(w.agent, "mail "+addr+" today")
	var out json.RawMessage
	w.tx(func(q *store.Queries) error {
		var err error
		out, err = w.svc.Release(w.ctx, q, w.wsp, core.WithheldOwner{Session: w.agent.Session}, id)
		return err
	})
	if strings.Contains(string(out), addr) || !strings.Contains(string(out), "today") {
		t.Fatalf("released %s", out)
	}
}

// A release that waited across the update recorded no owner of its requester. It is a person's, so a rule for people still masks.
func TestWaitingReleaseWithoutAnOwnerIsAPersons(t *testing.T) {
	w := newWorld(t)
	const addr = "judy@example.com"
	w.rules = []screen.DataRule{{Name: "emails", Match: screen.Match{Principal: &screen.PrincipalMatch{Of: []string{screen.OfPerson}},
		Detector: &screen.DetectorMatch{Kind: screen.KindEmail}}, Action: screen.ActionMask}}
	id := w.withhold(w.agent, "mail "+addr+" today")
	a, err := w.svc.Request(w.ctx, w.agent, id)
	if err != nil {
		t.Fatal(err)
	}
	w.exec("UPDATE content_releases SET requester = requester - 'of'")
	w.approve(a.ID)
	resp, err := w.p.ExecuteApproved(w.ctx, w.wsp, a.ID)
	if err != nil || resp.Internal == nil {
		t.Fatalf("execute: %v", err)
	}
	var rel content.Released
	if err := json.Unmarshal(resp.Internal.Result, &rel); err != nil {
		t.Fatal(err)
	}
	if txt := plain(t, rel); strings.Contains(txt, addr) || !strings.Contains(txt, "today") {
		t.Fatalf("released %q", txt)
	}
}

// A rule added while a release waits applies to the preview and the release; a rule removed while it waits still
// applies.
func TestRuleChangesWhileAReleaseWaits(t *testing.T) {
	const addr = "ivan@example.com"
	mask := []screen.DataRule{{Name: "emails", Match: screen.Match{Detector: &screen.DetectorMatch{Kind: screen.KindEmail}},
		Action: screen.ActionMask}}
	for name, c := range map[string]struct{ before, after []screen.DataRule }{
		"added":   {nil, mask},
		"removed": {mask, nil},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			w.rules = c.before
			id := w.withhold(w.agent, "mail "+addr+" today")
			a, err := w.svc.Request(w.ctx, w.agent, id)
			if err != nil {
				t.Fatal(err)
			}
			w.rules = c.after
			v, err := w.apr.View(w.ctx, w.owner, a.ID)
			if err != nil || strings.Contains(v.Approval.Preview.Text, addr) || !strings.Contains(v.Approval.Preview.Text, "today") {
				t.Fatalf("preview %q (%v)", v.Approval.Preview.Text, err)
			}
			w.approve(a.ID)
			resp, err := w.p.ExecuteApproved(w.ctx, w.wsp, a.ID)
			if err != nil || resp.Internal == nil {
				t.Fatalf("execute: %v", err)
			}
			var rel content.Released
			if json.Unmarshal(resp.Internal.Result, &rel) != nil || strings.Contains(plain(t, rel), addr) {
				t.Fatalf("released %s", resp.Internal.Result)
			}
		})
	}
}

// An injection value's context is the output as the data rules left it, so a span another rule withheld inside the
// field is released as its marker (escaped, under its own id), never as the span.
func TestInjectionReleaseKeepsAnotherValuesMarker(t *testing.T) {
	w := newWorld(t)
	w.rules = []screen.DataRule{{Name: "emails", Match: screen.Match{Detector: &screen.DetectorMatch{Kind: screen.KindEmail}},
		Action: screen.ActionWithhold}}
	body := "Build result: [kelso:withheld email w_abcdefghijklmnop] ok"
	id := w.put(w.agent, content.ReasonInjection, map[string]any{"body": body}, "body", false)
	got := plain(t, w.released(w.agent, id))
	if !strings.Contains(got, "kelso:withheld email w_abcdefghijklmnop]") || !strings.Contains(got, "Build result") {
		t.Fatalf("released %q", got)
	}
}
