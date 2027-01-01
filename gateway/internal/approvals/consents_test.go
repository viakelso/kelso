package approvals_test

import (
	"encoding/json"
	"strings"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/store/storetest"
	"viakelso.com/kelso/pkg/appuse"
	"viakelso.com/kelso/pkg/grant"
)

// An approval's preview can show what the service holds. Once the consent is withdrawn for whoever it was fetched for, whoever
// decides sees that it is withheld and why, and can only deny it. What is another product's or none of the service's stays, and
// so the same call for another consumer is an approval of its own.
func TestAnApprovalShowsWithheldContentAsWithheld(t *testing.T) {
	t.Parallel()
	const app, held = "app_planner", "what the service holds"
	w := newWorld(t)
	hold := func(text string, o core.Origin) core.ApprovalID {
		r := w.holdRequest(w.comment(text))
		r.Preview, r.Origin = kit.Preview{Before: held, After: text}, o
		a, err := w.svc.Hold(w.ctx, r)
		if err != nil {
			t.Fatal(err)
		}
		return a.ID
	}
	mine := hold("a reply", core.Origin{Connection: w.con, Consumer: grant.ConsumerPrograms})
	others, none := hold("a reply", core.Origin{Connection: w.con, Consumer: app}), hold("a reply", core.Origin{})
	all := []core.ApprovalID{mine, others, none}
	shown := func(where string, a core.Approval, withheld bool) {
		t.Helper()
		b, err := json.Marshal(a)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(b), held) == withheld || (a.Withheld != nil) != withheld {
			t.Errorf("%s: %s, want withheld %v", where, b, withheld)
		}
		if withheld && (a.Withheld.Reason != string(appuse.NotAuthorizedForConsumer) || a.Withheld.Detail == "") {
			t.Errorf("%s: says %+v", where, a.Withheld)
		}
	}
	for _, withdrawn := range []bool{false, true, false} {
		storetest.SetConsents(t, w.db, string(w.wsp), string(w.con), "default", storetest.Consents(withdrawn, app))
		for _, id := range all {
			v, err := w.svc.View(w.ctx, w.owner, id)
			if err != nil {
				t.Fatal(err)
			}
			shown("looked at", v.Approval, withdrawn && id == mine)
			a, err := w.svc.Get(w.ctx, w.wsp, id)
			if err != nil {
				t.Fatal(err)
			}
			shown("read", a, withdrawn && id == mine)
			_, err = w.svc.Statement(w.ctx, w.owner, []core.ApprovalID{id})
			if want := map[bool]problem.Code{true: problem.UseNotPermitted}[withdrawn && id == mine]; code(err) != want {
				t.Errorf("to sign: %v, want %q", err, want)
			}
		}
		list, _, err := w.svc.List(w.ctx, w.owner, core.ApprovalFilter{})
		if err != nil || len(list) != len(all) {
			t.Fatalf("listed %d, %v", len(list), err)
		}
		for _, v := range list {
			shown("listed", v.Approval, withdrawn && v.Approval.ID == mine)
		}
	}
	storetest.SetConsents(t, w.db, string(w.wsp), string(w.con), "default", storetest.Consents(true, app))
	a, err := w.deny(w.owner, mine, "")
	if err != nil || a.Status != core.ApprovalDenied {
		t.Fatalf("denied: %s %v", a.Status, err)
	}
	shown("denied", a, true)
}
