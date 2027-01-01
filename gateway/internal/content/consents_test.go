package content_test

import (
	"encoding/json"
	"strings"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/storetest"
	"viakelso.com/kelso/pkg/grant"
)

// A withheld value came by the connection's credential, like the answer it was taken out of: nobody gets it while the consent is
// withdrawn for whoever it was read for, neither by a new request nor by one that was approved before. It isn't erased.
func TestAWithheldValueFollowsItsConsent(t *testing.T) {
	const app = "app_planner"
	w := newWorld(t)
	secret := canary.New("consent")
	put := func(consumer string) core.WithheldID {
		vals := w.filtered("mail " + secret)
		w.tx(func(q *store.Queries) error {
			return w.svc.Put(w.ctx, q, w.wsp, core.WithheldOwner{Session: w.agent.Session, Call: core.CallID(ids.New(ids.PrefixCall)),
				Connection: w.con.Ref.ID}, core.CameBy(w.con.Ref.ID, consumer), vals)
		})
		return core.WithheldID(vals[0].ID)
	}
	consents := func(withdrawn bool) {
		storetest.SetConsents(t, w.db, string(w.wsp), string(w.con.Ref.ID), "default", storetest.Consents(withdrawn, app))
	}
	refused := func(what string, err error) {
		t.Helper()
		if code(err) != problem.UseNotPermitted || strings.Contains(err.Error(), secret) {
			t.Errorf("%s: %v", what, err)
		}
	}
	shows := func(id core.ApprovalID, withheld bool) {
		t.Helper()
		v, err := w.apr.View(w.ctx, w.owner, id)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(v)
		if (v.Approval.Withheld != nil) != withheld || strings.Contains(string(b), secret) == withheld {
			t.Errorf("the approval shows %s, want withheld %v", b, withheld)
		}
	}
	// One from before who it was for was kept counts as for whoever asks.
	mine, others, before := put(grant.ConsumerPrograms), put(app), put(app)
	w.exec("UPDATE withheld_items SET origin = NULL WHERE id = '" + string(before) + "'")

	consents(false)
	a, err := w.svc.Request(w.ctx, w.agent, mine)
	if err != nil {
		t.Fatal(err)
	}
	shows(a.ID, false)
	w.approve(a.ID)
	consents(true)
	shows(a.ID, true)
	if _, err := w.p.ExecuteApproved(w.ctx, w.wsp, a.ID); err == nil {
		t.Error("an approval from before the withdrawal released the value")
	} else {
		refused("executed", err)
	}
	for what, id := range map[string]core.WithheldID{"a new request": mine, "a value from before": before} {
		_, err := w.svc.Request(w.ctx, w.agent, id)
		refused(what, err)
	}
	w.tx(func(q *store.Queries) error {
		_, err := w.svc.Release(w.ctx, q, w.wsp, core.WithheldOwner{Session: w.agent.Session}, mine)
		refused("released at once", err)
		return nil
	})
	if _, err := w.svc.Request(w.ctx, w.agent, others); err != nil {
		t.Errorf("another product's: %v", err)
	}
	if !w.stored(mine) {
		t.Fatal("the value was erased")
	}
	consents(false)
	again, err := w.svc.Request(w.ctx, w.agent, mine)
	if err != nil {
		t.Fatalf("after they agreed again: %v", err)
	}
	w.approve(again.ID)
	resp, err := w.p.ExecuteApproved(w.ctx, w.wsp, again.ID)
	if err != nil || resp.Internal == nil || !strings.Contains(string(resp.Internal.Result), secret) {
		t.Errorf("after they agreed again: %v", err)
	}
	// The released value waits for its requester, and can be withdrawn there too.
	consents(true)
	done, err := w.apr.Get(w.ctx, w.wsp, again.ID)
	if err != nil {
		t.Fatal(err)
	}
	got, ok := w.results.Look(w.ctx, w.wsp, w.agent, done)
	if !ok || got.Response.Internal != nil {
		t.Errorf("a released value after the withdrawal: %v %+v", ok, got)
	}
	refused("the released value", got.Err)
	assertNoCanary(t, w, secret, nil)
}
