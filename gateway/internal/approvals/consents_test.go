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
// decides sees that it is withheld and why, and can only deny it. What another product's call or another credential brought stays,
// and so the same call for another consumer is an approval of its own.
func TestAnApprovalShowsWithheldContentAsWithheld(t *testing.T) {
	t.Parallel()
	const app, held = "app_planner", "what the service holds"
	w := newWorld(t)
	hold := func(text string, o core.Origin) core.ApprovalID {
		c := w.comment(text)
		c.by.App = map[bool]string{true: app}[o.Consumer == app]
		r := w.holdRequest(c)
		r.Preview, r.Origin = kit.Preview{Before: held, After: text}, o
		a, err := w.svc.Hold(w.ctx, r)
		if err != nil {
			t.Fatal(err)
		}
		return a.ID
	}
	mine := hold("a reply", core.CameBy(w.con, grant.ConsumerPrograms))
	others, other := hold("a reply", core.CameBy(w.con, app)), hold("another reply", core.CameBy(w.con, grant.ConsumerPrograms, "mcp"))
	all := []core.ApprovalID{mine, others, other}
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
			// The one whose preview came by another slot is shown, but its call would use this one.
			if want := map[bool]problem.Code{true: problem.UseNotPermitted}[withdrawn && id != others]; code(err) != want {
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

// A consent can be withdrawn after the statement was made and before it comes back signed. Then the yes isn't taken, whoever
// gives it and by which way, and nothing of it is recorded: the same one counts after they agreed again. A no always counts.
func TestAWithdrawalBeforeTheYesCounts(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	c := newClientApp(w)
	p := c.token(w.ownerID, "owner")
	withdrawn := func(v bool) {
		storetest.SetConsents(t, w.db, string(w.wsp), string(w.con), "default", appuse.Slot{Mode: appuse.Hosted, Occupied: true,
			Caller: appuse.CallerNamed, Entries: []appuse.SlotEntry{{Workspace: true, Withdrawn: v}, {Apps: []string{string(c.app.App)}, Withdrawn: v}}})
	}
	for name, ask := range map[string]func(id core.ApprovalID) (yes, no func() (core.Approval, error)){
		"with a passkey": func(id core.ApprovalID) (_, _ func() (core.Approval, error)) {
			in, _, err := w.sign(w.owner, w.ownerKey, id)
			if err != nil {
				t.Fatal(err)
			}
			return func() (core.Approval, error) { return w.svc.Decide(w.ctx, w.owner, in) },
				func() (core.Approval, error) { return w.deny(w.owner, id, "") }
		},
		"through an app": func(id core.ApprovalID) (_, _ func() (core.Approval, error)) {
			st := c.statement(p, id)
			say := func(what string) func() (core.Approval, error) {
				jws := c.sign(w.ownerID, st, what, nil)
				return func() (core.Approval, error) { return w.svc.ClientDecide(w.ctx, p, id, jws) }
			}
			return say("approve"), say("reject")
		},
	} {
		for _, deny := range []bool{false, true} {
			withdrawn(false)
			a := w.hold(c.ask(name + map[bool]string{true: ", denied"}[deny]))
			yes, no := ask(a.ID)
			withdrawn(true)
			if _, err := yes(); code(err) != problem.UseNotPermitted {
				t.Fatalf("%s: approved after the withdrawal: %v", name, err)
			}
			if got := w.decisions(a.ID); len(got) != 0 || w.row(a.ID).Status != string(core.ApprovalPending) {
				t.Errorf("%s: recorded %+v", name, got)
			}
			want := core.ApprovalDenied
			if !deny {
				withdrawn(false)
				no, want = yes, core.ApprovalApproved
			}
			if got, err := no(); err != nil || got.Status != want {
				t.Errorf("%s: %s %v, want %s", name, got.Status, err, want)
			}
		}
	}
}

// An approval from before it was kept what its content came by says so by its connection and its requester.
func TestAnApprovalFromBeforeFollowsItsConsent(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a := w.hold(w.comment("from before"))
	w.exec("UPDATE approvals SET context = context - 'origin' - 'use'")
	for _, withdrawn := range []bool{false, true} {
		storetest.SetConsents(t, w.db, string(w.wsp), string(w.con), "default", storetest.Consents(withdrawn, "app_planner"))
		v, err := w.svc.View(w.ctx, w.owner, a.ID)
		if err != nil || (v.Approval.Withheld != nil) != withdrawn {
			t.Errorf("withdrawn %v: %+v %v", withdrawn, v.Approval.Withheld, err)
		}
		if _, err := w.svc.Statement(w.ctx, w.owner, []core.ApprovalID{a.ID}); (code(err) == problem.UseNotPermitted) != withdrawn {
			t.Errorf("withdrawn %v: to sign: %v", withdrawn, err)
		}
	}
}

// What the call of an approval from before would need isn't known. Its yes isn't refused for that: the broker decides the call.
func TestAnApprovalFromBeforeIsntRefusedForItsScopes(t *testing.T) {
	t.Parallel()
	const app = "app_planner"
	w := newWorld(t)
	c := w.comment("from before")
	c.by.App = app
	a := w.hold(c)
	storetest.SetConsents(t, w.db, string(w.wsp), string(w.con), "default", appuse.Slot{Mode: appuse.Hosted, Occupied: true,
		Caller: appuse.CallerNamed, Scopes: []string{"read", "history"}, Entries: []appuse.SlotEntry{{Apps: []string{app}, Scopes: []string{"read"}}}})
	if _, err := w.svc.Statement(w.ctx, w.owner, []core.ApprovalID{a.ID}); code(err) != problem.UseNotPermitted {
		t.Fatalf("one that says nothing of its scopes: %v", err)
	}
	w.exec("UPDATE approvals SET context = context - 'origin' - 'use'")
	if got, err := w.approve(w.owner, w.ownerKey, a.ID); err != nil || got.Status != core.ApprovalApproved {
		t.Errorf("from before: %s %v", got.Status, err)
	}
}

// A call isn't held without saying what its preview came by.
func TestHoldWantsAnOrigin(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	for _, o := range []core.Origin{{}, {Consumer: grant.ConsumerPrograms}, core.CameBy("con_other", grant.ConsumerPrograms)} {
		r := w.holdRequest(w.comment("x"))
		r.Origin = o
		if _, err := w.svc.Hold(w.ctx, r); code(err) != problem.Internal {
			t.Errorf("%+v: %v", o, err)
		}
	}
}
