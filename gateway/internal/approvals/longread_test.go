package approvals_test

import (
	"context"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/store"
)

// The approval of a long read covers a page of it only for the same requester in the same session, for 24 hours, until the
// read ends, and while its approvers are those the rule names.
func TestCoversPage(t *testing.T) {
	t.Parallel()
	approvers := core.ApproverSpec{Roles: []string{"approver"}}
	hold := func(w *world, read bool) core.HoldRequest {
		c := w.comment("x")
		c.spec = approvers
		h := w.holdRequest(c)
		h.Descriptor.Connection.AccountKey = "ann"
		h.Descriptor.Op.Kind, h.Descriptor.Op.Wire, h.RH, h.LongRead = "read", "multi", nil, read
		return h
	}
	endRead := func(w *world, id core.ApprovalID, p core.Principal) {
		if err := w.store.WithWorkspace(w.ctx, w.wsp, func(q *store.Queries) error { return w.svc.EndRead(w.ctx, q, id, p) }); err != nil {
			w.t.Fatal(err)
		}
	}
	for _, c := range []struct {
		name   string
		plain  bool // not a long read
		noAcct bool // held while the account isn't known
		status core.ApprovalStatus
		change func(*world, core.ApprovalID, *core.Descriptor)
		now    core.ApproverSpec
		deny   bool
		want   bool
	}{
		{name: "the next page", want: true},
		{name: "just before the day is over", want: true,
			change: func(w *world, _ core.ApprovalID, _ *core.Descriptor) { w.clock.Advance(24*time.Hour - time.Second) }},
		{name: "after a day",
			change: func(w *world, _ core.ApprovalID, _ *core.Descriptor) { w.clock.Advance(24 * time.Hour) }},
		{name: "after its last page",
			change: func(w *world, id core.ApprovalID, _ *core.Descriptor) { endRead(w, id, w.agent) }},
		{name: "after somebody else's last page", want: true,
			change: func(w *world, id core.ApprovalID, _ *core.Descriptor) { endRead(w, id, w.dev) }},
		{name: "a read of one page", plain: true},
		{name: "a first page that failed", status: core.ApprovalFailed},
		{name: "a rule that names others", now: core.ApproverSpec{Roles: []string{"owner"}}},
		{name: "a rule that forbids", deny: true},
		{name: "another agent of the same person", change: func(w *world, _ core.ApprovalID, d *core.Descriptor) { d.Principal = w.dev }},
		{name: "another session", change: func(_ *world, _ core.ApprovalID, d *core.Descriptor) {
			d.Session.ID = core.SessionID(ids.New(ids.PrefixSession))
		}},
		{name: "the session it went on in", want: true, change: func(w *world, id core.ApprovalID, d *core.Descriptor) {
			line := w.line(3)
			w.exec("UPDATE approvals SET session_id = '" + string(line[0]) + "' WHERE id = '" + string(id) + "'")
			d.Session.ID = line[2]
		}},
		{name: "another login", change: func(_ *world, _ core.ApprovalID, d *core.Descriptor) {
			d.Principal.Family = core.FamilyID(ids.New(ids.PrefixFamily))
		}},
		{name: "through an app", change: func(_ *world, _ core.ApprovalID, d *core.Descriptor) { d.Principal.App = "app_x" }},
		{name: "after a stop", change: func(_ *world, _ core.ApprovalID, d *core.Descriptor) { d.Principal.ManagedEpoch++ }},
		{name: "another connection", change: func(_ *world, _ core.ApprovalID, d *core.Descriptor) {
			d.Connection.ID = core.ConnectionID(ids.New(ids.PrefixConnection))
		}},
		{name: "another account or server behind the connection", change: func(_ *world, _ core.ApprovalID, d *core.Descriptor) {
			d.Connection.AccountKey = "bob"
		}},
		{name: "an account that was never known", noAcct: true},
		{name: "an account known only since", noAcct: true, change: func(_ *world, _ core.ApprovalID, d *core.Descriptor) {
			d.Connection.AccountKey = "ann"
		}},
		{name: "an account no longer known", change: func(_ *world, _ core.ApprovalID, d *core.Descriptor) {
			d.Connection.AccountKey = ""
		}},
		{name: "an approval that keeps no account", change: func(w *world, id core.ApprovalID, _ *core.Descriptor) {
			w.exec("UPDATE approvals SET context = context - 'read_account' WHERE id = '" + string(id) + "'")
		}},
		{name: "an approval that keeps no account, and none known now", change: func(w *world, id core.ApprovalID, d *core.Descriptor) {
			w.exec("UPDATE approvals SET context = context - 'read_account' WHERE id = '" + string(id) + "'")
			d.Connection.AccountKey = ""
		}},
		{name: "another op", change: func(_ *world, _ core.ApprovalID, d *core.Descriptor) {
			o := *d.Op
			o.ID = "github.issue.list"
			d.Op = &o
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			h := hold(w, !c.plain)
			if c.noAcct {
				h.Descriptor.Connection.AccountKey = ""
			}
			w.policy.Func = asks(approvers, false)
			a, err := w.svc.Hold(w.ctx, h)
			if err != nil {
				t.Fatal(err)
			}
			covers := func(d core.Descriptor, spec core.ApproverSpec) (core.Decision, bool) {
				t.Helper()
				dec, ok, err := w.svc.CoversPage(context.Background(), a.ID, d,
					core.Decision{Outcome: core.OutcomeAsk, Rules: []string{"writes"}, Approvers: spec}, false)
				if err != nil {
					t.Fatal(err)
				}
				return dec, ok
			}
			if _, ok := covers(h.Descriptor, approvers); ok {
				t.Fatal("covered while it waits for a person")
			}
			if _, err := w.approve(w.alice, w.aliceKey, a.ID); err != nil {
				t.Fatal(err)
			}
			if _, err := w.svc.Claim(w.ctx, w.wsp, a.ID); err != nil {
				t.Fatal(err)
			}
			if c.status == "" {
				c.status = core.ApprovalExecuted
			}
			if err := w.svc.Finish(w.ctx, w.wsp, a.ID, core.ExecutionResult{Status: c.status}); err != nil {
				t.Fatal(err)
			}
			d := h.Descriptor
			if c.change != nil {
				c.change(w, a.ID, &d)
			}
			if c.deny {
				w.policy.Func = func(core.Descriptor, core.DecisionContext) core.Decision {
					return core.Decision{Outcome: core.OutcomeDeny}
				}
			}
			spec := approvers
			if len(c.now.Roles) > 0 {
				spec = c.now
			}
			dec, ok := covers(d, spec)
			if ok != c.want || ok != (dec.Outcome == core.OutcomeAllow) || c.deny && dec.Outcome != core.OutcomeDeny {
				t.Fatalf("covered: %v, want %v (%s)", ok, c.want, dec.Outcome)
			}
		})
	}
}

// The first page, too, reads only the account that the approver was asked about.
func TestAReadsFirstPageKeepsItsAccount(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	c := w.comment("x")
	c.spec = core.ApproverSpec{Roles: []string{"approver"}}
	h := w.holdRequest(c)
	h.Descriptor.Connection.AccountKey = "ann"
	h.Descriptor.Op.Kind, h.Descriptor.Op.Wire, h.RH, h.LongRead = "read", "multi", nil, true
	w.policy.Func = asks(c.spec, false)
	a, err := w.svc.Hold(w.ctx, h)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.approve(w.alice, w.aliceKey, a.ID); err != nil {
		t.Fatal(err)
	}
	run, err := w.svc.Claim(w.ctx, w.wsp, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	on := func(account string) error {
		_, err := run.Again(w.ctx, func(_ context.Context, d core.Descriptor) (core.ConnectionRef, error) {
			d.Connection.AccountKey = account
			return d.Connection, nil
		})
		return err
	}
	if err := on("ann"); err != nil {
		t.Fatalf("the same account: %v", err)
	}
	wantCode(t, on("bob"), problem.Conflict)
}
