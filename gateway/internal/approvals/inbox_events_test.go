package approvals_test

import (
	"encoding/json"
	"slices"
	"testing"
	"time"

	"viakelso.com/kelso/gateway/internal/approvals"
	"viakelso.com/kelso/gateway/internal/apps"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/events"
	"viakelso.com/kelso/gateway/internal/store"
)

// inboxEvents wires a real event queue to w's service and c's registry, both ways: the service sends the lifecycle
// events, the queue asks the service whether an app reader still sees an approval (approvals:read_all).
func inboxEvents(t *testing.T, w *world, c *clientApp) *events.Queue {
	t.Helper()
	q, err := events.NewQueue(events.QueueConfig{Store: w.store, Keys: w.keys, Wrapper: w.kw, Audit: w.audit, Clock: w.clock})
	if err != nil {
		t.Fatal(err)
	}
	w.svc = w.service(approvals.Config{Clients: c.reg, Events: q})
	q.SetApprovals(w.svc)
	return q
}

// reader is an app token for user that reads events: approvals:read_all when all. Without a taint tracker no
// reader session is needed.
func (c *clientApp) reader(user core.UserID, all bool, roles ...string) core.Principal {
	p := c.token(user, roles...)
	if all {
		p = c.inbox(user, roles...)
	}
	p.Scopes = append(p.Scopes, core.ScopeEventsRead)
	return p
}

// inboxTypes are the approval events an approval inbox follows.
var inboxTypes = []string{approvals.SystemRequested, approvals.SystemDecided, approvals.SystemCancelled, approvals.SystemExpired}

// subscribe creates p's subscription to the approval events.
func subscribe(t *testing.T, w *world, q *events.Queue, p core.Principal) core.SubscriptionID {
	t.Helper()
	sub, err := q.Create(w.ctx, p, core.SubscriptionRequest{SystemTypes: inboxTypes})
	if err != nil {
		t.Fatal(err)
	}
	return sub.ID
}

// read returns the "type subject" of every event p reads from sub, acking them.
func read(t *testing.T, w *world, q *events.Queue, p core.Principal, sub core.SubscriptionID) []string {
	t.Helper()
	page, err := q.Read(w.ctx, p, sub, "", 50, 0)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range page.Events {
		var ev struct{ Type, Subject string }
		if err := json.Unmarshal(e, &ev); err != nil {
			t.Fatal(err)
		}
		got = append(got, ev.Type+" "+ev.Subject)
	}
	if page.Cursor != "" {
		if err := q.Ack(w.ctx, p, sub, page.Cursor); err != nil {
			t.Fatal(err)
		}
	}
	return got
}

// An app with approvals:read_all gets the lifecycle events of every approval its person may decide (requested,
// decided, cancelled, expired), through its own subscription, as GET shows them: never another person's, never
// to a token of the app without the scope, and none once the setting is off.
func TestClientInboxEvents(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	c := newClientApp(w)
	q := inboxEvents(t, w, c)
	owner := c.reader(w.ownerID, true, "owner")
	alice := c.reader(w.aliceID, true, "approver")
	ownerSub, aliceSub := subscribe(t, w, q, owner), subscribe(t, w, q, alice)

	a := w.hold(w.comment("decided"))
	if _, err := c.decide(c.inbox(w.ownerID, "owner"), a.ID, "approve", nil); err != nil {
		t.Fatal(err)
	}
	b := w.hold(w.comment("cancelled"))
	if _, err := w.svc.Cancel(w.ctx, w.agent, b.ID, "no longer"); err != nil {
		t.Fatal(err)
	}
	x := w.comment("alice's")
	x.spec = core.ApproverSpec{Users: []core.UserID{w.aliceID}}
	xa := w.hold(x)
	w.clock.Advance(time.Second) // the sweep ends what expired first before the rest
	e := w.hold(w.comment("expired"))
	w.clock.Advance(48 * time.Hour)
	if _, err := w.svc.Sweep(w.ctx, w.wsp); err != nil {
		t.Fatal(err)
	}

	// A token of the app without approvals:read_all reads none of them (the approvals aren't the app's requests).
	if got := read(t, w, q, c.reader(w.ownerID, false, "owner"), ownerSub); len(got) != 0 {
		t.Fatalf("a token without approvals:read_all: %v", got)
	}
	want := []string{"approval.requested " + string(a.ID), "approval.decided " + string(a.ID),
		"approval.requested " + string(b.ID), "approval.cancelled " + string(b.ID),
		"approval.requested " + string(e.ID),
		"approval.expired " + string(a.ID), // approved, never run: it expires at the sweep too
		"approval.expired " + string(e.ID)}
	if got := read(t, w, q, owner, ownerSub); !slices.Equal(got, want) {
		t.Fatalf("the owner's inbox:\n got %v\nwant %v", got, want)
	}
	// alice decides only her own: she sees it, and none of the owner's.
	if got := read(t, w, q, alice, aliceSub); !slices.Equal(got, []string{"approval.requested " + string(xa.ID), "approval.expired " + string(xa.ID)}) {
		t.Fatalf("alice's inbox: %v", got)
	}

	// The setting off: nothing more, not even what was queued before it went off.
	later := w.hold(w.comment("later"))
	off := false
	if _, err := c.reg.Change(apps.WithHost(w.ctx), w.owner, c.app.App, core.AppPatch{SignedApprovalDecisions: &off,
		Scopes: []string{core.ScopeOpsWrite}}, "", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := w.svc.Cancel(w.ctx, w.agent, later.ID, "off"); err != nil {
		t.Fatal(err)
	}
	if got := read(t, w, q, owner, ownerSub); len(got) != 0 {
		t.Fatalf("an app without the setting: %v", got)
	}
}

// With a resolver, an approval's events are queued only for the inbox subscriptions of the people its rule resolves
// to (core.Audience.Reach), before the delivery check: a person outside the rule gets nothing queued, not only
// nothing delivered.
func TestClientInboxEventsQueuedForResolvedPeople(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	c := newClientApp(w)
	q := inboxEvents(t, w, c)
	w.svc = w.service(approvals.Config{Clients: c.reg, Events: q, Approvers: approvals.NewResolver(w.store)})
	q.SetApprovals(w.svc)
	owner, alice := c.reader(w.ownerID, true, "owner"), c.reader(w.aliceID, true, "approver")
	ownerSub, aliceSub := subscribe(t, w, q, owner), subscribe(t, w, q, alice)
	x := w.comment("for alice")
	x.spec = core.ApproverSpec{Users: []core.UserID{w.aliceID}}
	a := w.hold(x)
	queued := func(sub core.SubscriptionID) int {
		t.Helper()
		var n int
		if err := w.store.WithWorkspace(w.ctx, w.wsp, func(q *store.Queries) error {
			st, err := q.EventStats(w.ctx, string(w.wsp), string(sub))
			n = int(st.N)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := queued(ownerSub); n != 0 {
		t.Fatalf("queued for a person outside the rule: %d", n)
	}
	if got := read(t, w, q, alice, aliceSub); !slices.Equal(got, []string{approvals.SystemRequested + " " + string(a.ID)}) {
		t.Fatalf("alice's inbox: %v", got)
	}
}
