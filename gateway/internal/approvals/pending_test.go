package approvals_test

import (
	"testing"
	"time"
)

// TestPendingFor: the pending, unexpired approvals a user may decide with a passkey, oldest first: what a
// notification counts (ADR-0054). Another user outside the approver spec, the user's own request and an expired
// approval are left out; the summary and preview are never part of it.
func TestPendingFor(t *testing.T) {
	w := newWorld(t)
	a := w.hold(w.comment("first"))
	w.clock.Advance(time.Second)
	b := w.hold(w.comment("second"))
	own := w.comment("mine")
	own.by = w.owner
	own.session = ""
	w.hold(own)
	short := w.comment("short")
	short.expires = 5 * time.Minute
	w.hold(short)
	w.clock.Advance(6 * time.Minute)

	got, err := w.svc.PendingFor(w.ctx, w.wsp, w.ownerID, []string{"owner"})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].ID != a.ID || got[1].ID != b.ID {
		t.Fatalf("pending %+v, want %s then %s", got, a.ID, b.ID)
	}
	if got[0].Requester != w.agent.ID || got[0].Service != "github" {
		t.Fatalf("item %+v", got[0])
	}
	// alice holds the approver role; the default spec asks the owner only.
	if got, err := w.svc.PendingFor(w.ctx, w.wsp, w.aliceID, []string{"approver"}); err != nil || len(got) != 0 {
		t.Fatalf("alice: %+v %v", got, err)
	}
	// Decided requests leave.
	if _, err := w.deny(w.owner, a.ID, ""); err != nil {
		t.Fatal(err)
	}
	if got, _ := w.svc.PendingFor(w.ctx, w.wsp, w.ownerID, []string{"owner"}); len(got) != 1 || got[0].ID != b.ID {
		t.Fatalf("after deny %+v", got)
	}
}
