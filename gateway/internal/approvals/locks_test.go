package approvals_test

import (
	"testing"
	"time"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
)

// A held call records the locks it holds (manifest locks); LockHolder finds it by them only while it is approved and
// not expired, or executing, and only on its own connection. Pending, executed and expired approvals hold nothing.
func TestLockHolderFindsApprovedAndExecutingCalls(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	const key = "google.mail.draft:r5001notes"
	holder := func(keys ...string) core.ApprovalID {
		t.Helper()
		id, err := w.svc.LockHolder(w.ctx, w.wsp, w.con, keys)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	hold := func(body string) core.ApprovalID {
		t.Helper()
		h := w.holdRequest(w.comment(body))
		h.Locks = []string{key}
		a, err := w.svc.Hold(w.ctx, h)
		if err != nil {
			t.Fatal(err)
		}
		return a.ID
	}
	a := hold("send it")
	if got := holder(key); got != "" {
		t.Fatalf("a pending approval holds the lock: %s", got)
	}
	if _, err := w.approve(w.owner, w.ownerKey, a); err != nil {
		t.Fatal(err)
	}
	if got := holder("google.mail.draft:other", key); got != a {
		t.Fatalf("approved: holder %q, want %s", got, a)
	}
	if got := holder("google.mail.draft:other"); got != "" {
		t.Fatalf("another draft is locked by %s", got)
	}
	other, err := w.svc.LockHolder(w.ctx, w.wsp, core.ConnectionID(ids.New(ids.PrefixConnection)), []string{key})
	if err != nil || other != "" {
		t.Fatalf("another connection: %q %v", other, err)
	}
	if _, err := w.svc.Claim(w.ctx, w.wsp, a); err != nil {
		t.Fatal(err)
	}
	if got := holder(key); got != a {
		t.Fatalf("executing: holder %q", got)
	}
	if err := w.svc.Finish(w.ctx, w.wsp, a, core.ExecutionResult{Status: core.ApprovalExecuted}); err != nil {
		t.Fatal(err)
	}
	if got := holder(key); got != "" {
		t.Fatalf("an executed approval holds the lock: %s", got)
	}
	b := hold("send it again")
	if _, err := w.approve(w.owner, w.ownerKey, b); err != nil {
		t.Fatal(err)
	}
	w.clock.Advance(25 * time.Hour)
	if got := holder(key); got != "" {
		t.Fatalf("an expired approval holds the lock: %s", got)
	}
}
