package approvals_test

import (
	"crypto/sha256"
	"net/http"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/idempotency"
)

// The Idempotency-Key of a held call is kept while its approval is open, however long that is and at the shortest
// retention: a retry gets the approval back, never a second one. The retention starts at the sweep after it ended.
func TestHeldCallKeepsItsKey(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	k, err := idempotency.New(w.store.WithWorkspace, w.clock, idempotency.MinRetention)
	if err != nil {
		t.Fatal(err)
	}
	scope, h := idempotency.Scope(w.agent), sha256.Sum256([]byte("one"))
	c := w.comment("held")
	c.expires = 24 * time.Hour
	a := w.hold(c)
	if o, err := k.Begin(w.ctx, w.wsp, scope, "k", h); o != nil || err != nil {
		t.Fatalf("begin: %v %v", o, err)
	}
	if err := k.Finish(w.ctx, w.wsp, scope, "k", h, idempotency.Outcome{Status: http.StatusAccepted, Ref: string(a.ID)}); err != nil {
		t.Fatal(err)
	}
	sweep := func(want int64) {
		t.Helper()
		if n, err := k.Sweep(w.ctx, w.wsp); err != nil || n != want {
			t.Fatalf("sweep: %d %v, want %d", n, err, want)
		}
	}
	kept := func() {
		t.Helper()
		if o, err := k.Begin(w.ctx, w.wsp, scope, "k", h); err != nil || o == nil || o.Ref != string(a.ID) {
			t.Fatalf("retry: %+v %v", o, err)
		}
	}
	for _, status := range []core.ApprovalStatus{core.ApprovalPending, core.ApprovalApproved, core.ApprovalExecuting} {
		w.exec("UPDATE approvals SET status = '" + string(status) + "' WHERE id = '" + string(a.ID) + "'")
		for range 3 {
			w.clock.Advance(idempotency.MinRetention)
			sweep(0)
			kept()
		}
	}
	w.exec("UPDATE approvals SET status = 'pending' WHERE id = '" + string(a.ID) + "'")
	if _, err := w.svc.Cancel(w.ctx, w.agent, a.ID, ""); err != nil {
		t.Fatal(err)
	}
	w.clock.Advance(idempotency.MinRetention)
	sweep(0) // starts the retention
	w.clock.Advance(idempotency.MinRetention - time.Second)
	sweep(0)
	kept()
	w.clock.Advance(time.Second)
	if e, err := k.Lookup(w.ctx, w.wsp, scope, "k"); kelso.CodeOf(err) != problem.NotFound {
		t.Fatalf("expired: %+v %v", e, err)
	}
	sweep(1)
}
