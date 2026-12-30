package approvals_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"viakelso.com/kelso/gateway/internal/approvals"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/store"
)

// executing is a held, approved and claimed call of w.
func executing(t *testing.T, w *world, body string) core.ApprovalID {
	t.Helper()
	a := w.hold(w.comment(body))
	if _, err := w.approve(w.owner, w.ownerKey, a.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := w.svc.Claim(w.ctx, w.wsp, a.ID); err != nil {
		t.Fatal(err)
	}
	return a.ID
}

// finished counts the entries of id's end.
func finished(w *world, id core.ApprovalID) int {
	n := 0
	for _, e := range w.events(id) {
		if e == approvals.EventFinished {
			n++
		}
	}
	return n
}

// An approval that ends in its call's transaction ends exactly when that commits: rolled back, it still executes and
// nobody hears of an end.
func TestFinishInTheCallersTransaction(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	id := executing(t, w, "Ship it")
	broken := errors.New("the entry can't be written")
	done := core.ExecutionResult{Status: core.ApprovalExecuted}
	err := w.store.WithWorkspace(w.ctx, w.wsp, func(q *store.Queries) error {
		if after, err := w.svc.FinishIn(w.ctx, q, w.wsp, id, done); err != nil || after == nil {
			t.Errorf("%v, ended %v", err, after != nil)
		}
		return broken
	})
	if !errors.Is(err, broken) {
		t.Fatal(err)
	}
	if a, err := w.svc.Get(w.ctx, w.wsp, id); err != nil || a.Status != core.ApprovalExecuting {
		t.Fatalf("after a rollback: %s %v", a.Status, err)
	}

	var after func(context.Context)
	if err := w.store.WithWorkspace(w.ctx, w.wsp, func(q *store.Queries) (err error) {
		after, err = w.svc.FinishIn(w.ctx, q, w.wsp, id, done)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	after(w.ctx)
	if a, err := w.svc.Wait(w.ctx, w.agent, id, time.Second); err != nil || a.Status != core.ApprovalExecuted {
		t.Fatalf("after the commit: %s %v", a.Status, err)
	}
}

// A call that ends while its approval is taken for lost: one of the two ends counts, the other learns that it doesn't,
// and the entry of the call is written either way.
func TestTwoEndsOfOneApproval(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	for i := range 5 {
		id := executing(t, w, fmt.Sprint("Ship ", i))
		var ends atomic.Int32
		var wg sync.WaitGroup
		wg.Go(func() {
			if err := w.store.WithWorkspace(w.ctx, w.wsp, func(q *store.Queries) error {
				after, err := w.svc.FinishIn(w.ctx, q, w.wsp, id, core.ExecutionResult{Status: core.ApprovalExecuted})
				if after != nil {
					ends.Add(1)
				}
				return err
			}); err != nil {
				t.Errorf("the call's transaction: %v", err)
			}
		})
		wg.Go(func() {
			if err := w.svc.Finish(w.ctx, w.wsp, id, core.ExecutionResult{Status: core.ApprovalUnknown}); err == nil {
				ends.Add(1)
			}
		})
		wg.Wait()
		a, err := w.svc.Get(w.ctx, w.wsp, id)
		if err != nil || ends.Load() != 1 || finished(w, id) != 1 ||
			!slices.Contains([]core.ApprovalStatus{core.ApprovalExecuted, core.ApprovalUnknown}, a.Status) {
			t.Fatalf("%s %v, %d ends, %d entries", a.Status, err, ends.Load(), finished(w, id))
		}
	}
}
