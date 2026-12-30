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

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/approvals"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/core/kelso"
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
	if a, _, err := w.svc.Wait(w.ctx, w.agent, id, time.Second); err != nil || a.Status != core.ApprovalExecuted {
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

// Until this gateway has recorded the end of a call, a reader is told that it executes: whether a result comes with the end
// isn't known yet. A wait goes on for as long as its caller asked, and ends with the caller's access all the same.
func TestAnEndBeingRecordedIsNotToldYet(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	id := executing(t, w, "Ship it")
	var recording, ended atomic.Bool
	recording.Store(true)
	w.svc = w.service(approvals.Config{
		Recording: func(wsp core.WorkspaceID, a core.ApprovalID) bool { return recording.Load() && wsp == w.wsp && a == id },
		Access: &fakes.AccessWatcher{Current: func(_ context.Context, p core.Principal) (core.Principal, error) {
			if ended.Load() {
				return core.Principal{}, kelso.New(problem.Unauthenticated, "")
			}
			return p, nil
		}}})
	// The commit is done, and its answer hangs.
	if err := w.svc.Finish(w.ctx, w.wsp, id, core.ExecutionResult{Status: core.ApprovalFailed, Code: "not_found"}); err != nil {
		t.Fatal(err)
	}
	if a, err := w.svc.Get(w.ctx, w.wsp, id); err != nil || a.Status != core.ApprovalExecuting || a.Result != nil {
		t.Errorf("get: %s %+v %v", a.Status, a.Result, err)
	}
	began := time.Now()
	if a, _, err := w.svc.Wait(w.ctx, w.agent, id, 200*time.Millisecond); err != nil || a.Status != core.ApprovalExecuting {
		t.Errorf("wait: %s %v", a.Status, err)
	}
	if took := time.Since(began); took < 200*time.Millisecond || took > 5*time.Second {
		t.Errorf("a wait of 200 ms took %v", took)
	}
	refused := make(chan error, 1)
	go func() {
		_, _, err := w.svc.Wait(w.ctx, w.agent, id, 30*time.Second)
		refused <- err
	}()
	time.Sleep(50 * time.Millisecond)
	ended.Store(true)
	wantCode(t, <-refused, problem.Unauthenticated)
	ended.Store(false)
	recording.Store(false)
	if a, _, err := w.svc.Wait(w.ctx, w.agent, id, 0); err != nil || a.Status != core.ApprovalFailed || a.Result == nil {
		t.Errorf("recorded: %s %v", a.Status, err)
	}
}

// The transaction that ends a call holds the approval's row until it is over. Who waits for that approval meanwhile takes no
// connection for it, so any number of them leaves the others to be read.
func TestWaitersOfAHangingEndHoldNoConnection(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	id, other := executing(t, w, "Ship it"), w.hold(w.comment("another"))
	hang, held := make(chan struct{}), make(chan struct{})
	var wg sync.WaitGroup
	defer wg.Wait()
	defer close(hang)
	wg.Go(func() {
		_ = w.store.WithWorkspace(w.ctx, w.wsp, func(q *store.Queries) error {
			_, err := w.svc.FinishIn(w.ctx, q, w.wsp, id, core.ExecutionResult{Status: core.ApprovalExecuted})
			close(held)
			<-hang
			return err
		})
	})
	<-held
	const waiters = 40 // more than the pool has connections
	var answers sync.WaitGroup
	for range waiters {
		answers.Go(func() {
			if a, _, err := w.svc.Wait(w.ctx, w.agent, id, 500*time.Millisecond); err != nil || a.Status != core.ApprovalExecuting {
				t.Errorf("a waiter: %s %v", a.Status, err)
			}
		})
	}
	time.Sleep(100 * time.Millisecond)
	ctx, cancel := context.WithTimeout(w.ctx, 3*time.Second)
	defer cancel()
	if a, err := w.svc.Get(ctx, w.wsp, other.ID); err != nil || a.Status != core.ApprovalPending {
		t.Errorf("another approval: %s %v", a.Status, err)
	}
	answers.Wait()
}
