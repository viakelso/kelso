package callstart_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/storetest"
)

// closes begins the deletion of the workspace, as far as its seal.
func (w *world) closes() {
	w.t.Helper()
	if err := w.st.CloseWorkspace(w.ctx, w.wsp, 1, 0, 0); err != nil {
		w.t.Fatal(err)
	}
	if err := w.st.OutsideRemoved(w.ctx, w.wsp, 1, "confirmed"); err != nil {
		w.t.Fatal(err)
	}
}

// seals tries to seal the workspace; refusal is what it is refused with, "" if it isn't.
func (w *world) seals(refusal string) {
	w.t.Helper()
	err := w.st.SealWorkspace(w.ctx, w.wsp, 1)
	if refusal == "" && err != nil || refusal != "" && (err == nil || !strings.Contains(err.Error(), refusal)) {
		w.t.Fatalf("sealing: %v, want %q", err, refusal)
	}
}

// signs brings the audit log to its signed end.
func (w *world) signs() {
	w.t.Helper()
	if _, err := w.log.Sequence(w.ctx, w.wsp); err != nil {
		w.t.Fatal(err)
	}
	if _, err := w.log.CheckpointNow(w.ctx, w.wsp); err != nil {
		w.t.Fatal(err)
	}
}

const (
	callOpen    = "a recorded call hasn't ended"
	logUnsigned = "isn't signed to the end"
)

// A workspace is sealed only when every recorded call has its entry: after the seal nobody could write it any more, and
// the request may have been sent. Whether a person approved the call makes no difference.
func TestTheSealWaitsForEveryCall(t *testing.T) {
	t.Parallel()
	for name, approval := range map[string]core.ApprovalID{"without an approval": "", "approved": "apr_a"} {
		for _, lost := range []bool{false, true} {
			t.Run(name+map[bool]string{false: ", ended by its gateway", true: ", ended by another"}[lost], func(t *testing.T) {
				t.Parallel()
				w := newWorld(t)
				a, b := w.gateway(), w.gateway()
				c := w.call("call_a")
				c.Approval = approval
				r := a.Open(c)
				defer r.Close()
				w.grant(r, "one")
				w.closes()
				w.grant(r, "two") // what runs may finish
				w.signs()
				w.seals(callOpen)
				want := 0
				if lost {
					w.leasesEnd()
					w.recovers(b, 1)
					w.seals(logUnsigned)
					want = 1
				} else if !w.end(r, nil) {
					t.Fatal("the end isn't its own")
				}
				w.signs()
				w.seals("")
				if n := len(w.entries(c.ID)); n != want || w.rows() != 0 {
					t.Errorf("%d entries, %d records", n, w.rows())
				}
				// Nothing is sent for a sealed workspace.
				late := a.Open(w.call("call_late"))
				if err := late.Grant(w.ctx, "brk_a", []byte("late")); err == nil || !strings.Contains(err.Error(), "KW001") || w.rows() != 0 {
					t.Errorf("a call after the seal: %v, %d records", err, w.rows())
				}
				// Nor is it tried again for as long as the gateway runs.
				late.Close()
				if n, err := a.Recover(w.ctx, w.wsp); err != nil || n != 0 {
					t.Errorf("recovered %d: %v", n, err)
				}
				if left, err := a.LeftOver(w.ctx, []core.WorkspaceID{w.wsp}); err != nil || len(left) != 0 {
					t.Errorf("a refused call is left over in %v: %v", left, err)
				}
				if _, err := w.st.RemoveWorkspaceRows(w.ctx, w.wsp, 1, "call_starts", 1); err != nil {
					t.Error(err)
				}
			})
		}
	}
}

// The seal meets a recovery that has written the call's entry and removed its record, and hasn't committed: it waits, then
// finds the entry that nobody has signed yet. Sealed on what it saw before, it would leave that entry out of the signed log.
func TestTheSealMeetsARecovery(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	ctx, cancel := context.WithTimeout(w.ctx, time.Minute)
	defer cancel()
	a, b := w.gateway(), w.gateway()
	r := a.Open(w.call("call_a"))
	defer r.Close()
	w.grant(r, "one")
	w.closes()
	w.signs()
	w.leasesEnd()

	locks, sealed := storetest.Open(t, w.db.AppDSN), make(chan error, 1)
	b.store.before = func(tx context.Context, q *store.Queries) {
		if left, err := q.CallStartList(tx, string(w.wsp), "", time.Now(), 1); err != nil || len(left) != 0 {
			return // not the transaction that ends the call
		}
		b.store.before = nil
		go func() { sealed <- w.st.SealWorkspace(ctx, w.wsp, 1) }()
		if !locks.WaitBlocked(ctx) {
			t.Error("the seal didn't wait for the recovery")
		}
	}
	if n, err := b.Recover(ctx, w.wsp); err != nil || n != 1 {
		t.Fatalf("recovered %d: %v", n, err)
	}
	if err := <-sealed; err == nil || !strings.Contains(err.Error(), logUnsigned) {
		t.Fatalf("sealing beside the recovery: %v, want %q", err, logUnsigned)
	}
	w.signs()
	w.seals("")
	if n := len(w.entries("call_a")); n != 1 || w.rows() != 0 {
		t.Errorf("%d entries, %d records", n, w.rows())
	}
}
