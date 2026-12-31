package events

import (
	"context"
	"errors"
	"strings"
	"testing"

	"viakelso.com/kelso/gateway/internal/core"
)

// What the broker still sends while the workspace may not be used is taken from it and queued for nobody. When kelso can't
// tell, the broker keeps the batch and sends it again.
func TestEventsOfASuspendedWorkspace(t *testing.T) {
	f := newFed(t)
	send := func(n int) error {
		ack, err := f.intake.Batch(f.ctx, f.wsp, "brk_test", batch(f.wt.Source, 1, uint64(n), false, page(issue(n, "2026-12-06T09:01:00Z", "", nil))))
		if err == nil && ack.GetRejected() {
			t.Fatalf("batch %d refused: %+v", n, ack)
		}
		return err
	}
	may, broken := false, error(nil)
	f.mayUse = func(context.Context, core.WorkspaceID) (bool, error) { return may, broken }
	if err := send(1); err != nil {
		t.Fatal(err)
	}
	may, broken = true, errors.New("no answer")
	if err := send(2); !errors.Is(err, broken) {
		t.Fatalf("taken without an answer: %v", err)
	}
	broken = nil
	if got := f.read(f.p, f.sub); len(got) != 0 {
		t.Fatalf("queued: %v", eventIDs(got))
	}
	if err := send(2); err != nil {
		t.Fatal(err)
	}
	if got := f.read(f.p, f.sub); len(got) != 1 || got[0].Subject.ID != "2" {
		t.Fatalf("afterwards: %+v", got)
	}
}

// A stop while a batch is screened holds for that batch.
func TestStopWhileABatchIsScreened(t *testing.T) {
	f := newFed(t)
	asked := 0
	f.mayUse = func(context.Context, core.WorkspaceID) (bool, error) { asked++; return asked == 1, nil }
	f.send(batch(f.wt.Source, 1, 1, false, page(issue(1, "2026-12-06T09:01:00Z", "", nil))))
	f.mayUse = nil
	if got := f.read(f.p, f.sub); asked != 2 || len(got) != 0 {
		t.Fatalf("asked %d times, queued %v", asked, eventIDs(got))
	}
}

// After a stop and a start a watch from before gets nothing and holds no source, also when both lay between two rounds,
// until somebody resumes it. Neither a change of the watch nor a new policy takes it up again.
func TestWatchesFromBeforeAStop(t *testing.T) {
	w := newWorld(t)
	p := w.user(w.owner, "")
	sub := w.subscription(p, "full")
	w.activate(1)
	w.denyUnder()
	active, paused := w.mustCreate(p, sub, project42, "issue.updated"), w.mustCreate(p, sub, map[string]any{"project": 7}, "issue.updated")
	w.sync()
	w.denyUnder(w.activate(2))
	w.round()
	w.denyUnder()
	w.activate(3)
	active, err := w.watches.Resume(w.ctx, p, active.ID)
	if err != nil {
		t.Fatal(err)
	}
	w.sync()

	w.stops++ // and started again
	now := p
	now.ManagedEpoch = w.stops
	seq := 0
	send := func() (got []any) {
		t.Helper()
		seq++
		b := batch(active.Source, 1, uint64(seq), false, page(issue(seq, "2026-12-06T09:01:00Z", "", nil)))
		if ack, err := w.intake.Batch(w.ctx, w.wsp, "brk_test", b); err != nil || ack.GetRejected() {
			t.Fatalf("batch %d: %+v, %v", seq, ack, err)
		}
		for _, e := range w.readRaw(now, sub) {
			if kind, _ := e["type"].(string); strings.HasPrefix(kind, "issue.") { // not what is told about the watches
				got = append(got, e["id"])
			}
		}
		return got
	}
	asked := func() int {
		w.tunnel.mu.Lock()
		defer w.tunnel.mu.Unlock()
		return len(w.tunnel.Proposals) + len(w.tunnel.Renewals)
	}
	if got := send(); len(got) != 0 {
		t.Fatalf("queued after the start: %v", got)
	}
	if _, err := w.watches.Update(w.ctx, now, active.ID, core.WatchPatch{Events: []string{"issue.updated", "issue.closed"}}); err != nil {
		t.Fatal(err)
	}
	if got := send(); len(got) != 0 {
		t.Fatalf("queued after a change: %v", got)
	}
	w.sync()
	before := asked()
	w.clock.Advance(2 * RenewEvery)
	w.round()
	if err := w.sources.Round(w.ctx, w.wsp); err != nil {
		t.Fatal(err)
	}
	if st, _ := w.status(now, paused.ID); st != core.WatchPaused {
		t.Fatalf("a policy took up a watch from before the stop: %s", st)
	}
	if n := asked(); n != before {
		t.Fatalf("%d messages about sources nobody resumed", n-before)
	}

	for _, wt := range []*core.Watch{&active, &paused} {
		if *wt, err = w.watches.Resume(w.ctx, now, wt.ID); err != nil || wt.Status != core.WatchActive {
			t.Fatalf("resumed: %s, %v", wt.Status, err)
		}
	}
	if err := w.sources.Round(w.ctx, w.wsp); err != nil {
		t.Fatal(err)
	}
	w.sync()
	if got := send(); len(got) != 1 || asked() == before {
		t.Fatalf("resumed: %v queued, %d messages about its source", got, asked()-before)
	}
}
