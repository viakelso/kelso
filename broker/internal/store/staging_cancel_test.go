package store_test

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/pkg/grant"
)

// A drop without its lost begin number settles the original attempt, and never needs a connection record.
func TestStagingDropWithoutNumber(t *testing.T) {
	for _, begun := range []bool{false, true} {
		t.Run(map[bool]string{false: "before begin", true: "lost begin"}[begun], func(t *testing.T) {
			w := stagingWorld(t)
			b := store.StageBinding{Session: "cse_cancel_unknown", Connection: "con_missing", Slot: "default", Owner: "usr_a"}
			var first store.StageOutcome
			if begun {
				if err := w.s.Update(func(tx *store.Tx) (err error) {
					first, err = tx.BeginStage(b, w.clock.Now().Add(time.Minute).UnixMilli())
					return
				}); err != nil {
					t.Fatal(err)
				}
			}
			var dropped store.StageOutcome
			if err := w.s.Update(func(tx *store.Tx) (err error) { dropped, err = tx.DropStage(b, 0); return }); err != nil {
				t.Fatal(err)
			}
			if dropped.Status != "dropped" || dropped.Generation == 0 || begun && dropped.Generation != first.Generation {
				t.Fatal("drop did not settle the attempt")
			}
			for range 2 {
				if err := w.s.Update(func(tx *store.Tx) error {
					again, err := tx.DropStage(b, 0)
					if err != nil {
						return err
					}
					if again.Generation != dropped.Generation || again.Status != "dropped" {
						t.Fatal("repeat changed cancellation")
					}
					late, err := tx.BeginStage(b, w.clock.Now().Add(time.Minute).UnixMilli())
					if err == nil && (late.Generation != dropped.Generation || late.Status != "dropped") {
						t.Fatal("late begin revived attempt")
					}
					return err
				}); err != nil {
					t.Fatal(err)
				}
			}
			changed := b
			changed.Owner = "usr_other"
			if err := w.s.Update(func(tx *store.Tx) error { _, err := tx.DropStage(changed, 0); return err }); !errors.Is(err, store.ErrStageBindingMismatch) {
				t.Fatal("drop ignored owner binding")
			}
		})
	}
}

// Only the cancellation of a never-seen begin is temporary; retries do not renew it, and real outcomes remain durable.
func TestStagingUnbegunCancellationExpires(t *testing.T) {
	w := stagingWorld(t)
	b := store.StageBinding{Session: "cse_temporary_cancel", Connection: "con_missing", Slot: "default", Owner: "usr_a"}
	live := b
	live.Session = "cse_begun_cancel"
	if err := w.s.Update(func(tx *store.Tx) error {
		if _, err := tx.BeginStage(live, w.clock.Now().Add(time.Minute).UnixMilli()); err != nil {
			return err
		}
		if _, err := tx.DropStage(live, 0); err != nil {
			return err
		}
		_, err := tx.DropStage(b, 0)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	keep := time.Duration(grant.MaxLifetimeSeconds+2*grant.ClockSkewSeconds+1) * time.Second
	w.clock.Advance(keep - time.Second)
	if err := w.s.Update(func(tx *store.Tx) error { _, err := tx.DropStage(b, 0); return err }); err != nil {
		t.Fatal(err)
	}
	if err := w.s.ExpireStaged(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := w.s.View(func(tx *store.Tx) error {
		_, ok, err := tx.StageOutcome(b.Session)
		if err == nil && !ok {
			t.Fatal("cancellation expired too early")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	// Cancellation survives a restart, including its original expiry rather than its last repeat.
	if err := w.s.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := store.Open(context.Background(), store.Options{Path: filepath.Join(w.dir, "state.db"), KeyWrapper: w.keys, Workspace: workspace, BrokerGroup: group, Managed: true, Now: w.clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	w.s = reopened
	t.Cleanup(func() { _ = reopened.Close() })
	w.clock.Advance(time.Second)
	if err := w.s.ExpireStaged(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := w.s.Close(); err != nil {
		t.Fatal(err)
	}
	checked, err := store.Open(context.Background(), store.Options{Path: filepath.Join(w.dir, "state.db"), KeyWrapper: w.keys, Workspace: workspace, BrokerGroup: group, Managed: true, Now: w.clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	w.s = checked
	t.Cleanup(func() { _ = checked.Close() })
	if err := w.s.View(func(tx *store.Tx) error {
		_, ok, err := tx.StageOutcome(b.Session)
		if err != nil {
			return err
		}
		if ok {
			t.Fatal("temporary cancellation was retained or renewed")
		}
		_, ok, err = tx.StageBinding(b.Session)
		if err != nil {
			return err
		}
		if ok {
			t.Fatal("temporary binding was not deleted")
		}
		out, ok, err := tx.StageOutcome(live.Session)
		if err == nil && (!ok || out.Status != "dropped") {
			t.Fatal("ordinary begun outcome was removed")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}
