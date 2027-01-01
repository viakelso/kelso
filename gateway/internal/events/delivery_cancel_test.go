package events_test

import (
	"context"
	"sync/atomic"
	"testing"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/events"
)

type cancelingMark struct {
	core.TaintTracker
	fail   *atomic.Bool
	cancel context.CancelFunc
}

func (m cancelingMark) RaiseTo(ctx context.Context, w core.WorkspaceID, s core.SessionID, t core.Taint) error {
	if m.fail.Load() {
		m.cancel()
		return context.Canceled
	}
	return m.TaintTracker.RaiseTo(ctx, w, s, t)
}

func TestCanceledMarkingDoesNotUseUpEvent(t *testing.T) {
	for _, stream := range []bool{false, true} {
		t.Run(testReadName(false, stream), func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var fail atomic.Bool
			fail.Store(true)
			w := newWorld(t, func(c *events.QueueConfig) {
				c.Limits.MaxDeliveries = 1
				c.Taints = cancelingMark{TaintTracker: c.Taints, fail: &fail, cancel: cancel}
			})
			p := w.appX
			sub := w.create(p, core.SubscriptionRequest{})
			ev := w.event(newSource(), "high", "v1", "untrusted", core.TaintHigh)
			w.enqueue(sub.ID, ev)
			if stream {
				s, err := w.q.Stream(w.ctx, p, sub.ID, "", false)
				if err != nil {
					t.Fatal(err)
				}
				defer s.Close()
				d, err := s.Next(ctx)
				if err == nil || len(d.Event) != 0 {
					t.Fatal("failed mark delivered an event")
				}
			} else {
				page, err := w.q.Read(ctx, p, sub.ID, "", 1, 0)
				if err == nil || len(page.Events) != 0 {
					t.Fatal("failed mark delivered an event")
				}
			}
			if got := w.sdb.Deliveries(w.wsp, string(ev.ID)); got != 0 {
				t.Fatalf("cancelled mark used %d deliveries", got)
			}
			fail.Store(false)
			if got := w.read(p, sub.ID, "", 1); len(got.Events) != 1 {
				t.Fatal("event was not available after the marking failure")
			}
		})
	}
}
