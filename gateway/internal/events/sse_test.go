package events_test

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/events"
)

func next(t *testing.T, s core.EventStream, n int) []core.Delivery {
	t.Helper()
	out := make([]core.Delivery, 0, n)
	for range n {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		d, err := s.Next(ctx)
		cancel()
		if err != nil {
			t.Fatalf("next: %v", err)
		}
		out = append(out, d)
	}
	return out
}

func deliveryIDs(t *testing.T, ds []core.Delivery) []string {
	t.Helper()
	page := core.EventPage{}
	for _, d := range ds {
		page.Events = append(page.Events, d.Event)
	}
	return pageIDs(t, page)
}

// SSE: a stream resumes with Last-Event-ID without loss; a consumer that receives events
// and crashes before acking gets them again after reconnecting; with ack=on_resume they count as acked; a second
// stream replaces the first, which can't ack after that.
func TestStreamResumeRedeliveryAndReplacement(t *testing.T) {
	// No waiter looks again by itself within the test, so what reaches a waiting stream came with a notification.
	w := newWorld(t, func(c *events.QueueConfig) { c.Recheck = 10 * time.Minute })
	w.run()
	sub := w.create(w.appX, core.SubscriptionRequest{})
	src := newSource()
	evs := []core.QueuedEvent{w.event(src, "1", "v1", "a", core.TaintNone), w.event(src, "2", "v1", "b", core.TaintNone),
		w.event(src, "3", "v1", "c", core.TaintNone), w.event(src, "4", "v1", "d", core.TaintNone)}
	w.enqueue(sub.ID, evs[0], evs[1])

	s1, err := w.q.Stream(w.ctx, w.appX, sub.ID, "", false)
	if err != nil {
		t.Fatal(err)
	}
	got := next(t, s1, 2)
	if ids := deliveryIDs(t, got); !slices.Equal(ids, fmtIDs(evs[0], evs[1])) {
		t.Fatalf("stream 1: %v", ids)
	}
	// An event queued while the stream waits arrives: the NOTIFY wakes it.
	go func() { time.Sleep(100 * time.Millisecond); w.enqueue(sub.ID, evs[2]) }()
	third := next(t, s1, 1)
	if got := deliveryIDs(t, third)[0]; got != evs[2].ID {
		t.Fatalf("the waiting stream got %s", got)
	}
	if g, _ := w.q.Get(w.ctx, w.appX, sub.ID); !g.Streaming {
		t.Fatal("not streaming")
	}
	// The consumer crashes without acking: a new stream without Last-Event-ID gets everything again.
	_ = s1.Close()
	s2, err := w.q.Stream(w.ctx, w.appX, sub.ID, "", false)
	if err != nil {
		t.Fatal(err)
	}
	if ids := deliveryIDs(t, next(t, s2, 3)); !slices.Equal(ids, fmtIDs(evs[0], evs[1], evs[2])) {
		t.Fatalf("after a crash: %v", ids)
	}
	_ = s2.Close()
	// Resuming after the second event reads from the third, and acks nothing.
	s3, err := w.q.Stream(w.ctx, w.appX, sub.ID, got[1].Cursor, false)
	if err != nil {
		t.Fatal(err)
	}
	w.enqueue(sub.ID, evs[3])
	d3 := next(t, s3, 2)
	if ids := deliveryIDs(t, d3); !slices.Equal(ids, fmtIDs(evs[2], evs[3])) {
		t.Fatalf("resumed: %v", ids)
	}
	if page := w.read(w.appX, sub.ID, "", 10); len(page.Events) != 4 {
		t.Fatalf("resume acked something: %d unacked", len(page.Events))
	}
	// A second stream replaces the first: the first ends and can't ack.
	s4, err := w.q.Stream(w.ctx, w.appX, sub.ID, got[1].Cursor, true) // ack=on_resume: the first two are acked
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(w.ctx, 5*time.Second)
	_, err = s3.Next(ctx)
	cancel()
	if !errors.Is(err, core.ErrStreamReplaced) {
		t.Fatalf("replaced stream: %v", err)
	}
	if err := s3.Ack(w.ctx, got[1].Cursor); !errors.Is(err, core.ErrStreamReplaced) {
		t.Fatalf("replaced stream acked: %v", err)
	}
	// Nor over HTTP (POST /ack is SubscriptionStore.Ack): its cursors carry its epoch.
	wantCode(t, w.q.Ack(w.ctx, w.appX, sub.ID, d3[1].Cursor), problem.Conflict, "a replaced stream's cursor acked")
	_ = s3.Close()
	page := w.read(w.appX, sub.ID, "", 10)
	if ids := pageIDs(t, page); !slices.Equal(ids, fmtIDs(evs[2], evs[3])) {
		t.Fatalf("after ack=on_resume: %v", ids)
	}
	d := next(t, s4, 2)
	if err := s4.Ack(w.ctx, d[1].Cursor); err != nil {
		t.Fatal(err)
	}
	if page := w.read(w.appX, sub.ID, "", 10); len(page.Events) != 0 {
		t.Fatalf("after the stream's ack: %d", len(page.Events))
	}
	// Deleting the subscription ends the stream.
	go func() { time.Sleep(100 * time.Millisecond); _ = w.q.Delete(w.ctx, w.appX, sub.ID) }()
	ctx, cancel = context.WithTimeout(w.ctx, 5*time.Second)
	defer cancel()
	_, err = s4.Next(ctx)
	wantCode(t, err, problem.SubscriptionGone, "stream of a deleted subscription")
	_ = s4.Close()
}

func TestStreamRefusesForeignAndInvalidCursors(t *testing.T) {
	w := newWorld(t, nil)
	a := w.create(w.appX, core.SubscriptionRequest{})
	b := w.create(w.appX, core.SubscriptionRequest{})
	w.enqueue(b.ID, w.event(newSource(), "1", "v1", "a", core.TaintNone))
	pb := w.read(w.appX, b.ID, "", 10)
	_, err := w.q.Stream(w.ctx, w.appX, a.ID, pb.Cursor, false)
	wantCode(t, err, problem.CursorInvalid, "stream with another subscription's cursor")
	_, err = w.q.Stream(w.ctx, w.appX, a.ID, pb.Cursor, true)
	wantCode(t, err, problem.CursorInvalid, "ack on resume with another subscription's cursor")
	// The failed opens gave their stream slots back.
	for range 12 {
		s, err := w.q.Stream(w.ctx, w.appX, a.ID, "", false)
		if err != nil {
			t.Fatal(err)
		}
		_ = s.Close()
	}
}

// A replaced stream stops at once, even with events still in its buffer.
func TestReplacedStreamDropsItsBuffer(t *testing.T) {
	w := newWorld(t, nil)
	sub := w.create(w.appX, core.SubscriptionRequest{})
	src := newSource()
	w.enqueue(sub.ID, w.event(src, "1", "v1", "a", core.TaintNone), w.event(src, "2", "v1", "b", core.TaintNone),
		w.event(src, "3", "v1", "c", core.TaintNone))
	s1, err := w.q.Stream(w.ctx, w.appX, sub.ID, "", false)
	if err != nil {
		t.Fatal(err)
	}
	defer s1.Close()
	next(t, s1, 1) // the batch of three is buffered
	s2, err := w.q.Stream(w.ctx, w.appX, sub.ID, "", false)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	if _, err := s1.Next(w.ctx); !errors.Is(err, core.ErrStreamReplaced) {
		t.Fatalf("the replaced stream served its buffer: %v", err)
	}
	if ds := next(t, s2, 3); len(ds) != 3 {
		t.Fatal("the new stream misses events")
	}
}
