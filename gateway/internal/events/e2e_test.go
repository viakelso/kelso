package events

import (
	"context"
	"encoding/json"
	"sync"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
)

// End to end: a watch feeds a subscription; a batch from the broker reaches a reader already waiting in a long poll
// (woken by the queue's notification); deleting the subscription deletes the watch and releases its source at the
// broker.
func TestWatchToLongPollToDelete(t *testing.T) {
	f := newFed(t)
	ctx, cancel := context.WithCancel(f.ctx)
	defer cancel()
	listening := make(chan error, 1)
	go func() { listening <- f.sink.Run(ctx) }()

	type result struct {
		pg  core.EventPage
		err error
	}
	got := make(chan result, 1)
	go func() {
		pg, err := f.sink.Read(f.ctx, f.p, f.sub, "", 10, MaxWait)
		got <- result{pg, err}
	}()
	time.Sleep(200 * time.Millisecond) // let the reader find the queue empty and wait
	f.send(batch(f.wt.Source, 1, 1, false, page(issue(7, "2026-12-01T10:00:00Z", "", nil))))
	var r result
	select {
	case r = <-got:
	case <-time.After(MaxWait / 2):
		t.Fatal("the waiting reader was not woken")
	}
	if r.err != nil || len(r.pg.Events) != 1 {
		t.Fatalf("long poll: %d events, %v", len(r.pg.Events), r.err)
	}
	var b Body
	if err := json.Unmarshal(r.pg.Events[0], &b); err != nil || b.Type != "issue.updated" || b.Subject.ID != "7" {
		t.Fatalf("event = %+v %v", b, err)
	}

	before := len(f.tunnel.proposals())
	if err := f.sink.Delete(f.ctx, f.p, f.sub); err != nil {
		t.Fatal(err)
	}
	if _, err := f.watches.Get(f.ctx, f.p, f.wt.ID); codeOf(err) != problem.NotFound {
		t.Fatalf("watch after delete: %v", err)
	}
	gone := f.audited(core.EventWatchDeleted)
	if len(gone) != 1 || gone[0].Fields["watch"] != string(f.wt.ID) || gone[0].Fields["cause"] != "subscription_deleted" ||
		gone[0].Fields["subscription"] != string(f.sub) || gone[0].Fields["by"] != string(f.p.ID) {
		t.Fatalf("watch.deleted = %+v", gone)
	}
	if f.liveSources() != 0 {
		t.Fatal("the deleted subscription's watch still holds a source")
	}
	f.sync()
	removed := false
	for _, p := range f.tunnel.proposals()[before:] {
		removed = removed || isRemoval(t, p)
	}
	if !removed {
		t.Fatal("the source was not removed at the broker")
	}
	cancel()
	if err := <-listening; err != nil && ctx.Err() == nil {
		t.Fatal(err)
	}
}

// A watch created on a subscription while it is deleted, on a source the subscription's other watch holds: the two
// lock the subscription, then the source, in the same order, so neither deadlocks; the create either lands first
// (and the delete takes it along) or sees not_found.
func TestWatchCreateRacesSubscriptionDelete(t *testing.T) {
	w := newWorld(t)
	p := w.user(w.owner, "")
	for i := range 10 {
		sub := w.subscription(p, "full")
		w.mustCreate(p, sub, project42, "issue.updated")
		var cerr, derr error
		var wg sync.WaitGroup
		wg.Add(2)
		go func() { defer wg.Done(); _, cerr = w.create(p, sub, project42, "issue.closed") }()
		go func() { defer wg.Done(); derr = w.sink.Delete(w.ctx, p, sub) }()
		wg.Wait()
		if derr != nil {
			t.Fatalf("round %d: delete: %v", i, derr)
		}
		if cerr != nil && codeOf(cerr) != problem.NotFound {
			t.Fatalf("round %d: create: %v (%s)", i, cerr, codeOf(cerr))
		}
	}
	w.sync()
	if w.liveSources() != 0 {
		t.Fatal("a source is still held after its subscriptions were deleted")
	}
	if pg, err := w.watches.List(w.ctx, p, core.WatchFilter{}); err != nil || len(pg.Items) != 0 {
		t.Fatalf("watches left without a subscription: %+v %v", pg.Items, err)
	}
}

// A subscription takes its watches along, the paused ones too, however it goes: they would count against the limits for
// good, though nothing can reach them. Watches of other subscriptions stay.
func TestSubscriptionDeleteLeavesNoWatch(t *testing.T) {
	w := newWorld(t)
	w.watches.cfg.Limits.PerOwner = 3
	p := w.user(w.owner, "")
	other := w.subscription(p, "full")
	kept := w.mustCreate(p, other, project42, "issue.updated")
	for name, drop := range map[string]func(sub core.SubscriptionID) error{
		"by its owner": func(sub core.SubscriptionID) error { return w.sink.Delete(w.ctx, p, sub) },
		"by an admin": func(sub core.SubscriptionID) error {
			admin := w.user(w.newUser(), "", "admin")
			admin.Scopes = append(admin.Scopes, core.ScopeAdminConnections)
			return w.sink.Delete(w.ctx, admin, sub)
		},
	} {
		sub := w.subscription(p, "full")
		w.mustCreate(p, sub, project42, "issue.updated")
		paused := w.mustCreate(p, sub, project42, "issue.closed")
		if _, err := w.watches.Pause(w.ctx, p, paused.ID); err != nil {
			t.Fatal(err)
		}
		if err := drop(sub); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		pg, err := w.watches.List(w.ctx, p, core.WatchFilter{})
		if err != nil || len(pg.Items) != 1 || pg.Items[0].ID != kept.ID || pg.Items[0].Status != core.WatchActive {
			t.Fatalf("%s: watches left: %+v %v", name, pg.Items, err)
		}
	}
	// The end of a chain (an app's consent revoked, the app disabled, the user removed): its watches are paused first.
	if n, err := w.watches.PauseForChain(w.ctx, w.wsp, p.Root(), "", nil, core.PauseRevoked); err != nil || n != 1 {
		t.Fatalf("PauseForChain = %d, %v", n, err)
	}
	if n, err := w.sink.DeleteForChain(w.ctx, w.wsp, p.Root(), ""); err != nil || n != 1 {
		t.Fatalf("DeleteForChain = %d, %v", n, err)
	}
	if pg, err := w.watches.List(w.ctx, p, core.WatchFilter{}); err != nil || len(pg.Items) != 0 {
		t.Fatalf("revoked: watches left: %+v %v", pg.Items, err)
	}
	if w.liveSources() != 0 {
		t.Fatal("a source is still held")
	}
}
