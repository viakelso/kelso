package events

import (
	"context"
	"errors"
	"testing"
	"time"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/store/storetest"
	"viakelso.com/kelso/gateway/internal/tokens"
	"viakelso.com/kelso/gateway/internal/tokens/tokenstest"
)

// follower is an agent whose login follows an access bundle that holds the world's connection, with the real token service, which
// the queue and the watches ask from now on.
func (w *world) follower() *tokenstest.Following {
	w.t.Helper()
	svc, err := tokens.New(tokens.Config{Issuer: "https://gw.test"},
		tokens.Deps{Store: w.st, Keys: w.km, Clock: w.clock, Audit: w.audit, StepUp: &fakes.Authenticator{}})
	if err != nil {
		w.t.Fatal(err)
	}
	web := w.user(w.owner, "")
	web.WebSession, web.AuthTime = "wss_test", w.clock.Now()
	f := tokenstest.Follow(w.t, svc, web, []string{core.ScopeEventsWatch, core.ScopeEventsRead, core.ScopeOpsRead}, string(w.con))
	f.TokenExpiresAt = w.clock.Now().Add(time.Hour) // the token a reader comes with
	w.watches.cfg.Standing = svc.Standing
	w.sink.SetAccess(svc.Current)
	w.sink.cfg.Recheck = 50 * time.Millisecond
	return f
}

// A connection that is taken out of a bundle is gone for the streams that are open and for the watches of the logins that follow it,
// as if each of them had been narrowed: no event of it goes out any more, and the watch pauses.
func TestWhatABundleLosesReachesNoOpenStreamAndNoWatch(t *testing.T) {
	w := newWorld(t)
	w.activate(1)
	other := storetest.AddConnection(t, w.db, string(w.wsp), "other", "")
	f := w.follower()
	sub, err := w.sink.Create(w.ctx, f.Principal, core.SubscriptionRequest{Content: "full"})
	if err != nil {
		t.Fatal(err)
	}
	wt := w.mustCreate(f.Principal, sub.ID, project42, "issue.updated")
	s, err := w.sink.Stream(w.ctx, f.Principal, sub.ID, "", false)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	next := func(wait time.Duration) error {
		ctx, cancel := context.WithTimeout(w.ctx, wait)
		defer cancel()
		_, err := s.Next(ctx)
		return err
	}
	w.found(f.Principal, wt.ID, 1)
	if err := next(10 * time.Second); err != nil {
		t.Fatalf("while the bundle holds it: %v", err)
	}
	w.found(f.Principal, wt.ID, 2) // queued before the change, read after it
	f.Set(other)
	time.Sleep(2 * w.sink.cfg.Recheck)
	if err := next(time.Second); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("the open stream, after it was taken out: %v", err)
	}
	w.round()
	if st, why := w.status(f.Principal, wt.ID); st != core.WatchPaused {
		t.Errorf("the watch is %s %s", st, why)
	}
}
