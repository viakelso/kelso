package events

import (
	"context"
	"errors"
	"time"

	"testing"
	"viakelso.com/kelso/conformance/testkit"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/storetest"
)

// A lookup that keeps failing cannot extend a source's lease, and doesn't invent a refusal. Recovery uses the ordinary lapse path.
func TestSourceLeaseNeedsCurrentVisibility(t *testing.T) {
	for name, withdrawn := range map[string]bool{"healthy": false, "withdrawn": true} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			w.activate(1)
			p := w.workspaceAgent()
			sub := w.subscription(p, "full")
			wt := w.mustCreate(p, sub, project42, "issue.updated")
			w.round()
			w.sync()
			f := fed{world: w, p: p, sub: sub, wt: wt}
			firstEvent := issue(1, "2026-12-01T10:00:00Z", "updated", nil)
			f.send(batch(wt.Source, 1, 1, false, page(firstEvent)))
			before := f.read(p, sub)
			if len(before) != 1 {
				t.Fatal("the first event was not queued")
			}
			exp := w.source(wt.Source).Exp
			restore := storetest.RefuseConnectionVisibility(t, w.db, string(p.Root()))
			if withdrawn {
				if err := storetest.Exec(t, w.db, `UPDATE agents SET every_shared = false WHERE workspace_id = $1 AND id = $2`,
					string(w.wsp), string(p.ID)); err != nil {
					t.Fatal(err)
				}
			}
			for range 4 {
				w.clock.Advance(RenewEvery)
				if _, err := w.watches.Round(w.ctx, w.wsp); err == nil {
					t.Fatal("the round hid the failed lookup")
				}
				if err := w.sources.Renew(w.ctx, w.wsp); err == nil {
					t.Fatal("renewal hid the failed lookup")
				}
				if status, reason := w.status(p, wt.ID); status != core.WatchActive {
					t.Fatalf("a lookup failure paused the watch: %s %s", status, reason)
				}
				if len(w.tunnel.Renewals) != 0 || !w.source(wt.Source).Exp.Equal(exp) {
					t.Fatal("a failed check extended the broker's lease")
				}
			}
			w.clock.Advance(SourceLifetime)
			if err := w.sources.Renew(w.ctx, w.wsp); err == nil || len(w.tunnel.proposals()) != 1 {
				t.Fatalf("a failed check recreated the lapsed source: %v", err)
			}
			restore()
			w.round()
			if withdrawn {
				w.sync()
				if status, reason := w.status(p, wt.ID); status != core.WatchPaused || reason != core.PauseMembership {
					t.Fatalf("a real no didn't pause the watch: %s %s", status, reason)
				}
				proposals := w.tunnel.proposals()
				if len(proposals) != 2 || !isRemoval(t, proposals[1]) || len(w.tunnel.Renewals) != 0 {
					t.Fatal("the withdrawn source wasn't removed")
				}
				return
			}
			if err := w.sources.Round(w.ctx, w.wsp); err != nil {
				t.Fatal(err)
			}
			w.sync()
			if status, _ := w.status(p, wt.ID); status != core.WatchActive {
				t.Fatal("recovery required somebody to resume the watch")
			}
			if source := w.source(wt.Source); source.Status != "active" || !source.Exp.After(w.clock.Now()) {
				t.Fatalf("the source didn't recover: %s, %s", source.Status, source.Exp)
			}
			if len(w.tunnel.proposals()) != 2 || len(w.audited(core.EventWatchPaused)) != 0 || len(w.audited(core.EventWatchResumed)) != 0 {
				t.Fatal("recovery changed the watch instead of reproposing its lapsed source")
			}
			f.send(batch(wt.Source, 2, 1, false, page(firstEvent, issue(2, "2026-12-01T10:01:00Z", "updated", nil))))
			after := f.read(p, sub)
			if len(after) != 2 || after[0].ID != before[0].ID {
				t.Fatal("source recovery lost or duplicated a queued event")
			}
		})
	}
}

// One damaged pair doesn't discard other membership answers or the revocations already collected before that batch.
func TestFailedVisibilityBatchKeepsTheOtherDecisions(t *testing.T) {
	w := newWorld(t)
	w.activate(1)
	bad, denied, healthy := w.workspaceAgent(), w.workspaceAgent(), w.workspaceAgent()
	a := w.mustCreate(bad, w.subscription(bad, "full"), project42, "issue.updated")
	b := w.mustCreate(denied, w.subscription(denied, "full"), project42, "issue.updated")
	c := w.mustCreate(healthy, w.subscription(healthy, "full"), project42, "issue.updated")
	person := w.user(w.owner, "")
	w.family(&person, person.Scopes...)
	d := w.mustCreate(person, w.subscription(person, "full"), project42, "issue.updated")
	w.round()
	w.sync()
	restore := storetest.RefuseConnectionVisibility(t, w.db, string(bad.Root()))
	defer restore()
	if err := storetest.Exec(t, w.db, `UPDATE agents SET every_shared = false WHERE workspace_id = $1 AND id = $2`,
		string(w.wsp), string(denied.ID)); err != nil {
		t.Fatal(err)
	}
	w.q(func(q *store.Queries) error {
		now, reason := w.clock.Now(), "test"
		_, err := q.RevokeTokenFamilyTree(w.ctx, &now, &reason, string(w.wsp), string(person.Family))
		return err
	})
	if _, err := w.watches.Round(w.ctx, w.wsp); err == nil {
		t.Fatal("the failed pair wasn't reported")
	}
	for _, tc := range []struct {
		p      core.Principal
		id     core.WatchID
		reason core.WatchPauseReason
	}{{denied, b.ID, core.PauseMembership}, {person, d.ID, core.PauseRevoked}} {
		if status, reason := w.status(tc.p, tc.id); status != core.WatchPaused || reason != tc.reason {
			t.Errorf("the other decision was lost: %s %s, want %s", status, reason, tc.reason)
		}
	}
	for _, tc := range []struct {
		p  core.Principal
		id core.WatchID
	}{{bad, a.ID}, {healthy, c.ID}} {
		if status, _ := w.status(tc.p, tc.id); status != core.WatchActive {
			t.Error("an unknown or positive answer paused a watch")
		}
	}
	w.sync()
	w.clock.Advance(RenewEvery)
	if err := w.sources.Renew(w.ctx, w.wsp); err == nil {
		t.Fatal("the failed renewal wasn't reported")
	}
	if len(w.tunnel.Renewals) != 1 || w.tunnel.Renewals[0].GetSourceId() != string(c.Source) {
		t.Fatal("the failed pair held back another source's renewal")
	}
}

// A long Sync must check again before extending the next lease for a pair whose earlier answer has aged out.
func TestSourceProposalDoesNotReuseStaleVisibility(t *testing.T) {
	w := newWorld(t)
	p := w.workspaceAgent()
	w.tunnel.Unavailable = true
	sub := w.subscription(p, "full")
	w.mustCreate(p, sub, project42, "issue.updated")
	w.mustCreate(p, sub, map[string]any{"project": 43}, "issue.updated")
	w.sources.Wait()
	w.tunnel.Unavailable = false
	first := true
	w.tunnel.Hook = func(context.Context, string) error {
		if !first {
			return nil
		}
		first = false
		w.clock.Advance(VisibilityFreshFor)
		return storetest.Exec(t, w.db, `UPDATE agents SET every_shared = false WHERE workspace_id = $1 AND id = $2`, string(w.wsp), string(p.ID))
	}
	if _, err := w.sources.Sync(w.ctx, w.wsp); err != nil {
		t.Fatal(err)
	}
	if len(w.tunnel.proposals()) != 1 {
		t.Fatal("a later proposal reused an expired visibility check")
	}
}

// A deadline-consuming error is kept for the whole pass, rather than waiting again for every source of the same pair.
func TestSourcePassKeepsFailedVisibility(t *testing.T) {
	clock := testkit.NewClock(time.Now())
	calls := 0
	failed := errors.New("visibility unavailable")
	s := &Sources{cfg: SourceConfig{Clock: clock, Tx: func(context.Context, core.WorkspaceID, func(*store.Queries) error) error {
		calls++
		clock.Advance(VisibilityFreshFor)
		return failed
	}}}
	for range 2 {
		checks := &sourceVisibility{}
		for range 21 {
			if visible, err := checks.check(t.Context(), s, "wsp_test", store.Source{RootPrincipalID: "agt_test", ConnectionID: "con_test"}); visible || !errors.Is(err, failed) {
				t.Fatalf("a failed lookup authorized a source: %v, %v", visible, err)
			}
		}
	}
	if calls != 2 {
		t.Fatalf("failed pair checked %d times, want once in each pass", calls)
	}
}

// A lookup that times out leaves time to check the other pair, pause its withdrawn watch and release its broker source.
func TestSlowVisibilityBatchKeepsTheOtherDecisions(t *testing.T) {
	w := newWorld(t)
	w.activate(1)
	bad, denied := w.workspaceAgent(), w.workspaceAgent()
	a := w.mustCreate(bad, w.subscription(bad, "full"), project42, "issue.updated")
	b := w.mustCreate(denied, w.subscription(denied, "full"), project42, "issue.updated")
	w.round()
	w.sync()
	restore := storetest.SlowConnectionVisibility(t, w.db, string(bad.Root()))
	defer restore()
	if err := storetest.Exec(t, w.db, `UPDATE agents SET every_shared = false WHERE workspace_id = $1 AND id = $2`, string(w.wsp), string(denied.ID)); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		ctx, cancel := context.WithTimeout(w.ctx, time.Second)
		_, err := w.watches.enforceVisibility(ctx, w.wsp)
		cancel()
		if err == nil {
			t.Fatal("the slow lookup wasn't reported")
		}
		if status, reason := w.status(denied, b.ID); status != core.WatchPaused || reason != core.PauseMembership {
			t.Fatalf("a slow pair hid the other withdrawal: %s %s", status, reason)
		}
		if status, _ := w.status(bad, a.ID); status != core.WatchActive {
			t.Fatal("a timeout paused the watch")
		}
	}
	w.sync()
	proposals := w.tunnel.proposals()
	if len(proposals) != 3 || !isRemoval(t, proposals[2]) {
		t.Fatal("the withdrawn source wasn't released")
	}
}
