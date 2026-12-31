package events

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/policy"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/storetest"
	"viakelso.com/kelso/pkg/brokerlocal"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
)

// denyUnder makes the fake engine deny watches under the given policy versions and allow otherwise; it returns a
// counter of watch evaluations.
func (w *world) denyUnder(deny ...[32]byte) *int {
	n := new(int)
	var mu sync.Mutex
	w.policy.Func = func(d core.Descriptor, dc core.DecisionContext) core.Decision {
		mu.Lock()
		*n++
		mu.Unlock()
		for _, h := range deny {
			if dc.PolicyVersion == h && d.Ctx != nil && d.Ctx.Watch {
				return core.Decision{Outcome: core.OutcomeDeny, Rules: []string{"no-watch"}, PolicyVersion: h}
			}
		}
		return core.Decision{Outcome: core.OutcomeAllow, PolicyVersion: dc.PolicyVersion}
	}
	return n
}

// The run evaluates what its stored policy version says is stale, under the active version, and nothing else: an
// unchanged policy costs no evaluation; an activation is picked up by the next tick even though nothing called
// Reevaluate.
func TestWatchRunTick(t *testing.T) {
	w := newWorld(t)
	p := w.user(w.owner, "")
	sub := w.subscription(p, "full")
	v1 := w.activate(1)
	calls := w.denyUnder()
	wt := w.mustCreate(p, sub, project42, "issue.updated")
	if *calls != 1 {
		t.Fatalf("create evaluated %d times", *calls)
	}
	w.round()
	if *calls != 1 {
		t.Fatalf("an unchanged policy was evaluated again: %d", *calls)
	}
	v2 := w.activate(2)
	calls = w.denyUnder(v2)
	w.round()
	if *calls != 1 {
		t.Fatalf("activation: %d evaluations", *calls)
	}
	if st, r := w.status(p, wt.ID); st != core.WatchPaused || r != core.PausePolicy {
		t.Fatalf("under v2: %s %s", st, r)
	}
	w.round()
	if *calls != 1 {
		t.Fatalf("a paused watch was evaluated again under the same version: %d", *calls)
	}
	// A later activation that allows it resumes it.
	w.activate(3)
	w.round()
	if st, _ := w.status(p, wt.ID); st != core.WatchActive {
		t.Fatalf("under v3: %s", st)
	}
	_ = v1
}

// A policy that denies a watch is activated (and its re-evaluation scan runs) while the watch is being created, between
// its evaluation and its commit. The watch never stays active under the denying policy.
func TestWatchCreateDuringActivation(t *testing.T) {
	w := newWorld(t)
	p := w.user(w.owner, "")
	sub := w.subscription(p, "full")
	w.activate(1)
	var v2 [32]byte
	activated := false
	w.policy.Func = func(d core.Descriptor, dc core.DecisionContext) core.Decision {
		if !activated {
			// The create's evaluation, under v1: meanwhile v2 is activated and its scan runs, before the insert.
			activated = true
			v2 = w.activate(2)
			if _, err := w.watches.Reevaluate(w.ctx, w.wsp, v2); err != nil {
				t.Error(err)
			}
			return core.Decision{Outcome: core.OutcomeAllow, PolicyVersion: dc.PolicyVersion}
		}
		if dc.PolicyVersion == v2 {
			return core.Decision{Outcome: core.OutcomeDeny, Rules: []string{"no-watch"}}
		}
		return core.Decision{Outcome: core.OutcomeAllow}
	}
	wt := w.mustCreate(p, sub, project42, "issue.updated")
	if st, r := w.status(p, wt.ID); st != core.WatchPaused || r != core.PausePolicy {
		t.Fatalf("created during a denying activation: %s %s", st, r)
	}
	if w.liveSources() != 0 {
		t.Fatal("the watch's source stayed")
	}
}

// The stored-version path alone: a watch evaluated under v1 whose re-check can't see v2 yet (it committed first) is
// evaluated by the next tick, whatever the scan order.
func TestWatchStaleVersionPickedUp(t *testing.T) {
	w := newWorld(t)
	p := w.user(w.owner, "")
	sub := w.subscription(p, "full")
	w.activate(1)
	w.denyUnder()
	var ws []core.Watch
	for i := 1; i <= 5; i++ {
		ws = append(ws, w.mustCreate(p, sub, map[string]any{"project": i}, "issue.updated"))
	}
	v2 := w.activate(2)
	w.denyUnder(v2)
	w.round()
	for _, wt := range ws {
		if st, _ := w.status(p, wt.ID); st != core.WatchPaused {
			t.Fatalf("%s stayed %s", wt.ID, st)
		}
	}
}

// A watch whose owner can't be rebuilt is paused (fail closed) and isn't evaluated again under the same version; the
// other watches of the workspace are evaluated as usual.
func TestWatchBrokenOwnerPaused(t *testing.T) {
	w := newWorld(t)
	p := w.user(w.owner, "")
	sub := w.subscription(p, "full")
	w.activate(1)
	calls := w.denyUnder()
	bad := w.mustCreate(p, sub, project42, "issue.updated")
	good := w.mustCreate(p, sub, map[string]any{"project": 7}, "issue.updated")
	w.q(func(q *store.Queries) error {
		rows, err := q.WatchGet(w.ctx, string(w.wsp), string(bad.ID))
		if err != nil {
			return err
		}
		r := rows[0]
		return q.WatchUpdate(w.ctx, store.WatchUpdateParams{Events: r.Events, SubscriptionID: r.SubscriptionID,
			SourceID: r.SourceID, CapS: r.CapS, Principal: json.RawMessage(`{}`), PolicyDecision: r.PolicyDecision,
			PolicyVersion: r.PolicyVersion, Now: w.clock.Now(), WorkspaceID: string(w.wsp), ID: r.ID})
	})
	w.activate(2)
	*calls = 0
	w.round()
	if st, r := w.status(p, bad.ID); st != core.WatchPaused || r != core.PausePolicy {
		t.Fatalf("broken owner: %s %s", st, r)
	}
	if st, _ := w.status(p, good.ID); st != core.WatchActive || *calls != 1 {
		t.Fatalf("good watch %s after %d evaluations", st, *calls)
	}
	w.round()
	if *calls != 1 {
		t.Fatalf("evaluated again: %d", *calls)
	}
}

// Internal evaluation failures are retried with backoff and, after maxEvalFailures in a row, pause the watch; once
// evaluation works again an allow resumes it.
func TestWatchEvalFailuresFailClosed(t *testing.T) {
	w := newWorld(t)
	p := w.user(w.owner, "")
	sub := w.subscription(p, "full")
	w.activate(1)
	w.denyUnder()
	wt := w.mustCreate(p, sub, project42, "issue.updated")
	w.activate(2)
	w.cat.setFail(true)
	for i := 1; i < maxEvalFailures; i++ {
		w.round()
		if st, _ := w.status(p, wt.ID); st != core.WatchActive {
			t.Fatalf("paused after %d failures", i)
		}
		w.round() // within the backoff: not tried
		w.clock.Advance(time.Hour)
	}
	w.round()
	if st, r := w.status(p, wt.ID); st != core.WatchPaused || r != core.PausePolicy {
		t.Fatalf("after %d failures: %s %s", maxEvalFailures, st, r)
	}
	w.cat.setFail(false)
	w.clock.Advance(24 * time.Hour)
	w.round()
	if st, _ := w.status(p, wt.ID); st != core.WatchActive {
		t.Fatalf("not resumed once evaluation works: %s", st)
	}
}

// Revoking the owner's token family, narrowing it to drop events:watch, removing the owner, or disabling the connection
// pauses the watch in the next round (within EnforceInterval).
func TestWatchRevocationAtTick(t *testing.T) {
	w := newWorld(t)
	sub := func(p core.Principal) core.SubscriptionID { return w.subscription(p, "full") }

	rev := w.user(w.newUser(), "")
	w.family(&rev, core.ScopeEventsWatch, core.ScopeEventsRead)
	a := w.mustCreate(rev, sub(rev), project42, "issue.updated")

	nar := w.user(w.newUser(), "")
	w.family(&nar, core.ScopeEventsWatch, core.ScopeEventsRead)
	b := w.mustCreate(nar, sub(nar), project42, "issue.updated")

	keep := w.user(w.newUser(), "")
	w.family(&keep, core.ScopeEventsWatch)
	c := w.mustCreate(keep, sub(keep), project42, "issue.updated")

	w.round()
	for _, x := range []struct {
		p  core.Principal
		id core.WatchID
	}{{rev, a.ID}, {nar, b.ID}, {keep, c.ID}} {
		if st, _ := w.status(x.p, x.id); st != core.WatchActive {
			t.Fatalf("%s paused before anything changed", x.id)
		}
	}
	now := w.clock.Now()
	reason := "test"
	w.q(func(q *store.Queries) error {
		if _, err := q.RevokeTokenFamilyTree(w.ctx, &now, &reason, string(w.wsp), string(rev.Family)); err != nil {
			return err
		}
		_, err := q.NarrowTokenFamily(w.ctx, json.RawMessage(`{}`), []string{core.ScopeEventsRead}, string(w.wsp), string(nar.Family))
		return err
	})
	w.round()
	if _, r := w.status(rev, a.ID); r != core.PauseRevoked {
		t.Fatalf("revoked: %s", r)
	}
	if _, r := w.status(nar, b.ID); r != core.PauseMembership {
		t.Fatalf("narrowed: %s", r)
	}
	if st, _ := w.status(keep, c.ID); st != core.WatchActive {
		t.Fatal("an unaffected watch paused")
	}
	if e := w.audited(core.EventWatchPaused); len(e) != 2 {
		t.Fatalf("%d watch.paused entries", len(e))
	}
}

// A watch whose root user is gone pauses with reason membership.
func TestWatchOwnerGone(t *testing.T) {
	w := newWorld(t)
	gone := w.user(core.UserID("usr_"+"gonegonegonegonegonegonego"), "")
	wt := w.mustCreate(gone, w.subscription(gone, "full"), project42, "issue.updated")
	w.round()
	if st, r := w.status(gone, wt.ID); st != core.WatchPaused || r != core.PauseMembership {
		t.Fatalf("%s %s", st, r)
	}
}

// A refused source is proposed again after RetryFailingAfter, and its watches pause after SourceFailingGrace of failing
// without a break (retries don't reset it).
func TestFailingSourceRetryAndGrace(t *testing.T) {
	w := newWorld(t)
	p := w.user(w.owner, "")
	sub := w.subscription(p, "full")
	w.tunnel.mu.Lock()
	w.tunnel.Status, w.tunnel.Code = "refused", "ceiling_denies"
	w.tunnel.mu.Unlock()
	wt := w.mustCreate(p, sub, project42, "issue.updated")
	w.sync()
	if s := w.source(wt.Source); s.Status != "failing" || s.FailingSince == nil {
		t.Fatalf("source = %+v", s)
	}
	for i := 0; i < 25; i++ {
		w.clock.Advance(time.Hour + time.Minute)
		if err := w.sources.Renew(w.ctx, w.wsp); err != nil {
			t.Fatal(err)
		}
		if s := w.source(wt.Source); s.Sync != "propose" {
			t.Fatalf("hour %d: not retried (%s)", i, s.Sync)
		}
		w.sync()
		if i == 10 {
			w.round()
			if st, _ := w.status(p, wt.ID); st != core.WatchActive {
				t.Fatal("paused within the grace period")
			}
		}
	}
	w.round()
	if st, r := w.status(p, wt.ID); st != core.WatchPaused || r != core.PauseSourceFailing {
		t.Fatalf("after the grace period: %s %s", st, r)
	}
}

// blockingTunnel holds every Propose until released.
type blockingTunnel struct {
	*testTunnel
	release chan struct{}
}

func (b *blockingTunnel) Propose(ctx context.Context, wsp core.WorkspaceID, brk core.BrokerID, p *brokerv1.ChangeProposal) (core.ChangeOutcome, error) {
	select {
	case <-b.release:
	case <-ctx.Done():
		return core.ChangeOutcome{}, ctx.Err()
	}
	return b.testTunnel.Propose(ctx, wsp, brk, p)
}

// A broker that doesn't answer never holds up watch calls; the proposal lands in the background.
func TestWatchCallsDontWaitForBrokers(t *testing.T) {
	w := newWorld(t)
	bt := &blockingTunnel{testTunnel: w.tunnel, release: make(chan struct{})}
	w.sources.SetTunnel(bt)
	p := w.user(w.owner, "")
	sub := w.subscription(p, "full")
	done := make(chan core.Watch, 1)
	go func() { // not mustCreate: that waits for the sync, which waits for the broker
		wt, err := w.create(p, sub, project42, "issue.updated")
		if err != nil {
			t.Error(err)
		}
		done <- wt
	}()
	var wt core.Watch
	select {
	case wt = <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Create waited for the broker")
	}
	if _, err := w.watches.Pause(w.ctx, p, wt.ID); err != nil {
		t.Fatal(err)
	}
	close(bt.release)
	w.sync()
	if s := w.source(wt.Source); s.Status != "removed" {
		t.Fatalf("source = %s", s.Status)
	}
}

// failingSource is a policy source that can't load anything.
type failingSource struct{}

func (failingSource) ActivePolicy(context.Context, core.WorkspaceID) (*policy.Policy, error) {
	return nil, errors.New("db down")
}

func (failingSource) LatestPolicy(context.Context, core.WorkspaceID) (*policy.Policy, error) {
	return nil, errors.New("db down")
}

func (failingSource) PolicyByHash(context.Context, core.WorkspaceID, [32]byte) (*policy.Policy, error) {
	return nil, errors.New("db down")
}

// The engine's deny for a policy it couldn't load is the decision policyUnavailable recognises.
func TestPolicyUnavailableRule(t *testing.T) {
	d := policy.NewEngine(failingSource{}).Decide(context.Background(), core.Descriptor{Workspace: "wsp_x"},
		core.DecisionContext{PolicyVersion: [32]byte{1}})
	if !policyUnavailable(d) {
		t.Fatalf("the engine's unavailable decision isn't recognised: %+v", d)
	}
	if policyUnavailable(core.Decision{Outcome: core.OutcomeDeny, Rules: []string{"no-watch"}}) {
		t.Fatal("a real deny was taken for an unavailable policy")
	}
}

// A pinned policy version that fails to load is an internal failure, not a deny: the watch stays active and is
// evaluated again (with backoff) until the version loads, and only a real answer records the version.
func TestWatchPolicyUnavailableBacksOff(t *testing.T) {
	w := newWorld(t)
	p := w.user(w.owner, "")
	sub := w.subscription(p, "full")
	w.activate(1)
	w.denyUnder()
	wt := w.mustCreate(p, sub, project42, "issue.updated")
	v2 := w.activate(2)
	down := true
	w.policy.Func = func(d core.Descriptor, dc core.DecisionContext) core.Decision {
		if down && dc.PolicyVersion == v2 {
			return core.Decision{Outcome: core.OutcomeDeny, Rules: []string{policyUnavailableRule}}
		}
		return core.Decision{Outcome: core.OutcomeAllow, PolicyVersion: dc.PolicyVersion}
	}
	w.round()
	if st, _ := w.status(p, wt.ID); st != core.WatchActive {
		t.Fatalf("an unloadable policy paused the watch: %s", st)
	}
	w.clock.Advance(time.Hour)
	down = false
	w.round()
	if st, _ := w.status(p, wt.ID); st != core.WatchActive {
		t.Fatalf("after the policy loads: %s", st)
	}
	var stored []byte
	w.q(func(q *store.Queries) error {
		rows, err := q.WatchGet(w.ctx, string(w.wsp), string(wt.ID))
		if err == nil {
			stored = rows[0].PolicyVersion
		}
		return err
	})
	if [32]byte(stored) != v2 {
		t.Fatalf("stored version %x, want v2", stored)
	}
}

// A family past its absolute end (not_after) pauses its watches like a revocation.
func TestWatchFamilyEnds(t *testing.T) {
	w := newWorld(t)
	ended := w.user(w.newUser(), "")
	end := time.Now().Add(time.Hour)
	w.familyUntil(&ended, &end, core.ScopeEventsWatch)
	a := w.mustCreate(ended, w.subscription(ended, "full"), project42, "issue.updated")
	idle := w.user(w.newUser(), "")
	w.familyUntil(&idle, nil, core.ScopeEventsWatch)
	b := w.mustCreate(idle, w.subscription(idle, "full"), project42, "issue.updated")
	w.round()
	if st, _ := w.status(ended, a.ID); st != core.WatchActive {
		t.Fatal("paused before its end")
	}
	// The database says when it is over, whatever the gateway's clock says.
	w.clock.Advance(2 * time.Hour)
	w.round()
	if st, _ := w.status(ended, a.ID); st != core.WatchActive {
		t.Fatal("paused by the gateway's clock")
	}
	storetest.EndFamilyAt(t, w.db, string(ended.Family), -time.Second)
	w.round()
	if st, r := w.status(ended, a.ID); st != core.WatchPaused || r != core.PauseRevoked {
		t.Fatalf("past not_after: %s %s", st, r)
	}
	if st, _ := w.status(idle, b.ID); st != core.WatchActive {
		t.Fatal("the watch of a family without an end was paused")
	}
}

// In a workspace that may not be used, or of which nobody can say it may, a watch is still paused, but none resumes, and a
// broker hears of removals only: no proposal and no renewal. What waited happens once the workspace may be used again.
func TestWatchesOfASuspendedWorkspace(t *testing.T) {
	broken := errors.New("no answer")
	for name, may := range map[string]core.MayUse{
		"suspended": func(context.Context, core.WorkspaceID) (bool, error) { return false, nil },
		"unknown":   func(context.Context, core.WorkspaceID) (bool, error) { return true, broken },
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			p := w.user(w.owner, "")
			sub := w.subscription(p, "full")
			w.activate(1)
			w.denyUnder()
			resumes, goes := w.mustCreate(p, sub, project42, "issue.updated"), w.mustCreate(p, sub, map[string]any{"project": 7}, "issue.updated")
			w.sync()
			w.denyUnder(w.activate(2))
			w.round()
			w.sync() // the brokers dropped the sources of the paused watches
			w.denyUnder()
			w.activate(3)

			w.mayUse = may
			sent := func() (live, removed, renewed int) {
				w.tunnel.mu.Lock()
				defer w.tunnel.mu.Unlock()
				for _, c := range w.tunnel.Proposals {
					if rec, err := brokerlocal.DecodeSource(c.GetObject()); err != nil {
						t.Fatal(err)
					} else if rec.Exp > 0 {
						live++
					} else {
						removed++
					}
				}
				return live, removed, len(w.tunnel.Renewals)
			}
			live, removed, renewed := sent()
			for range 2 {
				if _, err := w.watches.Round(w.ctx, w.wsp); name == "unknown" != errors.Is(err, broken) {
					t.Fatalf("watches: %v", err)
				}
				if err := w.sources.Round(w.ctx, w.wsp); name == "unknown" != errors.Is(err, broken) {
					t.Fatalf("sources: %v", err)
				}
				w.clock.Advance(2 * RenewEvery)
			}
			if err := w.watches.Delete(w.ctx, p, goes.ID); err != nil {
				t.Fatal(err)
			}
			_ = w.sources.BrokerUp(w.ctx, w.wsp, w.tunnel.Broker, 1)
			w.sources.Wait()
			if st, _ := w.status(p, resumes.ID); st != core.WatchPaused {
				t.Fatalf("the watch is %s", st)
			}
			if l, r, n := sent(); l != live || r < removed || n != renewed {
				t.Fatalf("%d proposals, %d removals, %d renewals; before %d, %d, %d", l, r, n, live, removed, renewed)
			}

			w.mayUse = nil
			w.round()
			w.sync()
			if st, _ := w.status(p, resumes.ID); st != core.WatchActive {
				t.Fatalf("afterwards the watch is %s", st)
			}
			if l, _, _ := sent(); l != live+1 {
				t.Fatalf("%d proposals afterwards, want %d", l, live+1)
			}
		})
	}
}
