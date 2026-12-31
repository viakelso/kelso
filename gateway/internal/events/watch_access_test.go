package events

import (
	"context"
	"slices"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
)

func (w *world) revoke(p core.Principal) {
	w.t.Helper()
	now, reason := w.clock.Now(), "test"
	w.q(func(q *store.Queries) error {
		_, err := q.RevokeTokenFamilyTree(w.ctx, &now, &reason, string(w.wsp), string(p.Family))
		return err
	})
}

// A subscription belongs to a person and a client, and several accesses may use it: two machines with the CLI, two servers of
// an app. When the access of a watch ends, the one that read the subscription last takes it over, under its own rights. Without
// such a one it waits for it.
func TestAnEndedAccessHandsItsWatchesOver(t *testing.T) {
	const mayNot = "read-only-elsewhere"
	for name, c := range map[string]struct {
		reads  func(w *world, second, stranger core.Principal, sub core.SubscriptionID) // before the first ends
		change func(w *world, second core.Principal)                                    // before it ends too
		later  bool                                                                     // the second reads only afterwards
		status core.WatchStatus
		reason core.WatchPauseReason
	}{
		"the second read it last": {reads: (*world).secondReads, status: core.WatchActive},
		"nobody else reads it":    {status: core.WatchPaused, reason: core.PauseRevoked},
		"the second reads later":  {later: true, status: core.WatchActive},
		"the second ended too": {reads: (*world).secondReads, change: (*world).revoke,
			status: core.WatchPaused, reason: core.PauseRevoked},
		"the second may own no watch": {reads: (*world).secondReads, status: core.WatchPaused, reason: core.PauseRevoked,
			change: func(w *world, second core.Principal) {
				second.Scopes = []string{core.ScopeEventsRead}
				w.holders[second.Family] = second
			}},
		"the policy refuses the second": {reads: (*world).secondReads, status: core.WatchPaused, reason: core.PausePolicy,
			change: func(w *world, second core.Principal) {
				second.Roles = []string{mayNot}
				w.holders[second.Family] = second
			}},
		"a watch from before a stop": {reads: (*world).secondReads, status: core.WatchPaused, reason: core.PauseRevoked,
			change: func(w *world, _ core.Principal) { w.stops++ }},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			w.activate(1)
			w.policy.Func = func(d core.Descriptor, _ core.DecisionContext) core.Decision {
				if slices.Contains(d.Principal.Roles, mayNot) {
					return core.Decision{Outcome: core.OutcomeDeny, Rules: []string{mayNot}}
				}
				return core.Decision{Outcome: core.OutcomeAllow}
			}
			first, second, other := w.user(w.owner, ""), w.user(w.owner, ""), w.user(w.owner, "app_other")
			for _, p := range []*core.Principal{&first, &second, &other} {
				w.family(p, p.Scopes...)
			}
			sub := w.subscription(first, "full")
			wt := w.mustCreate(first, sub, project42, "issue.updated")
			kept := w.mustCreate(other, w.subscription(other, "full"), project42, "issue.updated")
			w.readRaw(first, sub)
			if c.reads != nil {
				c.reads(w, second, other, sub)
			}
			w.round()
			if c.change != nil {
				c.change(w, second)
			}
			w.revoke(first)
			w.round()
			if c.later {
				if st, r := w.status(second, wt.ID); st != core.WatchPaused || r != core.PauseRevoked {
					t.Fatalf("before anybody else read it: %s %s", st, r)
				}
				w.readRaw(second, sub)
				w.round()
			}
			if st, r := w.status(second, wt.ID); st != c.status || r != c.reason {
				t.Errorf("the watch: %s %s, want %s %s", st, r, c.status, c.reason)
			}
			if w.stops == 0 {
				if st, _ := w.status(other, kept.ID); st != core.WatchActive {
					t.Error("another watch of the same person, on the same source, stopped too")
				}
			}
			if c.status != core.WatchActive {
				return
			}
			if got := w.watchFamily(wt.ID); got != second.Family {
				t.Errorf("the watch belongs to %s, want the second access", got)
			}
			if n := len(w.audited(EventWatchUpdated)); n != 1 {
				t.Errorf("%d entries of the handover", n)
			}
			w.revoke(second) // it is the second's now, not the first's
			w.round()
			if st, r := w.status(second, wt.ID); st != core.WatchPaused || r != core.PauseRevoked {
				t.Errorf("after the second ended: %s %s", st, r)
			}
		})
	}
}

// The reader that counts is one that could take the watch: another machine of the same person that may only read events doesn't
// displace it. The background work hears of a new one, or a watch that waits for it could wait for an hour.
func TestOnlyAReaderThatMayOwnAWatchCounts(t *testing.T) {
	w := newWorld(t)
	w.activate(1)
	first, second, third := w.user(w.owner, ""), w.user(w.owner, ""), w.user(w.owner, "")
	third.Scopes = []string{core.ScopeEventsRead}
	for _, p := range []*core.Principal{&first, &second, &third} {
		w.family(p, p.Scopes...)
	}
	sub := w.subscription(first, "full")
	wt := w.mustCreate(first, sub, project42, "issue.updated")
	for i, p := range []core.Principal{first, second, second, third, second} {
		w.readRaw(p, sub)
		if want := min(i+1, 2); w.readers != want {
			t.Errorf("after read %d the work was told %d times, want %d", i+1, w.readers, want)
		}
	}
	w.readRaw(third, sub)
	w.revoke(first)
	w.round()
	if st, r := w.status(second, wt.ID); st != core.WatchActive || w.watchFamily(wt.ID) != second.Family {
		t.Errorf("%s %s, of %s", st, r, w.watchFamily(wt.ID))
	}
}

// A workspace that was stopped or suspended is no fault of the round: readiness counts those, for every workspace. A check that
// got no answer is one. Nobody's rights are looked at meanwhile, and nothing is paused for them.
func TestARoundInAStoppedWorkspace(t *testing.T) {
	refusal := func(c problem.Code) error { return kelso.New(c, "") }
	for name, c := range map[string]struct {
		mayUse  bool
		refused error
		want    problem.Code
	}{
		"stopped":                          {refused: refusal(problem.AppStopped)},
		"not in use, and no answer either": {refused: refusal(problem.CheckUnavailable)},
		"stopped meanwhile":                {mayUse: true, refused: refusal(problem.AppStopped)},
		"suspended meanwhile":              {mayUse: true, refused: refusal(problem.WorkspaceSuspended)},
		"to be deleted meanwhile":          {mayUse: true, refused: refusal(problem.WorkspaceDeleting)},
		"no answer":                        {mayUse: true, refused: refusal(problem.CheckUnavailable), want: problem.CheckUnavailable},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			w.activate(1)
			first, second := w.user(w.owner, ""), w.user(w.owner, "")
			w.family(&first, first.Scopes...)
			w.family(&second, second.Scopes...)
			sub := w.subscription(first, "full")
			w.mustCreate(first, sub, project42, "issue.updated")
			w.readRaw(second, sub)
			left := w.mustCreate(second, w.subscription(second, "full"), project42, "issue.updated")
			w.revoke(first) // so that its watch has to be handed over too
			w.refused = c.refused
			w.mayUse = func(context.Context, core.WorkspaceID) (bool, error) { return c.mayUse, nil }
			for range 3 {
				if _, err := w.watches.Round(w.ctx, w.wsp); (err == nil) != (c.want == "") || err != nil && codeOf(err) != c.want {
					t.Fatalf("%v, want %q", err, c.want)
				}
			}
			if st, r := w.status(second, left.ID); st != core.WatchActive {
				t.Errorf("another watch: %s %s", st, r)
			}
		})
	}
}

// An access that isn't there any more, by whatever way, pauses its watches; one that has only just ended by the clock is ended
// first, so that another can take them over without a pause.
func TestAWatchWithoutAnAccessPauses(t *testing.T) {
	for code, want := range map[problem.Code]core.WatchPauseReason{problem.Unauthenticated: core.PauseRevoked, problem.AuthorizationInactive: ""} {
		w := newWorld(t)
		w.activate(1)
		p := w.user(w.owner, "")
		w.family(&p, p.Scopes...)
		wt := w.mustCreate(p, w.subscription(p, "full"), project42, "issue.updated")
		w.refused = kelso.New(code, "")
		w.round()
		if _, r := w.status(p, wt.ID); r != want {
			t.Errorf("%s: %q, want %q", code, r, want)
		}
	}
}

// Who lost the right to own watches gets nothing more from one, though every person may read events. A machine that may only
// read events gets those of a watch that may run, and also of one whose access has ended.
func TestWhatAPausedWatchFoundBeforeIsHeldBack(t *testing.T) {
	w := newWorld(t)
	w.activate(1)
	p, reader := w.user(w.owner, "", "member"), w.user(w.owner, "")
	reader.Scopes = []string{core.ScopeEventsRead}
	w.family(&p, core.ScopeEventsWatch, core.ScopeEventsRead, core.ScopeOpsRead)
	w.family(&reader, reader.Scopes...)
	sub := w.subscription(p, "full")
	wt := w.mustCreate(p, sub, project42, "issue.updated")
	seq := uint64(0)
	finds := func() {
		t.Helper()
		seq++
		w.sync()
		now, err := w.watches.Get(w.ctx, p, wt.ID)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.intake.Batch(w.ctx, w.wsp, w.tunnel.Broker, batch(now.Source, 1, seq, false,
			page(issue(int(seq), "2026-12-06T08:00:00Z", "", nil)))); err != nil {
			t.Fatal(err)
		}
	}
	got := func() (n int) {
		t.Helper()
		for _, e := range w.readRaw(reader, sub) {
			if e["type"] == "issue.updated" {
				n++
			}
		}
		return n
	}
	finds()
	if n := got(); n != 1 {
		t.Fatalf("while it runs: %d events", n)
	}
	lost := p
	lost.Roles, lost.Scopes = []string{"auditor"}, []string{core.ScopeEventsRead}
	w.holders[p.Family] = lost
	w.round()
	if st, r := w.status(p, wt.ID); st != core.WatchPaused || r != core.PausePolicy {
		t.Errorf("without the role: %s %s", st, r)
	}
	if n := got(); n != 0 {
		t.Errorf("paused by the policy: %d events", n)
	}
	w.holders[p.Family] = p
	w.round()
	if st, _ := w.status(p, wt.ID); st != core.WatchActive {
		t.Error("the role is back, and the watch isn't")
	}
	finds()
	w.revoke(p)
	w.round()
	if st, r := w.status(p, wt.ID); st != core.WatchPaused || r != core.PauseRevoked {
		t.Fatalf("after the access: %s %s", st, r)
	}
	if n := got(); n != 1 {
		t.Errorf("paused with its access: %d events", n)
	}
}

func (w *world) secondReads(second, _ core.Principal, sub core.SubscriptionID) {
	w.readRaw(second, sub)
}

func (w *world) watchFamily(id core.WatchID) core.FamilyID {
	w.t.Helper()
	var rows []store.Watch
	w.q(func(q *store.Queries) (err error) {
		rows, err = q.WatchGet(w.ctx, string(w.wsp), string(id))
		return err
	})
	p, err := ownerPrincipal(rows[0])
	if err != nil {
		w.t.Fatal(err)
	}
	return p.Family
}

// A watch may do what its access may do now, not what it could when the watch was made; and it follows all that decides: an
// owner who sets their connection to "never" changes no policy document. What changed nothing evaluates nothing.
func TestAWatchFollowsWhatDecidesNow(t *testing.T) {
	t.Run("own workspace", func(t *testing.T) { followsWhatDecidesNow(t, nil) })
	t.Run("managed workspace", func(t *testing.T) {
		followsWhatDecidesNow(t, &core.AppCeiling{Scopes: []string{core.ScopeEventsWatch, core.ScopeEventsRead, core.ScopeOpsRead},
			Connectors: []string{"gitlab"}})
	})
}

func followsWhatDecidesNow(t *testing.T, ceiling *core.AppCeiling) {
	w := newWorld(t)
	w.ceiling = ceiling
	w.activate(1)
	evaluated, never := 0, false
	w.policy.Func = func(d core.Descriptor, _ core.DecisionContext) core.Decision {
		evaluated++
		if never || !slices.Contains(d.Principal.Roles, "member") {
			return core.Decision{Outcome: core.OutcomeDeny, Rules: []string{"no"}}
		}
		return core.Decision{Outcome: core.OutcomeAllow}
	}
	p := w.user(w.owner, "", "member")
	p.Ceiling = ceiling
	p.Constraints.TTL = time.Hour // until a chosen end
	w.family(&p, p.Scopes...)
	wt := w.mustCreate(p, w.subscription(p, "full"), project42, "issue.updated")
	step := func(what string, want core.WatchStatus, evaluations int) {
		t.Helper()
		evaluated = 0
		w.round()
		if st, r := w.status(p, wt.ID); st != want || st == core.WatchPaused && r != core.PausePolicy {
			t.Errorf("%s: %s %s, want %s", what, st, r, want)
		}
		if evaluated != evaluations {
			t.Errorf("%s: evaluated %d times, want %d", what, evaluated, evaluations)
		}
	}
	step("nothing changed", core.WatchActive, 0)
	p.Constraints.TTL -= time.Minute
	w.holders[p.Family] = p
	step("a minute later", core.WatchActive, 0)
	now := p
	now.Roles = []string{"viewer"}
	w.holders[p.Family] = now
	step("another role", core.WatchPaused, 1)
	step("still that role", core.WatchPaused, 0)
	w.holders[p.Family] = p
	step("the role is back", core.WatchActive, 1)
	never, w.entries = true, []byte("never")
	step("the owner's entry says never", core.WatchPaused, 1)
	never, w.entries = false, []byte("allowed")
	step("and allows it again", core.WatchActive, 1)
}
