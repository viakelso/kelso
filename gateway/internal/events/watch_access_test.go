package events

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/storetest"
)

func (w *world) revoke(p core.Principal) {
	w.t.Helper()
	now, reason := w.clock.Now(), "test"
	w.q(func(q *store.Queries) error {
		_, err := q.RevokeTokenFamilyTree(w.ctx, &now, &reason, string(w.wsp), string(p.Family))
		return err
	})
}

// inSession puts p's token family into a work session, and returns what closes it.
func (w *world) inSession(p core.Principal) (id core.SessionID, closeIt func()) {
	w.t.Helper()
	id = core.SessionID(ids.New(ids.PrefixSession))
	fam := string(p.Family)
	w.q(func(q *store.Queries) error {
		_, err := q.InsertWorkSession(w.ctx, store.InsertWorkSessionParams{WorkspaceID: string(w.wsp), ID: string(id),
			RootPrincipalID: string(p.Root()), CreatorFamilyID: &fam, Taint: string(core.TaintNone), ConfMax: "public",
			CreatedAt: w.clock.Now(), ExpiresAt: w.clock.Now().Add(24 * time.Hour)})
		return err
	})
	storetest.SetFamilySession(w.t, w.db, fam, string(id))
	return id, func() {
		w.t.Helper()
		now := w.clock.Now()
		w.q(func(q *store.Queries) error {
			_, err := q.CloseWorkSession(w.ctx, &now, string(w.wsp), string(id))
			return err
		})
	}
}

// closeSession stops p for good, as a person does who closes its work session.
func (w *world) closeSession(p core.Principal) {
	w.t.Helper()
	_, closeIt := w.inSession(p)
	closeIt()
}

// A subscription belongs to a person and a client, and several accesses may use it: two machines with the CLI, two servers of
// an app. When the access of a watch ends, the one that read the subscription last takes it over, under its own rights. Without
// such a one it waits for it.
func TestAnEndedAccessHandsItsWatchesOver(t *testing.T) {
	const mayNot = "read-only-elsewhere"
	refuse := func(w *world, p core.Principal) {
		p.Roles = []string{mayNot}
		w.holders[p.Family] = p
	}
	for name, c := range map[string]struct {
		reads  func(w *world, second, stranger core.Principal, sub core.SubscriptionID) // before the first ends
		change func(w *world, second core.Principal)                                    // before it ends too
		before func(w *world, first core.Principal)                                     // the policy pauses the watch first
		end    func(w *world, first core.Principal)                                     // how the first ends; nil: it is revoked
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
			change: refuse},
		"paused by the policy before": {reads: (*world).secondReads, before: refuse, status: core.WatchActive},
		"paused by the policy before, which refuses the second too": {reads: (*world).secondReads, before: refuse, change: refuse,
			status: core.WatchPaused, reason: core.PausePolicy},
		"somebody closes its session": {reads: (*world).secondReads, end: (*world).closeSession, status: core.WatchActive},
		"somebody closes its session, and nobody else reads": {end: (*world).closeSession, status: core.WatchPaused,
			reason: core.PauseRevoked},
		"the session of the second is closed": {reads: (*world).secondReads, change: (*world).closeSession,
			status: core.WatchPaused, reason: core.PauseRevoked},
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
			if c.before != nil {
				c.before(w, first)
				w.round()
				if st, r := w.status(first, wt.ID); st != core.WatchPaused || r != core.PausePolicy {
					t.Fatalf("under the policy: %s %s", st, r)
				}
			}
			if c.change != nil {
				c.change(w, second)
			}
			if c.end == nil {
				c.end = (*world).revoke
			}
			c.end(w, first)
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
			if got := w.watchFamily(wt.ID); c.reason == core.PauseRevoked && got != first.Family {
				t.Errorf("nobody could take the watch, and it belongs to %s", got)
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

// Whoever had an agent's old key may have made its watches. After a reset they pause, whatever else would keep, take or resume them,
// until the agent's person lets them go on: the agent can't, nor by a change of one that no round has paused yet.
func TestAResetPausesWatchesForThePerson(t *testing.T) {
	for name, c := range map[string]struct {
		before func(w *world, p core.Principal, id core.WatchID) // while the old key still works
		round  bool                                              // a round comes before the agent is back
	}{
		"active":                       {round: true},
		"before any round":             {},
		"paused by the agent before":   {round: true, before: func(w *world, p core.Principal, id core.WatchID) { w.pauseWatch(p, id) }},
		"another access reads as last": {round: true, before: func(w *world, _ core.Principal, _ core.WatchID) {}},
		// The login that made it is over already, another one of the agent lives: what ended the first says nothing of a reset.
		"its login ended by hand":           {round: true, before: func(w *world, p core.Principal, _ core.WatchID) { w.revoke(p) }},
		"its login ended by hand, no round": {before: func(w *world, p core.Principal, _ core.WatchID) { w.revoke(p) }},
		"its login ended by time": {round: true, before: func(w *world, p core.Principal, _ core.WatchID) {
			now, reason := w.clock.Now(), string(problem.AuthorizationInactive)
			w.q(func(q *store.Queries) error {
				_, err := q.RevokeTokenFamilyTree(w.ctx, &now, &reason, string(w.wsp), string(p.Family))
				return err
			})
		}},
		"paused since its login ended": {round: true, before: func(w *world, p core.Principal, _ core.WatchID) {
			w.revoke(p)
			w.round()
		}},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			w.activate(1)
			first, second := w.user(w.owner, ""), w.user(w.owner, "")
			w.family(&first, first.Scopes...)
			w.family(&second, second.Scopes...)
			sub := w.subscription(first, "full")
			wt := w.mustCreate(first, sub, project42, "issue.updated")
			w.round()
			if c.before != nil {
				c.before(w, first, wt.ID)
				w.secondReads(second, second, sub)
			}
			w.reset(first)
			w.family(&second, second.Scopes...) // the access that goes on, with the new key
			if c.round {
				w.round()
			}
			if _, err := w.watches.Resume(w.ctx, second, wt.ID); c.round && kelso.CodeOf(err) != problem.Conflict {
				t.Errorf("the agent resumed it: %v", err)
			}
			if _, err := w.watches.Update(w.ctx, second, wt.ID, core.WatchPatch{Events: []string{"issue.updated"}}); kelso.CodeOf(err) != problem.Conflict {
				t.Errorf("the agent changed it: %v", err)
			}
			w.readRaw(second, sub)
			w.round()
			w.round()
			if st, r := w.status(second, wt.ID); st != core.WatchPaused || r != core.PauseReset {
				t.Errorf("the watch: %s %s", st, r)
			}
			if got := w.watchFamily(wt.ID); got != first.Family {
				t.Errorf("it belongs to %s now", got)
			}
			if err := w.watches.Delete(w.ctx, second, wt.ID); err != nil {
				t.Errorf("the agent can't delete it: %v", err)
			}
		})
	}
}

// A reset may come after something has chosen a watch, or found that it may go on, and before it writes so: nothing is written then.
// The helper has a login of its own beside the one that the agent lent it, so no revoked family would stop the watch afterwards.
func TestAResetBeforeAWatchIsWritten(t *testing.T) {
	for name, waits := range map[string]bool{"the reset is over": false, "the write waits for it": true} {
		for _, by := range []string{"handover", "policy", "resume", "update"} {
			t.Run(by+", "+name, func(t *testing.T) {
				w := newWorld(t)
				w.activate(1)
				agent := w.user(w.owner, "")
				agent.ID, agent.Kind = "agt_agent", ids.KindAgent
				agent.Chain.IDs = []core.PrincipalID{core.PrincipalID(w.owner), agent.ID}
				own := agent
				own.ID, own.Chain.IDs = "agt_helper", []core.PrincipalID{core.PrincipalID(w.owner), "agt_helper"}
				lent := own
				lent.Chain.IDs = []core.PrincipalID{core.PrincipalID(w.owner), agent.ID, "agt_helper"}
				for _, p := range []*core.Principal{&agent, &own, &lent} {
					w.family(p, p.Scopes...)
				}
				sub := w.subscription(lent, "full")
				wt := w.mustCreate(lent, sub, project42, "issue.updated")
				w.round()
				var done chan struct{}
				reset := func() { // once, between the choice and the write
					w.asked, w.policy.Func = nil, nil
					if !waits {
						w.reset(agent)
						return
					}
					marked := make(chan struct{})
					done = make(chan struct{})
					go func() {
						defer close(done)
						if err := w.st.WithWorkspace(w.ctx, w.wsp, func(q *store.Queries) error {
							err := w.resetIn(q, agent)
							close(marked)
							for i := 0; err == nil && !storetest.WaitsForLock(t, w.db); i++ {
								if i == 2000 {
									return errors.New("the write didn't wait for the reset")
								}
								time.Sleep(5 * time.Millisecond)
							}
							return err
						}); err != nil {
							t.Error(err)
						}
					}()
					<-marked
				}
				atPolicy := func(d core.Descriptor, _ core.DecisionContext) core.Decision {
					reset()
					return core.Decision{Outcome: core.OutcomeAllow}
				}
				switch by {
				case "handover":
					w.readRaw(own, sub)
					w.revoke(lent)
					w.asked = reset
					w.round()
				case "policy":
					w.policy.Func = func(core.Descriptor, core.DecisionContext) core.Decision {
						return core.Decision{Outcome: core.OutcomeDeny}
					}
					w.activate(2)
					w.round()
					w.policy.Func = atPolicy
					w.activate(3)
					w.round()
				case "resume":
					w.pauseWatch(lent, wt.ID)
					w.policy.Func = atPolicy
					if _, err := w.watches.Resume(w.ctx, own, wt.ID); kelso.CodeOf(err) != problem.Conflict {
						t.Errorf("resume: %v", err)
					}
				case "update":
					w.policy.Func = atPolicy
					if _, err := w.watches.Update(w.ctx, own, wt.ID, core.WatchPatch{Events: []string{"issue.updated"}}); kelso.CodeOf(err) != problem.Conflict {
						t.Errorf("update: %v", err)
					}
				}
				if waits && done == nil || w.asked != nil {
					t.Fatal("no reset came between")
				}
				if done != nil {
					<-done
				}
				if got := w.watchFamily(wt.ID); got != lent.Family {
					t.Errorf("the watch belongs to %s now", got)
				}
				if n := len(w.audited(core.EventWatchResumed)) + len(w.audited(EventWatchUpdated)); n != 0 {
					t.Errorf("%d records of a watch that went on", n)
				}
				w.revoke(lent)
				w.round()
				if st, r := w.status(own, wt.ID); st != core.WatchPaused || r != core.PauseReset {
					t.Errorf("the watch: %s %s", st, r)
				}
			})
		}
	}
}

// reset ends the accesses of p, as a new key for an agent does (tokens.ResetAgentKey).
func (w *world) reset(p core.Principal) {
	w.t.Helper()
	w.q(func(q *store.Queries) error { return w.resetIn(q, p) })
}

func (w *world) resetIn(q *store.Queries, p core.Principal) error {
	now, reason := w.clock.Now(), "credentials_reset"
	if _, err := q.RevokePrincipalFamilyTrees(w.ctx, &now, &reason, string(w.wsp), string(p.ID)); err != nil {
		return err
	}
	return q.WatchesOfAgentBeforeReset(w.ctx, now, string(w.wsp), string(p.ID))
}

// The agent's person lets such a watch go on in their web session, for the access that has the new key now, once there is one. Nobody
// else does, and nothing else becomes possible to a session that holds no events:watch.
func TestThePersonLetsAWatchGoOnAfterAReset(t *testing.T) {
	w := newWorld(t)
	w.activate(1)
	agent := w.user(w.owner, "")
	w.family(&agent, agent.Scopes...)
	sub := w.subscription(agent, "full")
	wt := w.mustCreate(agent, sub, project42, "issue.updated")
	web := func(u core.UserID, scopes ...string) core.Principal {
		p := w.user(u, "")
		p.ClientID, p.WebSession, p.Scopes = "", "web_test", append([]string{core.ScopeEventsRead}, scopes...)
		return p
	}
	refused := func(when string, p core.Principal, want problem.Code) {
		t.Helper()
		if _, err := w.watches.Resume(w.ctx, p, wt.ID); kelso.CodeOf(err) != want {
			t.Errorf("%s: %v, want %s", when, err, want)
		}
		if len(w.audited(core.EventWatchResumed)) != 0 {
			t.Fatalf("%s: resumed", when)
		}
	}
	w.pauseWatch(agent, wt.ID)
	refused("no reset", web(w.owner), problem.InsufficientScope)

	w.reset(agent)
	now, reason := w.clock.Now(), "credentials_reset"
	w.round()
	refused("no login of its own", web(w.owner), problem.Conflict)
	next := agent
	login := func() {
		t.Helper()
		id, root := ids.New(ids.PrefixFamily), string(w.owner)
		w.q(func(q *store.Queries) error {
			_, err := q.InsertTokenFamily(w.ctx, store.InsertTokenFamilyParams{WorkspaceID: string(w.wsp), ID: id, PrincipalID: root,
				RootPrincipalID: &root, Level: "standard", Scopes: next.Scopes, Constraints: json.RawMessage(`{}`), Refreshable: true})
			return err
		})
		next.Family = core.FamilyID(id)
		w.holders[next.Family] = next
	}
	login()
	w.q(func(q *store.Queries) error {
		if _, err := q.FollowFamily(w.ctx, ids.New(ids.PrefixFamily), nil, string(w.wsp), string(next.Family)); err != nil {
			return err
		}
		_, err := q.RevokeTokenFamilyTree(w.ctx, &now, &reason, string(w.wsp), string(next.Family))
		return err
	})
	refused("it waits for its key", web(w.owner), problem.Conflict)
	if _, err := w.watches.Resume(w.ctx, web(w.owner), wt.ID); err == nil || !strings.Contains(err.Error(), "enter its code") {
		t.Errorf("the person isn't told what is missing: %v", err)
	}
	login()
	refused("somebody else", web(w.newUser()), problem.NotFound)
	refused("an admin", web(w.newUser(), core.ScopeAdminConnections, core.ScopeEventsWatch), problem.NotFound)
	refused("the agent", next, problem.Conflict)

	if got, err := w.watches.Resume(w.ctx, web(w.owner), wt.ID); err != nil || got.Status != core.WatchActive {
		t.Fatalf("the person: %+v %v", got, err)
	}
	w.round()
	if st, r := w.status(next, wt.ID); st != core.WatchActive {
		t.Errorf("after a round: %s %s", st, r)
	}
	if got := w.watchFamily(wt.ID); got != next.Family {
		t.Errorf("it belongs to %s, want %s", got, next.Family)
	}
	if es := w.audited(core.EventWatchResumed); len(es) != 1 || es[0].Fields["by"] != string(w.owner) {
		t.Errorf("audited %+v", es)
	}
}

func (w *world) pauseWatch(p core.Principal, id core.WatchID) {
	w.t.Helper()
	if _, err := w.watches.Pause(w.ctx, p, id); err != nil {
		w.t.Fatal(err)
	}
}

// A work session that only ran out stops nobody: its login goes on in another one, and so does the watch.
func TestAWatchOutlivesItsWorkSession(t *testing.T) {
	w := newWorld(t)
	w.activate(1)
	first, second := w.user(w.owner, ""), w.user(w.owner, "")
	w.family(&first, first.Scopes...)
	w.family(&second, second.Scopes...)
	session, _ := w.inSession(first)
	sub := w.subscription(first, "full")
	wt := w.mustCreate(first, sub, project42, "issue.updated")
	w.readRaw(second, sub)
	storetest.EndSessionAt(t, w.db, string(session), w.clock.Now().Add(-time.Hour))
	w.round()
	if st, r := w.status(first, wt.ID); st != core.WatchActive || w.watchFamily(wt.ID) != first.Family {
		t.Errorf("%s %s, of %s", st, r, w.watchFamily(wt.ID))
	}
}

// Between the handover of a watch and its evaluation a reader may come. What waits isn't its to lose.
func TestAReadDuringAHandoverLosesNothing(t *testing.T) {
	w := newWorld(t)
	w.activate(1)
	first, second := w.user(w.owner, ""), w.user(w.owner, "")
	w.family(&first, first.Scopes...)
	w.family(&second, second.Scopes...)
	sub := w.subscription(first, "full")
	wt := w.mustCreate(first, sub, project42, "issue.updated")
	w.found(first, wt.ID, 1)
	w.revoke(first)
	w.round()
	if n := w.updates(second, sub); n != 1 { // under its own rights: nobody pauses the watch but the end of its access
		t.Fatalf("paused with its access: %d events", n)
	}
	if err := w.watches.handOver(w.ctx, w.wsp); err != nil {
		t.Fatal(err)
	}
	if st, r := w.status(second, wt.ID); st != core.WatchPaused || r != core.PausePolicy {
		t.Fatalf("before the evaluation: %s %s", st, r)
	}
	if n := w.updates(second, sub); n != 0 {
		t.Errorf("before the evaluation: %d events", n)
	}
	w.round()
	if st, _ := w.status(second, wt.ID); st != core.WatchActive {
		t.Fatal("the watch doesn't go on")
	}
	if n := w.updates(second, sub); n != 1 {
		t.Errorf("after it: %d events", n)
	}
}

// A reader that waits gets what was held back when the watch goes on, not at its next look, also without asking for
// watch.resumed.
func TestAResumedWatchWakesItsReader(t *testing.T) {
	w := newWorld(t)
	w.activate(1)
	p := w.user(w.owner, "", "member")
	w.family(&p, p.Scopes...)
	made, err := w.sink.Create(w.ctx, p, core.SubscriptionRequest{Content: "full"})
	if err != nil {
		t.Fatal(err)
	}
	wt := w.mustCreate(p, made.ID, project42, "issue.updated")
	w.found(p, wt.ID, 1)
	may := w.holders[p.Family]
	lost := may
	lost.Scopes = []string{core.ScopeEventsRead}
	w.holders[p.Family] = lost
	w.round()
	if n := w.updates(p, made.ID); n != 0 {
		t.Fatalf("while it is paused: %d events", n)
	}
	ctx, stop := context.WithCancel(w.ctx)
	ran := make(chan struct{})
	go func() { defer close(ran); _ = w.sink.Run(ctx) }()
	defer func() { stop(); <-ran }()
	type answer struct {
		n   int
		err error
	}
	got := make(chan answer, 1)
	go func() {
		pg, err := w.sink.Read(w.ctx, p, made.ID, "", 10, 12*time.Second) // it looks once more when that is over
		got <- answer{len(pg.Events), err}
	}()
	time.Sleep(300 * time.Millisecond) // the reader waits
	w.holders[p.Family] = may
	w.round()
	if st, _ := w.status(p, wt.ID); st != core.WatchActive {
		t.Fatal("the watch doesn't go on")
	}
	resumed := time.Now()
	if a := <-got; a.err != nil || a.n != 1 || time.Since(resumed) > 5*time.Second {
		t.Errorf("the reader got %d events after %v, %v", a.n, time.Since(resumed), a.err)
	}
}

// found lets the source of a watch find event n of the world.
func (w *world) found(p core.Principal, id core.WatchID, n uint64) {
	w.t.Helper()
	w.sync()
	now, err := w.watches.Get(w.ctx, p, id)
	if err != nil {
		w.t.Fatal(err)
	}
	if _, err := w.intake.Batch(w.ctx, w.wsp, w.tunnel.Broker, batch(now.Source, 1, n, false,
		page(issue(int(n), "2026-12-06T08:00:00Z", "", nil)))); err != nil {
		w.t.Fatal(err)
	}
}

// updates counts the issue.updated events that p reads.
func (w *world) updates(p core.Principal, sub core.SubscriptionID) (n int) {
	w.t.Helper()
	for _, e := range w.readRaw(p, sub) {
		if e["type"] == "issue.updated" {
			n++
		}
	}
	return n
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

// Who lost the right to own watches gets nothing more from one, though every person may read events. It is kept for when the
// watch goes on. A machine that may only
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
	got := func() int { t.Helper(); return w.updates(reader, sub) }
	w.found(p, wt.ID, 1)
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
	if n := got(); n != 1 {
		t.Errorf("after the policy let it go on: %d events, want the one from before", n)
	}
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
