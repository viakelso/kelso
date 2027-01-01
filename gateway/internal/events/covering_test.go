package events

import (
	"context"
	"errors"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/storetest"
)

// covers is since when a watch covers, as its owner sees it.
func (f fed) covers(id core.WatchID) time.Time {
	f.t.Helper()
	w, err := f.watches.Get(f.ctx, f.p, id)
	if err != nil {
		f.t.Fatal(err)
	}
	return w.CoveringSince
}

// wants fails unless the watch covers since want (zero: not at all).
func (f fed) wants(what string, id core.WatchID, want time.Time) {
	f.t.Helper()
	if got := f.covers(id); !got.Equal(want) {
		f.t.Fatalf("%s: covers since %v, want %v", what, got, want)
	}
}

// later moves the clock and returns its time.
func (f fed) later() time.Time {
	f.clock.Advance(time.Minute)
	return f.clock.Now()
}

func (f fed) reports(state string, covering *bool) {
	f.t.Helper()
	if err := f.intake.Status(f.ctx, f.wsp, "brk_test", SourceState{SourceID: string(f.wt.Source), State: state, Covering: covering}); err != nil {
		f.t.Fatal(err)
	}
}

// A watch covers since its broker's first word that the source does. A repeated word, a batch and a state of the polls leave
// the time, a gap moves it, and "no longer" and a lapse take it away. A broker that says nothing of it never gives one.
func TestCoveringFollowsTheSource(t *testing.T) {
	f := newFed(t)
	yes, no := new(true), new(false)
	id := f.wt.ID
	f.later()
	f.wants("a new watch", id, time.Time{})
	f.reports(StateOK, nil)
	f.wants("an earlier broker", id, time.Time{})
	f.reports(StateOK, no)
	f.send(batch(f.wt.Source, 1, 1, true))
	f.wants("a gap before the start", id, time.Time{})

	since := f.later()
	f.reports(StateOK, yes)
	f.wants("covering", id, since)
	f.later()
	f.reports(StateOK, yes)
	f.wants("said again", id, since)
	f.send(batch(f.wt.Source, 1, 2, false, page(issue(1, "2026-12-01T10:00:00Z", "", nil))))
	f.reports(StateDegraded, nil)
	f.reports(StateFailing, nil)
	f.wants("a batch and late polls", id, since)

	since = f.later()
	f.send(batch(f.wt.Source, 1, 3, true))
	f.wants("a gap", id, since)
	f.later()
	f.send(batch(f.wt.Source, 1, 3, true))
	f.wants("the gap's batch again", id, since)

	f.reports(StateDegraded, no)
	f.wants("the stream is down", id, time.Time{})
	since = f.later()
	f.reports(StateOK, yes)
	f.wants("the stream is back", id, since)

	f.later()
	f.reports(StateLapsed, yes)
	f.wants("lapsed", id, time.Time{})
	f.reports(StateLapsed, yes)
	f.wants("lapsed, said again", id, time.Time{})
}

// The gateway finds by itself that a source's lifetime ended without a renewal; what it covered ends there too.
func TestCoveringEndsWithTheSourcesLifetime(t *testing.T) {
	f := newFed(t)
	f.reports(StateOK, new(true))
	if f.covers(f.wt.ID).IsZero() {
		t.Fatal("it never covered")
	}
	f.clock.Advance(SourceLifetime + time.Hour)
	if err := f.sources.Renew(f.ctx, f.wsp); err != nil {
		t.Fatal(err)
	}
	f.wants("after its lifetime", f.wt.ID, time.Time{})
}

// A proposal the same broker applies again changes nothing; another broker starts the source over.
func TestCoveringIsOneBrokers(t *testing.T) {
	f := newFed(t)
	since := f.later()
	f.reports(StateOK, new(true))
	again := func() {
		f.later()
		f.q(func(q *store.Queries) error {
			return q.SourceSetState(f.ctx, store.SourceSetStateParams{Status: "active", Repropose: true, Now: f.clock.Now(),
				WorkspaceID: string(f.wsp), ID: string(f.wt.Source)})
		})
		f.sync()
	}
	again()
	f.wants("the same broker", f.wt.ID, since)
	f.tunnel.Broker = "brk_two"
	again()
	if s := f.source(f.wt.Source); s.BrokerID == nil || *s.BrokerID != "brk_two" {
		t.Fatalf("the source is with %v", s.BrokerID)
	}
	f.wants("another broker", f.wt.ID, time.Time{})
}

// The first poll can be over before the broker's answer to the proposal is stored. Its report counts, and leaves the source
// as the answer expects it: a source that changed meanwhile would be proposed again.
func TestCoveringBeforeTheProposalIsStored(t *testing.T) {
	f := newUnanswered(t)
	before := f.source(f.wt.Source)
	since := f.later()
	f.reports(StateOK, new(true))
	f.wants("the first poll", f.wt.ID, since)
	if s := f.source(f.wt.Source); s.Status != "pending" || s.Sync != "propose" || !s.UpdatedAt.Equal(before.UpdatedAt) {
		t.Fatalf("the source changed: %s, %s, %v, was changed at %v", s.Status, s.Sync, s.UpdatedAt, before.UpdatedAt)
	}
	f.tunnel.Unavailable = false
	f.later()
	f.sync()
	f.sync()
	if n := len(f.tunnel.proposals()); n != 1 {
		t.Errorf("%d proposals, want 1", n)
	}
	if s := f.source(f.wt.Source); s.Status != "active" {
		t.Errorf("the source is %s", s.Status)
	}
	f.wants("once the answer is stored", f.wt.ID, since)
}

// Before any broker is stored for a source, the one that has the connection reports on it. If the connection goes to another
// one then, what the first said doesn't count for it: neither in its own first report nor once its answer is stored.
func TestCoveringBeforeAnotherBrokerIsStored(t *testing.T) {
	for _, tc := range []struct {
		name    string
		reports bool // the second broker, before its answer is stored
	}{{"silent", false}, {"reports", true}} {
		t.Run(tc.name, func(t *testing.T) {
			f := newUnanswered(t)
			f.later()
			f.reports(StateOK, new(true))
			f.brokerOfConnection("brk_two")
			since := f.later()
			if tc.reports {
				if err := f.reportsAs("brk_two", new(true)); err != nil {
					t.Fatal(err)
				}
				f.wants("its own report", f.wt.ID, since)
			} else {
				since = time.Time{}
			}
			f.tunnel.Broker, f.tunnel.Unavailable = "brk_two", false
			f.later()
			f.sync()
			if s := f.source(f.wt.Source); s.BrokerID == nil || *s.BrokerID != "brk_two" {
				t.Fatalf("the source is with %v", s.BrokerID)
			}
			f.wants("once its answer is stored", f.wt.ID, since)
		})
	}
}

func (f fed) reportsAs(brk core.BrokerID, covering *bool) error {
	return f.intake.Status(f.ctx, f.wsp, brk, SourceState{SourceID: string(f.wt.Source), State: StateOK, Covering: covering})
}

// brokerOfConnection makes brk the broker of the one connection.
func (w *world) brokerOfConnection(brk string) {
	w.t.Helper()
	if err := testkit.Seed(w.ctx, w.db.Admin, fstest.MapFS{"broker.sql": {Data: []byte(`-- +goose Up
INSERT INTO brokers (workspace_id, id, group_id, identity_pub, sealing_pub, sealing_pub_sig, status, sas, join_token_id)
SELECT workspace_id, '` + brk + `', broker_group_id, '` + brk + `', '\x02', '\x03', 'active', 'sas', 'bjt_` + brk + `' FROM connections;
UPDATE connections SET broker_id = '` + brk + `';
`)}}); err != nil {
		w.t.Fatal(err)
	}
}

// newUnanswered is a watch whose source was proposed to brk_test, with no answer stored yet.
func newUnanswered(t *testing.T) fed {
	w := newWorld(t)
	w.brokerOfConnection("brk_test")
	w.tunnel.Unavailable = true
	p := w.user(w.owner, "")
	return fed{world: w, p: p, wt: w.mustCreate(p, w.subscription(p, "full"), project42, "issue.updated")}
}

// reportDuring has brk_test report that the source covers while change, which has the source's row, isn't committed, and
// returns the report's error. meanwhile runs when the report waits for the row.
func (f fed) reportDuring(change func(q *store.Queries) error, meanwhile func()) error {
	f.t.Helper()
	changed, commit, committed := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	release := sync.OnceFunc(func() { close(commit) })
	defer release()
	go func() {
		committed <- f.st.WithWorkspace(f.ctx, f.wsp, func(q *store.Queries) error {
			if err := change(q); err != nil {
				return err
			}
			close(changed)
			<-commit
			return nil
		})
	}()
	select {
	case <-changed:
	case err := <-committed:
		f.t.Fatal(err)
	}
	reported := make(chan error, 1)
	go func() { reported <- f.reportsAs("brk_test", new(true)) }()
	if !storetest.Open(f.t, f.db.AppDSN).WaitBlocked(f.ctx) {
		f.t.Fatal("the report didn't wait for the source")
	}
	meanwhile()
	release()
	if err := <-committed; err != nil {
		f.t.Fatal(err)
	}
	return <-reported
}

// A report of the broker before that is on its way while another one takes the source changes nothing of it: not since when
// it covers, nor its status, its reason or whether it is proposed.
func TestCoveringReportOfTheBrokerBefore(t *testing.T) {
	f := newFed(t)
	f.later()
	f.reports(StateFailing, new(true))
	r := f.source(f.wt.Source)
	two := "brk_two"
	now := f.later()
	err := f.reportDuring(func(q *store.Queries) error {
		return q.SourceSynced(f.ctx, store.SourceSyncedParams{BrokerID: &two, Exp: r.Exp, Status: r.Status, Now: now,
			WorkspaceID: string(f.wsp), ID: r.ID, Was: r.UpdatedAt, WasSync: r.Sync, WasStatus: r.Status})
	}, func() { f.later() })
	if err == nil {
		t.Error("the report of the broker before was taken")
	}
	s := f.source(f.wt.Source)
	if s.BrokerID == nil || *s.BrokerID != two {
		t.Fatalf("the source is with %v", s.BrokerID)
	}
	if s.Status != r.Status || s.StateReason != r.StateReason || s.Sync != "none" || !s.UpdatedAt.Equal(now) {
		t.Errorf("the source changed: %s, %q, %s, at %v", s.Status, s.StateReason, s.Sync, s.UpdatedAt)
	}
	f.wants("before the other broker reports", f.wt.ID, time.Time{})
	since := f.later()
	if err := f.reportsAs("brk_two", new(true)); err != nil {
		t.Fatal(err)
	}
	f.wants("once it does", f.wt.ID, since)
}

// A report that waited for a gap to be stored doesn't cover from before that gap.
func TestCoveringReportThatWaitedForAGap(t *testing.T) {
	f := newFed(t)
	var gap time.Time
	if err := f.reportDuring(func(q *store.Queries) error {
		return q.SourceSetEpoch(f.ctx, store.SourceSetEpochParams{Epoch: 1, Now: f.clock.Now(), Gap: true,
			WorkspaceID: string(f.wsp), ID: string(f.wt.Source)})
	}, func() { gap = f.later() }); err != nil {
		t.Fatal(err)
	}
	f.wants("after the gap", f.wt.ID, gap)
}

// A watch on a source that others had before it covers since it was made itself, not since they do. So does one that is
// resumed, or gets other events or another subscription; a change of its latency alone leaves the time.
func TestCoveringOfAWatchThatJoins(t *testing.T) {
	f := newFed(t, "issue.updated")
	first := f.later()
	f.reports(StateOK, new(true))
	since := f.later()
	second := f.mustCreate(f.p, f.subscription(f.p, "full"), project42, "issue.updated")
	if second.Source != f.wt.Source {
		t.Fatal("the watches don't share their source")
	}
	f.later()
	f.wants("the first", f.wt.ID, first)
	f.wants("the second", second.ID, since)

	if _, err := f.watches.Pause(f.ctx, f.p, second.ID); err != nil {
		t.Fatal(err)
	}
	f.wants("paused", second.ID, time.Time{})
	since = f.later()
	if _, err := f.watches.Resume(f.ctx, f.p, second.ID); err != nil {
		t.Fatal(err)
	}
	f.wants("resumed", second.ID, since)

	change := func(patch core.WatchPatch) {
		t.Helper()
		if _, err := f.watches.Update(f.ctx, f.p, second.ID, patch); err != nil {
			t.Fatal(err)
		}
	}
	f.later()
	change(core.WatchPatch{MaxLatencyS: new(600)})
	f.wants("another latency", second.ID, since)
	since = f.later()
	change(core.WatchPatch{Events: []string{"issue.updated", "issue.closed"}})
	f.wants("other events", second.ID, since)
	since = f.later()
	sub := f.subscription(f.p, "full")
	change(core.WatchPatch{Subscription: &sub})
	f.wants("another subscription", second.ID, since)
	f.wants("the first, after all that", f.wt.ID, first)
}

// atTakeUp runs fn once, between the commit that makes a watch active and the transaction that sets its time, and fails that
// transaction with fn's error.
func (f fed) atTakeUp(fn func() error) (ran *bool) {
	ran = new(false)
	tx := f.st.WithWorkspace
	f.watches.cfg.Tx = func(ctx context.Context, wsp core.WorkspaceID, do func(q *store.Queries) error) error {
		waiting := false
		if !*ran {
			f.q(func(q *store.Queries) error {
				ids, err := q.WatchesToTakeUp(ctx, string(wsp))
				waiting = len(ids) > 0
				return err
			})
		}
		if waiting {
			*ran = true
			if err := fn(); err != nil {
				return err
			}
		}
		return tx(ctx, wsp, do)
	}
	return ran
}

// A gap that comes in between a watch's commit and its own time moves the source, and the watch shows no earlier time.
func TestCoveringOfAWatchThatJoinsAtAGap(t *testing.T) {
	f := newFed(t, "issue.updated")
	f.later()
	f.reports(StateOK, new(true))
	f.later()
	var gap time.Time
	ran := f.atTakeUp(func() error {
		gap = f.later()
		f.send(batch(f.wt.Source, 1, 1, true))
		return nil
	})
	second := f.mustCreate(f.p, f.subscription(f.p, "full"), project42, "issue.updated")
	if !*ran || second.Source != f.wt.Source {
		t.Fatal("no gap came in between, or the source isn't shared")
	}
	for _, id := range []core.WatchID{f.wt.ID, second.ID} {
		if got := f.covers(id); got.Before(gap) {
			t.Errorf("a watch covers since %v, before the gap at %v", got, gap)
		}
	}
}

// If the step after the commit is lost, the watch shows no time until the next round sets one.
func TestCoveringSetByTheNextRound(t *testing.T) {
	f := newFed(t, "issue.updated")
	f.reports(StateOK, new(true))
	f.later()
	ran := f.atTakeUp(func() error { return errors.New("the database went away") })
	second := f.mustCreate(f.p, f.subscription(f.p, "full"), project42, "issue.updated")
	if !*ran {
		t.Fatal("the step wasn't lost")
	}
	f.wants("without the step", second.ID, time.Time{})
	since := f.later()
	f.round()
	f.wants("after a round", second.ID, since)
}

// hookClock runs hook at its next reading.
type hookClock struct {
	core.Clock
	hook func()
}

func (c *hookClock) Now() time.Time {
	now := c.Clock.Now()
	if h := c.hook; h != nil {
		c.hook = nil
		h()
	}
	return now
}

// A watch that is committed while others get their time doesn't get theirs, which may be before its commit.
func TestCoveringOfAWatchCommittedMeanwhile(t *testing.T) {
	f := newFed(t, "issue.updated")
	f.reports(StateOK, new(true))
	second := f.mustCreate(f.p, f.subscription(f.p, "full"), project42, "issue.updated")
	anew := func(id core.WatchID) {
		f.q(func(q *store.Queries) error {
			rows, err := q.WatchGet(f.ctx, string(f.wsp), string(id))
			if err != nil {
				return err
			}
			r := rows[0]
			return change(f.ctx, q, store.WatchUpdateParams{Events: r.Events, SubscriptionID: r.SubscriptionID, SourceID: r.SourceID,
				CapS: r.CapS, MaxLatencyS: r.MaxLatencyS, Principal: r.Principal, PolicyDecision: r.PolicyDecision,
				PolicyVersion: r.PolicyVersion, ManagedEpoch: r.ManagedEpoch, Anew: true, Now: f.clock.Now(), WorkspaceID: string(f.wsp), ID: r.ID})
		})
	}
	anew(f.wt.ID)
	since := f.later()
	f.watches.cfg.Clock = &hookClock{Clock: f.clock, hook: func() {
		f.later()
		committed := make(chan struct{})
		go func() { defer close(committed); anew(second.ID) }() // another request, with a transaction of its own
		<-committed
	}}
	if err := f.watches.takeUpNow(f.ctx, f.wsp); err != nil {
		t.Fatal(err)
	}
	f.wants("the one that waited", f.wt.ID, since)
	f.wants("the one committed meanwhile", second.ID, time.Time{})
}
