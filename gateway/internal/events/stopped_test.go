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
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/pipeline"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/storetest"
	"viakelso.com/kelso/pkg/brokerlocal"
)

// What the broker still sends while the workspace may not be used is taken from it and queued for nobody. When kelso can't
// tell, the broker keeps the batch and sends it again.
func TestEventsOfASuspendedWorkspace(t *testing.T) {
	f := newFed(t)
	send := func(n int) error {
		ack, err := f.intake.Batch(f.ctx, f.wsp, "brk_test", batch(f.wt.Source, 1, uint64(n), false, page(issue(n, "2026-12-06T09:01:00Z", "", nil))))
		if err == nil && ack.GetRejected() {
			t.Fatalf("batch %d refused: %+v", n, ack)
		}
		return err
	}
	may, broken := false, error(nil)
	f.mayUse = func(context.Context, core.WorkspaceID) (bool, error) { return may, broken }
	if err := send(1); err != nil {
		t.Fatal(err)
	}
	may, broken = true, errors.New("no answer")
	if err := send(2); !errors.Is(err, broken) {
		t.Fatalf("taken without an answer: %v", err)
	}
	broken = nil
	if got := f.read(f.p, f.sub); len(got) != 0 {
		t.Fatalf("queued: %v", eventIDs(got))
	}
	if err := send(2); err != nil {
		t.Fatal(err)
	}
	if got := f.read(f.p, f.sub); len(got) != 1 || got[0].Subject.ID != "2" {
		t.Fatalf("afterwards: %+v", got)
	}
}

// A stop while a batch is screened holds for that batch.
func TestStopWhileABatchIsScreened(t *testing.T) {
	f := newFed(t)
	asked := 0
	f.mayUse = func(context.Context, core.WorkspaceID) (bool, error) { asked++; return asked == 1, nil }
	f.send(batch(f.wt.Source, 1, 1, false, page(issue(1, "2026-12-06T09:01:00Z", "", nil))))
	f.mayUse = nil
	if got := f.read(f.p, f.sub); asked != 2 || len(got) != 0 {
		t.Fatalf("asked %d times, queued %v", asked, eventIDs(got))
	}
}

// A stop, a start and a resume of the same watch while a batch is screened: the watch goes on, but what was screened before the
// stop isn't delivered under the resume. Its subscription is told of a gap, once also when the broker sends the batch again.
func TestResumeWhileABatchIsScreened(t *testing.T) {
	f := newFed(t)
	now := f.p
	var held int64
	f.mayUse = func(context.Context, core.WorkspaceID) (bool, error) { return true, nil }
	rec := &sourceScreener{Screener: f.intake.cfg.Screen}
	f.intake.cfg.Screen = screenerFunc(func(ctx context.Context, pr core.Principal, session core.SessionRef, def core.OpDef,
		items json.RawMessage, opts pipeline.ScreenOpts) (pipeline.Screened, error) {
		if f.stops == held { // once: stopped, started and resumed
			f.stops++
			now.ManagedEpoch = f.stops
			if _, err := f.watches.Resume(f.ctx, now, f.wt.ID); err != nil {
				t.Error(err)
			}
		}
		return rec.ScreenItems(ctx, pr, session, def, items, opts)
	})
	b := batch(f.wt.Source, 1, 1, false, page(issue(1, "2026-12-06T09:01:00Z", "", nil)))
	f.send(b)
	f.send(b)
	kinds := func() (out []string) {
		for _, e := range f.readRaw(now, f.sub) {
			if kind, _ := e["type"].(string); strings.HasPrefix(kind, "issue.") || kind == TypeGap {
				out = append(out, kind)
			}
		}
		return out
	}
	if got := kinds(); !slices.Equal(got, []string{TypeGap}) {
		t.Fatalf("queued %v", got)
	}
	// The look-up of an author's rights carries the number the batch began under, not the new one.
	if len(rec.srcs) == 0 || rec.srcs[0].Begun.Stops != held {
		t.Fatalf("screened for %+v", rec.srcs)
	}
	f.send(batch(f.wt.Source, 1, 2, false, page(issue(2, "2026-12-06T09:02:00Z", "", nil))))
	if got := kinds(); !slices.Contains(got, "issue.updated") {
		t.Fatalf("the next batch: %v", got)
	}
	if n := len(rec.srcs); rec.srcs[n-1].Begun.Stops != f.stops {
		t.Fatalf("the next batch was screened for %+v", rec.srcs[n-1])
	}
}

// A batch that came during a stop and is done after the start and a resume wasn't screened for that watch: a gap too.
func TestResumeWhileABatchOfAStopIsTaken(t *testing.T) {
	f := newFed(t)
	f.stops++
	now, asked := f.p, 0
	now.ManagedEpoch = f.stops
	f.mayUse = func(context.Context, core.WorkspaceID) (bool, error) {
		if asked++; asked == 1 {
			return false, nil
		}
		return true, nil
	}
	if _, err := f.watches.Resume(f.ctx, now, f.wt.ID); err != nil {
		t.Fatal(err)
	}
	f.sources.Wait() // its background sync asks too
	asked = 0
	f.send(batch(f.wt.Source, 1, 1, false, page(issue(1, "2026-12-06T09:01:00Z", "", nil))))
	var got []string
	for _, e := range f.readRaw(now, f.sub) {
		kind, _ := e["type"].(string)
		got = append(got, kind)
	}
	if !slices.Contains(got, TypeGap) || slices.Contains(got, "issue.updated") {
		t.Fatalf("queued %v", got)
	}
}

// screenerFunc is a Screener of one function.
type screenerFunc func(ctx context.Context, pr core.Principal, session core.SessionRef, def core.OpDef, items json.RawMessage,
	opts pipeline.ScreenOpts) (pipeline.Screened, error)

func (f screenerFunc) ScreenItems(ctx context.Context, pr core.Principal, session core.SessionRef, def core.OpDef,
	items json.RawMessage, opts pipeline.ScreenOpts) (pipeline.Screened, error) {
	return f(ctx, pr, session, def, items, opts)
}

// A workspace is being deleted, and its connections stay active for a restore. So every watch there pauses, also one that no
// token family stands for, and the broker is told to end the source: it would go on with its polls for a day. Afterwards
// nothing of it runs again by itself.
func TestWatchesOfADeletedWorkspace(t *testing.T) {
	w := newWorld(t)
	p := w.user(w.owner, "")
	wt := w.mustCreate(p, w.subscription(p, "full"), project42, "issue.updated")
	w.sync()
	w.round()
	if st, _ := w.status(p, wt.ID); st != core.WatchActive {
		t.Fatalf("before: %s", st)
	}
	if err := storetest.TryAdmin(t, w.db, `UPDATE "`+w.db.IdentitySchema+`".instance SET operator_workspace = 'wsp_other'`); err != nil { // the install's own can't be deleted
		t.Fatal(err)
	}
	if err := w.st.CloseWorkspace(w.ctx, w.wsp, 1, time.Hour, 0); err != nil {
		t.Fatal(err)
	}
	w.mayUse = func(context.Context, core.WorkspaceID) (bool, error) { return false, nil }
	before := len(w.tunnel.proposals())
	w.round()
	w.sync()
	if st, why := w.status(p, wt.ID); st != core.WatchPaused || why != core.PauseStopped {
		t.Errorf("%s %s", st, why)
	}
	told := w.tunnel.proposals()[before:]
	if len(told) != 1 {
		t.Fatalf("the broker was told %d things", len(told))
	}
	if rec, err := brokerlocal.DecodeSource(told[0].GetObject()); err != nil || rec.ID != string(wt.Source) || !rec.Removal() {
		t.Errorf("the broker was told %+v %v", rec, err)
	}
	if err := w.st.ReopenWorkspace(w.ctx, w.wsp, 2); err != nil {
		t.Fatal(err)
	}
	w.mayUse = nil
	w.round()
	w.sync()
	if st, _ := w.status(p, wt.ID); st != core.WatchPaused || len(w.tunnel.proposals()) != before+1 {
		t.Errorf("after a restore: %s, %d proposals", st, len(w.tunnel.proposals())-before)
	}
}

// The workspace is restored and its watch resumed while a round is between finding the watches of the closed workspace and
// pausing them. The watch stays as it is.
func TestAWatchResumedAfterARestoreIsLeftAlone(t *testing.T) {
	w := newWorld(t)
	p := w.user(w.owner, "")
	wt := w.mustCreate(p, w.subscription(p, "full"), project42, "issue.updated")
	w.sync()
	w.round()
	if err := storetest.TryAdmin(t, w.db, `UPDATE "`+w.db.IdentitySchema+`".instance SET operator_workspace = 'wsp_other'`); err != nil { // the install's own can't be deleted
		t.Fatal(err)
	}
	if err := w.st.CloseWorkspace(w.ctx, w.wsp, 1, time.Hour, 0); err != nil {
		t.Fatal(err)
	}
	tx, restored := w.watches.cfg.Tx, false
	w.watches.cfg.Tx = func(ctx context.Context, wsp core.WorkspaceID, f func(*store.Queries) error) error {
		err := tx(ctx, wsp, f)
		if !restored {
			restored = true
			if err := w.st.ReopenWorkspace(w.ctx, w.wsp, 2); err != nil {
				t.Error(err)
			}
			if _, err := w.watches.Resume(w.ctx, p, wt.ID); err != nil {
				t.Error(err)
			}
		}
		return err
	}
	n, err := w.watches.Enforce(w.ctx, w.wsp)
	w.watches.cfg.Tx = tx
	w.sources.Wait()
	if st, why := w.status(p, wt.ID); err != nil || n != 0 || !restored || st != core.WatchActive {
		t.Errorf("paused %d, %v; the watch: %s %s", n, err, st, why)
	}
}

// A watch from before a stop is paused in the next round, though neither the policy nor anything else of it changed: its
// owner is told, it shows, and it lets go of its source. The evaluation of a new policy doesn't get to blame the policy. One
// that nobody can judge stays as it is until somebody can.
func TestWatchesFromBeforeAStopArePaused(t *testing.T) {
	w := newWorld(t)
	p := w.user(w.owner, "")
	sub := w.subscription(p, "full")
	w.activate(1)
	w.denyUnder()
	old, resumed := w.mustCreate(p, sub, project42, "issue.updated"), w.mustCreate(p, sub, map[string]any{"project": 7}, "issue.updated")
	w.sync()
	w.stops++
	now := p
	now.ManagedEpoch = w.stops
	if _, err := w.watches.Resume(w.ctx, now, resumed.ID); err != nil {
		t.Fatal(err)
	}
	w.sources.Wait() // its background sync reads the world, which changes next
	w.denyUnder(w.activate(2))
	w.mayUse = func(context.Context, core.WorkspaceID) (bool, error) { return false, errors.New("no answer") }
	if _, err := w.watches.Enforce(w.ctx, w.wsp); err == nil {
		t.Error("a check that couldn't be made is nobody's news")
	}
	if st, _ := w.status(now, old.ID); st != core.WatchActive {
		t.Fatalf("paused without an answer: %s", st)
	}
	w.mayUse = func(context.Context, core.WorkspaceID) (bool, error) { return false, nil } // already while the stop lasts
	w.round()
	if st, why := w.status(now, old.ID); st != core.WatchPaused || why != core.PauseStopped {
		t.Fatalf("%s %s", st, why)
	}
	if st, why := w.status(now, resumed.ID); why == core.PauseStopped {
		t.Fatalf("the resumed one: %s %s", st, why)
	}
	if src := w.source(old.Source); src.Status != "removed" {
		t.Fatalf("its source is %s", src.Status)
	}
	told := false
	for _, e := range w.readRaw(now, sub) {
		b, _ := json.Marshal(e)
		told = told || e["type"] == "watch.paused" && strings.Contains(string(b), string(old.ID)) && strings.Contains(string(b), `"stopped"`)
	}
	if !told {
		t.Error("nobody was told")
	}
}

// The principal of a watch outside a request carries the number of stops of its row, and its source is proposed to a broker
// only for a watch from after the last stop.
func TestOldWatchesProposeNoSource(t *testing.T) {
	w := newWorld(t)
	p := w.user(w.owner, "")
	w.stops = 3
	p.ManagedEpoch = 3
	wt := w.mustCreate(p, w.subscription(p, "full"), project42, "issue.updated")
	w.q(func(q *store.Queries) error {
		rows, err := q.WatchGet(w.ctx, string(w.wsp), string(wt.ID))
		if err != nil || len(rows) != 1 {
			t.Fatalf("%d rows, %v", len(rows), err)
		}
		if by, err := ownerPrincipal(rows[0]); err != nil || by.ManagedEpoch != 3 {
			t.Errorf("acts under %d: %v", by.ManagedEpoch, err)
		}
		return nil
	})
	w.sources.Wait()
	w.stops = 4
	w.q(func(q *store.Queries) error { // the brokers are to be told of it again
		return q.SourceSetCadence(w.ctx, store.SourceSetCadenceParams{CapS: 60, MinS: 30, MaxS: 55, Now: w.clock.Now(),
			WorkspaceID: string(w.wsp), ID: string(wt.Source)})
	})
	before := len(w.tunnel.proposals())
	if _, err := w.sources.Sync(w.ctx, w.wsp); err != nil {
		t.Fatal(err)
	}
	if n := len(w.tunnel.proposals()) - before; n != 0 {
		t.Fatalf("%d proposals for a watch from before the stop", n)
	}
	w.stops = 3
	if _, err := w.sources.Sync(w.ctx, w.wsp); err != nil {
		t.Fatal(err)
	}
	if n := len(w.tunnel.proposals()) - before; n != 1 {
		t.Fatalf("%d proposals for a watch from after it", n)
	}
}

// A live check that refuses while a watch is evaluated, or can't be made, says nothing about the policy: the watch stays, and
// is evaluated again.
func TestUnavailableCheckIsNoRefusalOfAWatch(t *testing.T) {
	for code, kept := range map[problem.Code]bool{problem.CheckUnavailable: true, problem.Internal: true, problem.AppStopped: true,
		problem.WorkspaceSuspended: true, problem.WorkspaceDeleting: true, problem.NotFound: false, problem.Conflict: false} {
		if err := internalOnly(kelso.New(code, "")); (err != nil) != kept {
			t.Errorf("%s: %v", code, err)
		}
	}
	if internalOnly(kelso.New(problem.Conflict, core.StoppedSince)) == nil || internalOnly(errors.New("fault")) == nil ||
		internalOnly(kelso.New(problem.Conflict, core.NarrowedSince)) == nil {
		t.Error("a stop and a start, a ceiling lowered meanwhile, or a fault count as the policy's refusal")
	}
}

// A new policy doesn't take up a watch that something else keeps paused, not even for one round.
func TestAPolicyTakesUpOnlyWhatNothingElsePauses(t *testing.T) {
	w := newWorld(t)
	p := w.user(w.owner, "")
	w.activate(1)
	w.denyUnder()
	wt := w.mustCreate(p, w.subscription(p, "full"), project42, "issue.updated")
	w.denyUnder(w.activate(2))
	w.round()
	if st, why := w.status(p, wt.ID); st != core.WatchPaused || why != core.PausePolicy {
		t.Fatalf("%s %s", st, why)
	}
	w.q(func(q *store.Queries) error {
		return q.ConnectionSetStatus(w.ctx, "disabled", w.clock.Now(), string(w.wsp), string(w.con))
	})
	w.denyUnder()
	w.activate(3)
	w.round()
	if st, why := w.status(p, wt.ID); st != core.WatchPaused || why != core.PauseConnection {
		t.Fatalf("after one round: %s %s", st, why)
	}
}

// A watch resumed after Enforce found it, and before it is locked, stays.
func TestAWatchResumedWhileOldOnesArePaused(t *testing.T) {
	w := newWorld(t)
	p := w.user(w.owner, "")
	wt := w.mustCreate(p, w.subscription(p, "full"), project42, "issue.updated")
	w.stops++
	now := p
	now.ManagedEpoch = w.stops
	tx, asked := w.watches.cfg.Tx, 0
	w.watches.cfg.Tx = func(ctx context.Context, wsp core.WorkspaceID, f func(*store.Queries) error) error {
		if asked++; asked == 2 { // the first found it, this one would pause it
			if _, err := w.watches.Resume(w.ctx, now, wt.ID); err != nil {
				t.Error(err)
			}
		}
		return tx(ctx, wsp, f)
	}
	if n, err := w.watches.Enforce(w.ctx, w.wsp); err != nil || n != 0 || asked < 3 {
		t.Fatalf("%d paused in %d steps, %v", n, asked, err)
	}
	if st, why := w.status(now, wt.ID); st != core.WatchActive {
		t.Fatalf("%s %s", st, why)
	}
}

// After a stop and a start a watch from before gets nothing and holds no source, also when both lay between two rounds,
// until somebody resumes it. Neither a change of the watch nor a new policy takes it up again.
func TestWatchesFromBeforeAStop(t *testing.T) {
	w := newWorld(t)
	p := w.user(w.owner, "")
	sub := w.subscription(p, "full")
	w.activate(1)
	w.denyUnder()
	active, paused := w.mustCreate(p, sub, project42, "issue.updated"), w.mustCreate(p, sub, map[string]any{"project": 7}, "issue.updated")
	w.sync()
	w.denyUnder(w.activate(2))
	w.round()
	w.denyUnder()
	w.activate(3)
	active, err := w.watches.Resume(w.ctx, p, active.ID)
	if err != nil {
		t.Fatal(err)
	}
	w.sync()

	w.stops++ // and started again
	now := p
	now.ManagedEpoch = w.stops
	seq := 0
	send := func() (got []any) {
		t.Helper()
		seq++
		b := batch(active.Source, 1, uint64(seq), false, page(issue(seq, "2026-12-06T09:01:00Z", "", nil)))
		if ack, err := w.intake.Batch(w.ctx, w.wsp, "brk_test", b); err != nil || ack.GetRejected() {
			t.Fatalf("batch %d: %+v, %v", seq, ack, err)
		}
		for _, e := range w.readRaw(now, sub) {
			if kind, _ := e["type"].(string); strings.HasPrefix(kind, "issue.") { // not what is told about the watches
				got = append(got, e["id"])
			}
		}
		return got
	}
	asked := func() int {
		w.tunnel.mu.Lock()
		defer w.tunnel.mu.Unlock()
		n := len(w.tunnel.Renewals)
		for _, c := range w.tunnel.Proposals {
			if rec, err := brokerlocal.DecodeSource(c.GetObject()); err != nil {
				t.Error(err)
			} else if !rec.Removal() {
				n++
			}
		}
		return n
	}
	if got := send(); len(got) != 0 {
		t.Fatalf("queued after the start: %v", got)
	}
	if _, err := w.watches.Update(w.ctx, now, active.ID, core.WatchPatch{Events: []string{"issue.updated", "issue.closed"}}); err != nil {
		t.Fatal(err)
	}
	if got := send(); len(got) != 0 {
		t.Fatalf("queued after a change: %v", got)
	}
	w.sync()
	before := asked()
	w.clock.Advance(2 * RenewEvery)
	w.round()
	if err := w.sources.Round(w.ctx, w.wsp); err != nil {
		t.Fatal(err)
	}
	if st, _ := w.status(now, paused.ID); st != core.WatchPaused {
		t.Fatalf("a policy took up a watch from before the stop: %s", st)
	}
	if st, why := w.status(now, active.ID); st != core.WatchPaused || why != core.PauseStopped {
		t.Fatalf("the active one: %s %s", st, why)
	}
	if n := asked(); n != before {
		t.Fatalf("%d messages about sources nobody resumed", n-before)
	}

	for _, wt := range []*core.Watch{&active, &paused} {
		if *wt, err = w.watches.Resume(w.ctx, now, wt.ID); err != nil || wt.Status != core.WatchActive {
			t.Fatalf("resumed: %s, %v", wt.Status, err)
		}
	}
	if err := w.sources.Round(w.ctx, w.wsp); err != nil {
		t.Fatal(err)
	}
	w.sync()
	if got := send(); len(got) != 1 || asked() == before {
		t.Fatalf("resumed: %v queued, %d messages about its source", got, asked()-before)
	}
}

// judged keeps the ceiling each decision was made under, and denies without one.
type judged struct {
	core.PolicyEngine
	under *[]*core.AppCeiling
	at    *int64 // the number of narrowings of the last one
}

func (j judged) Decide(ctx context.Context, d core.Descriptor, dc core.DecisionContext) core.Decision {
	*j.under, *j.at = append(*j.under, d.Principal.Ceiling), d.Principal.ManagedNarrowings
	return j.PolicyEngine.Decide(ctx, d, dc)
}

// A watch is evaluated under the ceiling as it is now, which its stored owner doesn't carry. Without an answer about the ceiling
// it isn't evaluated at all.
func TestAWatchIsJudgedUnderThePresentCeiling(t *testing.T) {
	w := newWorld(t)
	p := w.user(w.owner, "")
	w.activate(1)
	w.denyUnder()
	wt := w.mustCreate(p, w.subscription(p, "full"), project42, "issue.updated")
	now, broken := &core.AppCeiling{Scopes: []string{core.ScopeEventsWatch}}, error(nil)
	w.lowered = 7
	var under []*core.AppCeiling
	var at int64
	w.watches.cfg.Policy = judged{w.watches.cfg.Policy, &under, &at}
	w.watches.cfg.Ceiling = func(context.Context, core.WorkspaceID) (*core.AppCeiling, error) { return now, broken }
	w.denyUnder(w.activate(2))
	broken = errors.New("no answer")
	if _, err := w.watches.Round(w.ctx, w.wsp); !errors.Is(err, broken) || len(under) != 0 {
		t.Fatalf("evaluated without the ceiling: %d times, %v", len(under), err)
	}
	if st, _ := w.status(p, wt.ID); st != core.WatchActive {
		t.Fatalf("paused without an answer: %s", st)
	}
	broken = nil
	w.round()
	if len(under) == 0 || under[0] != now || at != 7 {
		t.Fatalf("evaluated under %+v after %d narrowings", under, at)
	}
	under, w.lowered = nil, 8
	w.watches.recheck(w.ctx, w.wsp, wt.ID, nil) // as after making or changing one
	if len(under) != 1 || under[0] != now || at != 8 {
		t.Fatalf("checked again under %+v after %d narrowings", under, at)
	}
}

func TestAWatchOutsideTheCeiling(t *testing.T) {
	err := refusal(core.Decision{Outcome: core.OutcomeDeny, DenyCode: string(problem.CeilingDenied), Rules: []string{"hard.app_ceiling"}, CeilingOut: "github"})
	var ke *kelso.Error
	if !errors.As(err, &ke) || ke.Code != problem.CeilingDenied || ke.Detail != "github" {
		t.Fatalf("%v", err)
	}
}

// bounded denies what the ceiling's connectors leave out, and calls then after each decision.
type bounded struct {
	core.PolicyEngine
	then *func()
}

func (b bounded) Decide(ctx context.Context, d core.Descriptor, dc core.DecisionContext) core.Decision {
	out := b.PolicyEngine.Decide(ctx, d, dc)
	if c := d.Principal.Ceiling; c != nil && !slices.Contains(c.Connectors, "gitlab") {
		out = core.Decision{Outcome: core.OutcomeDeny, DenyCode: string(problem.CeilingDenied), Rules: []string{"hard.app_ceiling"}}
	}
	if f := *b.then; f != nil {
		*b.then = nil
		f()
	}
	return out
}

// underCeiling is a world of a managed workspace whose policy never changes, and a function to run after the next decision.
func underCeiling(t *testing.T) (w *world, p core.Principal, then *func()) {
	w, then = newWorld(t), new(func())
	w.activate(1)
	w.denyUnder()
	w.watches.cfg.Policy = bounded{w.watches.cfg.Policy, then}
	w.ceiling = &core.AppCeiling{Scopes: []string{core.ScopeEventsWatch, core.ScopeEventsRead, core.ScopeOpsRead}, Connectors: []string{"gitlab"}}
	p = w.user(w.owner, "")
	p.Ceiling = w.ceiling
	return w, p, then
}

// Any change of the ceiling decides the watches anew, also when the policy stays the same: a watch it leaves out pauses and lets
// go of its source, and one it allows again resumes. The scope to watch counts like the rest.
func TestAChangedCeilingDecidesWatchesAnew(t *testing.T) {
	for name, narrow := range map[string]func(*core.AppCeiling){
		"the connector": func(c *core.AppCeiling) { c.Connectors = []string{"github"} },
		"the scope":     func(c *core.AppCeiling) { c.Scopes = []string{core.ScopeEventsRead, core.ScopeOpsRead} },
	} {
		t.Run(name, func(t *testing.T) {
			w, p, _ := underCeiling(t)
			wide := *w.ceiling
			wt := w.mustCreate(p, w.subscription(p, "full"), project42, "issue.updated")
			w.round()
			if st, why := w.status(p, wt.ID); st != core.WatchActive || w.liveSources() != 1 {
				t.Fatalf("under the first ceiling: %s %s, %d sources", st, why, w.liveSources())
			}
			low := wide
			narrow(&low)
			w.ceiling, w.lowered = &low, 1
			w.round()
			if st, why := w.status(p, wt.ID); st != core.WatchPaused || why != core.PausePolicy || w.liveSources() != 0 {
				t.Fatalf("lowered: %s %s, %d sources", st, why, w.liveSources())
			}
			w.ceiling = &wide // a raise isn't counted
			w.round()
			if st, why := w.status(p, wt.ID); st != core.WatchActive || w.liveSources() != 1 {
				t.Fatalf("raised: %s %s, %d sources", st, why, w.liveSources())
			}
		})
	}
}

// A ceiling lowered between the decision and the commit of a new, changed or resumed watch counts for it at once.
func TestACeilingLoweredWhileAWatchIsMade(t *testing.T) {
	for _, name := range []string{"made", "changed", "resumed"} {
		t.Run(name, func(t *testing.T) {
			w, p, then := underCeiling(t)
			sub := w.subscription(p, "full")
			lower := func() {
				low := *w.ceiling
				low.Connectors = nil
				w.ceiling, w.lowered = &low, 1
			}
			if name == "made" {
				*then = lower
			}
			wt := w.mustCreate(p, sub, project42, "issue.updated")
			var err error
			switch name {
			case "changed":
				*then = lower
				_, err = w.watches.Update(w.ctx, p, wt.ID, core.WatchPatch{Events: []string{"issue.closed"}})
			case "resumed":
				if _, err := w.watches.Pause(w.ctx, p, wt.ID); err != nil {
					t.Fatal(err)
				}
				w.sources.Wait() // its background sync reads the world, which changes next
				*then = lower
				_, err = w.watches.Resume(w.ctx, p, wt.ID)
			}
			if err != nil {
				t.Fatal(err)
			}
			if st, why := w.status(p, wt.ID); st != core.WatchPaused || why != core.PausePolicy {
				t.Fatalf("%s %s", st, why)
			}
		})
	}
}

// A watch that was decided under the present policy and ceiling isn't decided again each round: neither a new one nor one that
// went on after the ceiling changed.
func TestAnUnchangedCeilingDecidesNothingAnew(t *testing.T) {
	w, p, then := underCeiling(t)
	w.mustCreate(p, w.subscription(p, "full"), project42, "issue.updated")
	same := *w.ceiling
	w.ceiling = &same
	again := func() { t.Error("decided again") }
	*then = again
	w.round()
	changed := *w.ceiling
	changed.RawHTTP = true
	w.ceiling = &changed
	decided := false
	*then = func() { decided = true }
	w.round()
	if !decided {
		t.Fatal("not decided under the changed ceiling")
	}
	*then = again
	w.round()
}

// A ceiling lowered while a batch is screened: its look-ups keep the number the batch began under, which gets them no grant any
// more. What was screened that way isn't delivered, and the subscription is told of a gap.
func TestACeilingLoweredWhileABatchIsScreened(t *testing.T) {
	w := newWorld(t)
	w.ceiling = &core.AppCeiling{Scopes: []string{core.ScopeEventsWatch, core.ScopeEventsRead}, Connectors: []string{"gitlab"}}
	w.lowered = 2
	f := w.fed()
	rec := &sourceScreener{Screener: f.intake.cfg.Screen}
	f.intake.cfg.Screen = screenerFunc(func(ctx context.Context, pr core.Principal, session core.SessionRef, def core.OpDef,
		items json.RawMessage, opts pipeline.ScreenOpts) (pipeline.Screened, error) {
		f.lowered = 3
		return rec.ScreenItems(ctx, pr, session, def, items, opts)
	})
	f.send(batch(f.wt.Source, 1, 1, false, page(issue(1, "2026-12-06T09:01:00Z", "", nil))))
	if len(rec.srcs) == 0 || rec.srcs[0].Begun.Narrowings != 2 {
		t.Fatalf("screened for %+v", rec.srcs)
	}
	var kinds []string
	for _, e := range f.readRaw(f.p, f.sub) {
		if kind, _ := e["type"].(string); strings.HasPrefix(kind, "issue.") || kind == TypeGap {
			kinds = append(kinds, kind)
		}
	}
	if !slices.Equal(kinds, []string{TypeGap}) {
		t.Fatalf("queued %v", kinds)
	}
}
