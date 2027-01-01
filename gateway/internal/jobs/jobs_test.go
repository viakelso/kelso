package jobs_test

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/jobs"
)

const home = ids.WorkspaceID("wsp_home")

// directory is a jobs.Directory in memory. Of its workspaces those in missing were never made.
type directory struct {
	mu      sync.Mutex
	listed  []ids.WorkspaceID
	missing map[ids.WorkspaceID]bool
	dropped map[ids.WorkspaceID]time.Duration
	err     error
	slow    time.Duration // how long it takes to say whether one exists
}

func (d *directory) Workspaces(context.Context) ([]ids.WorkspaceID, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Clone(d.listed), d.err
}

func (d *directory) DropWorkspace(_ context.Context, wsp ids.WorkspaceID, age time.Duration) (bool, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.dropped == nil {
		d.dropped = map[ids.WorkspaceID]time.Duration{}
	}
	d.dropped[wsp] = age
	return false, nil
}

func (d *directory) exists(_ context.Context, wsp ids.WorkspaceID) (bool, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	time.Sleep(d.slow)
	return !d.missing[wsp], nil
}

func (d *directory) set(wsps ...ids.WorkspaceID) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.listed = wsps
}

// rounds counts the rounds of a job by workspace.
type rounds struct {
	mu sync.Mutex
	n  map[ids.WorkspaceID]int
	do func(ctx context.Context, wsp ids.WorkspaceID) (time.Duration, error)
}

func (r *rounds) run(ctx context.Context, wsp ids.WorkspaceID) (time.Duration, error) {
	r.mu.Lock()
	if r.n == nil {
		r.n = map[ids.WorkspaceID]int{}
	}
	r.n[wsp]++
	r.mu.Unlock()
	if r.do == nil {
		return 0, nil
	}
	return r.do(ctx, wsp)
}

func (r *rounds) of(wsp ids.WorkspaceID) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.n[wsp]
}

// start runs a Runner over d in the test's bubble until the test ends.
func start(t *testing.T, d *directory, log *slog.Logger, js ...jobs.Job) *jobs.Runner {
	t.Helper()
	r, err := jobs.New(jobs.Config{Home: home, Directory: d, Exists: d.exists, Log: log}, js...)
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); r.Run(ctx) }()
	t.Cleanup(func() { stop(); <-done })
	synctest.Wait()
	return r
}

// A quiet workspace costs a round an hour, and a thousand of them don't come at the same moment.
func TestQuietWorkspacesAreLeftAlone(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d, all := &directory{}, []ids.WorkspaceID{home}
		for i := range 1000 {
			all = append(all, ids.WorkspaceID(fmt.Sprintf("wsp_%d", i)))
		}
		d.set(all...)
		var mu sync.Mutex
		at := map[time.Time]int{}
		began := time.Now()
		w := &rounds{do: func(context.Context, ids.WorkspaceID) (time.Duration, error) {
			mu.Lock()
			defer mu.Unlock()
			if time.Since(began) > time.Minute {
				at[time.Now().Truncate(time.Minute)]++
			}
			return 0, nil
		}}
		start(t, d, nil, jobs.Job{Name: "a", Run: w.run})
		time.Sleep(jobs.Idle + time.Second)
		for _, wsp := range all {
			if n := w.of(wsp); n != 2 {
				t.Fatalf("%s: %d rounds in the first hour, want one at the start and one after", wsp, n)
			}
		}
		mu.Lock()
		defer mu.Unlock()
		for m, n := range at {
			if n > 200 {
				t.Errorf("%d rounds in the minute of %v", n, m)
			}
		}
	})
}

// A burst of wake-ups is one round after the job's delay, one that comes while a round runs is not lost, and what a round
// says is due runs then.
func TestWakeAndDue(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		next, hold := time.Duration(0), time.Duration(0)
		w := &rounds{do: func(context.Context, ids.WorkspaceID) (time.Duration, error) { time.Sleep(hold); return next, nil }}
		r := start(t, &directory{}, nil, jobs.Job{Name: "a", Delay: 50 * time.Millisecond, Run: w.run})
		want := func(what string, n int) {
			t.Helper()
			synctest.Wait()
			if got := w.of(home); got != n {
				t.Fatalf("%s: %d rounds, want %d", what, got, n)
			}
		}
		want("at the start", 1)
		for range 100 {
			r.Wake("a", home)
		}
		time.Sleep(49 * time.Millisecond)
		want("before the delay", 1)
		time.Sleep(time.Millisecond)
		want("after a burst", 2)
		time.Sleep(time.Second)
		want("later", 2)

		hold = time.Second
		r.Wake("a", home)
		time.Sleep(500 * time.Millisecond)
		r.Wake("a", home) // the round that runs may have looked already
		time.Sleep(10 * time.Second)
		want("woken during a round", 4)

		hold, next = 0, 10*time.Second
		r.Wake("a", home)
		time.Sleep(time.Second)
		want("woken", 5)
		time.Sleep(9*time.Second + 50*time.Millisecond)
		want("when due", 6)
	})
}

// Something that happened in a workspace runs its active jobs, there only. What is still due after a round is tried again
// after growing pauses that start over once it is done, and isn't a failure.
func TestHappenedAndStillDue(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const other = ids.WorkspaceID("wsp_other")
		var next atomic.Int64 // what a round returns
		active := &rounds{do: func(_ context.Context, wsp ids.WorkspaceID) (time.Duration, error) {
			if wsp == other {
				return 0, nil
			}
			return time.Duration(next.Load()), nil
		}}
		quiet := &rounds{}
		r := start(t, &directory{listed: []ids.WorkspaceID{home, other}}, nil,
			jobs.Job{Name: "active", Active: true, Delay: time.Second, MaxPause: 5 * time.Second, Run: active.run},
			jobs.Job{Name: "quiet", Delay: time.Second, Run: quiet.run})
		time.Sleep(time.Minute)
		synctest.Wait()
		want := func(what string, n int) {
			t.Helper()
			synctest.Wait()
			if got := active.of(home); got != n || active.of(other) != 1 || quiet.of(home) != 1 {
				t.Fatalf("%s: %d rounds, want %d; %d in the other workspace, %d of the other job", what, got, n, active.of(other), quiet.of(home))
			}
		}
		want("at the start", 1)
		next.Store(-1)
		r.Happened(home)
		time.Sleep(time.Second)
		want("after it happened", 2)
		for i, pause := range []time.Duration{1, 2, 4, 5, 5} {
			time.Sleep(pause*time.Second - time.Millisecond)
			want("before the pause is over", 2+i)
			if i == 4 {
				next.Store(0)
			}
			time.Sleep(time.Millisecond)
			want("after the pause", 3+i)
		}
		if f := r.Failing(); len(f) != 0 {
			t.Fatalf("failing: %+v", f)
		}
		next.Store(-1)
		r.Happened(home)
		time.Sleep(2 * time.Second)
		want("the pauses start over", 9)
	})
}

// A workspace whose round fails or panics is tried again with growing pauses, however often it is woken, while the others
// are served. The failure names the job and the workspace to the log, and neither to the public readiness.
func TestFailureStaysInItsWorkspace(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const bad, worse = ids.WorkspaceID("wsp_bad"), ids.WorkspaceID("wsp_worse")
		d := &directory{}
		d.set(home, bad, worse)
		var logs strings.Builder
		var mu sync.Mutex
		broken := true
		w := &rounds{do: func(_ context.Context, wsp ids.WorkspaceID) (time.Duration, error) {
			mu.Lock()
			defer mu.Unlock()
			switch {
			case wsp == bad && broken:
				return 0, errors.New("boom")
			case wsp == worse && broken:
				panic("secret content")
			}
			return time.Second, nil
		}}
		r := start(t, d, slog.New(slog.NewTextHandler(&logs, nil)), jobs.Job{Name: "a", Run: w.run, MaxPause: 10 * time.Second})
		for range 6000 { // a minute
			r.Wake("a", bad)
			time.Sleep(10 * time.Millisecond)
		}
		synctest.Wait()
		if n := w.of(home); n < 55 {
			t.Errorf("the healthy workspace had %d rounds in a minute, want about 60", n)
		}
		for _, wsp := range []ids.WorkspaceID{bad, worse} { // at 0, 1, 3, 7, 15, 25, 35, 45, 55 s
			if n := w.of(wsp); n < 5 || n > 9 {
				t.Errorf("%s had %d rounds in a minute, want growing pauses up to ten seconds", wsp, n)
			}
			if r.Ready(wsp) == nil {
				t.Errorf("%s counts as served", wsp)
			}
		}
		fs := r.Failing()
		if len(fs) != 2 || fs[0].Job != "a" || fs[0].Times < 3 {
			t.Errorf("failing: %+v", fs)
		}
		if err := r.Health(t.Context()); err == nil || strings.Contains(err.Error(), "wsp_") {
			t.Errorf("health: %v", err)
		}
		if err := r.Ready(home); err != nil {
			t.Error(err)
		}
		mu.Lock()
		broken = false
		mu.Unlock()
		time.Sleep(11 * time.Second)
		synctest.Wait()
		if err := errors.Join(r.Health(t.Context()), r.Ready(bad), r.Ready(worse)); err != nil || len(r.Failing()) != 0 {
			t.Errorf("after the repair: %v, %+v", err, r.Failing())
		}
		if l := logs.String(); !strings.Contains(l, "job=a workspace=wsp_bad") || strings.Contains(l, "secret content") {
			t.Errorf("the log:\n%s", l)
		}
	})
}

// Only a part of a round's work fails. The rest goes on as it asked for and when it is woken, while the failure is logged and
// counted with the growing pauses of any other, until it has ended.
func TestPartlyFailedRound(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d := &directory{}
		var logs strings.Builder
		var broken atomic.Bool
		broken.Store(true)
		var next atomic.Int64
		next.Store(int64(time.Second))
		w := &rounds{do: func(context.Context, ids.WorkspaceID) (time.Duration, error) {
			if broken.Load() {
				return 0, &jobs.Partly{Next: time.Duration(next.Load()), Err: errors.New("boom")}
			}
			return time.Hour, nil
		}}
		r := start(t, d, slog.New(slog.NewTextHandler(&logs, nil)), jobs.Job{Name: "a", Run: w.run})
		time.Sleep(time.Minute)
		synctest.Wait()
		if n := w.of(home); n < 55 {
			t.Errorf("%d rounds in a minute, want about 60", n)
		}
		if n := strings.Count(logs.String(), "background work failed"); n < 5 || n > 7 { // at 0, 1, 3, 7, 15, 31 s
			t.Errorf("the failure was logged %d times", n)
		}
		if fs := r.Failing(); len(fs) != 1 || fs[0].Times < 5 || r.Health(t.Context()) == nil || r.Ready(home) == nil {
			t.Errorf("failing: %+v", fs)
		}
		next.Store(int64(time.Hour))
		time.Sleep(2 * time.Second)
		synctest.Wait()
		n := w.of(home)
		r.Wake("a", home)
		synctest.Wait()
		if w.of(home) != n+1 {
			t.Errorf("%d rounds after it was woken", w.of(home)-n)
		}
		broken.Store(false)
		time.Sleep(6 * time.Minute) // the longest pause: the failed part is tried again
		synctest.Wait()
		if err := errors.Join(r.Health(t.Context()), r.Ready(home)); err != nil || len(r.Failing()) != 0 {
			t.Errorf("after the repair: %v, %+v", err, r.Failing())
		}
	})
}

// A round that hangs is ended after the job's time, so it doesn't keep the others from their turn.
func TestHangingRoundIsEnded(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const stuck = ids.WorkspaceID("wsp_stuck")
		d := &directory{}
		d.set(home, stuck)
		w := &rounds{do: func(ctx context.Context, wsp ids.WorkspaceID) (time.Duration, error) {
			if wsp == stuck {
				<-ctx.Done()
				return 0, ctx.Err()
			}
			return time.Second, nil
		}}
		r := start(t, d, nil, jobs.Job{Name: "a", Run: w.run, Limit: 1, Timeout: 5 * time.Second})
		time.Sleep(time.Minute)
		if n := w.of(home); n < 10 {
			t.Errorf("the healthy workspace had %d rounds in a minute", n)
		}
		if fs := r.Failing(); len(fs) != 1 || fs[0].Workspace != stuck {
			t.Errorf("failing: %+v", fs)
		}
	})
}

// A round that doesn't stop when its time is over can't be ended. It gives up its place to the others and shows as failing,
// and its workspace gets no second round beside it, however often it is woken. Once it returns, all is as before.
func TestRoundThatDoesntStop(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const stuck = ids.WorkspaceID("wsp_stuck")
		d := &directory{}
		d.set(home, stuck)
		release := make(chan struct{})
		w := &rounds{}
		w.do = func(_ context.Context, wsp ids.WorkspaceID) (time.Duration, error) {
			if wsp == stuck && w.of(stuck) == 2 { // the first was fine
				<-release
			}
			return time.Second, nil
		}
		var logs strings.Builder
		r := start(t, d, slog.New(slog.NewTextHandler(&logs, nil)), jobs.Job{Name: "a", Run: w.run, Limit: 1, Timeout: 5 * time.Second})
		for range 60 {
			r.Wake("a", stuck)
			time.Sleep(time.Second)
		}
		synctest.Wait()
		if n := w.of(home); n < 40 {
			t.Errorf("the healthy workspace had %d rounds in a minute", n)
		}
		if n := w.of(stuck); n != 2 {
			t.Errorf("%d rounds, want the first and the one that hangs", n)
		}
		if fs := r.Failing(); len(fs) != 1 || fs[0].Workspace != stuck || !fs[0].Stuck || r.Health(t.Context()) == nil || r.Ready(stuck) == nil {
			t.Errorf("failing: %+v", fs)
		}
		if l := logs.String(); strings.Count(l, "background work doesn't stop") != 1 || !strings.Contains(l, "job=a workspace=wsp_stuck") {
			t.Errorf("the log:\n%s", l)
		}
		before := w.of(home)
		close(release)
		time.Sleep(20 * time.Second)
		synctest.Wait()
		if fs := r.Failing(); len(fs) != 0 || r.Ready(stuck) != nil || w.of(stuck) < 10 || w.of(home) < before+10 {
			t.Errorf("after it returned: %+v, %d and %d rounds", fs, w.of(stuck), w.of(home)-before)
		}
	})
}

// A new workspace is served at once when it is announced and within a minute otherwise, one that left the directory no
// more, and one that was never made gets no round and no error while its row waits to be removed.
func TestDirectory(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d := &directory{missing: map[ids.WorkspaceID]bool{"wsp_never": true}}
		d.set("wsp_a", "wsp_never")
		w := &rounds{do: func(context.Context, ids.WorkspaceID) (time.Duration, error) { return time.Minute, nil }}
		r := start(t, d, nil, jobs.Job{Name: "a", Run: w.run}, jobs.Job{Name: "b", Run: w.run})
		if w.of(home) != 2 || w.of("wsp_a") != 2 {
			t.Fatalf("rounds at the start: home %d, a %d, want one of each job", w.of(home), w.of("wsp_a"))
		}
		if err := r.Ready("wsp_b"); err == nil {
			t.Error("a workspace nobody made counts as served")
		}
		d.set("wsp_a", "wsp_never", "wsp_b")
		r.Created()
		synctest.Wait()
		if err := r.Ready("wsp_b"); err != nil {
			t.Errorf("an announced workspace: %v", err)
		}
		d.set("wsp_never", "wsp_b", "wsp_c")
		time.Sleep(time.Minute + time.Second)
		synctest.Wait()
		if err := r.Ready("wsp_c"); err != nil {
			t.Errorf("a workspace of another process: %v", err)
		}
		n := w.of("wsp_a")
		time.Sleep(time.Hour)
		if got := w.of("wsp_a"); got != n {
			t.Errorf("a workspace that left the directory had %d more rounds", got-n)
		}
		d.mu.Lock()
		defer d.mu.Unlock()
		if w.of("wsp_never") != 0 || len(r.Failing()) != 0 || len(d.dropped) != 1 || d.dropped["wsp_never"] != 24*time.Hour {
			t.Errorf("a workspace never made: %d rounds, failing %+v, dropped %v", w.of("wsp_never"), r.Failing(), d.dropped)
		}
	})
}

// A workspace is ready once each job that has rounds for it has done one without a failure. A job that serves all workspaces from the
// home one runs for no other, and keeps none waiting, whatever becomes of it. The error names the job, since when, and how often it
// failed, and not what the failure said.
func TestReadyNamesTheJob(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d := &directory{}
		d.set(home)
		var broken, held atomic.Bool
		broken.Store(true)
		held.Store(true)
		shared := &rounds{do: func(context.Context, ids.WorkspaceID) (time.Duration, error) { return 0, errors.New("boom") }}
		slow := &rounds{do: func(ctx context.Context, wsp ids.WorkspaceID) (time.Duration, error) {
			for wsp != home && held.Load() {
				time.Sleep(time.Second)
			}
			return 0, nil
		}}
		own := &rounds{do: func(_ context.Context, wsp ids.WorkspaceID) (time.Duration, error) {
			if wsp != home && broken.Load() {
				return 0, errors.New("dial db.internal")
			}
			return 0, nil
		}}
		r := start(t, d, nil, jobs.Job{Name: "shared", Home: true, Active: true, Run: shared.run}, jobs.Job{Name: "slow", Run: slow.run}, jobs.Job{Name: "own", Run: own.run, MaxPause: time.Second})
		began := time.Now()
		waits := func(job string, failures bool) {
			t.Helper()
			var n *jobs.NotReady
			if err := r.Ready("wsp_a"); !errors.As(err, &n) || n.Job != job || n.Failures > 0 != failures || n.Since.Before(began) ||
				n.Since.After(began.Add(time.Second)) || strings.Contains(err.Error(), "db.internal") {
				t.Errorf("%v %+v, want it to wait for %s", err, n, job)
			}
		}
		d.set(home, "wsp_a")
		waits("slow", false) // it isn't known yet, and asking makes the runner look
		synctest.Wait()
		time.Sleep(3 * time.Second)
		r.Wake("shared", "wsp_a")
		r.Happened("wsp_a")
		synctest.Wait()
		waits("own", true)
		broken.Store(false)
		time.Sleep(2 * time.Second)
		synctest.Wait()
		waits("slow", false)
		held.Store(false)
		time.Sleep(2 * time.Second)
		synctest.Wait()
		if err := r.Ready("wsp_a"); err != nil {
			t.Error(err)
		}
		if shared.of("wsp_a") != 0 || shared.of(home) == 0 || r.Ready(home) == nil {
			t.Errorf("the home job had %d rounds for another workspace and %d at home", shared.of("wsp_a"), shared.of(home))
		}
	})
}

// Without the directory the gateway's own workspace is served all the same, and the others as soon as it answers.
func TestDirectoryDown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d := &directory{err: errors.New("down")}
		w := &rounds{}
		r := start(t, d, nil, jobs.Job{Name: "a", Run: w.run})
		if err := r.Ready(home); err != nil {
			t.Error(err)
		}
		d.mu.Lock()
		d.err, d.listed = nil, []ids.WorkspaceID{"wsp_a"}
		d.mu.Unlock()
		time.Sleep(6 * time.Second)
		synctest.Wait()
		if err := r.Ready("wsp_a"); err != nil {
			t.Error(err)
		}
	})
}

// Work that nobody announced is found.
func TestFind(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d := &directory{}
		d.set("wsp_a", "wsp_b")
		w := &rounds{}
		active := &rounds{}
		start(t, d, nil, jobs.Job{Name: "active", Active: true, Run: active.run}, jobs.Job{Name: "a", Run: w.run, FindEvery: 5 * time.Second,
			Find: func(_ context.Context, all []ids.WorkspaceID) ([]ids.WorkspaceID, error) {
				if len(all) != 3 {
					t.Errorf("asked for %v", all)
				}
				return []ids.WorkspaceID{"wsp_b"}, nil
			}})
		time.Sleep(5 * time.Second)
		synctest.Wait()
		if w.of("wsp_b") != 2 || w.of("wsp_a") != 1 {
			t.Errorf("rounds: a %d, b %d", w.of("wsp_a"), w.of("wsp_b"))
		}
		if n := active.of("wsp_b"); n != 1 { // it may find the same again and again, so it doesn't count as happened
			t.Errorf("%d rounds of an active job", n)
		}
	})
}

// crowd is a gateway that starts with n workspaces, a job that serves one of them at a time, for a second, and that looks at what
// happened within 15 s. It returns them without the home workspace.
func crowd(t *testing.T, n int) (w *rounds, r *jobs.Runner, wsps []ids.WorkspaceID) {
	t.Helper()
	for i := range n {
		wsps = append(wsps, ids.WorkspaceID(fmt.Sprintf("wsp_%04d", i)))
	}
	d := &directory{}
	d.set(wsps...)
	w = &rounds{do: func(context.Context, ids.WorkspaceID) (time.Duration, error) { time.Sleep(time.Second); return 0, nil }}
	return w, start(t, d, nil, jobs.Job{Name: "a", Active: true, Delay: 15 * time.Second, Limit: 1, Run: w.run}), wsps
}

// Access that was taken away ends in time also while a gateway starts and has many workspaces to go through, whether this one
// had its first round or still waits for it.
func TestAWokenWorkspaceGoesAheadOfTheFirstRounds(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w, r, wsps := crowd(t, 1000)
		time.Sleep(time.Minute)
		var served, waiting ids.WorkspaceID
		for _, wsp := range wsps {
			if w.of(wsp) == 0 {
				waiting = wsp
			} else {
				served = wsp
			}
		}
		if served == "" || waiting == "" {
			t.Fatalf("served %q, waiting %q", served, waiting)
		}
		r.Happened(served)
		r.Happened(waiting)
		time.Sleep(20 * time.Second) // the delay, and the rounds that go on or take turns with them
		synctest.Wait()
		if w.of(served) != 2 || w.of(waiting) != 1 {
			t.Errorf("rounds within 20 s: %d of the one that had its first, want 2; %d of the other, want 1", w.of(served), w.of(waiting))
		}
	})
}

// A gateway serves requests while it still looks through its workspaces. What happens then in one it hasn't come to isn't forgotten,
// for none of its jobs, and waits neither for the rest of the look nor behind the first rounds.
func TestAWakeBeforeTheWorkspaceIsFoundIsKept(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d := &directory{slow: 50 * time.Millisecond} // 50 s for all
		var wsps []ids.WorkspaceID
		for i := range 1000 {
			wsps = append(wsps, ids.WorkspaceID(fmt.Sprintf("wsp_%04d", i)))
		}
		d.set(wsps...)
		second := func(context.Context, ids.WorkspaceID) (time.Duration, error) { time.Sleep(time.Second); return 0, nil }
		a, b := &rounds{do: second}, &rounds{do: second}
		r := start(t, d, nil, jobs.Job{Name: "a", Active: true, Delay: 15 * time.Second, Limit: 1, Run: a.run},
			jobs.Job{Name: "b", Active: true, Delay: 15 * time.Second, Limit: 1, Run: b.run})
		time.Sleep(10 * time.Second)
		happened, woken := wsps[998], wsps[999]
		r.Happened(happened)
		r.Wake("b", woken)
		time.Sleep(20 * time.Second)
		synctest.Wait()
		if a.of(happened) != 1 || b.of(happened) != 1 || b.of(woken) != 1 {
			t.Errorf("rounds within 20 s: %d and %d where something happened, %d of the job that was woken; want 1 each", a.of(happened), b.of(happened), b.of(woken))
		}
		if n := a.of(woken); n != 0 {
			t.Errorf("%d rounds of the job nobody woke: it went ahead too", n)
		}
	})
}

// A wake is kept while the directory can't be read, and not for ever when there is no such workspace.
func TestAWakeForNoWorkspaceIsForgotten(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d := &directory{err: errors.New("down")}
		r := start(t, d, nil, jobs.Job{Name: "a", Active: true, Run: (&rounds{}).run})
		r.Happened("wsp_none")
		r.Wake("a", "wsp_none")
		time.Sleep(time.Second)
		synctest.Wait()
		if n := r.Early(); n != 1 {
			t.Errorf("%d kept while the directory is down, want 1", n)
		}
		d.mu.Lock()
		d.err = nil
		d.mu.Unlock()
		time.Sleep(2 * time.Minute)
		synctest.Wait()
		if n := r.Early(); n != 0 {
			t.Errorf("%d still kept", n)
		}
	})
}

// However much is woken, the others have their first round and the hourly ones.
func TestConstantWakingLeavesTheOthersTheirTurn(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const busy = 30 // more than can be served every 15 s
		w, r, wsps := crowd(t, 200)
		least := func() int {
			n := w.of(wsps[busy])
			for _, wsp := range wsps[busy:] {
				n = min(n, w.of(wsp))
			}
			return n
		}
		wake := func(d time.Duration) {
			for range d / time.Second {
				for _, wsp := range wsps[:busy] {
					r.Happened(wsp)
				}
				time.Sleep(time.Second)
			}
		}
		wake(8 * time.Minute)
		if n := least(); n != 1 {
			t.Errorf("a quiet workspace had %d rounds after the start, want 1", n)
		}
		wake(70 * time.Minute)
		if n := least(); n < 2 {
			t.Errorf("a quiet workspace had %d rounds after more than an hour, want 2", n)
		}
		for _, wsp := range wsps[:busy] {
			if n := w.of(wsp); n < 30 {
				t.Errorf("%s was woken all the time and had %d rounds", wsp, n)
			}
		}
	})
}

// BenchmarkWake is what the wake-up adds to a commit.
func BenchmarkWake(b *testing.B) {
	d := &directory{}
	r, err := jobs.New(jobs.Config{Home: home, Directory: d, Exists: d.exists}, jobs.Job{Name: "a", Delay: 50 * time.Millisecond,
		Run: func(context.Context, ids.WorkspaceID) (time.Duration, error) { return 0, nil }})
	if err != nil {
		b.Fatal(err)
	}
	ctx, stop := context.WithCancel(b.Context())
	defer stop()
	go r.Run(ctx)
	for r.Ready(home) != nil {
		time.Sleep(time.Millisecond)
	}
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			r.Wake("a", home)
		}
	})
}

// Readiness wakes activation only after every first round succeeds, and again after a failed job recovers.
func TestReadinessReportsFirstRoundsAndRecovery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d := &directory{}
		var ready atomic.Int32
		var fail atomic.Bool
		fail.Store(true)
		r, err := jobs.New(jobs.Config{Home: home, Directory: d, Exists: d.exists, Readied: func(ids.WorkspaceID) { ready.Add(1) }},
			jobs.Job{Name: "one", Run: func(context.Context, ids.WorkspaceID) (time.Duration, error) { return 0, nil }},
			jobs.Job{Name: "two", Delay: time.Second, Run: func(context.Context, ids.WorkspaceID) (time.Duration, error) {
				if fail.Load() {
					return 0, errors.New("not ready")
				}
				return 0, nil
			}})
		if err != nil {
			t.Fatal(err)
		}
		ctx, stop := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() { defer close(done); r.Run(ctx) }()
		defer func() { stop(); <-done }()
		synctest.Wait()
		if ready.Load() != 0 {
			t.Fatal("reported ready with a failed job")
		}
		fail.Store(false)
		time.Sleep(3 * time.Second)
		synctest.Wait()
		if ready.Load() != 1 {
			t.Fatalf("readiness callbacks: %d", ready.Load())
		}
		r.Wake("two", home)
		time.Sleep(2 * time.Second)
		synctest.Wait()
		if ready.Load() != 1 {
			t.Fatal("healthy recurring round repeated readiness")
		}
		fail.Store(true)
		r.Wake("two", home)
		time.Sleep(2 * time.Second)
		synctest.Wait()
		fail.Store(false)
		time.Sleep(4 * time.Second)
		synctest.Wait()
		if ready.Load() != 2 {
			t.Fatalf("recovery callbacks: %d", ready.Load())
		}

	})
}
