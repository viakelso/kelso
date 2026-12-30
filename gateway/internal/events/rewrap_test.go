package events_test

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/events"
	"viakelso.com/kelso/gateway/internal/keys"
	"viakelso.com/kelso/gateway/internal/keys/rewrap"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/keywrap"
)

// The re-wrap job (ADR-0053) against real rows: subscriptions' data keys under the event-queue KEK. Each subscription
// holds one queued event, sealed under the subscription's key, which must still open after its key is re-wrapped and
// after the old KEK version is retired.

func (w *world) subsWithEvents(n int) []core.SubscriptionID {
	w.t.Helper()
	src := newSource()
	var out []core.SubscriptionID
	for i := range n {
		s := w.create(w.appX, core.SubscriptionRequest{})
		w.enqueue(s.ID, w.event(src, fmt.Sprint(i), "v1", "text", core.TaintNone))
		out = append(out, s.ID)
	}
	return out
}

// readable checks that every subscription's event opens.
func (w *world) readable(subs []core.SubscriptionID) {
	w.t.Helper()
	for _, s := range subs {
		if page := w.read(w.appX, s, "", 10); len(page.Events) != 1 {
			w.t.Fatalf("subscription %s: %d events", s, len(page.Events))
		}
	}
}

func (w *world) runner(name string, batch int, grace time.Duration, src rewrap.Source, retires *atomic.Int32) *rewrap.Runner {
	w.t.Helper()
	r, err := rewrap.New(rewrap.Config{Store: w.store, Keys: w.keys, Sources: []rewrap.Source{src}, Clock: w.clock, Batch: batch,
		Grace: grace, Runner: name, OnRetire: func(context.Context, *store.Queries, core.WorkspaceID, rewrap.Job, []keys.Key) error {
			if retires != nil {
				retires.Add(1)
			}
			return nil
		}})
	if err != nil {
		w.t.Fatal(err)
	}
	return r
}

func (w *world) job(p keywrap.Purpose, v uint32) rewrap.Job {
	w.t.Helper()
	jobs, err := rewrap.Jobs(w.ctx, w.store, w.wsp)
	if err != nil {
		w.t.Fatal(err)
	}
	for _, j := range jobs {
		if j.Purpose == p && j.ToVersion == v {
			return j
		}
	}
	w.t.Fatalf("no job for %s v%d in %+v", p, v, jobs)
	return rewrap.Job{}
}

func (w *world) left(p keywrap.Purpose) int64 {
	w.t.Helper()
	m, err := rewrap.Left(w.ctx, w.store, w.keys, []rewrap.Source{events.SubscriptionKeys{}}, w.wsp, p, w.clock.Now())
	if err != nil {
		w.t.Fatal(err)
	}
	return m["subscriptions.key"]
}

func (w *world) keyStatus(p keywrap.Purpose, v uint32) keys.Status {
	w.t.Helper()
	ks, err := w.keys.Keys(w.ctx, ids.WorkspaceID(w.wsp), p)
	if err != nil {
		w.t.Fatal(err)
	}
	for _, k := range ks {
		if k.Version == v {
			return k.Status
		}
	}
	w.t.Fatalf("no %s v%d", p, v)
	return ""
}

func TestRewrapMovesEveryKeyAndRetiresTheOldVersion(t *testing.T) {
	w := newWorld(t, nil)
	p := keywrap.PurposeEventQueue
	subs := w.subsWithEvents(9)
	k, err := rewrap.Start(w.ctx, w.store, w.keys, w.wsp, p, w.clock.Now())
	if err != nil || k.Version != 2 {
		t.Fatalf("start: %+v %v", k, err)
	}
	if n := w.left(p); n != 9 {
		t.Fatalf("%d left before the job, want 9", n)
	}
	var retires atomic.Int32
	r := w.runner("a", 4, -1, events.SubscriptionKeys{}, &retires)
	if _, err := r.Run(w.ctx, w.wsp, 0); err != nil {
		t.Fatal(err)
	}
	j := w.job(p, 2)
	if j.State != rewrap.StateRetired || j.Moved != 9 || len(j.RetiredVersions) != 1 || j.RetiredVersions[0] != 1 ||
		j.Remaining == nil || *j.Remaining != 0 || j.Runner != "a" || retires.Load() != 1 {
		t.Fatalf("job %+v, %d retirements", j, retires.Load())
	}
	if st := w.keyStatus(p, 1); st != keys.StatusDisabled {
		t.Fatalf("v1 is %s after the retirement", st)
	}
	w.readable(subs)
	// Idempotent: running again does nothing, and makes no new job.
	if jobs, err := r.Run(w.ctx, w.wsp, 0); err != nil || len(jobs) != 1 {
		t.Fatalf("a second run: %+v %v", jobs, err)
	}
}

// crashing fails the n-th swap, as a process dying mid-batch would: the transaction rolls back with the batch.
type crashing struct {
	events.SubscriptionKeys
	n, at int
}

var errCrash = errors.New("crash")

func (c *crashing) Swap(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, it rewrap.Item, to keys.Wrapped) (bool, error) {
	c.n++
	if c.n == c.at {
		return false, errCrash
	}
	return c.SubscriptionKeys.Swap(ctx, q, wsp, it, to)
}

// A crash in the middle of a batch loses that batch and nothing else: the rows and the job's progress roll back
// together, and a new runner (a restarted gateway) resumes after the last batch that committed, moving every row
// once.
func TestRewrapResumesAfterACrashMidBatch(t *testing.T) {
	w := newWorld(t, nil)
	p := keywrap.PurposeEventQueue
	subs := w.subsWithEvents(10)
	if _, err := rewrap.Start(w.ctx, w.store, w.keys, w.wsp, p, w.clock.Now()); err != nil {
		t.Fatal(err)
	}
	crash := &crashing{at: 6}
	if _, err := w.runner("dies", 4, -1, crash, nil).Run(w.ctx, w.wsp, 0); !errors.Is(err, errCrash) {
		t.Fatalf("the crashing run: %v", err)
	}
	j := w.job(p, 2)
	if j.State != rewrap.StateRewrapping || j.Moved != 4 || j.After == "" || j.Source != "subscriptions.key" {
		t.Fatalf("after the crash: %+v", j)
	}
	if n := w.left(p); n != 6 {
		t.Fatalf("%d left after the crash, want 6 (the first batch committed, the second rolled back)", n)
	}
	w.readable(subs) // a half-done job leaves every row readable: old and new versions both open
	var retires atomic.Int32
	if _, err := w.runner("restarted", 4, -1, events.SubscriptionKeys{}, &retires).Run(w.ctx, w.wsp, 0); err != nil {
		t.Fatal(err)
	}
	j = w.job(p, 2)
	if j.State != rewrap.StateRetired || j.Moved != 10 || j.Runner != "restarted" || retires.Load() != 1 {
		t.Fatalf("after the restart: %+v", j)
	}
	w.readable(subs)
}

// Two gateway instances run the same job at once: they take turns on the job's row, every row moves exactly once,
// and the old version is retired once.
func TestRewrapTwoInstancesRace(t *testing.T) {
	w := newWorld(t, nil)
	p := keywrap.PurposeEventQueue
	subs := w.subsWithEvents(20)
	if _, err := rewrap.Start(w.ctx, w.store, w.keys, w.wsp, p, w.clock.Now()); err != nil {
		t.Fatal(err)
	}
	var retires, swaps atomic.Int32
	counts := map[string]*counting{}
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for _, name := range []string{"a", "b"} {
		c := &counting{total: &swaps}
		counts[name] = c
		r := w.runner(name, 2, -1, c, &retires)
		wg.Go(func() {
			for range 200 {
				jobs, err := r.Run(w.ctx, w.wsp, 0)
				if err != nil {
					errs <- err
					return
				}
				if len(jobs) == 1 && !jobs[0].Live() {
					return
				}
			}
			errs <- errors.New(name + ": the job never finished")
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	j := w.job(p, 2)
	if j.State != rewrap.StateRetired || j.Moved != 20 || retires.Load() != 1 || swaps.Load() != 20 {
		t.Fatalf("job %+v, %d retirements, %d swaps", j, retires.Load(), swaps.Load())
	}
	t.Logf("swaps by instance: a %d, b %d", counts["a"].n.Load(), counts["b"].n.Load())
	if n := w.left(p); n != 0 {
		t.Fatalf("%d left", n)
	}
	w.readable(subs)
}

// counting counts the swaps it makes, and scans slowly, so two runners interleave.
type counting struct {
	events.SubscriptionKeys
	n     atomic.Int32
	total *atomic.Int32
}

func (c *counting) Scan(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, keep, after string, limit int, now time.Time) ([]rewrap.Item, error) {
	time.Sleep(2 * time.Millisecond)
	return c.SubscriptionKeys.Scan(ctx, q, wsp, keep, after, limit, now)
}

func (c *counting) Swap(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, it rewrap.Item, to keys.Wrapped) (bool, error) {
	ok, err := c.SubscriptionKeys.Swap(ctx, q, wsp, it, to)
	if ok {
		c.n.Add(1)
		c.total.Add(1)
	}
	return ok, err
}

// A data key written under the previous version after the pass (a write that read the active version just before
// the rotation) is found by the count after the grace period: the job makes another pass instead of retiring a
// version a row still needs.
func TestRewrapCountsAgainBeforeRetiring(t *testing.T) {
	w := newWorld(t, nil)
	p := keywrap.PurposeEventQueue
	subs := w.subsWithEvents(3)
	if _, err := rewrap.Start(w.ctx, w.store, w.keys, w.wsp, p, w.clock.Now()); err != nil {
		t.Fatal(err)
	}
	var retires atomic.Int32
	r := w.runner("a", 10, time.Minute, events.SubscriptionKeys{}, &retires)
	if _, err := r.Run(w.ctx, w.wsp, 0); err != nil {
		t.Fatal(err)
	}
	if j := w.job(p, 2); j.State != rewrap.StateRewrapped || j.RetireAfter == nil {
		t.Fatalf("before the grace ended: %+v", j)
	}
	// A late write: put one subscription's key back under v1.
	late, k1 := subs[0], w.keyRef(p, 1)
	w.tx(func(q *store.Queries) error {
		items, err := events.SubscriptionKeys{}.Scan(w.ctx, q, w.wsp, "", "", 100, w.clock.Now())
		if err != nil {
			return err
		}
		for _, it := range items {
			if it.ID != string(late) {
				continue
			}
			v2, _ := keys.ParseRef(it.Wrapped.KeyRef)
			dek, err := w.kw.Unwrap(w.ctx, keywrap.WrappedKey{Ref: v2, Ciphertext: it.Wrapped.DEK}, it.AAD)
			if err != nil {
				return err
			}
			v1 := v2
			v1.Version, v1.KeyID = 1, k1.KeyID
			wk, err := w.kw.Wrap(w.ctx, v1, dek, it.AAD)
			if err != nil {
				return err
			}
			_, err = events.SubscriptionKeys{}.Swap(w.ctx, q, w.wsp, it, keys.Wrapped{DEK: wk.Ciphertext, KeyRef: keys.FormatRef(v1)})
			return err
		}
		return errors.New("the late subscription is gone")
	})
	if n := w.left(p); n != 1 {
		t.Fatalf("%d left after the late write", n)
	}
	w.clock.Advance(2 * time.Minute)
	if _, err := r.Run(w.ctx, w.wsp, 0); err != nil {
		t.Fatal(err)
	}
	if j := w.job(p, 2); j.State != rewrap.StateRewrapped || j.Moved != 4 || j.Pass != 2 || retires.Load() != 0 {
		t.Fatalf("after the late write: %+v", j)
	}
	if st := w.keyStatus(p, 1); st != keys.StatusRetiring {
		t.Fatalf("v1 is %s while a row needed it", st)
	}
	w.clock.Advance(2 * time.Minute)
	if _, err := r.Run(w.ctx, w.wsp, 0); err != nil {
		t.Fatal(err)
	}
	if j := w.job(p, 2); j.State != rewrap.StateRetired || retires.Load() != 1 {
		t.Fatalf("at the end: %+v", j)
	}
	w.readable(subs)
}

func (w *world) keyRef(p keywrap.Purpose, v uint32) keywrap.KeyRef {
	w.t.Helper()
	ks, err := w.keys.Keys(w.ctx, ids.WorkspaceID(w.wsp), p)
	if err != nil {
		w.t.Fatal(err)
	}
	for _, k := range ks {
		if k.Version == v {
			return k.Ref
		}
	}
	w.t.Fatalf("no %s v%d", p, v)
	return keywrap.KeyRef{}
}

// A row that doesn't open keeps the job from retiring anything: the job stops as stuck, the old version stays.
func TestRewrapStopsOnRowsThatDontOpen(t *testing.T) {
	w := newWorld(t, nil)
	p := keywrap.PurposeEventQueue
	subs := w.subsWithEvents(3)
	var broken core.SubscriptionID
	w.tx(func(q *store.Queries) error {
		items, err := events.SubscriptionKeys{}.Scan(w.ctx, q, w.wsp, "", "", 100, w.clock.Now())
		if err != nil || len(items) == 0 {
			return fmt.Errorf("%d items, %w", len(items), err)
		}
		broken = core.SubscriptionID(items[0].ID)
		bad := items[0].Wrapped
		bad.DEK = append([]byte{0xff}, bad.DEK...)
		_, err = events.SubscriptionKeys{}.Swap(w.ctx, q, w.wsp, items[0], bad)
		return err
	})
	if _, err := rewrap.Start(w.ctx, w.store, w.keys, w.wsp, p, w.clock.Now()); err != nil {
		t.Fatal(err)
	}
	r := w.runner("a", 10, -1, events.SubscriptionKeys{}, nil)
	if _, err := r.Run(w.ctx, w.wsp, 0); err != nil {
		t.Fatal(err)
	}
	// The first pass moves the two that open; the second moves nothing, and the job stops.
	j := w.job(p, 2)
	if j.State != rewrap.StateStuck || j.Moved != 2 || j.Pass != 2 || j.LastError == "" || j.Remaining == nil || *j.Remaining != 1 {
		t.Fatalf("after two passes: %+v", j)
	}
	if st := w.keyStatus(p, 1); st != keys.StatusRetiring {
		t.Fatalf("v1 is %s", st)
	}
	if n, err := rewrap.Resume(w.ctx, w.store, w.wsp, w.clock.Now()); err != nil || n != 1 {
		t.Fatalf("resume: %d %v", n, err)
	}
	if j = w.job(p, 2); j.State != rewrap.StateRewrapping {
		t.Fatalf("after resume: %+v", j)
	}
	var fine []core.SubscriptionID
	for _, s := range subs {
		if s != broken {
			fine = append(fine, s)
		}
	}
	w.readable(fine)
}

// staleLocal is a local copy (the audit pin) under an older version until it is resealed.
// Resealing reads the active key, as the audit pin's does.
type staleLocal struct {
	keys    *keys.Manager
	mu      sync.Mutex
	current bool
}

func (*staleLocal) Name() string             { return "the test pin" }
func (*staleLocal) Purpose() keywrap.Purpose { return keywrap.PurposeEventQueue }
func (l *staleLocal) Current(context.Context, core.WorkspaceID, string) (bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.current, nil
}
func (l *staleLocal) Reseal(ctx context.Context, wsp core.WorkspaceID) error {
	if _, err := l.keys.Current(ctx, ids.WorkspaceID(wsp), l.Purpose()); err != nil {
		return err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.current = true
	return nil
}

// A local copy under the previous version holds the retirement until the process that owns it reseals it: a runner
// that doesn't own it (keys rewrap run on the host) leaves the job waiting; the serving gateway's runner reseals it and
// retires.
func TestRewrapWaitsForTheLocalCopy(t *testing.T) {
	w := newWorld(t, nil)
	p := keywrap.PurposeEventQueue
	w.subsWithEvents(2)
	if _, err := rewrap.Start(w.ctx, w.store, w.keys, w.wsp, p, w.clock.Now()); err != nil {
		t.Fatal(err)
	}
	pin := &staleLocal{keys: w.keys}
	mk := func(owns bool) *rewrap.Runner {
		r, err := rewrap.New(rewrap.Config{Store: w.store, Keys: w.keys, Sources: []rewrap.Source{events.SubscriptionKeys{}},
			Local: []rewrap.Local{pin}, OwnsLocal: owns, Clock: w.clock, Grace: -1})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	if _, err := mk(false).Run(w.ctx, w.wsp, 0); err != nil {
		t.Fatal(err)
	}
	if j := w.job(p, 2); j.State != rewrap.StateRewrapped || j.LastError != "waiting for the serving gateway to reseal the test pin" {
		t.Fatalf("without the pin's owner: %+v", j)
	}
	if _, err := mk(true).Run(w.ctx, w.wsp, 0); err != nil {
		t.Fatal(err)
	}
	if j := w.job(p, 2); j.State != rewrap.StateRetired {
		t.Fatalf("with the pin's owner: %+v", j)
	}
}

// Every serving gateway reseals its own local copy on each run, even when the job has nothing for it to step (here it
// waits out the grace), so a second instance's copy moves before another instance retires the version under it.
func TestRewrapEveryOwnerReseals(t *testing.T) {
	w := newWorld(t, nil)
	p := keywrap.PurposeEventQueue
	w.subsWithEvents(2)
	if _, err := rewrap.Start(w.ctx, w.store, w.keys, w.wsp, p, w.clock.Now()); err != nil {
		t.Fatal(err)
	}
	a, b := &staleLocal{keys: w.keys}, &staleLocal{keys: w.keys}
	mk := func(pin *staleLocal) *rewrap.Runner {
		r, err := rewrap.New(rewrap.Config{Store: w.store, Keys: w.keys, Sources: []rewrap.Source{events.SubscriptionKeys{}},
			Local: []rewrap.Local{pin}, OwnsLocal: true, Clock: w.clock, Grace: time.Hour})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	if _, err := mk(a).Run(w.ctx, w.wsp, 0); err != nil {
		t.Fatal(err)
	}
	if j := w.job(p, 2); j.State != rewrap.StateRewrapped {
		t.Fatalf("after the first instance: %+v", j)
	}
	if _, err := mk(b).Run(w.ctx, w.wsp, 0); err != nil {
		t.Fatal(err)
	}
	if !a.current || !b.current {
		t.Fatalf("pins resealed: a %v, b %v", a.current, b.current)
	}
}

// A second rotation before the first job ran supersedes it: the newer job moves every row and retires both older
// versions. A rotation made without Start gets its job from Ensure.
func TestRewrapSupersededByANewerRotation(t *testing.T) {
	w := newWorld(t, nil)
	p := keywrap.PurposeEventQueue
	subs := w.subsWithEvents(4)
	if _, err := rewrap.Start(w.ctx, w.store, w.keys, w.wsp, p, w.clock.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := w.keys.RotateKEK(w.ctx, ids.WorkspaceID(w.wsp), p); err != nil { // v3, no job yet
		t.Fatal(err)
	}
	if _, err := w.runner("a", 10, -1, events.SubscriptionKeys{}, nil).Run(w.ctx, w.wsp, 0); err != nil {
		t.Fatal(err)
	}
	if j := w.job(p, 2); j.State != rewrap.StateSuperseded {
		t.Fatalf("v2's job: %+v", j)
	}
	if j := w.job(p, 3); j.State != rewrap.StateRetired || len(j.RetiredVersions) != 2 || j.Moved != 4 {
		t.Fatalf("v3's job: %+v", j)
	}
	for _, v := range []uint32{1, 2} {
		if st := w.keyStatus(p, v); st != keys.StatusDisabled {
			t.Fatalf("v%d is %s", v, st)
		}
	}
	w.readable(subs)
}
