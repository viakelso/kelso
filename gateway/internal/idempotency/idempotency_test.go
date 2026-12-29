package idempotency_test

import (
	"context"
	"crypto/sha256"
	"sync"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/idempotency"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/migrations"
)

func code(err error) problem.Code {
	if err == nil {
		return ""
	}
	return kelso.CodeOf(err)
}

// A key in flight is a conflict for a retry, and unknown_outcome once it has been in flight for Stale (the gateway
// stopped mid-call): never a second run. A finished key replays its outcome for the retention, then is free again;
// release frees it at once. Keys are per scope (Scope: one calling principal); the sweep starts the retention of lost
// keys and deletes expired ones.
func TestKeys(t *testing.T) {
	ctx := context.Background()
	db := testkit.NewDB(t, migrations.FS)
	st, err := store.Open(ctx, db.AppDSN, store.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	res, err := st.Bootstrap(ctx, store.BootstrapParams{WorkspaceName: "Test", OwnerHandle: "owner"})
	if err != nil {
		t.Fatal(err)
	}
	wsp, owner := core.WorkspaceID(res.WorkspaceID), core.PrincipalID(res.OwnerID)
	root := idempotency.Scope(core.Principal{ID: owner, Chain: core.Chain{IDs: []core.PrincipalID{owner}}})
	app := idempotency.Scope(core.Principal{ID: owner, Chain: core.Chain{IDs: []core.PrincipalID{owner}}, App: "app_one"})
	if root == app {
		t.Fatal("an app shares its user's scope")
	}
	clock := testkit.NewClock(time.Date(2026, 12, 7, 9, 0, 0, 0, time.UTC))
	k, err := idempotency.New(st.WithWorkspace, clock, 0)
	if err != nil {
		t.Fatal(err)
	}
	h1, h2 := sha256.Sum256([]byte("one")), sha256.Sum256([]byte("two"))

	if o, err := k.Begin(ctx, wsp, root, "a", h1); o != nil || err != nil {
		t.Fatalf("first: %v %v", o, err)
	}
	if _, err := k.Begin(ctx, wsp, root, "a", h1); code(err) != problem.Conflict {
		t.Fatalf("in flight: %v", err)
	}
	if _, err := k.Begin(ctx, wsp, root, "a", h2); code(err) != problem.Conflict {
		t.Fatalf("another request: %v", err)
	}
	if o, err := k.Begin(ctx, wsp, "usr_someoneelse0000000000000", "a", h2); o != nil || err != nil {
		t.Fatalf("another root: %v %v", o, err)
	}
	if o, err := k.Begin(ctx, wsp, app, "a", h1); o != nil || err != nil {
		t.Fatalf("the user's app: %v %v", o, err)
	}
	clock.Advance(idempotency.Stale)
	if _, err := k.Begin(ctx, wsp, root, "a", h1); code(err) != problem.UnknownOutcome {
		t.Fatalf("stale: %v", err)
	}

	if o, err := k.Begin(ctx, wsp, root, "b", h1); o != nil || err != nil {
		t.Fatalf("b: %v %v", o, err)
	}
	want := idempotency.Outcome{Status: 200, Ref: "call_x", Meta: []byte(`{"call": "call_x"}`)}
	if err := k.Finish(ctx, wsp, root, "b", h1, want); err != nil {
		t.Fatal(err)
	}
	if err := k.Finish(ctx, wsp, root, "b", h1, idempotency.Outcome{Status: 500}); err != nil {
		t.Fatal(err)
	}
	o, err := k.Begin(ctx, wsp, root, "b", h1)
	if err != nil || o == nil || o.Status != 200 || o.Ref != "call_x" || string(o.Meta) != string(want.Meta) {
		t.Fatalf("replay: %+v %v", o, err)
	}
	clock.Advance(idempotency.DefaultRetention)
	if o, err := k.Begin(ctx, wsp, root, "b", h2); o != nil || err != nil {
		t.Fatalf("expired key reused: %v %v", o, err)
	}

	if o, err := k.Begin(ctx, wsp, root, "c", h1); o != nil || err != nil {
		t.Fatalf("c: %v %v", o, err)
	}
	if err := k.Release(ctx, wsp, root, "c", h1); err != nil {
		t.Fatal(err)
	}
	if o, err := k.Begin(ctx, wsp, root, "c", h1); o != nil || err != nil {
		t.Fatalf("released: %v %v", o, err)
	}
	clock.Advance(idempotency.DefaultRetention)
	if n, err := k.Sweep(ctx, wsp); err != nil || n != 0 { // five lost keys: their retention starts here
		t.Fatalf("first sweep: %d %v", n, err)
	}
	clock.Advance(idempotency.DefaultRetention)
	if n, err := k.Sweep(ctx, wsp); err != nil || n != 5 {
		t.Fatalf("sweep: %d %v", n, err)
	}
	if n, err := k.Sweep(ctx, wsp); err != nil || n != 0 {
		t.Fatalf("second sweep: %d %v", n, err)
	}
	for _, bad := range []string{"", "with space", string(make([]byte, 129))} {
		if _, err := k.Begin(ctx, wsp, root, bad, h1); code(err) != problem.InvalidInput {
			t.Fatalf("key %q: %v", bad, err)
		}
	}
}

// Lookup reads a key without its request: in flight, lost once it has been in flight for Stale, finished with its
// outcome, and not_found for one never used, freed, of another scope or past the retention (swept or not). It
// reserves nothing. The retention is the one given, at least MinRetention.
func TestLookup(t *testing.T) {
	ctx := context.Background()
	db := testkit.NewDB(t, migrations.FS)
	st, err := store.Open(ctx, db.AppDSN, store.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	res, err := st.Bootstrap(ctx, store.BootstrapParams{WorkspaceName: "Test", OwnerHandle: "owner"})
	if err != nil {
		t.Fatal(err)
	}
	clock := testkit.NewClock(time.Date(2026, 12, 7, 9, 0, 0, 0, time.UTC))
	const retention = time.Hour
	k, err := idempotency.New(st.WithWorkspace, clock, retention)
	if err != nil {
		t.Fatal(err)
	}
	wsp, h := core.WorkspaceID(res.WorkspaceID), sha256.Sum256([]byte("one"))
	begin := func(key string) {
		t.Helper()
		if o, err := k.Begin(ctx, wsp, "s", key, h); o != nil || err != nil {
			t.Fatalf("begin %s: %v %v", key, o, err)
		}
	}
	want := func(scope, key string, st idempotency.State, c problem.Code) idempotency.Outcome {
		t.Helper()
		e, err := k.Lookup(ctx, wsp, scope, key)
		if code(err) != c || c == "" && e.State != st {
			t.Fatalf("lookup %s/%s: %+v %v", scope, key, e, err)
		}
		return e.Outcome
	}
	want("s", "a", 0, problem.NotFound)
	begin("a") // the lookup reserved nothing
	want("s", "a", idempotency.InFlight, "")
	want("other", "a", 0, problem.NotFound)
	begin("b")
	if err := k.Finish(ctx, wsp, "s", "b", h, idempotency.Outcome{Status: 200, Ref: "call_x"}); err != nil {
		t.Fatal(err)
	}
	begin("c")
	if err := k.Release(ctx, wsp, "s", "c", h); err != nil {
		t.Fatal(err)
	}
	want("s", "c", 0, problem.NotFound)
	want("s", "with space", 0, problem.InvalidInput)
	clock.Advance(idempotency.Stale)
	want("s", "a", idempotency.Lost, "")
	clock.Advance(retention - idempotency.Stale - time.Second)
	if o := want("s", "b", idempotency.Finished, ""); o.Status != 200 || o.Ref != "call_x" {
		t.Fatalf("finished: %+v", o)
	}
	clock.Advance(time.Second)
	want("s", "b", 0, problem.NotFound)
	begin("b")

	if _, err := idempotency.New(st.WithWorkspace, clock, idempotency.MinRetention-time.Second); err == nil {
		t.Fatal("a retention under the minimum was accepted")
	}
}

// At the shortest retention, a request that runs for many times as long keeps its key: it is in flight, not lost, no
// sweep or prune takes it, and a retry never runs. Its retention starts when it finishes. One that stopped running
// without an outcome is lost, and its retention starts at the next sweep.
func TestRunningKeyNeverExpires(t *testing.T) {
	ctx := context.Background()
	db := testkit.NewDB(t, migrations.FS)
	st, err := store.Open(ctx, db.AppDSN, store.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	res, err := st.Bootstrap(ctx, store.BootstrapParams{WorkspaceName: "Test", OwnerHandle: "owner"})
	if err != nil {
		t.Fatal(err)
	}
	clock := testkit.NewClock(time.Date(2026, 12, 7, 9, 0, 0, 0, time.UTC))
	k, err := idempotency.New(st.WithWorkspace, clock, idempotency.MinRetention)
	if err != nil {
		t.Fatal(err)
	}
	wsp, h := core.WorkspaceID(res.WorkspaceID), sha256.Sum256([]byte("one"))
	sweep := func(want int64) {
		t.Helper()
		if n, err := k.Sweep(ctx, wsp); err != nil || n != want {
			t.Fatalf("sweep: %d %v, want %d", n, err, want)
		}
	}
	state := func(key string, want idempotency.State) {
		t.Helper()
		if e, err := k.Lookup(ctx, wsp, "s", key); err != nil || e.State != want {
			t.Fatalf("lookup %s: %+v %v", key, e, err)
		}
	}
	gone := func(key string) {
		t.Helper()
		if e, err := k.Lookup(ctx, wsp, "s", key); code(err) != problem.NotFound {
			t.Fatalf("lookup %s: %+v %v", key, e, err)
		}
	}
	done := map[string]func(){}
	for _, key := range []string{"long", "lost"} {
		if o, err := k.Begin(ctx, wsp, "s", key, h); o != nil || err != nil {
			t.Fatalf("begin %s: %v %v", key, o, err)
		}
		done[key] = k.Running(wsp, "s", key)
	}
	for range 5 {
		clock.Advance(idempotency.MinRetention)
		sweep(0)
		for key := range done {
			state(key, idempotency.InFlight)
			if _, err := k.Begin(ctx, wsp, "s", key, h); code(err) != problem.Conflict {
				t.Fatalf("retry of running %s: %v", key, err)
			}
		}
	}
	if err := k.Finish(ctx, wsp, "s", "long", h, idempotency.Outcome{Status: 200, Ref: "call_x"}); err != nil {
		t.Fatal(err)
	}
	done["long"]()
	done["lost"]()
	state("lost", idempotency.Lost)
	if _, err := k.Begin(ctx, wsp, "s", "lost", h); code(err) != problem.UnknownOutcome {
		t.Fatalf("retry of a lost one: %v", err)
	}
	clock.Advance(idempotency.MinRetention - time.Second)
	sweep(0) // starts the lost one's retention
	state("long", idempotency.Finished)
	if o, err := k.Begin(ctx, wsp, "s", "long", h); err != nil || o == nil || o.Ref != "call_x" {
		t.Fatalf("replay: %+v %v", o, err)
	}
	clock.Advance(time.Second)
	gone("long")
	sweep(1)
	clock.Advance(idempotency.MinRetention - 2*time.Second)
	state("lost", idempotency.Lost)
	clock.Advance(time.Second)
	gone("lost")
	sweep(1)
}

// Concurrent requests with one key: exactly one runs, every other gets conflict (the reservation is one insert,
// and a racing one waits on it).
func TestKeysConcurrentBegin(t *testing.T) {
	ctx := context.Background()
	db := testkit.NewDB(t, migrations.FS)
	st, err := store.Open(ctx, db.AppDSN, store.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	res, err := st.Bootstrap(ctx, store.BootstrapParams{WorkspaceName: "Test", OwnerHandle: "owner"})
	if err != nil {
		t.Fatal(err)
	}
	k, err := idempotency.New(st.WithWorkspace, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	wsp, scope, h := core.WorkspaceID(res.WorkspaceID), "scope", sha256.Sum256([]byte("one"))
	const n = 8
	var wg sync.WaitGroup
	errs := make([]error, n)
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, errs[i] = k.Begin(ctx, wsp, scope, "k", h)
		}()
	}
	wg.Wait()
	ran := 0
	for i, err := range errs {
		switch {
		case err == nil:
			ran++
		case code(err) != problem.Conflict:
			t.Fatalf("request %d: %v", i, err)
		}
	}
	if ran != 1 {
		t.Fatalf("%d requests ran", ran)
	}
}
