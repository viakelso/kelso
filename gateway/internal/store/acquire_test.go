package store_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/identitydb"
	"viakelso.com/kelso/gateway/internal/store/migrations"
)

func createWorkspace(ctx context.Context, q *store.Queries, wsp string) error {
	_, err := q.CreateWorkspace(ctx, wsp, "t", strings.ReplaceAll(wsp, "_", "-"))
	return err
}

// A joined WithWorkspace needs no second connection, sees what the open transaction wrote, and undoes only its own
// work when it fails.
func TestJoinRunsInsideTheOpenTransaction(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	_, s := open(t, 1)
	wsp, boom := newWorkspace(), errors.New("boom")
	ttl := func(ctx context.Context) (ttl int32) {
		if err := s.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
			w, err := q.GetWorkspace(ctx, string(wsp))
			if w.InviteTtlS != nil {
				ttl = *w.InviteTtlS
			}
			return err
		}); err != nil && !store.IsNotFound(err) {
			t.Fatal(err)
		}
		return ttl
	}
	set := func(ctx context.Context, to int32, then error) error {
		return s.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
			if _, err := q.TeamInviteTTLSet(ctx, to, string(wsp)); err != nil {
				return err
			}
			return then
		})
	}
	err := s.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
		if err := createWorkspace(ctx, q, string(wsp)); err != nil {
			return err
		}
		in := store.Join(ctx, q)
		if err := set(in, 7200, nil); err != nil {
			return err
		}
		if err := set(in, 10800, boom); !errors.Is(err, boom) {
			t.Fatalf("a failed joined call: %v", err)
		}
		if got := ttl(in); got != 7200 {
			t.Fatalf("after a failed joined call the value is %d", got)
		}
		if err := s.WithWorkspace(in, newWorkspace(), func(*store.Queries) error { return nil }); !errors.Is(err, store.ErrJoinedWorkspace) {
			t.Fatalf("joining another workspace's transaction: %v", err)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := ttl(ctx); got != 7200 {
		t.Fatalf("committed value %d", got)
	}
	// What a joined call wrote goes with the transaction it joined.
	if err := s.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
		if err := set(store.Join(ctx, q), 14400, nil); err != nil {
			return err
		}
		return boom
	}); !errors.Is(err, boom) {
		t.Fatal(err)
	}
	if got := ttl(ctx); got != 7200 {
		t.Fatalf("a joined write outlived its transaction: %d", got)
	}
}

// A joined context that outlives its transaction fails: it never runs on whatever the connection does next.
func TestJoinedContextEndsWithItsTransaction(t *testing.T) {
	ctx := context.Background()
	_, s := open(t, 1)
	wsp := newWorkspace()
	var stale context.Context
	if err := s.WithWorkspace(ctx, wsp, func(q *store.Queries) error { stale = store.Join(ctx, q); return nil }); err != nil {
		t.Fatal(err)
	}
	if err := s.WithWorkspace(stale, wsp, func(*store.Queries) error { t.Fatal("ran"); return nil }); err == nil {
		t.Fatal("a stale joined context was accepted")
	}
}

// A wait for a connection ends in ErrBusy, on the workspace and the identity side, and the log names the code that
// waited and nothing a request carried. The pool works again once a connection is back.
func TestWaitForAConnectionIsBounded(t *testing.T) {
	ctx := context.Background()
	db := testkit.NewDB(t, migrations.FS)
	var logs bytes.Buffer
	opts := store.Options{MaxConns: 1, AcquireTimeout: 200 * time.Millisecond, Log: slog.New(slog.NewTextHandler(&logs, nil))}
	s, err := store.Open(ctx, db.AppDSN, opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	wsp := newWorkspace()
	held, release := make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- s.WithWorkspace(ctx, wsp, func(*store.Queries) error { close(held); <-release; return nil })
	}()
	<-held
	ran := false
	err = s.WithWorkspace(ctx, wsp, func(*store.Queries) error { ran = true; return nil })
	if !errors.Is(err, store.ErrBusy) || errors.Is(err, context.DeadlineExceeded) || ran {
		t.Fatalf("err = %v, ran = %v", err, ran)
	}
	if err := s.Ping(ctx); !errors.Is(err, store.ErrBusy) {
		t.Fatalf("ping: %v", err)
	}
	// A caller that gives up first gets its own context's error.
	cctx, cancel := context.WithTimeout(ctx, 20*time.Millisecond)
	defer cancel()
	if err := s.WithWorkspace(cctx, wsp, func(*store.Queries) error { return nil }); !errors.Is(err, context.DeadlineExceeded) || errors.Is(err, store.ErrBusy) {
		t.Fatalf("caller's deadline: %v", err)
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if err := s.WithWorkspace(ctx, wsp, func(*store.Queries) error { return nil }); err != nil {
		t.Fatalf("after the release: %v", err)
	}
	if out := logs.String(); strings.Count(out, "no database connection came free") != 2 ||
		!strings.Contains(out, "TestWaitForAConnectionIsBounded") || strings.Contains(out, string(wsp)) {
		t.Fatalf("log: %s", out)
	}
}

// A burst far larger than the pool that only waits its turn never meets the default limit.
func TestABurstWaitsItsTurn(t *testing.T) {
	ctx := context.Background()
	_, s := open(t, 2)
	wsp := newWorkspace()
	var wg sync.WaitGroup
	errs := make(chan error, 300)
	for range 300 {
		wg.Go(func() {
			errs <- s.WithWorkspace(ctx, wsp, func(*store.Queries) error { time.Sleep(5 * time.Millisecond); return nil })
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
}

// AfterCommit runs once the outermost transaction has committed, with a context that opens a transaction of its own, and
// never for work that was rolled back: a wake-up sent inside the transaction would find nothing changed.
func TestAfterCommitWaitsForTheOuterTransaction(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	_, s := open(t, 1)
	wsp, boom := newWorkspace(), errors.New("boom")
	var ran []string
	after := func(ctx context.Context, name string) {
		store.AfterCommit(ctx, func(ctx context.Context) {
			if err := s.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
				_, err := q.GetWorkspace(ctx, string(wsp))
				return err
			}); err != nil {
				t.Errorf("%s: %v", name, err)
			}
			ran = append(ran, name)
		})
	}
	outer := func(then error) error {
		return s.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
			if then == nil {
				if err := createWorkspace(ctx, q, string(wsp)); err != nil {
					return err
				}
			}
			in := store.Join(ctx, q)
			for name, err := range map[string]error{"kept": nil, "undone": boom} {
				if got := s.WithWorkspace(in, wsp, func(q *store.Queries) error {
					after(store.Join(ctx, q), name)
					return err
				}); !errors.Is(got, err) {
					return got
				}
			}
			if len(ran) != 0 {
				t.Errorf("ran before the commit: %v", ran)
			}
			return then
		})
	}
	if err := outer(boom); !errors.Is(err, boom) || len(ran) != 0 {
		t.Fatalf("rolled back: %v, ran %v", err, ran)
	}
	if err := outer(nil); err != nil {
		t.Fatal(err)
	}
	after(ctx, "alone")
	if len(ran) != 2 || ran[0] != "kept" || ran[1] != "alone" {
		t.Fatalf("ran %v, want kept, alone", ran)
	}
}

// One workspace whose transactions fill the pool and a long line behind it doesn't make another wait for that line.
func TestABusyWorkspaceDoesntHoldUpAnother(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, s := open(t, 2)
	busy, other := newWorkspace(), newWorkspace()
	step := make(chan struct{})
	var started, wg sync.WaitGroup
	started.Add(2)
	for i := range 30 {
		if i == 2 {
			started.Wait() // the first two hold the pool, the others wait
		}
		wg.Go(func() {
			if err := s.WithWorkspace(ctx, busy, func(*store.Queries) error {
				if i < 2 {
					started.Done()
				}
				<-step
				return nil
			}); err != nil {
				t.Error(err)
			}
		})
	}
	time.Sleep(200 * time.Millisecond) // until the line stands
	served := make(chan error, 1)
	go func() { served <- s.WithWorkspace(ctx, other, func(*store.Queries) error { return nil }) }()
	time.Sleep(200 * time.Millisecond)
	step <- struct{}{} // one transaction of the busy workspace ends, 29 are left
	select {
	case err := <-served:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Error("the other workspace waits for the busy one's line")
	}
	close(step)
	wg.Wait()
}

// wholePool runs n transactions at once, which needs n connections and n turns.
func wholePool(t *testing.T, s *store.Store, n int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	wsp := newWorkspace()
	var all, wg sync.WaitGroup
	all.Add(n)
	met := make(chan struct{})
	go func() { all.Wait(); close(met) }()
	for range n {
		wg.Go(func() {
			if err := s.WithWorkspace(ctx, wsp, func(*store.Queries) error {
				all.Done()
				select {
				case <-met:
					return nil
				case <-ctx.Done():
					return ctx.Err()
				}
			}); err != nil {
				t.Errorf("%d transactions at once: %v", n, err)
			}
		})
	}
	wg.Wait()
}

// Whatever ends a transaction, or keeps it from starting, gives its turn back: a lost one would make the pool smaller for
// as long as the gateway runs.
func TestEveryTransactionGivesItsTurnBack(t *testing.T) {
	ctx := context.Background()
	db := testkit.NewDB(t, migrations.FS)
	s, err := store.Open(ctx, db.AppDSN, store.Options{MaxConns: 2, AcquireTimeout: 200 * time.Millisecond, Log: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	wsp, boom := newWorkspace(), errors.New("boom")
	release, err := s.HoldConns(ctx, 2)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 { // there is a turn for each, and no connection
		if err := s.WithWorkspace(ctx, wsp, func(*store.Queries) error { return nil }); !errors.Is(err, store.ErrBusy) {
			t.Fatalf("without a connection: %v", err)
		}
	}
	release()
	for range 2 {
		if err := s.WithWorkspace(ctx, wsp, func(*store.Queries) error { return boom }); !errors.Is(err, boom) {
			t.Fatal(err)
		}
		func() {
			defer func() { _ = recover() }()
			_ = s.WithWorkspace(ctx, wsp, func(*store.Queries) error { panic(boom) })
		}()
		cctx, cancel := context.WithCancel(ctx)
		if err := s.WithWorkspace(cctx, wsp, func(*store.Queries) error { cancel(); return nil }); err == nil {
			t.Fatal("a cancelled transaction was committed")
		}
	}
	wholePool(t, s, 2)
}

// On the identity side, work of a workspace waits in that workspace's line, and lookups by a kind of credential in one of
// that kind: a workspace with many refreshes holds up neither a sign-in nor the use of a code.
func TestIdentityLines(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	db := testkit.NewDB(t, migrations.FS)
	idn, err := store.OpenIdentity(ctx, db.IdentityDSN, db.IdentitySchema, store.Options{MaxConns: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(idn.Close)
	busy, held, release := newWorkspace(), make(chan struct{}), make(chan struct{})
	free := sync.OnceFunc(func() { close(release) })
	t.Cleanup(free) // or closing the pool waits for ever once the test failed
	var wg sync.WaitGroup
	wg.Go(func() {
		if err := idn.WithIdentityFor(ctx, busy, func(*identitydb.Queries) error { close(held); <-release; return nil }); err != nil {
			t.Error(err)
		}
	})
	<-held
	expires := time.Now().Add(time.Hour)
	for line, f := range map[string]func() error{
		string(busy): func() error {
			return errors.Join(idn.AddLocator(ctx, store.LocatorRefreshToken, "rt", busy, &expires),
				idn.KeepLocator(ctx, store.LocatorRefreshToken, "rt", busy), idn.DropLocator(ctx, store.LocatorRefreshToken, "rt", busy))
		},
		"locate refresh_token": func() error { _, err := idn.Locate(ctx, store.LocatorRefreshToken, "none"); return err },
		"web session":          func() error { return idn.WithWebSession(ctx, func(*identitydb.Queries) error { return nil }) },
		"managing app client":  func() error { return idn.WithAppClient(ctx, func(*identitydb.Queries) error { return nil }) },
		"app_one": func() error {
			return idn.WithManagingApp(ctx, "app_one", func(*identitydb.Queries) error { return nil })
		},
		"locate enrol_code": func() error { _, err := idn.Locate(ctx, store.LocatorEnrolCode, "none"); return err },
		"":                  func() error { return idn.WithIdentity(ctx, func(*identitydb.Queries) error { return nil }) },
	} {
		before := idn.Waiting()[line]
		wg.Go(func() {
			if err := f(); err != nil && !errors.Is(err, store.ErrNoLocator) {
				t.Errorf("%q: %v", line, err)
			}
		})
		for idn.Waiting()[line] == before {
			if ctx.Err() != nil {
				t.Fatalf("nobody waits in the line %q: %v", line, idn.Waiting())
			}
			time.Sleep(time.Millisecond)
		}
	}
	free()
	wg.Wait()
}
