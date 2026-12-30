package audit_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/storetest"
)

// An entry's write outlives its caller, but not forever: the caller's end doesn't cancel it, a deadline does.
func TestDetachedOutlivesTheCallerWithinABound(t *testing.T) {
	type key struct{}
	parent, cancel := context.WithCancel(context.WithValue(context.Background(), key{}, "v"))
	ctx, done := audit.Detached(parent)
	defer done()
	cancel()
	if ctx.Err() != nil {
		t.Fatal("the caller's end cancelled the write")
	}
	if ctx.Value(key{}) != "v" {
		t.Fatal("the caller's values are lost")
	}
	dl, ok := ctx.Deadline()
	if !ok || time.Until(dl) > audit.DetachedTimeout {
		t.Fatalf("deadline %v, %v", dl, ok)
	}
}

// While the audit log is stalled, a burst of refusals whose callers have gone leaves the smallest default pool with
// connections for everyone else, ends within the time limit, and reports each entry it dropped, without its content.
// Once the log answers again, entries are written.
func TestDetachedBurstOnAStalledDatabase(t *testing.T) {
	e := setup(t)
	const conns, burst, limit = 4, 40, 3 * time.Second
	st, err := store.Open(context.Background(), e.db.AppDSN, store.Options{MaxConns: conns, AcquireTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	var logs bytes.Buffer // slog's handler serializes the writes; read once the burst is over
	detached := audit.NewDetached(limit, slog.New(slog.NewTextHandler(&logs, nil)))
	write := func(ctx context.Context, i int) error {
		ctx, cancel := detached(ctx)
		defer cancel()
		return st.WithWorkspace(ctx, e.wsp, func(q *store.Queries) error { return e.log.Append(ctx, q, e.entry(i)) })
	}
	gone, leave := context.WithCancel(context.Background())
	leave()

	resume := storetest.StallAudit(t, e.db)
	start := time.Now()
	errs := make([]error, burst)
	var wg sync.WaitGroup
	for i := range burst {
		wg.Go(func() { errs[i] = write(gone, i) })
	}
	for time.Since(start) < limit/2 {
		if err := st.WithWorkspace(context.Background(), e.wsp, func(*store.Queries) error { return nil }); err != nil {
			t.Errorf("another request during the burst: %v", err)
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	wg.Wait()
	if took := time.Since(start); took > 3*limit {
		t.Errorf("the burst took %v with a limit of %v", took, limit)
	}
	for i, err := range errs {
		if err == nil {
			t.Fatalf("write %d succeeded on a stalled log", i)
		}
	}
	out := logs.String()
	if n := strings.Count(out, "\n"); n != burst || !strings.Contains(out, fmt.Sprintf("dropped=%d\n", burst)) {
		t.Errorf("%d lines for %d dropped entries:\n%s", n, burst, out)
	}
	if strings.Contains(out, "Comment") || strings.Contains(out, "usr_alice") {
		t.Errorf("an entry's content is in the log:\n%s", out)
	}

	resume()
	if err := write(gone, 0); err != nil {
		t.Fatalf("after the stall: %v", err)
	}
}

// A write inside another one, or inside its caller's open transaction, doesn't wait for a turn: what it would wait for
// may be waiting for it.
func TestDetachedNeverWaitsForItself(t *testing.T) {
	e := setup(t)
	detached := audit.NewDetached(time.Second, slog.New(slog.DiscardHandler))
	var outer context.Context
	for range audit.DetachedWrites {
		ctx, done := detached(context.Background())
		defer done()
		outer = ctx
	}
	inner, done := detached(outer)
	defer done()
	want, _ := outer.Deadline()
	if got, _ := inner.Deadline(); inner.Err() != nil || !got.Equal(want) {
		t.Fatalf("a nested write: %v, deadline %v, want %v", inner.Err(), got, want)
	}
	if err := e.st.WithWorkspace(context.Background(), e.wsp, func(q *store.Queries) error {
		joined, done := detached(store.Join(context.Background(), q))
		defer done()
		return joined.Err()
	}); err != nil {
		t.Fatalf("a write in the caller's transaction: %v", err)
	}
	if ctx, done := detached(context.Background()); !errors.Is(ctx.Err(), context.DeadlineExceeded) {
		done()
		t.Fatal("a write of its own took no turn")
	}
}
