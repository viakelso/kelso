package tunnelhub

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
	"testing/synctest"
	"time"
)

// gate is a store whose lookups wait until they are let go, in the order they started.
type gate struct {
	started []string
	open    chan struct{}
}

func (g *gate) run(ctx context.Context, key string) (foundCA, error) {
	g.started = append(g.started, key) // the tests let one run at a time
	select {
	case <-g.open:
		return foundCA{}, nil
	case <-ctx.Done():
		return foundCA{}, ctx.Err()
	}
}

// ask starts n lookups of source, each of a key of its own, and returns where their errors go.
func ask(l *lookups, source string, from, n int) chan error {
	out := make(chan error, n)
	for i := range n {
		go func() {
			_, err := l.get(context.Background(), fmt.Sprintf("%s%d", source, from+i), source)
			out <- err
		}()
		synctest.Wait() // in order
	}
	return out
}

// One lookup runs, a full line refuses the network that fills it, another network still gets in and has its turn at
// once, and what it displaces is the flood's.
func TestLookupsShareTheRoomByNetwork(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g := &gate{open: make(chan struct{})}
		l := newLookups(1, 4, g.run)
		flood := ask(l, "flood", 0, 10)
		if len(g.started) != 1 || len(flood) != 5 {
			t.Fatalf("%d ran at once and %d were refused, want 1 and 5", len(g.started), len(flood))
		}
		for range 5 {
			if err := <-flood; !errors.Is(err, errBusy) {
				t.Fatal(err)
			}
		}
		other := ask(l, "other", 0, 1)
		if len(other) != 0 || len(flood) != 1 {
			t.Fatalf("the other network: %d refused, %d of the flood displaced, want 0 and 1", len(other), len(flood))
		}
		for range 5 {
			g.open <- struct{}{}
			synctest.Wait()
		}
		if want := []string{"flood0", "flood1", "other0", "flood2", "flood3"}; !slices.Equal(g.started, want) {
			t.Fatalf("ran %v, want %v", g.started, want)
		}
		if err := <-other; err != nil {
			t.Fatal(err)
		}
	})
}

// Callers of one key share the lookup that waits, and never one that has started: it may have read the store before what
// they must see. A caller that gave up costs no lookup.
func TestLookupsAreSharedBeforeTheyStart(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g := &gate{open: make(chan struct{})}
		l := newLookups(1, 0, g.run)
		done := make(chan error, 101)
		get := func(ctx context.Context, key string) {
			_, err := l.get(ctx, key, key)
			done <- err
		}
		go get(context.Background(), "a")
		synctest.Wait()
		for range 100 {
			go get(context.Background(), "a")
		}
		ctx, cancel := context.WithCancel(context.Background())
		gone := make(chan error, 1)
		go func() { _, err := l.get(ctx, "b", "b"); gone <- err }()
		synctest.Wait()
		cancel()
		if err := <-gone; !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
		g.open <- struct{}{}
		synctest.Wait()
		if len(done) != 1 {
			t.Fatalf("%d callers got the answer of a lookup that had started before them", len(done)-1)
		}
		g.open <- struct{}{}
		synctest.Wait()
		if len(done) != 101 || !slices.Equal(g.started, []string{"a", "a"}) {
			t.Fatalf("%d answers from lookups of %v", len(done), g.started)
		}
	})
}

// A store that doesn't answer holds its place for lookupTime and no longer.
func TestLookupHasATime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g := &gate{open: make(chan struct{})}
		l := newLookups(1, 4, g.run)
		from := time.Now()
		if err := <-ask(l, "a", 0, 1); !errors.Is(err, context.DeadlineExceeded) || time.Since(from) != lookupTime {
			t.Fatalf("%v after %v", err, time.Since(from))
		}
		ask(l, "a", 1, 1)
		if len(g.started) != 2 {
			t.Fatal("the place wasn't given back")
		}
		g.open <- struct{}{}
	})
}
