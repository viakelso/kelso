package store

import (
	"context"
	"errors"
	"slices"
	"testing"
	"testing/synctest"
)

// A connection that comes back goes to the workspace that holds the fewest, not to the longest line; a workspace alone
// may hold them all; and a caller that gives up leaves its place without taking a connection with it.
func TestConnectionsGoToTheWorkspaceWithTheFewest(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := context.Background()
		tu := newTurns(3)
		for range 3 {
			if err := tu.take(ctx, "busy"); err != nil {
				t.Fatal(err)
			}
		}
		var got []string
		wait := func(ctx context.Context, wsp string) {
			go func() {
				if tu.take(ctx, wsp) == nil {
					got = append(got, wsp)
				}
			}()
			synctest.Wait()
		}
		for range 20 {
			wait(ctx, "busy")
		}
		gone, cancel := context.WithCancel(ctx)
		wait(gone, "gone")
		wait(ctx, "a")
		wait(ctx, "b")
		wait(ctx, "a")
		cancel()
		synctest.Wait()
		for range 3 {
			tu.give("busy")
			synctest.Wait()
		}
		// busy holds 2, 1 and then none while the others get their first; a has one by then.
		if want := []string{"a", "b", "busy"}; !slices.Equal(got, want) {
			t.Fatalf("order %v, want %v", got, want)
		}
		for _, wsp := range []string{"a", "b", "busy"} {
			tu.give(wsp)
			synctest.Wait()
		}
		if len(got) != 6 || !slices.Contains(got[3:], "a") {
			t.Fatalf("second round %v", got)
		}
		for range 21 - 4 {
			tu.give("busy")
			synctest.Wait()
		}
		tu.give("a")
		for range 2 {
			tu.give("busy")
		}
		if tu.free != 3 || len(tu.held)+len(tu.lines)+len(tu.order) != 0 {
			t.Fatalf("left behind: %+v", tu)
		}
	})
}

// Workspaces that hold the same get a connection in turns, not one line after the other.
func TestEqualWorkspacesTakeTurns(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := context.Background()
		tu := newTurns(1)
		if err := tu.take(ctx, "first"); err != nil {
			t.Fatal(err)
		}
		got := make(chan string, 8)
		for _, wsp := range []string{"a", "a", "a", "a", "b", "b", "b", "b"} {
			go func() {
				if tu.take(ctx, wsp) == nil {
					got <- wsp
				}
			}()
			synctest.Wait()
		}
		order, last := "", "first"
		for range 8 {
			tu.give(last)
			last = <-got
			order += last
		}
		if order != "abababab" {
			t.Fatalf("order %s", order)
		}
	})
}

// A turn that comes in the moment its caller gives up isn't lost.
func TestATurnNobodyTakesGoesBack(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tu := newTurns(1)
		if err := tu.take(context.Background(), "a"); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error)
		go func() { done <- tu.take(ctx, "b") }()
		synctest.Wait()
		// The caller gives up first, but can't leave the line before the turn comes: that needs the lock.
		tu.mu.Lock()
		cancel()
		tu.giveLocked("a")
		tu.mu.Unlock()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
		if tu.free != 1 || len(tu.held)+len(tu.lines)+len(tu.order) != 0 {
			t.Fatalf("left behind: %+v", tu)
		}
	})
}
