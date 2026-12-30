//go:build race || kelso_e2e

package store_test

import (
	"context"
	"strings"
	"testing"

	"viakelso.com/kelso/gateway/internal/store"
)

// In test builds a transaction opened while the goroutine holds one panics, naming both places, even when the pool has
// room for it; afterwards the goroutine can open transactions again.
func TestNestedTransactionPanicsInTestBuilds(t *testing.T) {
	ctx := context.Background()
	_, s := open(t, 4)
	wsp := newWorkspace()
	nop := func(*store.Queries) error { return nil }
	got := func() (msg string) {
		defer func() { msg, _ = recover().(string) }()
		_ = s.WithWorkspace(ctx, wsp, func(*store.Queries) error { return s.WithWorkspace(ctx, wsp, nop) })
		return ""
	}()
	if !strings.Contains(got, "store.Join") || strings.Count(got, "TestNestedTransactionPanicsInTestBuilds") < 2 {
		t.Fatalf("panic: %q", got)
	}
	if err := s.WithWorkspace(ctx, wsp, nop); err != nil {
		t.Fatal(err)
	}
}
