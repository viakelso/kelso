// Package storetest helps tests that open stores.
package storetest

import (
	"context"
	"path/filepath"
	"testing"

	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/pkg/keywrap"
)

// Limits returns the pool's account limits for a pool's store, beside its file, and nil for an ordinary one.
func Limits(t testing.TB, st *store.Store, kw keywrap.KeyWrapper) *store.Limits {
	t.Helper()
	if !st.Managed() {
		return nil
	}
	l, err := store.OpenLimits(context.Background(), store.LimitsOptions{Path: filepath.Join(filepath.Dir(st.Path()), "limits.db"),
		KeyWrapper: kw})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	return l
}
