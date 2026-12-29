package envelope

import (
	"bytes"
	"context"
	"path/filepath"
	"testing"
	"time"

	"viakelso.com/kelso/pkg/keywrap"
	"viakelso.com/kelso/pkg/keywrap/localfile"
	"viakelso.com/kelso/pkg/keywrap/rootkey"
)

// TestCacheDropsExpiredKeys: an unwrapped workspace key leaves the cache once CacheTTL has passed, even when nothing
// asks for that key again (a key rewrapped under a new root version never would), and callers never hold the
// cache's own bytes, so zeroing an evicted entry can't change a key in use.
func TestCacheDropsExpiredKeys(t *testing.T) {
	ctx := context.Background()
	p := filepath.Join(t.TempDir(), "keyring.json")
	if err := localfile.Create(p); err != nil {
		t.Fatal(err)
	}
	kr, err := localfile.New(p)
	if err != nil {
		t.Fatal(err)
	}
	root := rootkey.FromKeyring(kr)
	if _, err := root.Rotate(ctx); err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0)
	w := New(root, NewMemory(), WithClock(func() time.Time { return now }))
	const a, b = keywrap.WorkspaceID("wsp_aaaaaaaaaaaaaaaaaaaaaaaaaa"), keywrap.WorkspaceID("wsp_bbbbbbbbbbbbbbbbbbbbbbbbbb")
	ra, err := w.Rotate(ctx, a, keywrap.PurposeMAC)
	if err != nil {
		t.Fatal(err)
	}
	rb, err := w.Rotate(ctx, b, keywrap.PurposeMAC)
	if err != nil {
		t.Fatal(err)
	}
	s1, err := w.secret(ctx, ra, AlgHMAC)
	if err != nil {
		t.Fatal(err)
	}
	keep := bytes.Clone(s1)
	clear(s1) // a caller scribbling on its copy doesn't reach the cache
	s2, err := w.secret(ctx, ra, AlgHMAC)
	if err != nil || !bytes.Equal(s2, keep) {
		t.Fatalf("the cached key changed through a caller's copy: %v", err)
	}
	if n := w.cachedKeys(); n != 1 {
		t.Fatalf("cache holds %d keys; want 1", n)
	}
	now = now.Add(CacheTTL)
	if _, err := w.secret(ctx, rb, AlgHMAC); err != nil {
		t.Fatal(err)
	}
	if n := w.cachedKeys(); n != 1 {
		t.Fatalf("cache holds %d keys after CacheTTL; want only the one just unwrapped", n)
	}
	if !bytes.Equal(s2, keep) {
		t.Fatal("evicting the entry zeroed a key a caller holds")
	}
}
