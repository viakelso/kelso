//go:build unix

package localfile_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"viakelso.com/kelso/pkg/keywrap"
	"viakelso.com/kelso/pkg/keywrap/localfile"
)

// Retire removes exactly the versions named, in one crash-safe change, and refuses the current version or a missing
// one without removing anything.
func TestRetire(t *testing.T) {
	k, p := newRing(t)
	r1, _ := k.Rotate(ctx, keywrap.WorkspaceDeployment, keywrap.PurposeRoot)
	r2, _ := k.Rotate(ctx, keywrap.WorkspaceDeployment, keywrap.PurposeRoot)
	r3, _ := k.Rotate(ctx, keywrap.WorkspaceDeployment, keywrap.PurposeRoot)
	id, _ := k.Rotate(ctx, keywrap.WorkspaceDeployment, keywrap.PurposeGatewayIdentity)
	before, _ := os.ReadFile(p)
	for name, vs := range map[string][]uint32{"current": {r1.Version, r3.Version}, "missing": {r1.Version, 9}} {
		if err := k.Retire(ctx, keywrap.WorkspaceDeployment, keywrap.PurposeRoot, vs); err == nil {
			t.Fatalf("%s: retired", name)
		}
		if after, _ := os.ReadFile(p); !bytes.Equal(before, after) {
			t.Fatalf("%s: keyring changed", name)
		}
	}
	localfile.SetBeforeRename(k, func() error { return errors.New("power cut") })
	if err := k.Retire(ctx, keywrap.WorkspaceDeployment, keywrap.PurposeRoot, []uint32{r1.Version}); err == nil {
		t.Fatal("retire ignored the crash")
	}
	if after, _ := os.ReadFile(p); !bytes.Equal(before, after) {
		t.Fatal("keyring changed")
	}
	localfile.SetBeforeRename(k, nil)
	if err := k.Retire(ctx, keywrap.WorkspaceDeployment, keywrap.PurposeRoot, []uint32{r1.Version}); err != nil {
		t.Fatal(err)
	}
	h := k.History(keywrap.WorkspaceDeployment, keywrap.PurposeRoot)
	if len(h) != 2 || h[0].Ref != r2 || h[1].Ref != r3 || h[0].Created.IsZero() || h[1].Created.Before(h[0].Created) {
		t.Fatalf("left %+v", h)
	}
	if _, err := k.Unwrap(ctx, keywrap.WrappedKey{Ref: r1, Ciphertext: make([]byte, 60)}, nil); !errors.Is(err, keywrap.ErrNotFound) {
		t.Fatalf("retired version: %v", err)
	}
	if v := k.Versions(keywrap.WorkspaceDeployment, keywrap.PurposeGatewayIdentity); len(v) != 1 || v[0] != id {
		t.Fatal("retire touched another purpose")
	}
	// What was written is what another process reads.
	again, err := localfile.New(p)
	if err != nil {
		t.Fatal(err)
	}
	if h := again.History(keywrap.WorkspaceDeployment, keywrap.PurposeRoot); len(h) != 2 || h[0].Ref != r2 {
		t.Fatalf("reopened: %+v", h)
	}
}

// Two offline writers of one keyring: without the lock, each reads the same file and the second write drops the
// first one's new version. With it, the second waits, then reads the first one's change and keeps it.
func TestLockKeepsConcurrentWriters(t *testing.T) {
	_, p := newRing(t)
	// Without the lock: a lost version.
	a, _ := localfile.New(p)
	b, _ := localfile.New(p)
	if _, err := a.Rotate(ctx, keywrap.WorkspaceDeployment, keywrap.PurposeRoot); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Rotate(ctx, keywrap.WorkspaceDeployment, keywrap.PurposeGatewayIdentity); err != nil {
		t.Fatal(err)
	}
	if c, _ := localfile.New(p); len(c.Versions(keywrap.WorkspaceDeployment, keywrap.PurposeRoot)) != 0 {
		t.Fatal("expected the unlocked writers to lose the root version (the test's premise)")
	}

	// With it.
	unlockA, err := localfile.Lock(ctx, p, nil)
	if err != nil {
		t.Fatal(err)
	}
	a, _ = localfile.New(p)
	waited := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		unlockB, err := localfile.Lock(ctx, p, func() { close(waited) })
		if err != nil {
			done <- err
			return
		}
		defer unlockB()
		b, err := localfile.New(p)
		if err == nil {
			_, err = b.Rotate(ctx, keywrap.WorkspaceDeployment, keywrap.PurposeGatewayIdentity)
		}
		done <- err
	}()
	select {
	case <-waited:
	case <-time.After(10 * time.Second):
		t.Fatal("the second writer didn't wait")
	}
	ra, err := a.Rotate(ctx, keywrap.WorkspaceDeployment, keywrap.PurposeRoot)
	if err != nil {
		t.Fatal(err)
	}
	unlockA()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	c, err := localfile.New(p)
	if err != nil {
		t.Fatal(err)
	}
	if v := c.Versions(keywrap.WorkspaceDeployment, keywrap.PurposeRoot); len(v) != 1 || v[0] != ra {
		t.Fatalf("the first writer's root version is lost: %+v", v)
	}
	if v := c.Versions(keywrap.WorkspaceDeployment, keywrap.PurposeGatewayIdentity); len(v) != 2 {
		t.Fatalf("identity versions %+v", v)
	}
	if m := mode(t, localfile.LockPath(p)); m != 0o600 {
		t.Fatalf("lock file mode %o", m)
	}
}

// A writer that can't get the lock gives up when its context ends.
func TestLockHonoursContext(t *testing.T) {
	_, p := newRing(t)
	unlock, err := localfile.Lock(ctx, p, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	c, cancel := context.WithTimeout(ctx, 200*time.Millisecond)
	defer cancel()
	if _, err := localfile.Lock(c, p, nil); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("lock while held: %v", err)
	}
}
