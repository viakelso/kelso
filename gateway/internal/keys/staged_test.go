package keys_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/keys"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/keywrap"
)

func verify(t *testing.T, k keys.Key, msg, sig []byte) {
	t.Helper()
	if !ed25519.Verify(k.PublicKey.(ed25519.PublicKey), msg, sig) {
		t.Fatalf("signature by v%d doesn't verify", k.Version)
	}
}

// Grant keys (06 Gateway keys): the keyset announcing a new key is signed by the previous key, and no grant is
// signed with the new key before the keyset that carries it exists.
func TestStagedGrantRotation(t *testing.T) {
	ctx := context.Background()
	e := setup(t)
	p := keywrap.PurposeGrantSign
	if _, err := e.m.Activate(ctx, e.wsp, p); !errors.Is(err, keys.ErrNotStaged) {
		t.Fatalf("activate without stage: %v", err)
	}
	next, err := e.m.Stage(ctx, e.wsp, p)
	if err != nil || next.Status != keys.StatusNext || next.Version != 2 {
		t.Fatalf("stage: %+v %v", next, err)
	}
	if _, err := e.m.Stage(ctx, e.wsp, p); !errors.Is(err, keys.ErrStaged) {
		t.Fatalf("second stage: %v", err)
	}
	// Published, but grants still use v1; the keyset carrying v2 is signed by v1.
	vs, _ := e.m.Verifiers(ctx, e.wsp, p)
	if len(vs) != 2 || vs[0].Version != 2 || vs[1].Version != 1 {
		t.Fatalf("verifiers while staged: %+v", vs)
	}
	keyset := []byte("keyset{v1,v2}")
	sig, signer, err := e.m.Sign(ctx, e.wsp, p, keyset)
	if err != nil || signer.Version != 1 {
		t.Fatalf("keyset signed by %+v %v", signer, err)
	}
	verify(t, signer, keyset, sig)

	cur, err := e.m.Activate(ctx, e.wsp, p)
	if err != nil || cur.Version != 2 || cur.Status != keys.StatusActive || !cur.NotBefore.Equal(e.clock.Now()) {
		t.Fatalf("activate: %+v %v", cur, err)
	}
	if _, signer, _ := e.m.Sign(ctx, e.wsp, p, keyset); signer.Version != 2 {
		t.Fatalf("after activate, signed by v%d", signer.Version)
	}
	// The previous key still vouches for transition documents during its overlap, then not.
	if sig, k, err := e.m.SignWith(ctx, e.wsp, p, 1, keyset); err != nil {
		t.Fatalf("previous key in overlap: %v", err)
	} else {
		verify(t, k, keyset, sig)
	}
	e.clock.Advance(7*24*time.Hour + time.Second)
	if _, _, err := e.m.SignWith(ctx, e.wsp, p, 1, keyset); !errors.Is(err, keys.ErrNotSigner) {
		t.Fatalf("previous key after overlap: %v", err)
	}
	for _, v := range []uint32{0, 3, 1 << 31} {
		if _, _, err := e.m.SignWith(ctx, e.wsp, p, v, keyset); !errors.Is(err, keys.ErrNotSigner) {
			t.Fatalf("version %d: %v", v, err)
		}
	}
}

// Log keys (11 Rotation): the checkpoint announcing the new key is signed by both keys; old checkpoints keep
// verifying.
func TestStagedLogRotationDualSigned(t *testing.T) {
	ctx := context.Background()
	e := setup(t)
	p := keywrap.PurposeLogSign
	next, err := e.m.Stage(ctx, e.wsp, p)
	if err != nil {
		t.Fatal(err)
	}
	cp := []byte("kelso.test/log\n42\nroot\n")
	s1, k1, err := e.m.Sign(ctx, e.wsp, p, cp)
	if err != nil {
		t.Fatal(err)
	}
	s2, k2, err := e.m.SignWith(ctx, e.wsp, p, next.Version, cp)
	if err != nil || k1.Version != 1 || k2.Version != 2 {
		t.Fatalf("dual sign: v%d v%d %v", k1.Version, k2.Version, err)
	}
	verify(t, k1, cp, s1)
	verify(t, k2, cp, s2)
	act, err := e.m.Activate(ctx, e.wsp, p)
	if err != nil {
		t.Fatal(err)
	}
	// The previous log key retires at the checkpoint both keys signed (ADR-0047, Overlap[log-sign] = 0): it gets a
	// retire_after of now, is no longer published, and signs nothing more, not even a transition. Old checkpoints
	// verify against the audit pins, whose window for it closed at that checkpoint, not against these records.
	all, _ := e.m.Keys(ctx, e.wsp, p)
	if all[0].Status != keys.StatusRetiring || all[0].RetireAfter == nil || !all[0].RetireAfter.Equal(e.clock.Now()) {
		t.Fatalf("the previous log key: %+v", all[0])
	}
	if vs, _ := e.m.Verifiers(ctx, e.wsp, p); len(vs) != 1 || vs[0].Version != act.Version {
		t.Fatalf("verifiers after activation: %+v", vs)
	}
	if _, _, err := e.m.SignWith(ctx, e.wsp, p, 1, cp); !errors.Is(err, keys.ErrNotSigner) {
		t.Fatalf("the retired log key signed: %v", err)
	}
	if gone, err := e.m.ExpireRetired(ctx, e.wsp); err != nil || len(gone) != 1 || gone[0].Version != 1 {
		t.Fatalf("the sweep after activation: %+v %v", gone, err)
	}
	if _, err := e.m.RotateSigning(ctx, e.wsp, p, keys.RotateSigningOptions{Overlap: time.Hour}); !errors.Is(err, keys.ErrNoOverlap) {
		t.Fatalf("an overlap for log-sign: %v; want ErrNoOverlap", err)
	}
}

// A staged key can be cancelled; it never wraps, and Rotate activates an existing staged key.
func TestStagedCancelAndRotate(t *testing.T) {
	ctx := context.Background()
	e := setup(t)
	p := keywrap.PurposeData
	if _, err := e.m.Stage(ctx, e.wsp, p); err != nil {
		t.Fatal(err)
	}
	_, w, err := e.m.NewDEK(ctx, e.wsp, []byte("aad"))
	if ref, _ := keys.ParseRef(w.KeyRef); err != nil || ref.Version != 1 {
		t.Fatalf("staged key wrapped: %+v %v", ref, err)
	}
	if err := e.m.DisableVersion(ctx, e.wsp, p, 2); err != nil {
		t.Fatalf("cancel staged: %v", err)
	}
	k, err := e.m.Rotate(ctx, e.wsp, p)
	if err != nil || k.Version != 3 {
		t.Fatalf("rotate after cancel: %+v %v", k, err)
	}
	if _, err := e.m.Stage(ctx, e.wsp, p); err != nil {
		t.Fatal(err)
	}
	if k, err := e.m.Rotate(ctx, e.wsp, p); err != nil || k.Version != 4 {
		t.Fatalf("rotate with a staged key: %+v %v", k, err)
	}
}

// staleBackend returns an old version from Rotate: the records must refuse it, not go backwards.
type staleBackend struct {
	*fakes.KeyWrapper
	stale    atomic.Bool
	disables atomic.Int32
}

func (b *staleBackend) Rotate(ctx context.Context, t keywrap.WorkspaceID, p keywrap.Purpose) (keywrap.KeyRef, error) {
	if b.stale.Load() {
		return b.Current(ctx, t, p)
	}
	return b.KeyWrapper.Rotate(ctx, t, p)
}

func (b *staleBackend) Disable(ctx context.Context, t keywrap.WorkspaceID) error {
	b.disables.Add(1)
	return b.KeyWrapper.Disable(ctx, t)
}

// The records decide: a backend version that no record names (a rotation whose transaction failed) is skipped, and a
// backend that hands back a version at or below the recorded ones is refused.
func TestBackendVersionsAreCheckedAgainstRecords(t *testing.T) {
	ctx := context.Background()
	e := setup(t)
	b := &staleBackend{KeyWrapper: e.kw}
	m := keys.New(e.st, b, keys.WithClock(e.clock.Now))
	p := keywrap.PurposeTokenSign

	// Rotated in the backend without a record (as if the transaction failed): v2 is orphaned, records still say v1.
	if _, err := e.kw.Rotate(ctx, keywrap.WorkspaceID(e.wsp), p); err != nil {
		t.Fatal(err)
	}
	if k, err := m.Current(ctx, e.wsp, p); err != nil || k.Version != 1 {
		t.Fatalf("current after orphan rotation: %+v %v", k, err)
	}
	if k, err := m.Stage(ctx, e.wsp, p); err != nil || k.Version != 3 {
		t.Fatalf("stage past the orphan: %+v %v", k, err)
	}
	if _, err := m.Activate(ctx, e.wsp, p); err != nil {
		t.Fatal(err)
	}
	b.stale.Store(true)
	if _, err := m.Stage(ctx, e.wsp, p); !errors.Is(err, keys.ErrBackend) {
		t.Fatalf("stale backend version: %v", err)
	}
	if ks, _ := m.Keys(ctx, e.wsp, p); len(ks) != 2 {
		t.Fatalf("records after refused stage: %d", len(ks))
	}

	// Malformed workspace ids never reach the backend.
	for _, wsp := range []ids.WorkspaceID{"", "wsp_", "usr_aaaaaaaaaaaaaaaaaaaaaaaaaa"} {
		if err := m.Shred(ctx, wsp); !errors.Is(err, store.ErrBadWorkspace) {
			t.Errorf("shred %q: %v", wsp, err)
		}
		if _, err := m.Stage(ctx, wsp, p); !errors.Is(err, store.ErrBadWorkspace) {
			t.Errorf("stage %q: %v", wsp, err)
		}
	}
	if n := b.disables.Load(); n != 0 {
		t.Fatalf("backend Disable called %d times for malformed workspaces", n)
	}
}

// Disabling a data key stops every replica at once, cached DEKs included, also while opens race the disable.
func TestDisableStopsCachedDEKsOnEveryReplica(t *testing.T) {
	ctx := context.Background()
	e := setup(t)
	replica := keys.New(e.st, e.kw, keys.WithClock(e.clock.Now)) // its own cache, never purged by e.m
	aad := []byte("row")
	dek, w, err := e.m.NewDEK(ctx, e.wsp, aad)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range []*keys.Manager{e.m, replica} {
		got, err := m.OpenDEK(ctx, e.wsp, w, aad)
		if err != nil || !bytes.Equal(got, dek) {
			t.Fatalf("open: %v", err)
		}
	}
	if _, err := e.m.Rotate(ctx, e.wsp, keywrap.PurposeData); err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	stop := make(chan struct{})
	for _, m := range []*keys.Manager{e.m, replica} {
		wg.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
					_, _ = m.OpenDEK(ctx, e.wsp, w, aad)
				}
			}
		})
	}
	time.Sleep(20 * time.Millisecond)
	if err := e.m.DisableVersion(ctx, e.wsp, keywrap.PurposeData, 1); err != nil {
		t.Fatal(err)
	}
	for _, m := range []*keys.Manager{e.m, replica} {
		if _, err := m.OpenDEK(ctx, e.wsp, w, aad); !errors.Is(err, keys.ErrKeyUnusable) {
			t.Errorf("open after disable: %v", err)
		}
	}
	close(stop)
	wg.Wait()
	for _, m := range []*keys.Manager{e.m, replica} {
		if _, err := m.OpenDEK(ctx, e.wsp, w, aad); !errors.Is(err, keys.ErrKeyUnusable) {
			t.Errorf("open after the race: %v", err)
		}
	}
}
