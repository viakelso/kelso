package store_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/pkg/grant/dcbor"
	"viakelso.com/kelso/pkg/keywrap"
	"viakelso.com/kelso/pkg/keywrap/localfile"
)

var errKeys = errors.New("key backend away")

// faultyKeys is a keyring that fails at one point of a key change, before or after the step took effect, as a crash
// there would leave it.
type faultyKeys struct {
	*localfile.Keyring
	rotate, wrap, destroy, afterRotate, afterDestroy bool
	made                                             func() // called when there is a new key
}

func (f *faultyKeys) Rotate(ctx context.Context, w keywrap.WorkspaceID, p keywrap.Purpose) (keywrap.KeyRef, error) {
	if f.rotate {
		return keywrap.KeyRef{}, errKeys
	}
	ref, err := f.Keyring.Rotate(ctx, w, p)
	if f.made != nil {
		f.made()
	}
	if f.afterRotate {
		return keywrap.KeyRef{}, errKeys
	}
	return ref, err
}

func (f *faultyKeys) Wrap(ctx context.Context, ref keywrap.KeyRef, dek, aad []byte) (keywrap.WrappedKey, error) {
	if f.wrap {
		return keywrap.WrappedKey{}, errKeys
	}
	return f.Keyring.Wrap(ctx, ref, dek, aad)
}

func (f *faultyKeys) DestroyOthers(ctx context.Context, keep keywrap.KeyRef) error {
	if f.destroy {
		return errKeys
	}
	if err := f.Keyring.DestroyOthers(ctx, keep); err != nil || !f.afterDestroy {
		return err
	}
	return errKeys
}

func openManaged(t *testing.T, dir string, kw keywrap.KeyWrapper) (*store.Store, error) {
	t.Helper()
	s, err := store.Open(context.Background(), store.Options{Path: filepath.Join(dir, "state.db"), KeyWrapper: kw,
		Workspace: workspace, BrokerGroup: group, Managed: true})
	if err != nil {
		return s, err
	}
	t.Cleanup(func() { _ = s.Close() })
	return s, s.Update(func(tx *store.Tx) error { return errors.Join(tx.PutRecord(record(con1)), tx.PutRecord(record(con2))) })
}

func managed(t *testing.T) (*store.Store, *faultyKeys, string) {
	t.Helper()
	dir := t.TempDir()
	kw := &faultyKeys{Keyring: keyring(t, dir)}
	s, err := openManaged(t, dir, kw)
	if err != nil {
		t.Fatal(err)
	}
	return s, kw, dir
}

func copyFile(t *testing.T, from, to string) {
	t.Helper()
	b, err := os.ReadFile(from)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(to, b, 0o600); err != nil { // #nosec G703 -- a test temp dir
		t.Fatal(err)
	}
}

func generation(t *testing.T, s *store.Store) uint64 {
	t.Helper()
	n, err := s.NewGeneration()
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// signIn stores a credential of sign-in n over whatever the slot holds.
func signIn(s *store.Store, con string, n uint64, secret string) error {
	var have uint32
	if err := s.View(func(tx *store.Tx) error {
		m, _, err := tx.CredentialMeta(con, "default")
		have = m.Version
		return err
	}); err != nil {
		return err
	}
	_, err := s.CommitRotated(context.Background(), store.Credential{Connection: con, Slot: "default", Kind: store.KindOAuth2,
		Secret: store.NewSecret([]byte(secret)), Generation: n}, have)
	return err
}

func destroy(s *store.Store, con string, upTo uint64) error {
	var order uint64
	err := s.Update(func(tx *store.Tx) error {
		var err error
		order, err = tx.RetireUpTo(con, "default", upTo)
		return err
	})
	if err != nil {
		return err
	}
	return s.ReplaceKey(context.Background(), order)
}

func opens(t *testing.T, s *store.Store, con, secret string) {
	t.Helper()
	c, err := s.Credential(context.Background(), con, "default")
	if err != nil || string(c.SecretUnsent()) != secret {
		t.Fatalf("%s: %v, want its credential", con, err)
	}
}

func gone(t *testing.T, s *store.Store, con string) {
	t.Helper()
	if _, err := s.Credential(context.Background(), con, "default"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("%s: %v, want no credential", con, err)
	}
}

// oldCopyOpensNothing: a copy of the file from before a destruction doesn't open the credential with the keys kept now.
func oldCopyOpensNothing(t *testing.T, old, dir, con string) {
	t.Helper()
	at := t.TempDir()
	copyFile(t, old, filepath.Join(at, "state.db"))
	copyFile(t, filepath.Join(dir, "keyring"), filepath.Join(at, "keyring"))
	store.ForgetOpen()
	s, err := openManaged(t, at, keyring(t, at))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Credential(context.Background(), con, "default"); err == nil {
		t.Fatal("a kept key opens the destroyed credential in an old copy of the file")
	}
}

func TestDestroyLeavesNoKeyAndNoOtherCredentialTouched(t *testing.T) {
	s, _, dir := managed(t)
	leaving, staying := canary.GitHubPAT("leaving"), canary.GitHubPAT("staying")
	n1, n2 := generation(t, s), generation(t, s)
	if err := errors.Join(signIn(s, con1, n1, leaving), signIn(s, con2, n2, staying)); err != nil {
		t.Fatal(err)
	}
	old := filepath.Join(t.TempDir(), "old.db")
	copyFile(t, s.Path(), old)
	if err := destroy(s, con1, n1); err != nil {
		t.Fatal(err)
	}
	gone(t, s, con1)
	opens(t, s, con2, staying)
	oldCopyOpensNothing(t, old, dir, con1)
	if n := len(keyring(t, dir).Versions(s.KeySpace(), keywrap.PurposeCredential)); n != 1 {
		t.Fatalf("%d store keys are kept, want 1", n)
	}
}

// A retired sign-in never comes back, whatever arrives late, twice or in another order.
func TestRetiredGenerationNeverComesBack(t *testing.T) {
	s, _, dir := managed(t)
	n1, n2, n3 := generation(t, s), generation(t, s), generation(t, s)
	if n1 >= n2 || n2 >= n3 {
		t.Fatalf("generations %d %d %d don't grow", n1, n2, n3)
	}
	// The order overtakes the sign-in it is about.
	if err := destroy(s, con1, n2); err != nil {
		t.Fatal(err)
	}
	for _, n := range []uint64{n1, n2} {
		if err := signIn(s, con1, n, "late"); !errors.Is(err, store.ErrRetired) {
			t.Fatalf("sign-in %d after its destruction: %v", n, err)
		}
	}
	gone(t, s, con1)
	if err := signIn(s, con1, n3, "new"); err != nil {
		t.Fatal(err)
	}
	// An older order that arrives late, and the same one again, leave the newer sign-in alone.
	for _, n := range []uint64{n1, n2, n2} {
		if err := destroy(s, con1, n); err != nil {
			t.Fatal(err)
		}
		opens(t, s, con1, "new")
	}
	if err := destroy(s, con1, n3); err != nil {
		t.Fatal(err)
	}
	for range 2 { // nothing left: the same answer
		if err := destroy(s, con1, n3); err != nil {
			t.Fatal(err)
		}
	}
	// The record outlives a new store key and a restart, and numbers aren't given twice.
	_ = s.Close()
	s, err := openManaged(t, dir, keyring(t, dir))
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []uint64{n1, n2, n3} {
		if err := signIn(s, con1, n, "late"); !errors.Is(err, store.ErrRetired) {
			t.Fatalf("sign-in %d after a restart: %v", n, err)
		}
	}
	if n := generation(t, s); n <= n3 {
		t.Fatalf("generation %d again after %d", n, n3)
	}
}

func TestReplacedAndDeletedGenerationsAreRetired(t *testing.T) {
	s, _, _ := managed(t)
	n1, n2 := generation(t, s), generation(t, s)
	if err := errors.Join(signIn(s, con1, n1, "first"), signIn(s, con1, n2, "second")); err != nil {
		t.Fatal(err)
	}
	if err := signIn(s, con1, n1, "first again"); !errors.Is(err, store.ErrRetired) {
		t.Fatalf("a replaced sign-in: %v", err)
	}
	opens(t, s, con1, "second")
	if err := s.Update(func(tx *store.Tx) error { _, err := tx.DeleteCredential(con1, "default"); return err }); err != nil {
		t.Fatal(err)
	}
	if err := signIn(s, con1, n2, "deleted"); !errors.Is(err, store.ErrRetired) {
		t.Fatalf("a deleted sign-in: %v", err)
	}
	if err := signIn(s, con1, n2+1, "never given"); !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("a number the store never gave: %v", err)
	}
	if err := signIn(s, con1, 0, "no number"); !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("a credential without a number: %v", err)
	}
}

// Changing or emptying a slot destroys what it held, as an order does: the next key change must not be skipped because no
// order asked for it.
func TestReplacedAndDeletedCredentialsLeaveNoKey(t *testing.T) {
	for name, change := range map[string]func(*store.Store, uint64) error{
		"replaced": func(s *store.Store, n uint64) error { return signIn(s, con1, n, "second") },
		"deleted": func(s *store.Store, _ uint64) error {
			return s.Update(func(tx *store.Tx) error { _, err := tx.DeleteCredential(con1, "default"); return err })
		},
	} {
		t.Run(name, func(t *testing.T) {
			s, _, dir := managed(t)
			n1, n2 := generation(t, s), generation(t, s)
			if err := signIn(s, con1, n1, "first"); err != nil {
				t.Fatal(err)
			}
			old := filepath.Join(t.TempDir(), "old.db")
			copyFile(t, s.Path(), old)
			if err := errors.Join(change(s, n2), s.DestroyRetired(context.Background())); err != nil {
				t.Fatal(err)
			}
			oldCopyOpensNothing(t, old, dir, con1)
		})
	}
}

// A renewal keeps its sign-in's number, and one that ends after the destruction is thrown away.
func TestLateRenewalIsThrownAway(t *testing.T) {
	ctx := context.Background()
	s, _, _ := managed(t)
	n := generation(t, s)
	if err := signIn(s, con1, n, "token"); err != nil {
		t.Fatal(err)
	}
	cur, err := s.Credential(ctx, con1, "default")
	if err != nil {
		t.Fatal(err)
	}
	next := cur
	next.Secret = store.NewSecret([]byte("renewed"))
	if cur, err = s.CommitRenewed(ctx, next, cur.Version, cur.Fingerprint); err != nil || cur.Generation != n {
		t.Fatalf("renewal: generation %d, %v", cur.Generation, err)
	}
	if err := destroy(s, con1, n); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CommitRenewed(ctx, next, cur.Version, cur.Fingerprint); !errors.Is(err, store.ErrVersionConflict) {
		t.Fatalf("a renewal after the destruction: %v", err)
	}
	next.Generation = n
	if _, err := s.CommitRotated(ctx, next, 0); !errors.Is(err, store.ErrRetired) {
		t.Fatalf("a renewal into the empty slot: %v", err)
	}
	gone(t, s, con1)
}

// A crash or a failing key backend at each step: the order isn't confirmed, the retirement stands, the other
// credential survives, and the next start or the next order finishes.
func TestDestructionGoesOnAfterACrash(t *testing.T) {
	for name, fault := range map[string]func(*faultyKeys, bool){
		"before the new key":              func(f *faultyKeys, on bool) { f.rotate = on },
		"after the new key":               func(f *faultyKeys, on bool) { f.afterRotate = on },
		"while the others are wrapped":    func(f *faultyKeys, on bool) { f.wrap = on },
		"before the old key is destroyed": func(f *faultyKeys, on bool) { f.destroy = on },
		"after the old key is destroyed":  func(f *faultyKeys, on bool) { f.afterDestroy = on },
	} {
		for _, restart := range []bool{true, false} {
			t.Run(name, func(t *testing.T) {
				s, kw, dir := managed(t)
				n1, n2 := generation(t, s), generation(t, s)
				if err := errors.Join(signIn(s, con1, n1, "leaving"), signIn(s, con2, n2, "staying")); err != nil {
					t.Fatal(err)
				}
				old := filepath.Join(t.TempDir(), "old.db")
				copyFile(t, s.Path(), old)
				fault(kw, true)
				if err := destroy(s, con1, n1); !errors.Is(err, errKeys) {
					t.Fatalf("the order is confirmed although a step failed: %v", err)
				}
				gone(t, s, con1)
				opens(t, s, con2, "staying")
				if err := signIn(s, con1, n1, "late"); err == nil {
					t.Fatal("a retired sign-in came back before the destruction ended")
				}
				if restart { // Open finishes it, without another order
					_ = s.Close()
					var err error
					if s, err = openManaged(t, dir, keyring(t, dir)); err != nil {
						t.Fatal(err)
					}
				} else {
					fault(kw, false)
					if err := destroy(s, con1, n1); err != nil {
						t.Fatal(err)
					}
				}
				gone(t, s, con1)
				opens(t, s, con2, "staying")
				oldCopyOpensNothing(t, old, dir, con1)
				if n := generation(t, s); signIn(s, con1, n, "new") != nil {
					t.Fatal("the slot takes no new sign-in afterwards")
				}
			})
		}
	}
}

// A key backend that is away at the start doesn't keep the store closed: the order is repeated later.
func TestStoreOpensWithADestructionPending(t *testing.T) {
	s, kw, dir := managed(t)
	n1, n2 := generation(t, s), generation(t, s)
	if err := errors.Join(signIn(s, con1, n1, "leaving"), signIn(s, con2, n2, "staying")); err != nil {
		t.Fatal(err)
	}
	kw.destroy = true
	if err := destroy(s, con1, n1); err == nil {
		t.Fatal("confirmed")
	}
	_ = s.Close()
	s, err := openManaged(t, dir, &faultyKeys{Keyring: keyring(t, dir), destroy: true})
	if err != nil {
		t.Fatal(err)
	}
	opens(t, s, con2, "staying")
	gone(t, s, con1)
}

// Backups: an older store, an older keyring and both. The repeated order is carried out again in each.
func TestRepeatedOrderAfterARestore(t *testing.T) {
	for name, files := range map[string][]string{"store": {"state.db"}, "keyring": {"keyring"}, "both": {"state.db", "keyring"}} {
		t.Run(name, func(t *testing.T) {
			s, _, dir := managed(t)
			n1, n2 := generation(t, s), generation(t, s)
			if err := errors.Join(signIn(s, con1, n1, "leaving"), signIn(s, con2, n2, "staying")); err != nil {
				t.Fatal(err)
			}
			backup := t.TempDir()
			copyFile(t, filepath.Join(dir, "state.db"), filepath.Join(backup, "state.db"))
			copyFile(t, filepath.Join(dir, "keyring"), filepath.Join(backup, "keyring"))
			if err := destroy(s, con1, n1); err != nil {
				t.Fatal(err)
			}
			n3 := generation(t, s)
			if err := signIn(s, con1, n3, "newer"); err != nil {
				t.Fatal(err)
			}
			newer := filepath.Join(t.TempDir(), "newer.db")
			copyFile(t, s.Path(), newer)
			if err := destroy(s, con1, n3); err != nil {
				t.Fatal(err)
			}
			_ = s.Close()
			for _, f := range files {
				copyFile(t, filepath.Join(backup, f), filepath.Join(dir, f))
			}
			s, err := openManaged(t, dir, keyring(t, dir))
			if err != nil {
				t.Fatal(err)
			}
			if name != "both" {
				if _, err := s.Credential(context.Background(), con1, "default"); err == nil {
					t.Fatal("restoring one of the two brings the credential back")
				}
			}
			if err := destroy(s, con1, n3); err != nil {
				t.Fatal(err)
			}
			gone(t, s, con1)
			oldCopyOpensNothing(t, filepath.Join(backup, "state.db"), dir, con1)
			oldCopyOpensNothing(t, newer, dir, con1)
			// The restored store had forgotten these numbers: it must neither take them nor give them again.
			if err := signIn(s, con1, n3, "late"); !errors.Is(err, store.ErrRetired) {
				t.Fatalf("a retired sign-in after a restore: %v", err)
			}
			n := generation(t, s)
			if n <= n3 {
				t.Fatalf("generation %d is given again", n)
			}
			if err := signIn(s, con1, n, "new"); err != nil {
				t.Fatal(err)
			}
			opens(t, s, con1, "new")
			if name == "both" {
				opens(t, s, con2, "staying")
			}
		})
	}
}

// A store and a keyring from different backups: the store's key is gone. It must still take sign-ins, or the service would
// give out tokens that nobody keeps. It learns of it when it is opened, or while it is open.
func TestStoreWithoutItsKeyTakesSignIns(t *testing.T) {
	for _, name := range []string{"older store", "older keyring", "keyring exchanged while open"} {
		t.Run(name, func(t *testing.T) {
			s, kw, dir := managed(t)
			db, ring, backup := filepath.Join(dir, "state.db"), filepath.Join(dir, "keyring"), t.TempDir()
			n := generation(t, s)
			if err := signIn(s, con1, n, "first"); err != nil {
				t.Fatal(err)
			}
			copyFile(t, db, filepath.Join(backup, "state.db"))
			copyFile(t, ring, filepath.Join(backup, "keyring"))
			if err := destroy(s, con1, n); err != nil {
				t.Fatal(err)
			}
			switch name {
			case "keyring exchanged while open":
				copyFile(t, filepath.Join(backup, "keyring"), ring)
				kw.Keyring = keyring(t, dir)
			default:
				_ = s.Close()
				if name == "older store" {
					copyFile(t, filepath.Join(backup, "state.db"), db)
				} else {
					copyFile(t, filepath.Join(backup, "keyring"), ring)
				}
				var err error
				if s, err = openManaged(t, dir, keyring(t, dir)); err != nil {
					t.Fatal(err)
				}
			}
			if err := signIn(s, con2, generation(t, s), "new"); err != nil {
				t.Fatalf("sign-in: %v", err)
			}
			opens(t, s, con2, "new")
		})
	}
}

// Stores with one keyring and one workspace, of either kind: a destruction in one must leave the keys of the others.
func TestDestructionStaysInItsStore(t *testing.T) {
	ctx := context.Background()
	ordinary, dir := open(t)
	kw := keyring(t, dir)
	if _, err := ordinary.CommitRotated(ctx, store.Credential{Connection: con1, Slot: "default", Kind: store.KindToken, Secret: store.NewSecret([]byte("own"))}, 0); err != nil {
		t.Fatal(err)
	}
	var pools []*store.Store
	for range 2 {
		s, err := openManaged(t, t.TempDir(), kw)
		if err != nil {
			t.Fatal(err)
		}
		if err := errors.Join(signIn(s, con1, generation(t, s), "leaving"), signIn(s, con2, generation(t, s), "staying")); err != nil {
			t.Fatal(err)
		}
		pools = append(pools, s)
	}
	if err := destroy(pools[0], con1, 1); err != nil {
		t.Fatal(err)
	}
	opens(t, pools[0], con2, "staying")
	opens(t, pools[1], con1, "leaving")
	path := ordinary.Path()
	_ = ordinary.Close()
	ordinary, err := store.Open(ctx, store.Options{Path: path, KeyWrapper: keyring(t, dir), Workspace: workspace, BrokerGroup: group})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ordinary.Close() })
	opens(t, ordinary, con1, "own")
}

// A copy of a store's file has the same keys. Beside the original it isn't opened, and a store that names other keys than
// its own isn't either. Both are refused before any key changes.
func TestStoreRefusesKeysThatArentItsOwn(t *testing.T) {
	s, _, dir := managed(t)
	if err := signIn(s, con1, generation(t, s), "own"); err != nil {
		t.Fatal(err)
	}
	refuses := func(path string, want error) {
		t.Helper()
		before, err := os.ReadFile(filepath.Join(dir, "keyring"))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := openManaged(t, path, keyring(t, dir)); !errors.Is(err, want) {
			t.Fatalf("%v, want %v", err, want)
		}
		if after, err := os.ReadFile(filepath.Join(dir, "keyring")); err != nil || !bytes.Equal(before, after) {
			t.Fatal("a refused store changed the keyring")
		}
	}
	at := t.TempDir()
	copyFile(t, s.Path(), filepath.Join(at, "state.db"))
	refuses(at, store.ErrLocked)
	opens(t, s, con1, "own")

	other, _, _ := managed(t)
	if err := s.Update(func(tx *store.Tx) error { return store.SetKeySpace(tx, other.KeySpace()) }); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	refuses(dir, store.ErrCorrupt)
}

// An ordinary store isn't converted, a pool's isn't opened as an ordinary one, and an ordinary one takes no order.
func TestOrdinaryStoreStaysAsItIs(t *testing.T) {
	ctx := context.Background()
	s, dir := open(t)
	if _, err := s.CommitRotated(ctx, store.Credential{Connection: con1, Slot: "default", Kind: store.KindToken, Secret: store.NewSecret([]byte("own"))}, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := s.NewGeneration(); !errors.Is(err, store.ErrNotManaged) {
		t.Fatalf("a generation in an ordinary store: %v", err)
	}
	if err := destroy(s, con1, 1); !errors.Is(err, store.ErrNotManaged) {
		t.Fatalf("a destruction in an ordinary store: %v", err)
	}
	if err := s.ReplaceKey(ctx, 1); !errors.Is(err, store.ErrNotManaged) {
		t.Fatalf("a key change in an ordinary store: %v", err)
	}
	if _, err := s.CommitRotated(ctx, store.Credential{Connection: con2, Slot: "default", Kind: store.KindToken, Secret: store.NewSecret([]byte("x")), Generation: 1}, 0); !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("a numbered credential in an ordinary store: %v", err)
	}
	opens(t, s, con1, "own")
	_ = s.View(func(tx *store.Tx) error {
		if credentialRowHasGeneration(t, tx.RawCredential(con1, "default")) {
			t.Error("an ordinary row has the new field")
		}
		return nil
	})
	_ = s.Close()
	before, err := os.ReadFile(filepath.Join(dir, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := openManaged(t, dir, keyring(t, dir)); !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("an ordinary store opened as a pool's: %v", err)
	}
	if after, err := os.ReadFile(filepath.Join(dir, "state.db")); err != nil || !bytes.Equal(before, after) {
		t.Fatal("trying to open it as a pool's changed the file")
	}

	m, _, mdir := managed(t)
	_ = m.Close()
	if _, err := store.Open(ctx, store.Options{Path: filepath.Join(mdir, "state.db"), KeyWrapper: keyring(t, mdir),
		Workspace: workspace, BrokerGroup: group}); err == nil {
		t.Fatal("a pool's store opened as an ordinary one")
	}
}

func credentialRowHasGeneration(t *testing.T, raw []byte) bool {
	t.Helper()
	var row map[string]any
	if err := dcbor.Unmarshal(raw, &row); err != nil {
		t.Fatal(err)
	}
	_, ok := row["gen"]
	return ok
}

func TestCredentialGenerationIsAMapKey(t *testing.T) {
	for _, tc := range []struct {
		name string
		row  map[string]any
		want bool
	}{
		{"absent", map[string]any{"ct": []byte{0}, "wdek": []byte{0}}, false},
		{"ciphertext", map[string]any{"ct": []byte("gen")}, false},
		{"wrapped key", map[string]any{"wdek": []byte("gen")}, false},
		{"key reference", map[string]any{"kref": `{"key_id":"key_genaaaaaaaaaaaaaaaaaaaaaaa"}`}, false},
		{"zero generation", map[string]any{"gen": uint64(0)}, true},
		{"generation", map[string]any{"gen": uint64(1)}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := dcbor.Marshal(tc.row)
			if err != nil {
				t.Fatal(err)
			}
			if got := credentialRowHasGeneration(t, raw); got != tc.want {
				t.Errorf("generation field present: %v, want %v", got, tc.want)
			}
		})
	}
}

// noDestroy hides the keyring's DestroyOthers, as a backend that only schedules a deletion.
type noDestroy struct{ keywrap.KeyWrapper }

func TestManagedStoreNeedsABackendThatDestroys(t *testing.T) {
	dir := t.TempDir()
	if _, err := openManaged(t, dir, noDestroy{keyring(t, dir)}); !errors.Is(err, keywrap.ErrUnsupported) {
		t.Fatalf("%v, want unsupported", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "state.db")); err == nil {
		t.Fatal("it made a file")
	}
}

func TestOrderOutOfRange(t *testing.T) {
	s, _, _ := managed(t)
	for _, n := range []uint64{0, 1 << 40, 1<<64 - 1} {
		if err := destroy(s, con1, n); !errors.Is(err, store.ErrInvalid) {
			t.Errorf("up to %d: %v", n, err)
		}
	}
	if n := generation(t, s); n != 1 {
		t.Fatalf("the first generation is %d", n)
	}
}

// An order may name anything. Names the store doesn't know must not fill it, and a sign-in that was under way in a slot the
// connection lost for a while must still not come back.
func TestOrdersForUnknownNamesLeaveNoRows(t *testing.T) {
	s, _, _ := managed(t)
	old, before := generation(t, s), s.Rows("generations")
	if err := s.Update(func(tx *store.Tx) error {
		for i := range 500 {
			for _, name := range [][2]string{{fmt.Sprintf("con_%026d", i), "default"}, {con1, fmt.Sprintf("slot%d", i)}} {
				if _, err := tx.RetireUpTo(name[0], name[1], old+uint64(i)); err != nil {
					return err
				}
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if n := s.Rows("generations") - before; n > 1 {
		t.Fatalf("1000 invented names left %d rows", n)
	}
	if n := generation(t, s); n != old+500 {
		t.Fatalf("number %d is given after %d was destroyed", n, old+499)
	}
	if err := s.View(func(tx *store.Tx) error {
		if retired, err := tx.Retired(con1, "slot7", old); err != nil || !retired {
			t.Errorf("a destroyed sign-in of a slot that comes back is open: %v", err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	const unknown = "con_cccccccccccccccccccccccccc"
	if err := signIn(s, unknown, old, "late"); !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("a sign-in for a connection without a record: %v", err)
	}
	// A slot of the record has its own row, also before its first credential: the sign-in may be under way.
	n := generation(t, s)
	if err := destroy(s, con1, n); err != nil {
		t.Fatal(err)
	}
	if err := signIn(s, con1, n, "late"); !errors.Is(err, store.ErrRetired) {
		t.Fatalf("%v, want retired", err)
	}
}

// An order for a slot the connection doesn't have may name a higher number than the sign-in in use elsewhere has. That one
// keeps working and renewing.
func TestOrderForAnUnknownSlotSparesTheSignInInUse(t *testing.T) {
	s, _, _ := managed(t)
	n := generation(t, s)
	if err := signIn(s, con1, n, "first"); err != nil {
		t.Fatal(err)
	}
	var order uint64
	if err := s.Update(func(tx *store.Tx) (err error) { order, err = tx.RetireUpTo(con1, "gone", n+10); return err }); err != nil {
		t.Fatal(err)
	}
	if err := s.ReplaceKey(context.Background(), order); err != nil {
		t.Fatal(err)
	}
	opens(t, s, con1, "first")
	if err := signIn(s, con1, n, "renewed"); err != nil {
		t.Fatalf("the renewal of the sign-in in use: %v", err)
	}
	opens(t, s, con1, "renewed")
}

// changingKeys replaces the store key once, just before the first data key of a sign-in is wrapped.
type changingKeys struct {
	*localfile.Keyring
	change func()
}

func (c *changingKeys) Wrap(ctx context.Context, ref keywrap.KeyRef, dek, aad []byte) (keywrap.WrappedKey, error) {
	if f := c.change; f != nil {
		c.change = nil
		f()
	}
	return c.Keyring.Wrap(ctx, ref, dek, aad)
}

// The store key is destroyed while a sign-in is sealed with it. A refresh token is given only once, so it is sealed again.
func TestSignInSurvivesAKeyChange(t *testing.T) {
	dir := t.TempDir()
	kw := &changingKeys{Keyring: keyring(t, dir)}
	s, err := openManaged(t, dir, kw)
	if err != nil {
		t.Fatal(err)
	}
	n1, n2 := generation(t, s), generation(t, s)
	if err := signIn(s, con1, n1, "leaving"); err != nil {
		t.Fatal(err)
	}
	kw.change = func() {
		if err := destroy(s, con1, n1); err != nil {
			t.Error(err)
		}
	}
	if err := signIn(s, con2, n2, "given once"); err != nil {
		t.Fatal(err)
	}
	opens(t, s, con2, "given once")
	gone(t, s, con1)
}

// Renewals, sign-ins, reads and orders at once: no kept credential is lost to a key change.
func TestKeyChangesLoseNoCredential(t *testing.T) {
	ctx := context.Background()
	s, _, _ := managed(t)
	n := generation(t, s)
	if err := signIn(s, con2, n, "v"); err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			select {
			case <-stop:
				return
			default:
			}
			c, err := s.Credential(ctx, con2, "default")
			if err != nil {
				t.Errorf("read: %v", err)
				return
			}
			if _, err = s.CommitRenewed(ctx, c, c.Version, c.Fingerprint); err != nil {
				t.Errorf("renewal: %v", err)
				return
			}
		}
	})
	wg.Go(func() {
		for {
			select {
			case <-stop:
				return
			default:
				if _, err := s.Credential(ctx, con2, "default"); err != nil {
					t.Errorf("read: %v", err)
					return
				}
			}
		}
	})
	end := time.Now().Add(time.Second)
	for i := 0; i < 20 || time.Now().Before(end) && i < 200; i++ {
		n := generation(t, s)
		if err := signIn(s, con1, n, "x"); err != nil {
			t.Fatal(err)
		}
		if err := destroy(s, con1, n); err != nil {
			t.Fatal(err)
		}
	}
	close(stop)
	wg.Wait()
	opens(t, s, con2, "v")
	gone(t, s, con1)
}

// A damaged row can't be wrapped with a new key, so it holds up every destruction in its store. The host's `credential
// delete` must be able to remove it unread.
func TestDamagedRowGoesUnread(t *testing.T) {
	s, kw, _ := managed(t)
	n1, n2 := generation(t, s), generation(t, s)
	if err := errors.Join(signIn(s, con1, n1, "damaged"), signIn(s, con2, n2, "leaving")); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(tx *store.Tx) error { return tx.PutRawCredential(con1, "default", []byte("damaged")) }); err != nil {
		t.Fatal(err)
	}
	if err := destroy(s, con2, n2); !errors.Is(err, store.ErrCorrupt) {
		t.Fatalf("%v, want ErrCorrupt: the damaged row still names the old key", err)
	}
	if err := s.Update(func(tx *store.Tx) error { _, err := tx.DeleteCredential(con1, "default"); return err }); err != nil {
		t.Fatal(err)
	}
	if err := destroy(s, con2, n2); err != nil {
		t.Fatal(err)
	}
	if got := kw.Versions(s.KeySpace(), keywrap.PurposeCredential); len(got) != 1 {
		t.Fatalf("keys %v, want only the new one", got)
	}
}

// Whoever keeps values of a credential in memory hears of every way it can go, once the change holds and also when the key
// backend is away. A change that fails says nothing.
func TestEveryoneHearsWhatWent(t *testing.T) {
	remove := func(s *store.Store) error {
		return s.Update(func(tx *store.Tx) error { _, err := tx.DeleteCredential(con1, "default"); return err })
	}
	for name, tc := range map[string]struct {
		take func(*store.Store) error
		want []string
	}{
		"replaced":           {func(s *store.Store) error { return signIn(s, con1, 3, "new") }, []string{con1}},
		"deleted":            {remove, []string{con1}},
		"destroyed":          {func(s *store.Store) error { return destroy(s, con1, 1) }, []string{con1}},
		"connection deleted": {func(s *store.Store) error { return s.Update(func(tx *store.Tx) error { return tx.DeleteRecord(con1) }) }, []string{con1}},
		"connection without a credential": {func(s *store.Store) error {
			return s.Update(func(tx *store.Tx) error { return tx.DeleteRecord(con3) })
		}, []string{con3}},
		"connection with an unreadable credential": {func(s *store.Store) error {
			if err := s.Update(func(tx *store.Tx) error { return tx.PutRawCredential(con1, "default", []byte{0}) }); err != nil {
				return err
			}
			if err := s.Update(func(tx *store.Tx) error { return tx.DeleteRecord(con1) }); err != nil {
				return err
			}
			return s.View(func(tx *store.Tx) error {
				if len(tx.RawCredential(con1, "default")) != 0 {
					t.Error("the row is still there")
				}
				return nil
			})
		}, []string{con1}},
		"nothing went": {func(s *store.Store) error { return destroy(s, con1, 0) }, nil},
		"undone": {func(s *store.Store) error {
			return s.Update(func(tx *store.Tx) error {
				_, err := tx.DeleteCredential(con1, "default")
				return errors.Join(err, errKeys)
			})
		}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			s, kw, _ := managed(t)
			for _, con := range []string{con1, con2} {
				if err := signIn(s, con, generation(t, s), "secret"); err != nil {
					t.Fatal(err)
				}
			}
			generation(t, s)
			if err := s.Update(func(tx *store.Tx) error { return tx.PutRecord(record(con3)) }); err != nil {
				t.Fatal(err)
			}
			var first, second []string
			s.OnGone(func(con string) { first = append(first, con) })
			s.OnGone(func(con string) { second = append(second, con) })
			kw.rotate = true
			_ = tc.take(s) // the key change after it fails
			if !slices.Equal(first, tc.want) || !slices.Equal(second, tc.want) {
				t.Fatalf("told of %v and %v, want %v", first, second, tc.want)
			}
		})
	}
}

// Whoever is told reads the store again, and must not find the old credential there.
func TestListenersHearAfterTheCommit(t *testing.T) {
	s, _, _ := managed(t)
	if err := signIn(s, con1, generation(t, s), "secret"); err != nil {
		t.Fatal(err)
	}
	told := false
	s.OnGone(func(con string) {
		told = true
		if _, err := s.Credential(context.Background(), con, "default"); !errors.Is(err, store.ErrNotFound) {
			t.Errorf("%v, want ErrNotFound", err)
		}
	})
	if err := destroy(s, con1, 1); err != nil {
		t.Fatal(err)
	}
	if !told {
		t.Error("nobody was told")
	}
}
