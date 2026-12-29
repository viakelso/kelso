// Package envtest is the conformance suite of envelope.Store implementations (Memory, the gateway's Postgres table)
// and of the envelope KeyWrapper over them (ADR-0046).
package envtest

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"viakelso.com/kelso/pkg/aead"
	"viakelso.com/kelso/pkg/keywrap"
	"viakelso.com/kelso/pkg/keywrap/envelope"
	"viakelso.com/kelso/pkg/keywrap/localfile"
	"viakelso.com/kelso/pkg/keywrap/rootkey"
)

// Fixture is one store under test: Store, two workspaces it may use, and Put, which overwrites a stored row's wrapped
// secret and root reference (workspace, purpose and version name the row), the way someone with write access to the
// database could.
type Fixture struct {
	Store envelope.Store
	A, B  keywrap.WorkspaceID
	Put   func(t *testing.T, m envelope.Material)
}

// NewKeyring returns an empty keyring file in a temporary directory.
func NewKeyring(t *testing.T) *localfile.Keyring {
	t.Helper()
	p := filepath.Join(t.TempDir(), "keyring.json")
	if err := localfile.Create(p); err != nil {
		t.Fatal(err)
	}
	kr, err := localfile.New(p)
	if err != nil {
		t.Fatal(err)
	}
	return kr
}

// NewRoot returns a file-backed root key with a first version, in a temporary keyring.
func NewRoot(t *testing.T) rootkey.Root {
	t.Helper()
	r := rootkey.FromKeyring(NewKeyring(t))
	if _, err := r.Rotate(context.Background()); err != nil {
		t.Fatal(err)
	}
	return r
}

func dek(t *testing.T) []byte {
	t.Helper()
	b := make([]byte, aead.KeySize)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

// Run runs the store and wrapper suites against fresh fixtures from newFixture, one per subtest.
func Run(t *testing.T, newFixture func(t *testing.T) Fixture) {
	ctx := context.Background()
	setup := func(t *testing.T) (Fixture, rootkey.Root, *envelope.Wrapper) {
		f := newFixture(t)
		r := NewRoot(t)
		return f, r, envelope.New(r, f.Store, envelope.WithCacheTTL(0))
	}

	t.Run("store: insert, get, latest, list; a duplicate version is ErrExists", func(t *testing.T) {
		f := newFixture(t)
		ref := rootkey.Ref{Backend: "localfile", KeyID: "root", Version: 1}
		m := envelope.Material{Workspace: f.A, Purpose: keywrap.PurposeData, KeyID: "wk_a", Version: 1, Alg: envelope.AlgAES256,
			Wrapped: []byte("wrapped-1"), Root: ref, State: envelope.StateActive, CreatedAt: time.Now().UTC().Truncate(time.Second)}
		if err := f.Store.Insert(ctx, m); err != nil {
			t.Fatal(err)
		}
		if err := f.Store.Insert(ctx, m); !errors.Is(err, envelope.ErrExists) {
			t.Fatalf("duplicate Insert = %v; want ErrExists", err)
		}
		m2 := m
		m2.Version, m2.Wrapped = 2, []byte("wrapped-2")
		if err := f.Store.Insert(ctx, m2); err != nil {
			t.Fatal(err)
		}
		got, err := f.Store.Get(ctx, f.A, keywrap.PurposeData, 1)
		if err != nil || !bytes.Equal(got.Wrapped, m.Wrapped) || got.Root != ref || got.KeyID != "wk_a" || got.State != envelope.StateActive {
			t.Fatalf("Get = %+v, %v", got, err)
		}
		if l, err := f.Store.Latest(ctx, f.A, keywrap.PurposeData); err != nil || l.Version != 2 {
			t.Fatalf("Latest = %+v, %v; want version 2", l, err)
		}
		if _, err := f.Store.Get(ctx, f.B, keywrap.PurposeData, 1); !errors.Is(err, keywrap.ErrNotFound) {
			t.Fatalf("Get in another workspace = %v; want ErrNotFound", err)
		}
		if _, err := f.Store.Latest(ctx, f.A, keywrap.PurposeMAC); !errors.Is(err, keywrap.ErrNotFound) {
			t.Fatalf("Latest of a missing purpose = %v; want ErrNotFound", err)
		}
		if l, err := f.Store.List(ctx, f.A); err != nil || len(l) != 2 {
			t.Fatalf("List = %d, %v; want 2", len(l), err)
		}
		if l, err := f.Store.List(ctx, f.B); err != nil || len(l) != 0 {
			t.Fatalf("List of another workspace = %d, %v; want 0", len(l), err)
		}
		// Rewrap is a compare-and-set on the root reference.
		to := rootkey.Ref{Backend: "localfile", KeyID: "root", Version: 2}
		if ok, err := f.Store.Rewrap(ctx, f.A, keywrap.PurposeData, 1, to, []byte("x"), to); err != nil || ok {
			t.Fatalf("Rewrap from the wrong root = %v, %v; want false", ok, err)
		}
		if ok, err := f.Store.Rewrap(ctx, f.A, keywrap.PurposeData, 1, ref, []byte("rewrapped"), to); err != nil || !ok {
			t.Fatalf("Rewrap = %v, %v; want true", ok, err)
		}
		if got, _ := f.Store.Get(ctx, f.A, keywrap.PurposeData, 1); got.Root != to || string(got.Wrapped) != "rewrapped" {
			t.Fatalf("after Rewrap: %+v", got)
		}
		// Disable, then Destroy: the wrapped secrets go, every version, and only this workspace's.
		mb := m
		mb.Workspace = f.B
		if err := f.Store.Insert(ctx, mb); err != nil {
			t.Fatal(err)
		}
		if err := f.Store.Disable(ctx, f.A); err != nil {
			t.Fatal(err)
		}
		if got, _ := f.Store.Get(ctx, f.A, keywrap.PurposeData, 2); got.State != envelope.StateDisabled || got.Wrapped == nil {
			t.Fatalf("after Disable: %+v", got)
		}
		// A key made by a Rotate that checked the workspace before Disable and inserts after it is refused: the
		// store, not the caller's earlier read, decides.
		late := m
		late.Purpose, late.KeyID = keywrap.PurposeMAC, "wk_late"
		if err := f.Store.Insert(ctx, late); !errors.Is(err, keywrap.ErrDisabled) {
			t.Fatalf("Insert after Disable = %v; want ErrDisabled", err)
		}
		if err := f.Store.Destroy(ctx, f.A); err != nil {
			t.Fatal(err)
		}
		l, _ := f.Store.List(ctx, f.A)
		for _, x := range l {
			if x.State != envelope.StateDestroyed || x.Wrapped != nil {
				t.Fatalf("after Destroy: %+v", x)
			}
		}
		if len(l) != 2 {
			t.Fatalf("after Destroy the workspace has %d keys; want its 2 tombstones", len(l))
		}
		if err := f.Store.Insert(ctx, late); !errors.Is(err, keywrap.ErrDisabled) {
			t.Fatalf("Insert after Destroy = %v; want ErrDisabled", err)
		}
		if got, _ := f.Store.Get(ctx, f.B, keywrap.PurposeData, 1); got.State != envelope.StateActive || got.Wrapped == nil {
			t.Fatalf("Destroy reached another workspace: %+v", got)
		}
	})

	t.Run("wrapper: wrap, sign and MAC with workspace keys that live only wrapped in the store", func(t *testing.T) {
		f, _, w := setup(t)
		data, err := w.Rotate(ctx, f.A, keywrap.PurposeData)
		if err != nil {
			t.Fatal(err)
		}
		d := dek(t)
		wk, err := w.Wrap(ctx, data, d, []byte("row"))
		if err != nil {
			t.Fatal(err)
		}
		if got, err := w.Unwrap(ctx, wk, []byte("row")); err != nil || !bytes.Equal(got, d) {
			t.Fatalf("Unwrap = %v", err)
		}
		if _, err := w.Unwrap(ctx, wk, []byte("other row")); !errors.Is(err, keywrap.ErrUnwrap) {
			t.Fatalf("Unwrap with another AAD = %v; want ErrUnwrap", err)
		}
		sign, err := w.Rotate(ctx, f.A, keywrap.PurposeLogSign)
		if err != nil {
			t.Fatal(err)
		}
		sig, err := w.Sign(ctx, sign, []byte("checkpoint"))
		if err != nil {
			t.Fatal(err)
		}
		pub, err := w.Public(ctx, sign)
		if err != nil || !ed25519.Verify(pub.(ed25519.PublicKey), []byte("checkpoint"), sig) {
			t.Fatalf("signature doesn't verify: %v", err)
		}
		mac, err := w.Rotate(ctx, f.A, keywrap.PurposeMAC)
		if err != nil {
			t.Fatal(err)
		}
		m1, err := w.MAC(ctx, mac, "label", []byte("x"))
		if err != nil {
			t.Fatal(err)
		}
		if m2, _ := w.MAC(ctx, mac, "label", []byte("x")); !bytes.Equal(m1, m2) {
			t.Fatal("MAC is not deterministic")
		}
		if m3, _ := w.MAC(ctx, mac, "other", []byte("x")); bytes.Equal(m1, m3) {
			t.Fatal("MAC ignores its label")
		}
		// Keys of one purpose don't serve another's operation.
		if _, err := w.Sign(ctx, data, []byte("x")); !errors.Is(err, keywrap.ErrUnsupported) {
			t.Fatalf("Sign with a data key = %v; want ErrUnsupported", err)
		}
		// Nothing in the store is the plaintext key: the stored row holds the secret wrapped, and its bytes don't
		// open the DEK.
		m, err := f.Store.Get(ctx, f.A, keywrap.PurposeData, data.Version)
		if err != nil {
			t.Fatal(err)
		}
		if len(m.Wrapped) <= aead.KeySize {
			t.Fatalf("the stored key is %d bytes: not wrapped", len(m.Wrapped))
		}
		if cur, err := w.Current(ctx, f.A, keywrap.PurposeData); err != nil || cur != data {
			t.Fatalf("Current = %v, %v", cur, err)
		}
		if _, err := w.Current(ctx, f.B, keywrap.PurposeData); !errors.Is(err, keywrap.ErrNotFound) {
			t.Fatalf("Current of another workspace = %v; want ErrNotFound", err)
		}
		// Deployment keys are not workspace keys.
		if _, err := w.Rotate(ctx, keywrap.WorkspaceDeployment, keywrap.PurposeData); !errors.Is(err, keywrap.ErrUnsupported) {
			t.Fatalf("Rotate for the deployment = %v; want ErrUnsupported", err)
		}
	})

	t.Run("wrapper: a stolen wrapped key moved under another workspace doesn't open", func(t *testing.T) {
		f, _, w := setup(t)
		ra, err := w.Rotate(ctx, f.A, keywrap.PurposeData)
		if err != nil {
			t.Fatal(err)
		}
		rb, err := w.Rotate(ctx, f.B, keywrap.PurposeData)
		if err != nil {
			t.Fatal(err)
		}
		d := dek(t)
		wkA, err := w.Wrap(ctx, ra, d, []byte("row"))
		if err != nil {
			t.Fatal(err)
		}
		// 1. A DEK of A presented as B's (its ciphertext, under B's key reference) doesn't unwrap.
		if _, err := w.Unwrap(ctx, keywrap.WrappedKey{Ref: rb, Ciphertext: wkA.Ciphertext}, []byte("row")); !errors.Is(err, keywrap.ErrUnwrap) {
			t.Fatalf("A's DEK under B's key = %v; want ErrUnwrap", err)
		}
		// 2. A's reference relabelled as B's (same key id and version, other workspace) is not a key of B.
		forged := ra
		forged.Workspace = f.B
		if _, err := w.Unwrap(ctx, keywrap.WrappedKey{Ref: forged, Ciphertext: wkA.Ciphertext}, []byte("row")); err == nil {
			t.Fatal("A's DEK opened under a reference relabelled to B")
		}
		// 3. A's wrapped workspace key copied into B's row (someone with write access to the database moves the
		// secret over): the root key's associated data binds the workspace, so it doesn't unwrap there, and B's
		// key stops working rather than turning into A's.
		ma, err := f.Store.Get(ctx, f.A, keywrap.PurposeData, ra.Version)
		if err != nil {
			t.Fatal(err)
		}
		mb, err := f.Store.Get(ctx, f.B, keywrap.PurposeData, rb.Version)
		if err != nil {
			t.Fatal(err)
		}
		stolen := mb
		stolen.Wrapped, stolen.Root = ma.Wrapped, ma.Root
		f.Put(t, stolen)
		if _, err := w.Unwrap(ctx, keywrap.WrappedKey{Ref: rb, Ciphertext: wkA.Ciphertext}, []byte("row")); !errors.Is(err, rootkey.ErrUnwrap) {
			t.Fatalf("A's key in B's row = %v; want rootkey.ErrUnwrap", err)
		}
		// A still works.
		if got, err := w.Unwrap(ctx, wkA, []byte("row")); err != nil || !bytes.Equal(got, d) {
			t.Fatalf("A after the copy: %v", err)
		}
		// 4. A's wrapped key moved to another purpose or version of A doesn't unwrap either.
		mac, err := w.Rotate(ctx, f.A, keywrap.PurposeMAC)
		if err != nil {
			t.Fatal(err)
		}
		mm, err := f.Store.Get(ctx, f.A, keywrap.PurposeMAC, mac.Version)
		if err != nil {
			t.Fatal(err)
		}
		mm.Wrapped, mm.Root = ma.Wrapped, ma.Root
		f.Put(t, mm)
		if _, err := w.MAC(ctx, mac, "label", []byte("x")); !errors.Is(err, rootkey.ErrUnwrap) {
			t.Fatalf("A's data key as A's MAC key = %v; want rootkey.ErrUnwrap", err)
		}
	})

	t.Run("wrapper: rotating the root key and rewrapping keeps every key, DEK and signature", func(t *testing.T) {
		f, r, w := setup(t)
		data, _ := w.Rotate(ctx, f.A, keywrap.PurposeData)
		sign, _ := w.Rotate(ctx, f.A, keywrap.PurposeTokenSign)
		d := dek(t)
		wk, err := w.Wrap(ctx, data, d, nil)
		if err != nil {
			t.Fatal(err)
		}
		pub1, _ := w.Public(ctx, sign)
		old, _ := r.Current(ctx)
		nw, err := r.Rotate(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if v, _ := w.RootVersions(ctx, f.A); len(v) != 1 || v[0] != old {
			t.Fatalf("before rewrap the keys are under %v; want only %v", v, old)
		}
		res, err := w.RewrapRoot(ctx, f.A)
		if err != nil {
			t.Fatal(err)
		}
		if res.Moved != 2 || res.Current != 0 {
			t.Fatalf("RewrapRoot = %+v; want 2 moved", res)
		}
		if v, _ := w.RootVersions(ctx, f.A); len(v) != 1 || v[0] != nw {
			t.Fatalf("after rewrap the keys are under %v; want only %v", v, nw)
		}
		if got, err := w.Unwrap(ctx, wk, nil); err != nil || !bytes.Equal(got, d) {
			t.Fatalf("a DEK wrapped before the rotation: %v", err)
		}
		if pub2, _ := w.Public(ctx, sign); !pub1.(ed25519.PublicKey).Equal(pub2) {
			t.Fatal("the signing key changed with the root key")
		}
		// Again: nothing left to move. New keys are wrapped under the new version.
		if res, err := w.RewrapRoot(ctx, f.A); err != nil || res.Moved != 0 || res.Current != 2 {
			t.Fatalf("second RewrapRoot = %+v, %v", res, err)
		}
		mac, _ := w.Rotate(ctx, f.A, keywrap.PurposeMAC)
		if m, _ := f.Store.Get(ctx, f.A, keywrap.PurposeMAC, mac.Version); m.Root != nw {
			t.Fatalf("a key made after the rotation is under %v; want %v", m.Root, nw)
		}
	})

	t.Run("wrapper: crypto-shredding a workspace destroys its keys for good, and only its keys", func(t *testing.T) {
		f := newFixture(t)
		w := envelope.New(NewRoot(t), f.Store) // with the cache on: shredding must not leave a cached key usable
		ra, _ := w.Rotate(ctx, f.A, keywrap.PurposeData)
		rb, _ := w.Rotate(ctx, f.B, keywrap.PurposeData)
		d := dek(t)
		wkA, _ := w.Wrap(ctx, ra, d, nil)
		wkB, _ := w.Wrap(ctx, rb, d, nil)
		if _, err := w.Unwrap(ctx, wkA, nil); err != nil { // cached now
			t.Fatal(err)
		}
		if err := w.Disable(ctx, f.A); err != nil {
			t.Fatal(err)
		}
		if _, err := w.Unwrap(ctx, wkA, nil); !errors.Is(err, keywrap.ErrDisabled) {
			t.Fatalf("Unwrap after Disable = %v; want ErrDisabled", err)
		}
		if err := w.ScheduleDestroy(ctx, f.A, 0); err != nil {
			t.Fatal(err)
		}
		if _, err := w.Unwrap(ctx, wkA, nil); !errors.Is(err, keywrap.ErrDisabled) {
			t.Fatalf("Unwrap after ScheduleDestroy = %v; want ErrDisabled", err)
		}
		l, _ := f.Store.List(ctx, f.A)
		for _, m := range l {
			if m.Wrapped != nil {
				t.Fatalf("a wrapped key of the shredded workspace is left: %+v", m)
			}
		}
		// Sticky: the shredded workspace gets no new key.
		if _, err := w.Rotate(ctx, f.A, keywrap.PurposeData); !errors.Is(err, keywrap.ErrDisabled) {
			t.Fatalf("Rotate after shredding = %v; want ErrDisabled", err)
		}
		if _, err := w.Current(ctx, f.A, keywrap.PurposeData); !errors.Is(err, keywrap.ErrDisabled) {
			t.Fatalf("Current after shredding = %v; want ErrDisabled", err)
		}
		// The other workspace is untouched.
		if got, err := w.Unwrap(ctx, wkB, nil); err != nil || !bytes.Equal(got, d) {
			t.Fatalf("B after A was shredded: %v", err)
		}
	})

	t.Run("wrapper: keys rotated while the workspace is shredded don't survive it", func(t *testing.T) {
		f, _, w := setup(t)
		if _, err := w.Rotate(ctx, f.A, keywrap.PurposeData); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() {
			for {
				if _, err := w.Rotate(ctx, f.A, keywrap.PurposeMAC); err != nil {
					done <- err
					return
				}
			}
		}()
		time.Sleep(5 * time.Millisecond) // let some rotations land first
		if err := w.Disable(ctx, f.A); err != nil {
			t.Fatal(err)
		}
		if err := w.ScheduleDestroy(ctx, f.A, 0); err != nil {
			t.Fatal(err)
		}
		if err := <-done; !errors.Is(err, keywrap.ErrDisabled) {
			t.Fatalf("Rotate during shredding = %v; want ErrDisabled", err)
		}
		l, err := f.Store.List(ctx, f.A)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range l {
			if m.State != envelope.StateDestroyed || m.Wrapped != nil {
				t.Fatalf("a key of the shredded workspace survived: %s v%d %s", m.Purpose, m.Version, m.State)
			}
		}
	})
}
