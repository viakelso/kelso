package keys_test

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"errors"
	"slices"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/keys"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/migrations"
	"viakelso.com/kelso/pkg/keywrap"
	"viakelso.com/kelso/pkg/keywrap/signer"
	"viakelso.com/kelso/pkg/keywrap/signer/signertest"
)

// noSigning is a KeyWrapper that fails the test if a signing key is made, read or used through it: with a signer of
// its own, the Manager must take every signing key from that signer.
type noSigning struct {
	*fakes.KeyWrapper
	t *testing.T
}

func (n noSigning) Sign(context.Context, keywrap.KeyRef, []byte) ([]byte, error) {
	n.t.Error("a signing key was used through the KeyWrapper")
	return nil, keywrap.ErrUnsupported
}

func (n noSigning) Public(context.Context, keywrap.KeyRef) (crypto.PublicKey, error) {
	n.t.Error("a public key was read through the KeyWrapper")
	return nil, keywrap.ErrUnsupported
}

func (n noSigning) Rotate(ctx context.Context, wsp keywrap.WorkspaceID, p keywrap.Purpose) (keywrap.KeyRef, error) {
	if keywrap.Signing(p) {
		n.t.Errorf("a %s key was made in the KeyWrapper", p)
	}
	return n.KeyWrapper.Rotate(ctx, wsp, p)
}

// newWith bootstraps a workspace whose keys come from kw and, for signing, from sg.
func newWith(t *testing.T, kw keywrap.KeyWrapper, sg keywrap.Signer) (*keys.Manager, *store.Store, *testkit.Clock, ids.WorkspaceID) {
	t.Helper()
	db := testkit.NewDB(t, migrations.FS)
	st, err := store.Open(context.Background(), db.AppDSN, store.Options{MaxConns: 4})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	clock := testkit.NewClock(t0)
	opts := []keys.Option{keys.WithClock(clock.Now)}
	if sg != nil {
		opts = append(opts, keys.WithSigner(sg))
	}
	m := keys.New(st, kw, opts...)
	res, err := st.Bootstrap(context.Background(), store.BootstrapParams{
		WorkspaceName: "Home", OwnerHandle: "alice",
		Provision: func(ctx context.Context, q *store.Queries, wsp ids.WorkspaceID) error {
			if err := m.Backend(ctx, wsp); err != nil {
				return err
			}
			return m.Provision(ctx, q, wsp)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return m, st, clock, res.WorkspaceID
}

// TestNonExportingSigner (ADR-0047): with a signer that never releases its private keys (the HSM double behind
// signer.Remote, as a KMS adapter would be), the gateway's signing keys are made, published, used, rotated and
// shredded there, and nothing signs through the KeyWrapper.
func TestNonExportingSigner(t *testing.T) {
	ctx := context.Background()
	hsm := signertest.NewHSM()
	m, _, clock, wsp := newWith(t, noSigning{fakes.NewKeyWrapper(), t}, signer.NewRemote(hsm))
	msg := []byte("signing input")
	for _, p := range keys.SigningPurposes {
		k, err := m.Current(ctx, wsp, p)
		if err != nil || k.Ref.Backend != "hsm" || k.PublicKey == nil {
			t.Fatalf("%s: %+v, %v; want an hsm key with its public key recorded", p, k, err)
		}
		sig, by, err := m.Sign(ctx, wsp, p, msg)
		if err != nil {
			t.Fatal(err)
		}
		verify(t, by, msg, sig)
	}
	if d, err := m.Current(ctx, wsp, keywrap.PurposeData); err != nil || d.Ref.Backend != "fake" {
		t.Fatalf("data key = %+v, %v; want it in the KeyWrapper", d, err)
	}
	signs := hsm.Signs()
	r, err := m.RotateSigning(ctx, wsp, keywrap.PurposeTokenSign, keys.RotateSigningOptions{})
	if err != nil || !r.Activated || r.New.Ref.Backend != "hsm" || r.New.Version != 2 {
		t.Fatalf("rotate: %+v, %v", r, err)
	}
	sig, k, err := m.SignWith(ctx, wsp, keywrap.PurposeTokenSign, 1, msg)
	if err != nil {
		t.Fatalf("the previous key in its overlap: %v", err)
	}
	verify(t, k, msg, sig)
	if hsm.Signs() != signs+1 {
		t.Fatalf("the HSM made %d signatures; want %d", hsm.Signs(), signs+1)
	}
	clock.Advance(time.Hour + time.Second)
	if vs, _ := m.Verifiers(ctx, wsp, keywrap.PurposeTokenSign); len(vs) != 1 || vs[0].Version != 2 {
		t.Fatalf("verifiers after the overlap: %+v", vs)
	}
	if err := m.Shred(ctx, wsp); err != nil {
		t.Fatal(err)
	}
	if _, err := signer.NewRemote(hsm).Sign(ctx, r.New.Ref, msg); err == nil {
		t.Fatal("the HSM still signs for a shredded workspace")
	}
}

// TestRotateSigning: each purpose's rotation path, the overlap, the floor on it, and revocation.
func TestRotateSigning(t *testing.T) {
	ctx := context.Background()
	m, _, clock, wsp := newWith(t, fakes.NewKeyWrapper(), nil)
	msg := []byte("m")

	// token-sign: active at once, the previous key verifies for an hour.
	r, err := m.RotateSigning(ctx, wsp, keywrap.PurposeTokenSign, keys.RotateSigningOptions{})
	if err != nil || !r.Activated || r.New.Version != 2 || r.RetireAfter == nil || !r.RetireAfter.Equal(t0.Add(time.Hour)) {
		t.Fatalf("token-sign: %+v, %v", r, err)
	}
	if vs, _ := m.Verifiers(ctx, wsp, keywrap.PurposeTokenSign); len(vs) != 2 {
		t.Fatalf("verifiers in the overlap: %+v", vs)
	}
	if _, err := m.RotateSigning(ctx, wsp, keywrap.PurposeTokenSign, keys.RotateSigningOptions{Overlap: 5 * time.Minute}); !errors.Is(err, keys.ErrOverlap) {
		t.Fatalf("an overlap shorter than a token's life: %v; want ErrOverlap", err)
	}
	clock.Advance(time.Hour + time.Second)
	expired, err := m.ExpireRetired(ctx, wsp)
	if err != nil || len(expired) != 1 || expired[0].Version != 1 {
		t.Fatalf("ExpireRetired: %+v, %v", expired, err)
	}

	// grant-sign, incident path: the previous key stops at once.
	r, err = m.RotateSigning(ctx, wsp, keywrap.PurposeGrantSign, keys.RotateSigningOptions{RevokePrevious: true})
	if err != nil || !r.Activated || r.RetireAfter != nil || len(r.Revoked) != 1 || r.Revoked[0].Version != 1 {
		t.Fatalf("grant-sign revoke: %+v, %v", r, err)
	}
	if vs, _ := m.Verifiers(ctx, wsp, keywrap.PurposeGrantSign); len(vs) != 1 || vs[0].Version != 2 {
		t.Fatalf("verifiers after a revocation: %+v", vs)
	}
	if _, _, err := m.SignWith(ctx, wsp, keywrap.PurposeGrantSign, 1, msg); !errors.Is(err, keys.ErrNotSigner) {
		t.Fatalf("the revoked key signs: %v", err)
	}
	// A second revocation also takes a key still in its overlap.
	if _, err := m.RotateSigning(ctx, wsp, keywrap.PurposeGrantSign, keys.RotateSigningOptions{}); err != nil {
		t.Fatal(err)
	}
	r, err = m.RotateSigning(ctx, wsp, keywrap.PurposeGrantSign, keys.RotateSigningOptions{RevokePrevious: true})
	if err != nil || len(r.Revoked) != 2 || r.New.Version != 4 {
		t.Fatalf("revoking two previous keys: %+v, %v", r, err)
	}

	// log-sign: staged only; a second call returns the same staged key; activation follows the checkpoint.
	r, err = m.RotateSigning(ctx, wsp, keywrap.PurposeLogSign, keys.RotateSigningOptions{})
	if err != nil || r.Activated || r.New.Status != keys.StatusNext || r.New.Version != 2 {
		t.Fatalf("log-sign: %+v, %v", r, err)
	}
	again, err := m.RotateSigning(ctx, wsp, keywrap.PurposeLogSign, keys.RotateSigningOptions{})
	if err != nil || again.New.ID != r.New.ID {
		t.Fatalf("log-sign again: %+v, %v; want the staged key", again, err)
	}
	if ok, err := m.ActivateStaged(ctx, wsp, keywrap.PurposeLogSign); !ok || err != nil {
		t.Fatalf("ActivateStaged: %v, %v", ok, err)
	}
	if ok, err := m.ActivateStaged(ctx, wsp, keywrap.PurposeLogSign); ok || err != nil {
		t.Fatalf("ActivateStaged with nothing staged: %v, %v", ok, err)
	}
	if _, err := m.RotateSigning(ctx, wsp, keywrap.PurposeData, keys.RotateSigningOptions{}); !errors.Is(err, keys.ErrBadPurpose) {
		t.Fatalf("data key: %v; want ErrBadPurpose", err)
	}
}

// TestMoveSigningToARemote: a workspace provisioned on the file backend moves its token key to the HSM through a
// signer.Mux. The record versions keep rising and the file key keeps verifying through the overlap.
func TestMoveSigningToARemote(t *testing.T) {
	ctx := context.Background()
	kw := fakes.NewKeyWrapper()
	m, st, clock, wsp := newWith(t, kw, nil)
	hsm := signertest.NewHSM()
	moved := keys.New(st, kw, keys.WithClock(clock.Now), keys.WithSigner(signer.Mux{Default: kw,
		Remotes: map[string]keywrap.Signer{"hsm": signer.NewRemote(hsm)}, Create: "hsm"}))
	if err := moved.Ensure(ctx, wsp); err != nil {
		t.Fatalf("Ensure over the Mux: %v", err)
	}
	if hsm.Signs() != 0 {
		t.Fatal("Ensure made or used HSM keys")
	}
	r, err := moved.RotateSigning(ctx, wsp, keywrap.PurposeTokenSign, keys.RotateSigningOptions{})
	if err != nil || r.New.Ref.Backend != "hsm" || r.New.Version != 2 {
		t.Fatalf("rotate onto the HSM: %+v, %v", r, err)
	}
	msg := []byte("m")
	for _, v := range []uint32{1, 2} {
		sig, k, err := moved.SignWith(ctx, wsp, keywrap.PurposeTokenSign, v, msg)
		if err != nil {
			t.Fatalf("v%d: %v", v, err)
		}
		verify(t, k, msg, sig)
	}
	// A Manager without the HSM reads the same records, but nothing it signs verifies under the HSM key.
	if sig, k, err := m.Sign(ctx, wsp, keywrap.PurposeTokenSign, msg); err == nil && ed25519.Verify(k.PublicKey.(ed25519.PublicKey), msg, sig) {
		t.Fatal("a Manager without the HSM made a signature that verifies under the HSM key")
	}
}

// TestScheduledRotationOnce: the serve sweep's rotation (IfDue) decides under the purpose lock, so gateway instances
// that all found a purpose due rotate it once. A second rotation right after the first would leave the first new key
// signing keysets that brokers still pinning the old key cannot verify.
func TestScheduledRotationOnce(t *testing.T) {
	ctx := context.Background()
	m, _, clock, wsp := newWith(t, fakes.NewKeyWrapper(), nil)
	sched := keys.RotateSigningOptions{IfDue: true}
	if _, err := m.RotateSigning(ctx, wsp, keywrap.PurposeGrantSign, sched); !errors.Is(err, keys.ErrNotDue) {
		t.Fatalf("before the schedule: %v; want ErrNotDue", err)
	}
	clock.Advance(keys.RotateEvery[keywrap.PurposeGrantSign])
	due, err := m.Due(ctx, wsp)
	if err != nil || !slices.Contains(due, keywrap.PurposeGrantSign) {
		t.Fatalf("Due = %v, %v", due, err)
	}
	// Every instance saw it due; the first rotates, the others find it rotated.
	r, err := m.RotateSigning(ctx, wsp, keywrap.PurposeGrantSign, sched)
	if err != nil || r.New.Version != 2 {
		t.Fatalf("first instance: %+v, %v", r, err)
	}
	for range 2 {
		if _, err := m.RotateSigning(ctx, wsp, keywrap.PurposeGrantSign, sched); !errors.Is(err, keys.ErrNotDue) {
			t.Fatalf("another instance: %v; want ErrNotDue", err)
		}
	}
	if k, _ := m.Current(ctx, wsp, keywrap.PurposeGrantSign); k.Version != 2 {
		t.Fatalf("active grant key v%d; want v2", k.Version)
	}
	// A staged log key waiting for its checkpoint is another rotation under way.
	clock.Advance(keys.RotateEvery[keywrap.PurposeLogSign])
	if _, err := m.RotateSigning(ctx, wsp, keywrap.PurposeLogSign, sched); err != nil {
		t.Fatal(err)
	}
	if _, err := m.RotateSigning(ctx, wsp, keywrap.PurposeLogSign, sched); !errors.Is(err, keys.ErrNotDue) {
		t.Fatalf("log-sign staged: %v; want ErrNotDue", err)
	}
}
