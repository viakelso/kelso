package keys_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"pgregory.net/rapid"

	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/keys"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/migrations"
	"viakelso.com/kelso/pkg/keywrap"
)

var t0 = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

type env struct {
	st    *store.Store
	kw    *fakes.KeyWrapper
	clock *testkit.Clock
	m     *keys.Manager
	wsp   ids.WorkspaceID
}

// setup bootstraps a workspace as kelso_app with its key records provisioned in the same transaction.
func setup(t *testing.T) *env {
	t.Helper()
	db := testkit.NewDB(t, migrations.FS)
	st, err := store.Open(context.Background(), db.AppDSN, store.Options{MaxConns: 4})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	e := &env{st: st, kw: fakes.NewKeyWrapper(), clock: testkit.NewClock(t0)}
	e.m = keys.New(st, e.kw, keys.WithClock(e.clock.Now))
	e.wsp = e.bootstrap(t)
	return e
}

func (e *env) bootstrap(t *testing.T) ids.WorkspaceID {
	t.Helper()
	res, err := e.st.Bootstrap(context.Background(), store.BootstrapParams{
		WorkspaceName: "Home", OwnerHandle: "alice",
		Provision: e.m.Provision,
	})
	if err != nil {
		t.Fatal(err)
	}
	return res.WorkspaceID
}

func TestProvision(t *testing.T) {
	ctx := context.Background()
	e := setup(t)
	for _, p := range keys.Purposes {
		k, err := e.m.Current(ctx, e.wsp, p)
		if err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		want, _ := e.kw.Current(ctx, keywrap.WorkspaceID(e.wsp), p)
		if k.Ref != want || k.Version != 1 || k.Status != keys.StatusActive || !k.NotBefore.Equal(t0) {
			t.Errorf("%s: %+v, backend %+v", p, k, want)
		}
		if (k.PublicKey != nil) != (p == keywrap.PurposeTokenSign || p == keywrap.PurposeGrantSign || p == keywrap.PurposeLogSign) {
			t.Errorf("%s: public key %v", p, k.PublicKey)
		}
	}
	// Idempotent.
	if err := e.st.WithWorkspace(ctx, e.wsp, func(q *store.Queries) error { return e.m.Provision(ctx, q, e.wsp) }); err != nil {
		t.Fatal(err)
	}
	if ks, _ := e.m.Keys(ctx, e.wsp, keywrap.PurposeData); len(ks) != 1 {
		t.Fatalf("data keys after second provision: %d", len(ks))
	}
	// Another workspace has no keys.
	if _, err := e.m.Current(ctx, ids.WorkspaceID(ids.New(ids.PrefixWorkspace)), keywrap.PurposeData); !errors.Is(err, keys.ErrNotProvisioned) {
		t.Fatalf("foreign workspace: %v", err)
	}
}

// TestEnsureAddsNewPurposes: a workspace bootstrapped before the event and file purposes existed gets them at start, in
// the backend and in its records, and Ensure is idempotent. (Not parallel: it narrows the package's Purposes.)
func TestEnsureAddsNewPurposes(t *testing.T) {
	ctx := context.Background()
	all := keys.Purposes
	keys.Purposes = slices.DeleteFunc(slices.Clone(all), func(p keywrap.Purpose) bool {
		return p == keywrap.PurposeEventQueue || p == keywrap.PurposeEventCursor
	})
	e := setup(t)
	keys.Purposes = all
	if _, err := e.m.Current(ctx, e.wsp, keywrap.PurposeEventQueue); !errors.Is(err, keys.ErrNotProvisioned) {
		t.Fatalf("old workspace has an event-queue key: %v", err)
	}
	for range 2 {
		if err := e.m.Ensure(ctx, e.wsp); err != nil {
			t.Fatal(err)
		}
	}
	for _, p := range []keywrap.Purpose{keywrap.PurposeEventQueue, keywrap.PurposeEventCursor} {
		if ks, err := e.m.Keys(ctx, e.wsp, p); err != nil || len(ks) != 1 || ks[0].Status != keys.StatusActive {
			t.Fatalf("%s: %+v %v", p, ks, err)
		}
	}
}

func TestSignAndVerifiersAcrossRotation(t *testing.T) {
	ctx := context.Background()
	e := setup(t)
	msg := []byte("checkpoint")
	sig1, k1, err := e.m.Sign(ctx, e.wsp, keywrap.PurposeGrantSign, msg)
	if err != nil || !ed25519.Verify(k1.PublicKey.(ed25519.PublicKey), msg, sig1) {
		t.Fatalf("sign v1: %v", err)
	}
	k2, err := e.m.Rotate(ctx, e.wsp, keywrap.PurposeGrantSign)
	if err != nil || k2.Version != 2 || k2.Status != keys.StatusActive {
		t.Fatalf("rotate: %+v %v", k2, err)
	}
	sig2, signer, err := e.m.Sign(ctx, e.wsp, keywrap.PurposeGrantSign, msg)
	if err != nil || signer.Version != 2 || !ed25519.Verify(k2.PublicKey.(ed25519.PublicKey), msg, sig2) {
		t.Fatalf("sign v2: %+v %v", signer, err)
	}
	all, _ := e.m.Keys(ctx, e.wsp, keywrap.PurposeGrantSign)
	if len(all) != 2 || all[0].Status != keys.StatusRetiring || all[0].RetireAfter == nil || !all[0].RetireAfter.Equal(t0.Add(7*24*time.Hour)) {
		t.Fatalf("after rotation: %+v", all)
	}
	vs, _ := e.m.Verifiers(ctx, e.wsp, keywrap.PurposeGrantSign)
	if len(vs) != 2 || vs[0].Version != 2 || vs[1].Version != 1 {
		t.Fatalf("verifiers in overlap: %+v", vs)
	}

	// After the overlap the old key no longer verifies, and ExpireRetired disables it.
	e.clock.Advance(7*24*time.Hour + time.Second)
	if vs, _ := e.m.Verifiers(ctx, e.wsp, keywrap.PurposeGrantSign); len(vs) != 1 || vs[0].Version != 2 {
		t.Fatalf("verifiers after overlap: %+v", vs)
	}
	exp, err := e.m.ExpireRetired(ctx, e.wsp)
	if err != nil || len(exp) != 1 || exp[0].Version != 1 || exp[0].Status != keys.StatusDisabled {
		t.Fatalf("expire: %+v %v", exp, err)
	}

	// Token keys overlap 1 hour (ADR-0047); log keys retire at once (the checkpoint both signed closed their window);
	// MAC keys overlap 24 hours (ADR-0053); data keys stay retiring until the re-wrap job retires them.
	for p, want := range map[keywrap.Purpose]*time.Duration{keywrap.PurposeTokenSign: new(time.Hour), keywrap.PurposeLogSign: new(time.Duration(0)),
		keywrap.PurposeMAC: new(24 * time.Hour), keywrap.PurposeData: nil} {
		if _, err := e.m.Rotate(ctx, e.wsp, p); err != nil {
			t.Fatal(err)
		}
		ks, _ := e.m.Keys(ctx, e.wsp, p)
		old := ks[0]
		if (want == nil) != (old.RetireAfter == nil) || (want != nil && !old.RetireAfter.Equal(e.clock.Now().Add(*want))) {
			t.Errorf("%s: retire_after %v", p, old.RetireAfter)
		}
	}
	if _, _, err := e.m.Sign(ctx, e.wsp, keywrap.PurposeData, msg); !errors.Is(err, keys.ErrBadPurpose) {
		t.Fatalf("sign with data key: %v", err)
	}
	if _, err := e.m.Verifiers(ctx, e.wsp, keywrap.PurposeMAC); !errors.Is(err, keys.ErrBadPurpose) {
		t.Fatalf("verifiers of mac: %v", err)
	}
}

// Concurrent rotations serialize: all succeed and exactly one key stays active.
func TestConcurrentRotation(t *testing.T) {
	ctx := context.Background()
	e := setup(t)
	var wg sync.WaitGroup
	errs := make(chan error, 3)
	for range 3 {
		wg.Go(func() {
			if _, err := e.m.Rotate(ctx, e.wsp, keywrap.PurposeData); err != nil {
				errs <- err
			}
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	ks, _ := e.m.Keys(ctx, e.wsp, keywrap.PurposeData)
	var versions []uint32
	actives := 0
	for _, k := range ks {
		versions = append(versions, k.Version)
		if k.Status == keys.StatusActive {
			actives++
		}
	}
	// Two Rotates can coincide on one staged key, so 2 to 4 versions, gap-free, the newest active.
	if len(versions) < 2 || versions[0] != 1 || versions[len(versions)-1] != uint32(len(versions)) || actives != 1 ||
		ks[len(ks)-1].Status != keys.StatusActive {
		t.Fatalf("versions %v, %d active", versions, actives)
	}
}

func TestDEKs(t *testing.T) {
	ctx := context.Background()
	e := setup(t)
	aad := []byte("kelso.aad.v1|approvals|apr_x|input")
	dek, w, err := e.m.NewDEK(ctx, e.wsp, aad)
	if err != nil || len(dek) != keys.DEKSize || bytes.Equal(dek, make([]byte, keys.DEKSize)) {
		t.Fatalf("new: %v", err)
	}
	got, err := e.m.OpenDEK(ctx, e.wsp, w, aad)
	if err != nil || !bytes.Equal(got, dek) {
		t.Fatalf("open: %v", err)
	}
	if _, err := e.m.OpenDEK(ctx, e.wsp, w, []byte("other row")); !errors.Is(err, keywrap.ErrUnwrap) {
		t.Fatalf("other aad: %v", err)
	}

	// After rotation, new DEKs use v2 and old ones still open; once v1 is disabled they don't, cache or not.
	if _, err := e.m.Rotate(ctx, e.wsp, keywrap.PurposeData); err != nil {
		t.Fatal(err)
	}
	_, w2, err := e.m.NewDEK(ctx, e.wsp, aad)
	if ref, _ := keys.ParseRef(w2.KeyRef); err != nil || ref.Version != 2 {
		t.Fatalf("new dek after rotation: %+v %v", ref, err)
	}
	if _, err := e.m.OpenDEK(ctx, e.wsp, w, aad); err != nil {
		t.Fatalf("retiring key: %v", err)
	}
	if err := e.m.DisableVersion(ctx, e.wsp, keywrap.PurposeData, 2); !errors.Is(err, keys.ErrActive) {
		t.Fatalf("disable active: %v", err)
	}
	if err := e.m.DisableVersion(ctx, e.wsp, keywrap.PurposeData, 1); err != nil {
		t.Fatal(err)
	}
	if _, err := e.m.OpenDEK(ctx, e.wsp, w, aad); !errors.Is(err, keys.ErrKeyUnusable) {
		t.Fatalf("disabled key: %v", err)
	}

	// A wrapped DEK from another workspace is refused before the backend sees it, even with the right AAD.
	other := e.bootstrap(t)
	if _, err := e.m.OpenDEK(ctx, other, w2, aad); !errors.Is(err, keys.ErrForeignRef) {
		t.Fatalf("foreign ref: %v", err)
	}
	// A forged reference naming the other workspace but this workspace's ciphertext doesn't open either.
	ref, _ := keys.ParseRef(w2.KeyRef)
	ref.Workspace = keywrap.WorkspaceID(other)
	if _, err := e.m.OpenDEK(ctx, other, keys.Wrapped{DEK: w2.DEK, KeyRef: keys.FormatRef(ref)}, aad); err == nil {
		t.Fatal("forged reference opened")
	}
	for _, bad := range []string{"", "{}", "not json", w2.KeyRef + " ", `{"backend":"fake"}`} {
		if _, err := e.m.OpenDEK(ctx, e.wsp, keys.Wrapped{DEK: w2.DEK, KeyRef: bad}, aad); err == nil {
			t.Errorf("ref %q accepted", bad)
		}
	}
}

// Crypto-shredding: after Shred nothing wraps, unwraps, signs or MACs, cached DEKs included.
func TestShred(t *testing.T) {
	ctx := context.Background()
	e := setup(t)
	aad := []byte("row")
	_, w, err := e.m.NewDEK(ctx, e.wsp, aad)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.m.OpenDEK(ctx, e.wsp, w, aad); err != nil { // now cached
		t.Fatal(err)
	}
	if err := e.m.Shred(ctx, e.wsp); err != nil {
		t.Fatal(err)
	}
	if _, err := e.m.OpenDEK(ctx, e.wsp, w, aad); err == nil {
		t.Fatal("opened after shred")
	}
	if _, _, err := e.m.NewDEK(ctx, e.wsp, aad); err == nil {
		t.Fatal("wrapped after shred")
	}
	if _, _, err := e.m.Sign(ctx, e.wsp, keywrap.PurposeLogSign, aad); err == nil {
		t.Fatal("signed after shred")
	}
	if _, _, err := e.m.MAC(ctx, e.wsp, "x", aad); err == nil {
		t.Fatal("mac after shred")
	}
	ks, _ := e.m.Keys(ctx, e.wsp, keywrap.PurposeData)
	if len(ks) != 1 || ks[0].Status != keys.StatusDisabled {
		t.Fatalf("records after shred: %+v", ks)
	}
}

func TestDue(t *testing.T) {
	ctx := context.Background()
	e := setup(t)
	due := func() []keywrap.Purpose {
		d, err := e.m.Due(ctx, e.wsp)
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	if d := due(); len(d) != 0 {
		t.Fatalf("fresh keys due: %v", d)
	}
	e.clock.Advance(30 * 24 * time.Hour)
	if d := due(); !slices.Equal(d, []keywrap.Purpose{keywrap.PurposeGrantSign}) {
		t.Fatalf("after 30 days: %v", d)
	}
	if _, err := e.m.Rotate(ctx, e.wsp, keywrap.PurposeGrantSign); err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(60 * 24 * time.Hour)
	if d := due(); !slices.Equal(d, []keywrap.Purpose{keywrap.PurposeTokenSign, keywrap.PurposeGrantSign}) {
		t.Fatalf("after 90 days: %v", d)
	}
}

func TestMAC(t *testing.T) {
	ctx := context.Background()
	e := setup(t)
	a, k, err := e.m.MAC(ctx, e.wsp, "pseudonym", []byte("alice@example.org"))
	if err != nil || len(a) != 32 || k.Purpose != keywrap.PurposeMAC {
		t.Fatalf("mac: %v", err)
	}
	b, _, _ := e.m.MAC(ctx, e.wsp, "cursor", []byte("alice@example.org"))
	if bytes.Equal(a, b) {
		t.Fatal("labels don't separate MACs")
	}
}

func TestRefRoundTrip(t *testing.T) {
	rapid.Check(t, func(rt *rapid.T) {
		r := keywrap.KeyRef{
			Backend:   rapid.StringMatching(`[a-z0-9]{1,12}`).Draw(rt, "backend"),
			Workspace: keywrap.WorkspaceID(rapid.String().Filter(func(s string) bool { return s != "" }).Draw(rt, "workspace")),
			Purpose:   keywrap.Purpose(rapid.SampledFrom([]string{"data", "mac", "token-sign"}).Draw(rt, "purpose")),
			KeyID:     rapid.StringN(1, 40, -1).Draw(rt, "kid"),
			Version:   rapid.Uint32Min(1).Draw(rt, "version"),
		}
		s := keys.FormatRef(r)
		if len(s) > 1024 {
			rt.Skip("longer than a stored reference may be")
		}
		got, err := keys.ParseRef(s)
		if err != nil || got != r {
			rt.Fatalf("round trip: %+v %v", got, err)
		}
	})
}

func FuzzParseRef(f *testing.F) {
	f.Add(keys.FormatRef(keywrap.KeyRef{Backend: "localfile", Workspace: "wsp_x", Purpose: "data", KeyID: "k", Version: 1}))
	f.Add(`{"backend":"a","workspace":"b","purpose":"c","key_id":"d","version":1}{}`)
	f.Add(`{"backend":"a","workspace":"b","purpose":"c","key_id":"d","version":1,"x":1}`)
	f.Add(`{"version":-1}`)
	f.Fuzz(func(t *testing.T, s string) {
		r, err := keys.ParseRef(s)
		if err != nil {
			if err.Error() != keys.ErrBadRef.Error() {
				t.Fatalf("error %q is not the fixed one", err)
			}
			return
		}
		if keys.FormatRef(r) != s {
			t.Fatalf("accepted a non-canonical reference")
		}
	})
}

// NewDEKIn and OpenDEKIn do what NewDEK and OpenDEK do, reading the records in the caller's transaction: their DEKs
// open either way, and another workspace's or a disabled version is refused.
func TestDEKsInTransaction(t *testing.T) {
	ctx := context.Background()
	e := setup(t)
	aad := []byte("kelso.aad.v1|withheld_items|w_x|value_enc")
	var dek, got []byte
	var w keys.Wrapped
	err := e.st.WithWorkspace(ctx, e.wsp, func(q *store.Queries) error {
		var err error
		if dek, w, err = e.m.NewDEKIn(ctx, q, e.wsp, aad); err != nil {
			return err
		}
		got, err = e.m.OpenDEKIn(ctx, q, e.wsp, w, aad)
		return err
	})
	if err != nil || len(dek) != keys.DEKSize || !bytes.Equal(got, dek) {
		t.Fatalf("in a transaction: %v", err)
	}
	if out, err := e.m.OpenDEK(ctx, e.wsp, w, aad); err != nil || !bytes.Equal(out, dek) {
		t.Fatalf("opened outside: %v", err)
	}
	other := e.bootstrap(t)
	err = e.st.WithWorkspace(ctx, other, func(q *store.Queries) error {
		_, err := e.m.OpenDEKIn(ctx, q, other, w, aad)
		return err
	})
	if !errors.Is(err, keys.ErrForeignRef) {
		t.Fatalf("another workspace's DEK: %v", err)
	}
	if _, err := e.m.Rotate(ctx, e.wsp, keywrap.PurposeData); err != nil {
		t.Fatal(err)
	}
	if err := e.m.DisableVersion(ctx, e.wsp, keywrap.PurposeData, 1); err != nil {
		t.Fatal(err)
	}
	err = e.st.WithWorkspace(ctx, e.wsp, func(q *store.Queries) error {
		_, err := e.m.OpenDEKIn(ctx, q, e.wsp, w, aad)
		return err
	})
	if !errors.Is(err, keys.ErrKeyUnusable) {
		t.Fatalf("disabled version: %v", err)
	}
}
