package keys_test

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"viakelso.com/kelso/gateway/internal/keys"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/keywrap"
)

// MAC keys (ADR-0053): a rotation makes a new key active at once; the previous one keeps verifying by its version for
// the overlap, and not after it; --revoke-previous ends it at once.
func TestRotateMACWithOverlap(t *testing.T) {
	ctx := context.Background()
	e := setup(t)
	data := []byte("cursor")
	m1, k1, err := e.m.MAC(ctx, e.wsp, "label", data)
	if err != nil || k1.Version != 1 {
		t.Fatal(k1, err)
	}
	r, err := e.m.RotateMAC(ctx, e.wsp, keywrap.PurposeMAC, keys.RotateSigningOptions{})
	if err != nil || !r.Activated || r.New.Version != 2 || r.RetireAfter == nil ||
		!r.RetireAfter.Equal(e.clock.Now().Add(keys.Overlap[keywrap.PurposeMAC])) {
		t.Fatalf("rotate: %+v %v", r, err)
	}
	if _, k, _ := e.m.MAC(ctx, e.wsp, "label", data); k.Version != 2 {
		t.Fatalf("new MACs under v%d", k.Version)
	}
	got, _, err := e.m.MACWith(ctx, e.wsp, 1, "label", data)
	if err != nil || !bytes.Equal(got, m1) {
		t.Fatalf("v1 inside the overlap: %v", err)
	}
	if ks, err := e.m.MACKeys(ctx, e.wsp); err != nil || len(ks) != 2 || ks[0].Version != 2 || ks[1].Version != 1 {
		t.Fatalf("MACKeys: %+v %v", ks, err)
	}
	e.clock.Advance(keys.Overlap[keywrap.PurposeMAC])
	if _, _, err := e.m.MACWith(ctx, e.wsp, 1, "label", data); !errors.Is(err, keys.ErrKeyUnusable) {
		t.Fatalf("v1 past the overlap: %v", err)
	}
	if ks, _ := e.m.MACKeys(ctx, e.wsp); len(ks) != 1 {
		t.Fatalf("MACKeys past the overlap: %+v", ks)
	}
	if _, _, err := e.m.MACWith(ctx, e.wsp, 9, "label", data); !errors.Is(err, keys.ErrKeyUnusable) {
		t.Fatalf("an unknown version: %v", err)
	}
	if _, err := e.m.RotateMAC(ctx, e.wsp, keywrap.PurposeMAC, keys.RotateSigningOptions{Overlap: time.Minute}); !errors.Is(err, keys.ErrOverlap) {
		t.Fatalf("a 1-minute overlap: %v", err)
	}
	r, err = e.m.RotateMAC(ctx, e.wsp, keywrap.PurposeMAC, keys.RotateSigningOptions{RevokePrevious: true})
	if err != nil || r.New.Version != 3 || len(r.Revoked) != 2 || r.RetireAfter != nil {
		t.Fatalf("revoke: %+v %v", r, err)
	}
	if _, _, err := e.m.MACWith(ctx, e.wsp, 2, "label", data); !errors.Is(err, keys.ErrKeyUnusable) {
		t.Fatalf("v2 after the revocation: %v", err)
	}
	if r, err := e.m.RotateMAC(ctx, e.wsp, keywrap.PurposeEventCursor, keys.RotateSigningOptions{}); err != nil || r.New.Version != 2 {
		t.Fatalf("event-cursor: %+v %v", r, err)
	}
	for _, p := range []keywrap.Purpose{keywrap.PurposeData, keywrap.PurposeTokenSign} {
		if _, err := e.m.RotateMAC(ctx, e.wsp, p, keys.RotateSigningOptions{}); !errors.Is(err, keys.ErrBadPurpose) {
			t.Fatalf("%s through RotateMAC: %v", p, err)
		}
	}
	if _, err := e.m.RotateMAC(ctx, e.wsp, keywrap.PurposeMAC, keys.RotateSigningOptions{IfDue: true}); !errors.Is(err, keys.ErrNotDue) {
		t.Fatalf("a scheduled MAC rotation: %v", err)
	}
}

// Data keys (ADR-0053): RewrapDEKIn moves a stored data key onto the active KEK version without changing it, and
// RetireKEKIn then disables the old version, after which a data key still under it no longer opens.
func TestRewrapDEKAndRetireKEK(t *testing.T) {
	ctx := context.Background()
	e := setup(t)
	aad := []byte("row")
	dek, w1, err := e.m.NewDEK(ctx, e.wsp, aad)
	if err != nil {
		t.Fatal(err)
	}
	_, stale, _ := e.m.NewDEK(ctx, e.wsp, aad)
	k2, err := e.m.RotateKEK(ctx, e.wsp, keywrap.PurposeData)
	if err != nil || k2.Version != 2 {
		t.Fatal(k2, err)
	}
	if _, err := e.m.RotateKEK(ctx, e.wsp, keywrap.PurposeMAC); !errors.Is(err, keys.ErrBadPurpose) {
		t.Fatalf("RotateKEK of mac: %v", err)
	}
	var w2 keys.Wrapped
	tx := func(fn func(q *store.Queries) error) {
		t.Helper()
		if err := e.st.WithWorkspace(ctx, e.wsp, fn); err != nil {
			t.Fatal(err)
		}
	}
	tx(func(q *store.Queries) error {
		var moved bool
		w2, moved, err = e.m.RewrapDEKIn(ctx, q, e.wsp, keywrap.PurposeData, w1, aad)
		if err != nil || !moved || w2.KeyRef != keys.FormatRef(k2.Ref) || bytes.Equal(w2.DEK, w1.DEK) {
			t.Fatalf("rewrap: %+v %v %v", w2, moved, err)
		}
		if again, moved, err := e.m.RewrapDEKIn(ctx, q, e.wsp, keywrap.PurposeData, w2, aad); err != nil || moved || again.KeyRef != w2.KeyRef {
			t.Fatalf("rewrap of a moved key: %v %v", moved, err)
		}
		if _, _, err := e.m.RewrapDEKIn(ctx, q, e.wsp, keywrap.PurposeData, w1, []byte("another row")); err == nil {
			t.Fatal("rewrapped under another row's associated data")
		}
		if _, _, err := e.m.RewrapDEKIn(ctx, q, e.wsp, keywrap.PurposeEventQueue, w1, aad); !errors.Is(err, keys.ErrForeignRef) {
			t.Fatalf("a data key's reference under event-queue: %v", err)
		}
		if _, _, err := e.m.RewrapDEKIn(ctx, q, e.wsp, keywrap.PurposeMAC, w1, aad); !errors.Is(err, keys.ErrBadPurpose) {
			t.Fatalf("mac: %v", err)
		}
		return nil
	})
	got, err := e.m.OpenDEK(ctx, e.wsp, w2, aad)
	if err != nil || !bytes.Equal(got, dek) {
		t.Fatalf("the rewrapped data key: %v", err)
	}
	tx(func(q *store.Queries) error {
		gone, err := e.m.RetireKEKIn(ctx, q, e.wsp, keywrap.PurposeData, k2.Version)
		if err != nil || len(gone) != 1 || gone[0].Version != 1 || gone[0].Status != keys.StatusDisabled {
			t.Fatalf("retire: %+v %v", gone, err)
		}
		return nil
	})
	if _, err := e.m.OpenDEK(ctx, e.wsp, stale, aad); !errors.Is(err, keys.ErrKeyUnusable) {
		t.Fatalf("a data key left under the retired version: %v", err)
	}
	if got, err := e.m.OpenDEK(ctx, e.wsp, w2, aad); err != nil || !bytes.Equal(got, dek) {
		t.Fatalf("after the retirement: %v", err)
	}
	if k, _ := e.m.Current(ctx, e.wsp, keywrap.PurposeData); k.Version != 2 || k.Status != keys.StatusActive {
		t.Fatalf("the active version: %+v", k)
	}
}
