package tunnelhub_test

import (
	"errors"
	"testing"
	"time"

	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/keys"
	"viakelso.com/kelso/gateway/internal/tunnelhub"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/keywrap"
)

// TestKeysetChainsThroughAGrantKeyRotation (ADR-0047): after keys rotate-signing --purpose grant-sign the new key is
// active at once, and the keyset that carries it is signed by the previous key while its overlap lasts, so a broker
// that pins only the previous key accepts it by itself. After --revoke-previous the new key signs, which no broker pins
// yet: every broker needs a local re-pin (06 Gateway keys: recovery from a stolen grant key).
func TestKeysetChainsThroughAGrantKeyRotation(t *testing.T) {
	w := newWorld(t)
	ctx, now := w.ctx, time.Now()
	doc, err := w.hub.Keyset(ctx, w.wsp)
	if err != nil {
		t.Fatal(err)
	}
	atJoin, err := grant.DecodeKeyset(doc)
	if err != nil || len(atJoin.Keys) != 1 {
		t.Fatalf("keyset at join: %+v, %v", atJoin, err)
	}
	r, err := w.km.RotateSigning(ctx, w.wsp, keywrap.PurposeGrantSign, keys.RotateSigningOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if doc, err = w.hub.Keyset(ctx, w.wsp); err != nil {
		t.Fatal(err)
	}
	moved, err := grant.VerifyKeyset(doc, atJoin, now)
	if err != nil {
		t.Fatalf("a broker pinning only the previous key refuses the rotated keyset: %v", err)
	}
	if len(moved.Keys) != 2 || moved.Keys[0].Kid != r.New.ID || moved.Keys[1].Exp == nil {
		t.Fatalf("rotated keyset: %+v; want the new key and the previous one with its end", moved.Keys)
	}

	r, err = w.km.RotateSigning(ctx, w.wsp, keywrap.PurposeGrantSign, keys.RotateSigningOptions{RevokePrevious: true})
	if err != nil {
		t.Fatal(err)
	}
	if doc, err = w.hub.Keyset(ctx, w.wsp); err != nil {
		t.Fatal(err)
	}
	if _, err := grant.VerifyKeyset(doc, atJoin, now); err == nil {
		t.Fatal("a broker pinning only a revoked key accepted the keyset after the revocation")
	}
	if _, err := grant.VerifyKeyset(doc, moved, now); err == nil {
		t.Fatal("the keyset after the revocation was signed by a revoked key")
	}
	after, err := grant.DecodeKeyset(doc)
	if err != nil || len(after.Keys) != 1 || after.Keys[0].Kid != r.New.ID {
		t.Fatalf("keyset after the revocation: %+v, %v; want only the new key", after.Keys, err)
	}
}

// The whole installation was off. The gateway changes a grant key that is due when it starts, and the broker, which pins the
// key from before, follows it however long the pause was: the key before still signs the keyset that brings the new one.
func TestTheKeysetAfterTheInstallationWasOff(t *testing.T) {
	for name, pause := range map[string]time.Duration{
		"a weekend": 62 * time.Hour, "40 days": 40 * 24 * time.Hour, "13 months": 396 * 24 * time.Hour,
	} {
		t.Run(name, func(t *testing.T) {
			clock := fakes.NewClock(time.Now())
			w := newWorld(t, func(c *tunnelhub.Config) { c.Clock = clock })
			doc, err := w.hub.Keyset(w.ctx, w.wsp)
			if err != nil {
				t.Fatal(err)
			}
			pinned, err := grant.DecodeKeyset(doc)
			if err != nil {
				t.Fatal(err)
			}

			clock.Advance(pause)
			km := keys.New(w.st, w.kw, keys.WithClock(clock.Now))
			w.start(func(c *tunnelhub.Config) { c.Clock, c.Data, c.Grant = clock, km, km })
			if _, err := km.RotateSigning(w.ctx, w.wsp, keywrap.PurposeGrantSign, keys.RotateSigningOptions{IfDue: true}); err != nil && !errors.Is(err, keys.ErrNotDue) {
				t.Fatal(err)
			}
			active, err := km.Current(w.ctx, w.wsp, keywrap.PurposeGrantSign)
			if err != nil {
				t.Fatal(err)
			}
			if doc, err = w.hub.Keyset(w.ctx, w.wsp); err != nil {
				t.Fatal(err)
			}
			now := pinned
			if changed := active.ID != pinned.Keys[0].Kid; changed != (pause > keys.RotateEvery[keywrap.PurposeGrantSign]) {
				t.Fatalf("the grant key changed: %v", changed)
			} else if changed {
				if now, err = grant.VerifyKeyset(doc, pinned, clock.Now()); err != nil {
					t.Fatalf("the broker refuses the keyset: %v", err)
				}
			}
			if now.Keys[0].Kid != active.ID {
				t.Errorf("the broker doesn't know the key that signs now")
			}
		})
	}
}
