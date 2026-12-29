// Package roottest is the conformance suite every rootkey.Root backend passes (ADR-0046): the file keyring, and each
// remote KMS adapter against its service or an emulator.
package roottest

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"testing"

	"viakelso.com/kelso/pkg/keywrap/rootkey"
)

// Run runs the suite against a fresh backend from newRoot, one per subtest. The backend may start with or without a
// current version: the suite rotates once first.
func Run(t *testing.T, newRoot func(t *testing.T) rootkey.Root) {
	t.Helper()
	ctx := context.Background()
	key := func(t *testing.T) []byte {
		b := make([]byte, 32)
		if _, err := rand.Read(b); err != nil {
			t.Fatal(err)
		}
		return b
	}
	start := func(t *testing.T) (rootkey.Root, rootkey.Ref) {
		r := newRoot(t)
		ref, err := r.Rotate(ctx)
		if err != nil {
			t.Fatalf("Rotate: %v", err)
		}
		cur, err := r.Current(ctx)
		if err != nil || cur != ref {
			t.Fatalf("Current = %v, %v; want %v", cur, err, ref)
		}
		return r, ref
	}

	t.Run("round trip, and the ciphertext holds no plaintext", func(t *testing.T) {
		r, ref := start(t)
		p := key(t)
		c, err := r.Wrap(ctx, ref, p, []byte("aad"))
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(c, p) {
			t.Fatal("the ciphertext contains the plaintext")
		}
		got, err := r.Unwrap(ctx, ref, c, []byte("aad"))
		if err != nil || !bytes.Equal(got, p) {
			t.Fatalf("Unwrap = %v; want the plaintext back", err)
		}
	})

	t.Run("a different aad or a tampered ciphertext is ErrUnwrap", func(t *testing.T) {
		r, ref := start(t)
		c, err := r.Wrap(ctx, ref, key(t), []byte("workspace A"))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := r.Unwrap(ctx, ref, c, []byte("workspace B")); !errors.Is(err, rootkey.ErrUnwrap) {
			t.Fatalf("other aad: %v; want ErrUnwrap", err)
		}
		bad := bytes.Clone(c)
		bad[len(bad)-1] ^= 1
		if _, err := r.Unwrap(ctx, ref, bad, []byte("workspace A")); !errors.Is(err, rootkey.ErrUnwrap) {
			t.Fatalf("tampered: %v; want ErrUnwrap", err)
		}
	})

	t.Run("rotation: new wraps use the new version, the old one still unwraps", func(t *testing.T) {
		r, v1 := start(t)
		p := key(t)
		c1, err := r.Wrap(ctx, v1, p, nil)
		if err != nil {
			t.Fatal(err)
		}
		v2, err := r.Rotate(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if v2 == v1 {
			t.Fatalf("Rotate returned the same version %v", v2)
		}
		if cur, err := r.Current(ctx); err != nil || cur != v2 {
			t.Fatalf("Current after Rotate = %v, %v; want %v", cur, err, v2)
		}
		if got, err := r.Unwrap(ctx, v1, c1, nil); err != nil || !bytes.Equal(got, p) {
			t.Fatalf("old version no longer unwraps: %v", err)
		}
		c2, err := r.Wrap(ctx, v2, p, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := r.Unwrap(ctx, v2, c2, nil); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("a reference to another key is refused", func(t *testing.T) {
		r, ref := start(t)
		other := ref
		other.KeyID += "-other"
		if _, err := r.Wrap(ctx, other, key(t), nil); err == nil {
			t.Fatal("Wrap under an unknown key succeeded")
		}
		c, err := r.Wrap(ctx, ref, key(t), nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := r.Unwrap(ctx, other, c, nil); err == nil {
			t.Fatal("Unwrap under an unknown key succeeded")
		}
	})
}
