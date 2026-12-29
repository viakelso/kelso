// Package signertest is the conformance suite every keywrap.Signer backend passes (ADR-0047): the file default (the
// keyring, the envelope), and each remote adapter (signer.Remote over a KMS, Vault transit or PKCS#11 client) against
// its service or an emulator. It also holds HSM, an in-memory signing service that never lets its private keys out,
// to show that the gateway signs through a backend it can't read keys from.
package signertest

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"testing"

	"viakelso.com/kelso/pkg/keywrap"
	"viakelso.com/kelso/pkg/keywrap/signer"
)

// Options tune the suite to a backend.
type Options struct {
	// Workspaces are two workspace ids the backend accepts (the suite needs two to check isolation).
	A, B keywrap.WorkspaceID
	// MaxMessage is the longest message the backend signs whole; 0 means the suite signs 64 KiB, the largest grant.
	MaxMessage int
	// Unguarded skips the check that Disable refuses keywrap.WorkspaceDeployment, for a raw keyring that the gateway
	// reaches only through envelope.Split, which keeps workspace paths away from the deployment's keys.
	Unguarded bool
}

// Run runs the suite against a fresh backend from newSigner, one per subtest.
func Run(t *testing.T, newSigner func(t *testing.T) keywrap.Signer, o Options) {
	t.Helper()
	ctx := context.Background()
	purposes := []keywrap.Purpose{keywrap.PurposeTokenSign, keywrap.PurposeGrantSign, keywrap.PurposeLogSign}

	t.Run("pure Ed25519 over the whole message, for every signing purpose", func(t *testing.T) {
		s := newSigner(t)
		sizes := []int{0, 1, 300, 4096}
		if o.MaxMessage == 0 {
			sizes = append(sizes, 64<<10)
		}
		for _, p := range purposes {
			ref, err := s.Rotate(ctx, o.A, p)
			if err != nil {
				t.Fatalf("Rotate %s: %v", p, err)
			}
			if cur, err := s.Current(ctx, o.A, p); err != nil || cur != ref {
				t.Fatalf("Current %s = %+v, %v; want %+v", p, cur, err, ref)
			}
			pub := public(t, s, ref)
			for _, n := range sizes {
				msg := random(t, n)
				sig, err := s.Sign(ctx, ref, msg)
				if err != nil {
					t.Fatalf("Sign %s, %d bytes: %v", p, n, err)
				}
				// ed25519.Verify is RFC 8032 pure Ed25519: an Ed25519ph signature or one over a digest fails here.
				if !ed25519.Verify(pub, msg, sig) {
					t.Fatalf("%s: the signature over %d bytes is not pure Ed25519 under Public", p, n)
				}
			}
		}
	})

	t.Run("a new version keeps the old one signing, under its own public key", func(t *testing.T) {
		s := newSigner(t)
		v1, err := s.Rotate(ctx, o.A, keywrap.PurposeTokenSign)
		if err != nil {
			t.Fatal(err)
		}
		v2, err := s.Rotate(ctx, o.A, keywrap.PurposeTokenSign)
		if err != nil {
			t.Fatal(err)
		}
		if v2.Version <= v1.Version {
			t.Fatalf("versions %d then %d; want rising", v1.Version, v2.Version)
		}
		if cur, err := s.Current(ctx, o.A, keywrap.PurposeTokenSign); err != nil || cur != v2 {
			t.Fatalf("Current = %+v, %v; want the new version", cur, err)
		}
		p1, p2 := public(t, s, v1), public(t, s, v2)
		if p1.Equal(p2) {
			t.Fatal("two versions share a public key")
		}
		msg := []byte("signed by the previous version during the overlap")
		sig, err := s.Sign(ctx, v1, msg)
		if err != nil || !ed25519.Verify(p1, msg, sig) {
			t.Fatalf("the previous version no longer signs: %v", err)
		}
		if again := public(t, s, v1); !again.Equal(p1) {
			t.Fatal("the previous version's public key changed")
		}
	})

	t.Run("a reference to another workspace, purpose or version signs nothing", func(t *testing.T) {
		s := newSigner(t)
		ref, err := s.Rotate(ctx, o.A, keywrap.PurposeGrantSign)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.Rotate(ctx, o.B, keywrap.PurposeGrantSign); err != nil {
			t.Fatal(err)
		}
		for name, bad := range map[string]keywrap.KeyRef{
			"other workspace": func() keywrap.KeyRef { r := ref; r.Workspace = o.B; return r }(),
			"other purpose":   func() keywrap.KeyRef { r := ref; r.Purpose = keywrap.PurposeLogSign; return r }(),
			"unknown version": func() keywrap.KeyRef { r := ref; r.Version += 7; return r }(),
			"other key id":    func() keywrap.KeyRef { r := ref; r.KeyID += "x"; return r }(),
		} {
			if sig, err := s.Sign(ctx, bad, []byte("m")); err == nil {
				t.Errorf("%s: Sign returned a signature (%d bytes)", name, len(sig))
			}
		}
	})

	t.Run("Disable stops one workspace's signing at once and leaves the other", func(t *testing.T) {
		s := newSigner(t)
		a, err := s.Rotate(ctx, o.A, keywrap.PurposeLogSign)
		if err != nil {
			t.Fatal(err)
		}
		b, err := s.Rotate(ctx, o.B, keywrap.PurposeLogSign)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Disable(ctx, o.A); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Sign(ctx, a, []byte("m")); err == nil {
			t.Fatal("a disabled workspace's key still signs")
		}
		if _, err := s.Sign(ctx, b, []byte("m")); err != nil {
			t.Fatalf("another workspace stopped signing: %v", err)
		}
		if err := s.Disable(ctx, keywrap.WorkspaceDeployment); err == nil && !o.Unguarded {
			t.Fatal("Disable accepted the deployment's keys")
		}
	})

	t.Run("RotateAbove numbers the new version above the floor", func(t *testing.T) {
		s := newSigner(t)
		ar, ok := s.(signer.AboveRotator)
		if !ok {
			t.Skip("the backend numbers its own versions only")
		}
		ref, err := ar.RotateAbove(ctx, o.A, keywrap.PurposeTokenSign, 41)
		if err != nil || ref.Version != 42 {
			t.Fatalf("RotateAbove(41) = %+v, %v; want version 42", ref, err)
		}
		next, err := s.Rotate(ctx, o.A, keywrap.PurposeTokenSign)
		if err != nil || next.Version != 43 {
			t.Fatalf("Rotate after it = %+v, %v; want version 43", next, err)
		}
	})
}

func public(t *testing.T, s keywrap.Signer, ref keywrap.KeyRef) ed25519.PublicKey {
	t.Helper()
	pk, err := s.Public(context.Background(), ref)
	if err != nil {
		t.Fatalf("Public %+v: %v", ref, err)
	}
	pub, ok := pk.(ed25519.PublicKey)
	if !ok || len(pub) != ed25519.PublicKeySize {
		t.Fatalf("Public %+v is %T, not Ed25519", ref, pk)
	}
	return pub
}

func random(t *testing.T, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}
