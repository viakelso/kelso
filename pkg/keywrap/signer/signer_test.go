package signer_test

import (
	"context"
	"crypto/ed25519"
	"errors"
	"testing"
	"time"

	"viakelso.com/kelso/pkg/keywrap"
	"viakelso.com/kelso/pkg/keywrap/envelope"
	"viakelso.com/kelso/pkg/keywrap/envelope/envtest"
	"viakelso.com/kelso/pkg/keywrap/signer"
	"viakelso.com/kelso/pkg/keywrap/signer/signertest"
)

const (
	wspA keywrap.WorkspaceID = "wsp_aaaaaaaaaaaaaaaaaaaaaaaaaa"
	wspB keywrap.WorkspaceID = "wsp_bbbbbbbbbbbbbbbbbbbbbbbbbb"
)

var opts = signertest.Options{A: wspA, B: wspB}

func newEnvelope(t *testing.T) envelope.Split {
	return envelope.Split{Deployment: envtest.NewKeyring(t), Workspaces: envelope.New(envtest.NewRoot(t), envelope.NewMemory())}
}

// The file default: workspace signing keys in the envelope (the database, wrapped by the root key).
func TestEnvelopeConformance(t *testing.T) {
	signertest.Run(t, func(t *testing.T) keywrap.Signer { return newEnvelope(t) }, opts)
}

// The keyring file itself (the gateway identity's backend; workspace keys before ADR-0046).
func TestKeyringConformance(t *testing.T) {
	signertest.Run(t, func(t *testing.T) keywrap.Signer { return envtest.NewKeyring(t) }, signertest.Options{A: wspA, B: wspB, Unguarded: true})
}

// A non-exporting service behind Remote: the private keys stay in the HSM double.
func TestRemoteConformance(t *testing.T) {
	signertest.Run(t, func(*testing.T) keywrap.Signer { return signer.NewRemote(signertest.NewHSM()) }, opts)
}

// A Mux that makes new keys in the HSM behaves like a backend of its own.
func TestMuxConformance(t *testing.T) {
	signertest.Run(t, func(t *testing.T) keywrap.Signer {
		return signer.Mux{Default: newEnvelope(t), Remotes: map[string]keywrap.Signer{"hsm": signer.NewRemote(signertest.NewHSM())}, Create: "hsm"}
	}, opts)
}

// TestMuxMovesToARemote: a workspace whose signing keys were file keys moves to the HSM. The next version is made
// there, numbered above the file versions, and the file versions keep signing (the overlap) through their refs.
func TestMuxMovesToARemote(t *testing.T) {
	ctx := t.Context()
	env, hsm := newEnvelope(t), signertest.NewHSM()
	v1, err := env.Rotate(ctx, wspA, keywrap.PurposeTokenSign)
	if err != nil {
		t.Fatal(err)
	}
	v2, err := env.Rotate(ctx, wspA, keywrap.PurposeTokenSign)
	if err != nil {
		t.Fatal(err)
	}
	m := signer.Mux{Default: env, Remotes: map[string]keywrap.Signer{"hsm": signer.NewRemote(hsm)}, Create: "hsm"}
	if cur, err := m.Current(ctx, wspA, keywrap.PurposeTokenSign); err != nil || cur != v2 {
		t.Fatalf("Current before the move = %+v, %v; want the file key %+v", cur, err, v2)
	}
	v3, err := m.Rotate(ctx, wspA, keywrap.PurposeTokenSign)
	if err != nil {
		t.Fatal(err)
	}
	if v3.Backend != "hsm" || v3.Version != v2.Version+1 {
		t.Fatalf("new key = %+v; want hsm version %d", v3, v2.Version+1)
	}
	if cur, err := m.Current(ctx, wspA, keywrap.PurposeTokenSign); err != nil || cur != v3 {
		t.Fatalf("Current after the move = %+v, %v; want %+v", cur, err, v3)
	}
	for _, ref := range []keywrap.KeyRef{v1, v2, v3} {
		pk, err := m.Public(ctx, ref)
		if err != nil {
			t.Fatal(err)
		}
		sig, err := m.Sign(ctx, ref, []byte("m"))
		if err != nil || !ed25519.Verify(pk.(ed25519.PublicKey), []byte("m"), sig) {
			t.Fatalf("%s v%d does not sign: %v", ref.Backend, ref.Version, err)
		}
	}
	if hsm.Signs() != 1 {
		t.Fatalf("the HSM made %d signatures; want 1 (only v3 is its key)", hsm.Signs())
	}
	// Moving back to the file backend keeps the versions rising too.
	back := signer.Mux{Default: env, Remotes: m.Remotes}
	v4, err := back.Rotate(ctx, wspA, keywrap.PurposeTokenSign)
	if err != nil || v4.Backend != envelope.Backend || v4.Version != v3.Version+1 {
		t.Fatalf("back to the file backend: %+v, %v; want envelope version %d", v4, err, v3.Version+1)
	}
	// Shredding reaches every backend.
	if err := m.Disable(ctx, wspA); err != nil {
		t.Fatal(err)
	}
	for _, ref := range []keywrap.KeyRef{v2, v3} {
		if _, err := m.Sign(ctx, ref, []byte("m")); err == nil {
			t.Fatalf("%s v%d signs after Disable", ref.Backend, ref.Version)
		}
	}
}

// The deployment's identity key stays in the default backend even when new keys go to a remote.
func TestMuxKeepsDeploymentKeysLocal(t *testing.T) {
	ctx := t.Context()
	m := signer.Mux{Default: newEnvelope(t), Remotes: map[string]keywrap.Signer{"hsm": signer.NewRemote(signertest.NewHSM())}, Create: "hsm"}
	ref, err := m.Rotate(ctx, keywrap.WorkspaceDeployment, keywrap.PurposeGatewayIdentity)
	if err != nil || ref.Backend != "localfile" {
		t.Fatalf("identity key = %+v, %v; want it in the keyring", ref, err)
	}
	bad := signer.Mux{Default: newEnvelope(t), Create: "nowhere"}
	if _, err := bad.Rotate(ctx, wspA, keywrap.PurposeTokenSign); !errors.Is(err, signer.ErrUnknownBackend) {
		t.Fatalf("Create naming no backend: %v; want ErrUnknownBackend", err)
	}
}

func TestRemoteRefusesLongMessages(t *testing.T) {
	ctx := t.Context()
	signertest.Run(t, func(*testing.T) keywrap.Signer {
		h := signertest.NewHSM()
		h.Max = 4096
		return signer.NewRemote(h)
	}, signertest.Options{A: wspA, B: wspB, MaxMessage: 4096})
	h := signertest.NewHSM()
	h.Max = 4096
	r := signer.NewRemote(h)
	ref, err := r.Rotate(ctx, wspA, keywrap.PurposeGrantSign)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Sign(ctx, ref, make([]byte, 4097)); !errors.Is(err, signer.ErrTooLong) {
		t.Fatalf("a 4097-byte message: %v; want ErrTooLong", err)
	}
}

// liar returns signatures by a key other than the one it publishes.
type liar struct{ *signertest.HSM }

func (l liar) Sign(ctx context.Context, wsp keywrap.WorkspaceID, p keywrap.Purpose, k signer.Key, m []byte) ([]byte, error) {
	_, priv, _ := ed25519.GenerateKey(nil)
	return ed25519.Sign(priv, m), nil
}

func TestRemoteChecksEverySignature(t *testing.T) {
	ctx := t.Context()
	r := signer.NewRemote(liar{signertest.NewHSM()})
	ref, err := r.Rotate(ctx, wspA, keywrap.PurposeLogSign)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Sign(ctx, ref, []byte("m")); !errors.Is(err, signer.ErrBadSignature) {
		t.Fatalf("a wrong signature: %v; want ErrBadSignature", err)
	}
	if _, err := r.Rotate(ctx, wspA, keywrap.PurposeData); !errors.Is(err, keywrap.ErrUnsupported) {
		t.Fatalf("a remote data key: %v; want ErrUnsupported", err)
	}
	if err := r.ScheduleDestroy(ctx, wspA, 7*24*time.Hour); err != nil {
		t.Fatal(err)
	}
}

// The public-key cache is bounded: a cell that signs with many versions doesn't grow it without end, and a version
// dropped from it is fetched again.
func TestRemotePublicKeyCacheIsBounded(t *testing.T) {
	ctx := t.Context()
	r := signer.NewRemote(signertest.NewHSM())
	var first keywrap.KeyRef
	for i := range signer.MaxCachedPublicKeys + 50 {
		ref, err := r.Rotate(ctx, wspA, keywrap.PurposeTokenSign)
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			first = ref
		}
		if _, err := r.Public(ctx, ref); err != nil {
			t.Fatal(err)
		}
	}
	if n := r.CachedPublicKeys(); n > signer.MaxCachedPublicKeys {
		t.Fatalf("%d cached public keys, want at most %d", n, signer.MaxCachedPublicKeys)
	}
	sig, err := r.Sign(ctx, first, []byte("m"))
	if err != nil {
		t.Fatal(err)
	}
	pub, err := r.Public(ctx, first)
	if err != nil || !ed25519.Verify(pub.(ed25519.PublicKey), []byte("m"), sig) {
		t.Fatalf("the first version after eviction: %v", err)
	}
}
