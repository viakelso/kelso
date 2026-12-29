package gatewayid

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"
)

func TestAuditKeysStatement(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	pub, _ := priv.Public().(ed25519.PublicKey)
	s := NewSigner(priv)
	a := AuditKeys{V: Version, Origin: "https://kelso.example.org", Log: "kelso.example.org/audit/wsp_x",
		Keys: []AuditKey{{VKey: "kelso.example.org/audit/wsp_x+0a1b2c3d+AAAA", From: 0, Until: 10}, {VKey: "k2", From: 10}}, Iat: 1}
	b, err := SignAuditKeys(context.Background(), s, a)
	if err != nil {
		t.Fatal(err)
	}
	got, err := VerifyAuditKeys(GID(pub), b, "https://KELSO.example.org:443")
	if err != nil || len(got.Keys) != 2 || got.Keys[1].Until != 0 || got.Log != a.Log {
		t.Fatalf("%+v %v", got, err)
	}
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	otherPub, _ := other.Public().(ed25519.PublicKey)
	if _, err := VerifyAuditKeys(GID(otherPub), b, a.Origin); !errors.Is(err, ErrAuditKeys) {
		t.Fatalf("another pinned identity: %v", err)
	}
	if _, err := VerifyAuditKeys(GID(pub), b, "https://other.example.org"); !errors.Is(err, ErrAuditKeys) {
		t.Fatalf("another origin: %v", err)
	}
	b[len(b)-1] ^= 1
	if _, err := VerifyAuditKeys(GID(pub), b, a.Origin); !errors.Is(err, ErrAuditKeys) {
		t.Fatalf("tampered: %v", err)
	}
	// A binding is never read as an audit keys statement.
	bind, err := SignBinding(context.Background(), s, Binding{V: Version, Origin: a.Origin, SPKI: [][]byte{make([]byte, 32)}, Iat: 1, Exp: 2})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyAuditKeys(GID(pub), bind, a.Origin); !errors.Is(err, ErrAuditKeys) {
		t.Fatalf("binding accepted: %v", err)
	}
	for name, bad := range map[string]AuditKeys{
		"no keys":   {V: Version, Origin: a.Origin, Log: a.Log},
		"duplicate": {V: Version, Origin: a.Origin, Log: a.Log, Keys: []AuditKey{{VKey: "k"}, {VKey: "k"}}},
		"window":    {V: Version, Origin: a.Origin, Log: a.Log, Keys: []AuditKey{{VKey: "k", From: 5, Until: 4}}},
		"origin":    {V: Version, Origin: "http://x", Log: a.Log, Keys: []AuditKey{{VKey: "k"}}},
	} {
		if _, err := SignAuditKeys(context.Background(), s, bad); err == nil {
			t.Fatalf("%s signed", name)
		}
	}
}

// After an identity rotation the statement is signed by the new key: it verifies through the rotation chain from
// the pinned key, and not without it, nor through a chain that doesn't reach the signer.
func TestAuditKeysAfterRotation(t *testing.T) {
	a, b, c, x := key("a"), key("b"), key("c"), key("x")
	st := AuditKeys{V: Version, Origin: "https://kelso.example.org", Log: "kelso.example.org/audit/wsp_x", Keys: []AuditKey{{VKey: "k"}}, Iat: 1}
	byC, err := SignAuditKeys(context.Background(), NewSigner(c), st)
	if err != nil {
		t.Fatal(err)
	}
	abc := chain(t, a, b, c)
	if _, err := VerifyAuditKeysChain(GID(pubOf(a)), abc, pubOf(c), byC, st.Origin); err != nil {
		t.Fatalf("rotated: %v", err)
	}
	if _, err := VerifyAuditKeysChain(GID(pubOf(c)), nil, pubOf(c), byC, st.Origin); err != nil {
		t.Fatalf("pinned signer: %v", err)
	}
	// An older key on a served prefix of the chain (b, rotated away, perhaps because it leaked) is refused
	// when the connection verified c; and so is the pinned key itself once the gateway has moved on.
	byB, err := SignAuditKeys(context.Background(), NewSigner(b), st)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyAuditKeysChain(GID(pubOf(a)), abc[:1], pubOf(c), byB, st.Origin); !errors.Is(err, ErrAuditKeys) {
		t.Fatalf("older key on a truncated chain: %v", err)
	}
	byA, err := SignAuditKeys(context.Background(), NewSigner(a), st)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyAuditKeysChain(GID(pubOf(a)), abc, pubOf(c), byA, st.Origin); !errors.Is(err, ErrAuditKeys) {
		t.Fatalf("the rotated-away pinned key: %v", err)
	}
	if _, err := VerifyAuditKeysChain(GID(pubOf(a)), abc, nil, byC, st.Origin); !errors.Is(err, ErrAuditKeys) {
		t.Fatalf("no verified current identity: %v", err)
	}
	for name, cs := range map[string]struct {
		pinned []byte
		chain  [][]byte
	}{
		"no chain":            {GID(pubOf(a)), nil},
		"chain stops early":   {GID(pubOf(a)), abc[:1]},
		"pinned not on chain": {GID(pubOf(x)), abc},
	} {
		if _, err := VerifyAuditKeysChain(cs.pinned, cs.chain, pubOf(c), byC, st.Origin); !errors.Is(err, ErrAuditKeys) {
			t.Fatalf("%s: %v", name, err)
		}
	}
}
