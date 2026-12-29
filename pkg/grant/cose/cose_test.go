package cose

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"testing"

	"viakelso.com/kelso/pkg/grant/dcbor"
)

func signer(label string) Ed25519Signer {
	s := sha256.Sum256([]byte(label))
	return Ed25519Signer{Kid: "kid-" + label, Priv: ed25519.NewKeyFromSeed(s[:])}
}

func pub(s Ed25519Signer) ed25519.PublicKey { return s.Priv.Public().(ed25519.PublicKey) }

func TestSignParseVerify(t *testing.T) {
	s := signer("a")
	msg, err := Sign(context.Background(), s, "application/x-test", []byte{0xa0})
	if err != nil {
		t.Fatal(err)
	}
	if msg[0] != 0xd2 { // tag 18
		t.Fatalf("not tagged: % x", msg[:2])
	}
	m, err := Parse(msg, "application/x-test")
	if err != nil {
		t.Fatal(err)
	}
	if m.Header != (Header{Alg: AlgEd25519, ContentType: "application/x-test", Kid: "kid-a"}) {
		t.Fatalf("header %+v", m.Header)
	}
	if err := m.Verify(pub(s)); err != nil {
		t.Fatal(err)
	}
	if err := m.Verify(pub(signer("b"))); !errors.Is(err, ErrSignature) {
		t.Fatalf("other key: %v", err)
	}
	if _, err := Parse(msg, "application/x-other"); !errors.Is(err, ErrContentType) {
		t.Fatalf("content type confusion: %v", err)
	}
}

// build assembles a COSE_Sign1 by hand, for testing what Parse accepts.
func build(t *testing.T, s Ed25519Signer, prot map[int]any, unprot map[int]any, payload []byte, tag uint8) []byte {
	t.Helper()
	p, err := dcbor.Marshal(prot)
	if err != nil {
		t.Fatal(err)
	}
	tbs, _ := dcbor.Marshal([]any{"Signature1", p, []byte{}, payload})
	sig := ed25519.Sign(s.Priv, tbs)
	return dcbor.Tag(tag, mustMarshal(t, []any{p, unprot, payload, sig}))
}

func TestParseProfile(t *testing.T) {
	s := signer("a")
	ct := "application/x-test"
	ok := map[int]any{1: AlgEdDSA, 3: ct, 4: []byte("kid-a")}
	// -8 is accepted.
	if m, err := Parse(build(t, s, ok, map[int]any{}, []byte{0xa0}, 18), ct); err != nil || m.Verify(pub(s)) != nil {
		t.Fatalf("alg -8 refused: %v", err)
	}
	for name, msg := range map[string][]byte{
		"untagged":          mustMarshal(t, []any{[]byte{0xa0}, map[int]any{}, []byte{}, make([]byte, 64)}),
		"wrong tag":         build(t, s, ok, map[int]any{}, []byte{0xa0}, 17),
		"alg ES256":         build(t, s, map[int]any{1: -7, 3: ct, 4: []byte("k")}, map[int]any{}, []byte{0xa0}, 18),
		"alg missing":       build(t, s, map[int]any{3: ct, 4: []byte("k")}, map[int]any{}, []byte{0xa0}, 18),
		"kid missing":       build(t, s, map[int]any{1: AlgEd25519, 3: ct}, map[int]any{}, []byte{0xa0}, 18),
		"extra protected":   build(t, s, map[int]any{1: AlgEd25519, 3: ct, 4: []byte("k"), 2: []int{1}}, map[int]any{}, []byte{0xa0}, 18),
		"unprotected kid":   build(t, s, ok, map[int]any{4: []byte("k")}, []byte{0xa0}, 18),
		"short signature":   dcbor.Tag(18, mustMarshal(t, []any{mustMarshal(t, ok), map[int]any{}, []byte{0xa0}, make([]byte, 63)})),
		"detached payload":  dcbor.Tag(18, mustMarshal(t, []any{mustMarshal(t, ok), map[int]any{}, nil, make([]byte, 64)})),
		"trailing bytes":    append(build(t, s, ok, map[int]any{}, []byte{0xa0}, 18), 0),
		"empty":             {},
		"non-canonical hdr": nonCanonicalHeader(t, s, ct),
	} {
		if _, err := Parse(msg, ct); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func nonCanonicalHeader(t *testing.T, s Ed25519Signer, ct string) []byte {
	// {1: -19} with the integer in a two-byte form.
	p := []byte{0xa3, 0x01, 0x38, 0x12, 0x03, 0x60 | byte(len(ct))}
	p = append(p, ct...)
	p = append(p, 0x04, 0x41, 'k')
	tbs, _ := dcbor.Marshal([]any{"Signature1", p, []byte{}, []byte{0xa0}})
	return dcbor.Tag(18, mustMarshal(t, []any{p, map[int]any{}, []byte{0xa0}, ed25519.Sign(s.Priv, tbs)}))
}

func mustMarshal(t *testing.T, v any) []byte {
	t.Helper()
	b, err := dcbor.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestTamper(t *testing.T) {
	s := signer("a")
	msg, _ := Sign(context.Background(), s, "ct", []byte("payload-bytes"))
	for i := range msg {
		c := bytes.Clone(msg)
		c[i] ^= 0x01
		m, err := Parse(c, "ct")
		if err == nil && m.Verify(pub(s)) == nil {
			t.Fatalf("flipped byte %d still verifies", i)
		}
	}
}

func FuzzParseVerify(f *testing.F) {
	s := signer("fuzz")
	msg, _ := Sign(context.Background(), s, "ct", []byte{0xa1, 0x61, 'a', 0x01})
	f.Add(msg)
	f.Add([]byte{0xd2, 0x84, 0x40, 0xa0, 0x40, 0x40})
	f.Fuzz(func(t *testing.T, b []byte) {
		m, err := Parse(b, "ct")
		if err != nil {
			return
		}
		if m.Verify(pub(s)) == nil && !bytes.Equal(b, msg) {
			// A second valid encoding of a signed message would break hash uniqueness.
			t.Fatalf("another encoding verifies: % x", b)
		}
	})
}
