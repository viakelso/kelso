package sas

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"math/big"
	"regexp"
	"testing"

	"pgregory.net/rapid"
)

var format = regexp.MustCompile(`^[0-9A-HJKMNP-TV-Z]{5}(-[0-9A-HJKMNP-TV-Z]{5}){3}$`)

func k(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }

func TestDeriveFormatAndBinding(t *testing.T) {
	base, err := Derive(k(1), k(2), k(3), "jti_a")
	if err != nil {
		t.Fatal(err)
	}
	if !format.MatchString(base) {
		t.Fatalf("format: %q", base)
	}
	// Every input changes the string.
	for name, args := range map[string][4]any{
		"identity": {k(9), k(2), k(3), "jti_a"},
		"sealing":  {k(1), k(9), k(3), "jti_a"},
		"gid":      {k(1), k(2), k(9), "jti_a"},
		"token":    {k(1), k(2), k(3), "jti_b"},
	} {
		s, err := Derive(args[0].([]byte), args[1].([]byte), args[2].([]byte), args[3].(string))
		if err != nil {
			t.Fatal(err)
		}
		if s == base {
			t.Errorf("%s does not change the SAS", name)
		}
	}
	// Swapping identity and sealing keys changes it too (they are framed in order).
	if s, _ := Derive(k(2), k(1), k(3), "jti_a"); s == base {
		t.Error("identity and sealing keys are interchangeable")
	}
}

func TestDeriveRejectsBadInput(t *testing.T) {
	for name, c := range map[string]struct {
		id, seal, spki []byte
		jti            string
	}{
		"short identity": {k(1)[:31], k(2), k(3), "j"},
		"long sealing":   {k(1), append(k(2), 0), k(3), "j"},
		"nil gid":        {k(1), k(2), nil, "j"},
		"empty token":    {k(1), k(2), k(3), ""},
		"huge token":     {k(1), k(2), k(3), string(make([]byte, 257))},
	} {
		if _, err := Derive(c.id, c.seal, c.spki, c.jti); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestNormalizeAndEqual(t *testing.T) {
	s, _ := Derive(k(1), k(2), k(3), "jti_a")
	for _, typed := range []string{s, " " + s + " ", lower(s), removeDashes(s)} {
		if !Equal(s, typed) {
			t.Errorf("Equal(%q, %q) = false", s, typed)
		}
	}
	if Equal("0000-0", "0000-0") {
		t.Error("short strings must not compare equal")
	}
	if Normalize("OIL11-00000-00000-00000") != "01111000000000000000" {
		t.Error("look-alikes not mapped")
	}
	if Normalize("UUUUU-00000-00000-00000") != "" {
		t.Error("U is not in the alphabet")
	}
	other, _ := Derive(k(1), k(2), k(3), "jti_b")
	if Equal(s, other) {
		t.Error("different strings equal")
	}
}

func lower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 32
		}
	}
	return string(b)
}

func removeDashes(s string) string { return string(bytes.ReplaceAll([]byte(s), []byte("-"), nil)) }

func TestVerifySealingKey(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	seal := k(7)
	sig := ed25519.Sign(priv, SealingKeyMessage(seal))
	if !VerifySealingKey(pub, seal, sig) {
		t.Fatal("valid signature rejected")
	}
	if VerifySealingKey(pub, k(8), sig) {
		t.Fatal("signature accepted for another sealing key")
	}
	// A signature over the raw key (no domain separation) is not accepted.
	if VerifySealingKey(pub, seal, ed25519.Sign(priv, seal)) {
		t.Fatal("undomained signature accepted")
	}
}

func TestDeriveProperty(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		id := rapid.SliceOfN(rapid.Byte(), 32, 32).Draw(t, "id")
		seal := rapid.SliceOfN(rapid.Byte(), 32, 32).Draw(t, "seal")
		spki := rapid.SliceOfN(rapid.Byte(), 32, 32).Draw(t, "spki")
		jti := rapid.StringN(1, 64, 256).Draw(t, "jti")
		s, err := Derive(id, seal, spki, jti)
		if err != nil {
			t.Fatal(err)
		}
		if !format.MatchString(s) || Normalize(s) == "" || !Equal(s, s) {
			t.Fatalf("bad SAS %q", s)
		}
	})
}

// TestDeriveIndependent recomputes the string with math/big instead of the bit loop.
func TestDeriveIndependent(t *testing.T) {
	id, seal, spki, jti := k(4), k(5), k(6), "jti_independent"
	var msg []byte
	msg = append(msg, Tag...)
	for _, f := range [][]byte{id, seal, spki, []byte(jti)} {
		msg = append(msg, 0, 0, 0, byte(len(f)))
		msg = append(msg, f...)
	}
	d := sha256.Sum256(msg)
	n := new(big.Int).Rsh(new(big.Int).SetBytes(d[:]), 256-Bits)
	var want []byte
	for i := Bits/5 - 1; i >= 0; i-- {
		v := new(big.Int).Rsh(n, uint(i*5)).Int64() & 31
		want = append(want, alphabet[v])
	}
	got, _ := Derive(id, seal, spki, jti)
	if removeDashes(got) != string(want) {
		t.Fatalf("got %s want %s", got, want)
	}
}

// A browser host's string covers its key, the gateway and the token, and is never a broker's, whatever its keys.
func TestDeriveHost(t *testing.T) {
	base, err := DeriveHost(k(1), k(3), "join_a")
	if err != nil || !format.MatchString(base) {
		t.Fatalf("%q, %v", base, err)
	}
	for name, s := range map[string]func() (string, error){
		"identity": func() (string, error) { return DeriveHost(k(9), k(3), "join_a") },
		"gid":      func() (string, error) { return DeriveHost(k(1), k(9), "join_a") },
		"token":    func() (string, error) { return DeriveHost(k(1), k(3), "join_b") },
		"a broker": func() (string, error) { return Derive(k(1), k(1), k(3), "join_a") },
	} {
		if got, err := s(); err != nil || got == base {
			t.Errorf("%s: %q, %v", name, got, err)
		}
	}
	if got := derive(Tag, k(1), nil, k(3), "join_a"); got == base {
		t.Error("a broker's tag gives the same string")
	}
	if want := "08RK8-J77ZA-T636C-G67ND"; base != want { // the derivation is fixed: a host's code printed once stays right
		t.Errorf("DeriveHost(k(1), k(3), join_a) = %s, want %s", base, want)
	}
	for _, bad := range [][]byte{nil, k(1)[:31]} {
		if _, err := DeriveHost(bad, k(3), "join_a"); !errors.Is(err, ErrInput) {
			t.Errorf("identity of %d bytes: %v", len(bad), err)
		}
		if _, err := DeriveHost(k(1), bad, "join_a"); !errors.Is(err, ErrInput) {
			t.Errorf("gid of %d bytes: %v", len(bad), err)
		}
	}
	if _, err := DeriveHost(k(1), k(3), ""); !errors.Is(err, ErrInput) {
		t.Errorf("no token: %v", err)
	}
}
