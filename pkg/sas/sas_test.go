package sas

import (
	"bytes"
	"testing"
)

func TestSealingKeyMessage(t *testing.T) {
	pub := bytes.Repeat([]byte{0xAB}, 32)
	got := SealingKeyMessage(pub)
	want := append([]byte("kelso-sealing-key-v1\x00\x00\x00\x20"), pub...)
	if !bytes.Equal(got, want) {
		t.Fatalf("got %x", got)
	}
}

// TestTagIsV2 pins the domain separation of ADR-0025: the third Derive input is the gateway identity hash, and a
// string derived under the v1 tag from the same bytes differs from the v2 one.
func TestTagIsV2(t *testing.T) {
	if Tag != "kelso-sas-v2" {
		t.Fatalf("Tag = %q", Tag)
	}
	id, seal, third := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32), bytes.Repeat([]byte{3}, 32)
	v2, err := Derive(id, seal, third, "join_1")
	if err != nil {
		t.Fatal(err)
	}
	if v2 != derive("kelso-sas-v2", id, seal, third, "join_1") || Equal(v2, derive("kelso-sas-v1", id, seal, third, "join_1")) {
		t.Fatal("the v1 and v2 tags derive the same string")
	}
}

// FuzzNormalize: Normalize reads what a person typed; it never panics, and anything it accepts is canonical.
func FuzzNormalize(f *testing.F) {
	for _, s := range []string{"4H2NV-JP0Y4-F0CN4-Y8HJ8", "oil11 00000 00000 00000", "", "UUUUU", "\x00\xff"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		n := Normalize(s)
		if n == "" {
			return
		}
		if len(n) != Bits/5 || Normalize(n) != n || !Equal(s, n) {
			t.Fatalf("Normalize(%q) = %q is not canonical", s, n)
		}
	})
}
