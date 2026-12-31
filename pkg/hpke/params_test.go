package hpke

import (
	"bytes"
	"testing"
)

func TestInfoFraming(t *testing.T) {
	got := Info("wsp_a", "brk_b", "con_c", "default")
	want := []byte("kelso-seal-v1" +
		"\x00\x00\x00\x05wsp_a" +
		"\x00\x00\x00\x05brk_b" +
		"\x00\x00\x00\x05con_c" +
		"\x00\x00\x00\x07default")
	if !bytes.Equal(got, want) {
		t.Fatalf("Info = %q, want %q", got, want)
	}
}

func TestInfoUnambiguous(t *testing.T) {
	// Moving a byte between adjacent fields must change the info.
	a := Info("wsp_a", "brk_b", "con_c", "default")
	b := Info("wsp_ab", "rk_b", "con_c", "default")
	if bytes.Equal(a, b) {
		t.Fatal("framing is ambiguous")
	}
}

func TestEntryInfoFraming(t *testing.T) {
	number := bytes.Repeat([]byte{7}, NumberSize)
	got := EntryInfo(number, "wsp_a", "brk_b", "con_c", "default", "fence default https://api.example/")
	want := []byte("kelso-entry-v1" +
		"\x00\x00\x00\x10" + string(number) +
		"\x00\x00\x00\x05wsp_a" +
		"\x00\x00\x00\x05brk_b" +
		"\x00\x00\x00\x05con_c" +
		"\x00\x00\x00\x07default" +
		"\x00\x00\x00\x22fence default https://api.example/")
	if !bytes.Equal(got, want) {
		t.Fatalf("EntryInfo = %q, want %q", got, want)
	}
}

// A blob sealed with a number opens with that number only.
func TestEntryOpensWithItsNumber(t *testing.T) {
	sk, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	one, two := bytes.Repeat([]byte{1}, NumberSize), bytes.Repeat([]byte{2}, NumberSize)
	blob, err := SealEntry(sk.PublicKey().Bytes(), one, "wsp_a", "brk_b", "con_c", "default", nil, []byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	if pt, err := OpenEntry(sk, one, "wsp_a", "brk_b", "con_c", "default", nil, blob); err != nil || string(pt) != "x" {
		t.Errorf("with its number: %q, %v", pt, err)
	}
	if _, err := OpenEntry(sk, two, "wsp_a", "brk_b", "con_c", "default", nil, blob); err == nil {
		t.Error("opened with another number")
	}
	if _, err := Open(sk, "wsp_a", "brk_b", "con_c", "default", nil, blob); err == nil {
		t.Error("opened without a number")
	}
	if _, err := SealEntry(sk.PublicKey().Bytes(), one[1:], "wsp_a", "brk_b", "con_c", "default", nil, nil); err == nil {
		t.Error("sealed with a short number")
	}
}
