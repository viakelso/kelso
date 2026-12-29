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
