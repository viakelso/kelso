package dcbor

import (
	"errors"
	"testing"
)

type sample struct {
	B  uint              `cbor:"b"`
	A  string            `cbor:"a"`
	M  map[string]string `cbor:"m"`
	L  []string          `cbor:"l"`
	O  []byte            `cbor:"o,omitempty"`
	AA int               `cbor:"aa"`
}

func TestMarshalDeterministic(t *testing.T) {
	b, err := Marshal(sample{B: 1, A: "x"})
	if err != nil {
		t.Fatal(err)
	}
	// Keys sorted by encoded bytes (length first for short text keys), nil containers as empty, no null.
	want := []byte{0xa5, 0x61, 'a', 0x61, 'x', 0x61, 'b', 0x01, 0x61, 'l', 0x80, 0x61, 'm', 0xa0, 0x62, 'a', 'a', 0x00}
	if string(b) != string(want) {
		t.Fatalf("got % x\nwant % x", b, want)
	}
}

func TestUnmarshalStrict(t *testing.T) {
	good, _ := Marshal(sample{B: 1, A: "x", L: []string{"q"}})
	var s sample
	if err := Unmarshal(good, &s); err != nil {
		t.Fatalf("canonical input refused: %v", err)
	}
	for name, in := range map[string][]byte{
		// b encoded as 0x18 0x01 (non-shortest).
		"non-shortest int": {0xa5, 0x61, 'a', 0x61, 'x', 0x61, 'b', 0x18, 0x01, 0x61, 'l', 0x80, 0x61, 'm', 0xa0, 0x62, 'a', 'a', 0x00},
		// b before a.
		"unsorted": {0xa5, 0x61, 'b', 0x01, 0x61, 'a', 0x61, 'x', 0x61, 'l', 0x80, 0x61, 'm', 0xa0, 0x62, 'a', 'a', 0x00},
		// missing m: re-encodes with m: {}.
		"missing field": {0xa4, 0x61, 'a', 0x61, 'x', 0x61, 'b', 0x01, 0x61, 'l', 0x80, 0x62, 'a', 'a', 0x00},
		"unknown field": {0xa6, 0x61, 'a', 0x61, 'x', 0x61, 'b', 0x01, 0x61, 'l', 0x80, 0x61, 'm', 0xa0, 0x61, 'z', 0x00, 0x62, 'a', 'a', 0x00},
		"duplicate key": {0xa6, 0x61, 'a', 0x61, 'x', 0x61, 'a', 0x61, 'x', 0x61, 'b', 0x01, 0x61, 'l', 0x80, 0x61, 'm', 0xa0, 0x62, 'a', 'a', 0x00},
		"indefinite":    {0xbf, 0x61, 'a', 0x61, 'x', 0xff},
		"tagged":        {0xc1, 0x00},
		"trailing":      append(append([]byte{}, good...), 0x00),
		"null list":     {0xa5, 0x61, 'a', 0x61, 'x', 0x61, 'b', 0x01, 0x61, 'l', 0xf6, 0x61, 'm', 0xa0, 0x62, 'a', 'a', 0x00},
		"bad utf8":      {0xa5, 0x61, 'a', 0x61, 0xff, 0x61, 'b', 0x01, 0x61, 'l', 0x80, 0x61, 'm', 0xa0, 0x62, 'a', 'a', 0x00},
		"empty":         {},
	} {
		var s sample
		if err := Unmarshal(in, &s); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if err := Unmarshal(make([]byte, MaxInput+1), &s); !errors.Is(err, ErrTooLarge) {
		t.Error("oversized input accepted")
	}
}

func TestUnknownFieldErrorDoesNotQuote(t *testing.T) {
	in := []byte{0xa1, 0x6b}
	in = append(in, "KELSOCANARY"...)
	in = append(in, 0x00)
	var s sample
	err := Unmarshal(in, &s)
	if err == nil || contains(err.Error(), "KELSOCANARY") {
		t.Fatalf("err = %v", err)
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

func TestValid(t *testing.T) {
	if err := Valid([]byte{0xa1, 0x01, 0x02}); err != nil {
		t.Fatal(err)
	}
	for _, in := range [][]byte{{0xa2, 0x01, 0x02, 0x01, 0x03}, {0x5f, 0xff}, {0xc0, 0x60}, {0x01, 0x02}, {}} {
		if Valid(in) == nil {
			t.Errorf("Valid(% x) = nil", in)
		}
	}
}

func TestTag(t *testing.T) {
	if got := Tag(18, []byte{0x80}); string(got) != "\xd2\x80" {
		t.Fatalf("% x", got)
	}
	if got := Tag(24, []byte{0x80}); string(got) != "\xd8\x18\x80" {
		t.Fatalf("% x", got)
	}
}
