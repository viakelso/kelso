package evidence

import (
	"bytes"
	"testing"

	"viakelso.com/kelso/pkg/grant/dcbor"
)

// A floor action's statement carries floor: true (ADR-0027 §7); every other statement encodes without the key, and an
// explicit floor: false is a second encoding of the same meaning, so it is refused.
func TestStatementFloor(t *testing.T) {
	plain := sampleStatement()
	pb, err := plain.Encode()
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := dcbor.Unmarshal(pb, &m); err != nil {
		t.Fatal(err)
	}
	if _, ok := m["floor"]; ok {
		t.Fatal("a plain statement carries floor")
	}
	fl := sampleStatement()
	fl.Floor = true
	fb, err := fl.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(fb, pb) || bytes.Equal(Challenge(fb), Challenge(pb)) {
		t.Fatal("floor doesn't change the signed bytes")
	}
	got, err := DecodeStatement(fb)
	if err != nil || !got.Floor {
		t.Fatalf("decode floor statement: %v %+v", err, got)
	}
	// floor: false spelled out.
	raw := map[string]any{}
	if err := dcbor.Unmarshal(pb, &raw); err != nil {
		t.Fatal(err)
	}
	raw["floor"] = false
	explicit, err := dcbor.Marshal(raw)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeStatement(explicit); err == nil {
		t.Fatal("explicit floor: false accepted")
	}
}
