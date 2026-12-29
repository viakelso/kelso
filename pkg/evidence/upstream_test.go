package evidence

import (
	"testing"

	"github.com/fxamacker/cbor/v2"
)

func TestUpstreamEvidenceShape(t *testing.T) {
	i := uint(2)
	in := UpstreamEvidence{V: UpstreamVersion, Kind: KindUpstream, ST: []byte{0xa0}, I: &i, Who: "usr_a",
		CID: "cch_b", Iss: "https://idp.example", Sub: "s", IDT: "h.p.s"}
	b, err := cbor.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := cbor.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"v", "kind", "st", "i", "who", "cid", "iss", "sub", "idt"} {
		if _, ok := m[k]; !ok {
			t.Errorf("missing key %q", k)
		}
	}
	if len(m) != 9 || m["kind"] != "upstream" {
		t.Errorf("unexpected map %v", m)
	}
	if UpstreamNonceTag != "kelso-upstream-confirm-v1" {
		t.Error("nonce tag changed")
	}
}

func TestEvidenceItemKind(t *testing.T) {
	cases := []struct {
		e    EvidenceItem
		want Kind
	}{
		{EvidenceItem{}, ""},
		{EvidenceItem{WebAuthn: &Evidence{}}, KindWebAuthn},
		{EvidenceItem{Upstream: &UpstreamEvidence{}}, KindUpstream},
		{EvidenceItem{WebAuthn: &Evidence{}, Upstream: &UpstreamEvidence{}}, ""},
	}
	for _, c := range cases {
		if got := c.e.Kind(); got != c.want {
			t.Errorf("Kind() = %q, want %q", got, c.want)
		}
	}
}
